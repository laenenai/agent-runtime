package delivery_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/laenenai/agent-runtime/apphost/config"
	"github.com/laenenai/agent-runtime/apphost/delivery"
	"github.com/laenenai/agent-runtime/apphost/domain"
	"github.com/laenenai/agent-runtime/apphost/ratelimit"
	"github.com/laenenai/agent-runtime/apphost/store"
	"github.com/laenenai/agent-runtime/apphost/store/memstore"
	"github.com/laenenai/agent-runtime/apphost/vhost"
	"github.com/laenenai/agent-runtime/sdk/go/callbacks"
	skillsv1 "github.com/laenenai/agent-runtime/sdk/go/gen/app/skills/v1"
	threadsv1 "github.com/laenenai/agent-runtime/sdk/go/gen/app/threads/v1"
	appv1 "github.com/laenenai/agent-runtime/sdk/go/gen/app/v1"
	"google.golang.org/protobuf/proto"
)

const (
	testIssuer = domain.Issuer("https://a.apphost.example.eu")
	testTenant = domain.Tenant("org_01JFQ7Z8K3M9X2C4V6B8N0P1R3")
	testSpace  = "spc_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
	otherSpace = "spc_01ARZ3NDEKTSV4RRFFQ69G5FAV"
)

var testNow = time.Unix(1_700_000_000, 0).UTC()

type fixture struct {
	service *delivery.Service
	store   store.Store
	ctx     context.Context
	now     func() time.Time
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	return newFixtureWithStore(t, memstore.New())
}

func newFixtureWithStore(t *testing.T, st store.Store) *fixture {
	t.Helper()
	key, err := delivery.NewPageTokenKey(bytes.Repeat([]byte{0x42}, 32))
	if err != nil {
		t.Fatalf("NewPageTokenKey: %v", err)
	}
	now := func() time.Time { return testNow }
	service := delivery.NewService(delivery.Deps{
		Store: st, Pages: delivery.NewPageTokens(key, now),
		Limiter: ratelimit.New(ratelimit.Defaults, now),
		Logger:  slog.New(slog.NewTextHandler(io.Discard, nil)), Now: now,
	})
	call := vhost.Call{
		Host: &vhost.Host{App: config.App{Name: "appa", Issuer: string(testIssuer)}},
		Claims: callbacks.Claims{
			Issuer: "agent-runtime:test-eu-1", Tenant: string(testTenant), Space: testSpace,
			Sub: "idn_01JFQ7Z8K3M9X2C4V6B8N0P1R3", Thread: "thr_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
			MJTI: "msg_01JFQ7Z8K3M9X2C4V6B8N0P1R3", Scope: "skills.search", JTI: "call-1",
		},
		RequestID: "request-1",
	}
	return &fixture{service: service, store: st, ctx: vhost.WithCall(context.Background(), call), now: now}
}

func validRunState() *threadsv1.RunState {
	return &threadsv1.RunState{
		Label: &threadsv1.SensitivityLabel{Level: "public"},
		Model: threadsv1.ModelClass_MODEL_CLASS_PUBLIC,
	}
}

func admittingPolicy() domain.Policy {
	return domain.Policy{MaxClassification: domain.Label{Level: domain.LevelRestricted}, Tools: []string{"builtin/approved-tool"}}
}

func localOnlyPolicy() domain.Policy {
	policy := admittingPolicy()
	policy.RequiresLocalModel = true
	return policy
}

func skillHash(name, version string) domain.SkillHash {
	digest := sha256.Sum256([]byte(name + "\x00" + version))
	return domain.SkillHash(fmt.Sprintf("sha256:%x", digest))
}

func putVersion(t *testing.T, st store.Store, name, version string, state domain.VersionState, policy domain.Policy) domain.Version {
	t.Helper()
	qualified, err := domain.ParseQualifiedName(name)
	if err != nil {
		t.Fatalf("ParseQualifiedName: %v", err)
	}
	input := store.NewVersion{
		Issuer: testIssuer, Tenant: testTenant, Name: qualified, Hash: skillHash(name, version),
		Description: "find approved description", Tags: []string{"find"},
		SkillMD:     "---\nmax_classification: public\ntools: [builtin/front-matter]\nrequires_local_model: false\n---\nfind approved body",
		PublishedBy: "publisher", PublishedAt: testNow,
	}
	created, _, err := st.CreateVersion(context.Background(), input)
	if err != nil {
		t.Fatalf("CreateVersion(%s): %v", name, err)
	}
	switch state {
	case domain.VersionPending:
		return created
	case domain.VersionRejected:
		created, err = st.Reject(context.Background(), testIssuer, testTenant, qualified, input.Hash, "reviewer", testNow)
	case domain.VersionApproved, domain.VersionRetired:
		created, err = st.Approve(context.Background(), testIssuer, testTenant, qualified, input.Hash, policy, "reviewer", testNow.Add(time.Second), false)
		if err == nil && state == domain.VersionRetired {
			created, err = st.Retire(context.Background(), testIssuer, testTenant, qualified, input.Hash, "reviewer", testNow.Add(2*time.Second))
		}
	default:
		t.Fatalf("unknown fixture state %q", state)
	}
	if err != nil {
		t.Fatalf("set %s to %s: %v", name, state, err)
	}
	return created
}

func stopSkill(t *testing.T, st store.Store, name string) {
	t.Helper()
	qualified, err := domain.ParseQualifiedName(name)
	if err != nil {
		t.Fatal(err)
	}
	_, err = st.ApplyStop(context.Background(), testIssuer, testTenant, store.StopRequest{
		Target: domain.StopTarget{Name: qualified}, Action: domain.ActionStop,
		Reason: "test stop", By: "reviewer", Decided: testNow.Add(-time.Minute),
	})
	if err != nil {
		t.Fatalf("ApplyStop: %v", err)
	}
}

func ref(v domain.Version) *skillsv1.SkillRef {
	return &skillsv1.SkillRef{Name: string(v.Name), Hash: string(v.Hash)}
}

func suggest(t *testing.T, f *fixture, state *threadsv1.RunState) *skillsv1.GetSuggestedSkillsResponse {
	t.Helper()
	response, err := f.service.GetSuggestedSkills(f.ctx, connect.NewRequest(&skillsv1.GetSuggestedSkillsRequest{RunState: state}))
	if err != nil {
		t.Fatalf("GetSuggestedSkills: %v", err)
	}
	return response.Msg
}

func status(t *testing.T, f *fixture, state *threadsv1.RunState, refs ...*skillsv1.SkillRef) (*skillsv1.GetStatusResponse, error) {
	t.Helper()
	response, err := f.service.GetStatus(f.ctx, connect.NewRequest(&skillsv1.GetStatusRequest{RunState: state, Skills: refs}))
	if err != nil {
		return nil, err
	}
	return response.Msg, nil
}

func search(ctx context.Context, t *testing.T, service *delivery.Service, state *threadsv1.RunState, query string, pageSize int32, token string) (*skillsv1.SearchSkillsResponse, error) {
	t.Helper()
	response, err := service.SearchSkills(ctx, connect.NewRequest(&skillsv1.SearchSkillsRequest{
		RunState: state, Query: query, PageSize: pageSize, PageToken: token,
	}))
	if err != nil {
		return nil, err
	}
	return response.Msg, nil
}

func requireConnectCode(t *testing.T, err error, want connect.Code) *connect.Error {
	t.Helper()
	if err == nil {
		t.Fatalf("error = nil; want %s", want)
	}
	var connectErr *connect.Error
	if !errors.As(err, &connectErr) {
		t.Fatalf("error type = %T; want *connect.Error", err)
	}
	if connectErr.Code() != want {
		t.Fatalf("connect code = %s (%v); want %s", connectErr.Code(), err, want)
	}
	return connectErr
}

func validationViolations(t *testing.T, err error) []*appv1.ValidationViolation {
	t.Helper()
	connectErr := requireConnectCode(t, err, connect.CodeInvalidArgument)
	for _, detail := range connectErr.Details() {
		value, err := detail.Value()
		if err != nil {
			continue
		}
		if validation, ok := value.(*appv1.ValidationError); ok {
			return validation.Violations
		}
	}
	t.Fatal("invalid_argument has no ValidationError detail")
	return nil
}

func TestGetSuggestedSkillsAtMost16AndTotal(t *testing.T) {
	f := newFixture(t)
	for i := range 20 {
		putVersion(t, f.store, fmt.Sprintf("org/s%02d", i), "v1", domain.VersionApproved, admittingPolicy())
	}
	response := suggest(t, f, validRunState())
	if len(response.Skills) != delivery.MaxSuggestions || response.TotalAvailable != 20 {
		t.Fatalf("suggestions = %d, total = %d; want 16 and 20", len(response.Skills), response.TotalAvailable)
	}
	for _, hit := range response.Skills {
		if hit.Score != 0 {
			t.Errorf("suggestion score = %v; want 0", hit.Score)
		}
	}
}

func TestSuggestedOnlyUsable(t *testing.T) {
	f := newFixture(t)
	putVersion(t, f.store, "org/usable", "v1", domain.VersionApproved, admittingPolicy())
	putVersion(t, f.store, "org/stopped", "v1", domain.VersionApproved, admittingPolicy())
	stopSkill(t, f.store, "org/stopped")
	putVersion(t, f.store, "org/excluded", "v1", domain.VersionApproved, localOnlyPolicy())
	putVersion(t, f.store, "org/pending", "v1", domain.VersionPending, domain.Policy{})
	putVersion(t, f.store, "org/retired", "v1", domain.VersionRetired, admittingPolicy())
	putVersion(t, f.store, "org/rejected", "v1", domain.VersionRejected, domain.Policy{})
	putVersion(t, f.store, "space/"+otherSpace+"/invisible", "v1", domain.VersionApproved, admittingPolicy())

	response := suggest(t, f, validRunState())
	if response.TotalAvailable != 1 || len(response.Skills) != 1 || response.Skills[0].Skill.Name != "org/usable" {
		t.Fatalf("response = %v; want only org/usable and total 1", response)
	}
}

func TestGetStatusStates(t *testing.T) {
	f := newFixture(t)
	active := putVersion(t, f.store, "org/active", "v1", domain.VersionApproved, admittingPolicy())
	stopped := putVersion(t, f.store, "org/stopped", "v1", domain.VersionApproved, admittingPolicy())
	stopSkill(t, f.store, "org/stopped")
	excluded := putVersion(t, f.store, "org/excluded", "v1", domain.VersionApproved, localOnlyPolicy())
	superseded := putVersion(t, f.store, "org/superseded", "v1", domain.VersionApproved, admittingPolicy())
	putVersion(t, f.store, "org/superseded", "v2", domain.VersionApproved, admittingPolicy())
	invisible := putVersion(t, f.store, "space/"+otherSpace+"/invisible", "v1", domain.VersionApproved, admittingPolicy())
	pending := putVersion(t, f.store, "org/pending", "v1", domain.VersionPending, domain.Policy{})
	rejected := putVersion(t, f.store, "org/rejected", "v1", domain.VersionRejected, domain.Policy{})
	retired := putVersion(t, f.store, "org/retired", "v1", domain.VersionRetired, admittingPolicy())
	absent := &skillsv1.SkillRef{Name: "org/absent", Hash: string(skillHash("org/absent", "v1"))}

	response, err := status(t, f, validRunState(), ref(active), ref(stopped), ref(excluded), ref(superseded),
		ref(invisible), ref(pending), ref(rejected), ref(retired), absent, ref(active))
	if err != nil {
		t.Fatalf("GetStatus: %v", err)
	}
	if len(response.Skills) != 4 {
		t.Fatalf("state count = %d; want four visible approved entries: %v", len(response.Skills), response.Skills)
	}
	states := map[string]*skillsv1.SkillState{}
	for _, state := range response.Skills {
		key := state.Skill.Name + "|" + state.Skill.Hash
		if states[key] != nil {
			t.Errorf("duplicate answer for %s", key)
		}
		states[key] = state
	}
	assertState := func(version domain.Version, want skillsv1.SkillState_State, wantPolicy bool) {
		t.Helper()
		got := states[string(version.Name)+"|"+string(version.Hash)]
		if got == nil {
			t.Errorf("%s was omitted", version.Name)
			return
		}
		if got.State != want || (got.Policy != nil) != wantPolicy {
			t.Errorf("%s state = %s, policy present = %v; want %s and %v", version.Name, got.State, got.Policy != nil, want, wantPolicy)
		}
	}
	assertState(active, skillsv1.SkillState_STATE_ACTIVE, true)
	assertState(stopped, skillsv1.SkillState_STATE_STOPPED, false)
	assertState(excluded, skillsv1.SkillState_STATE_EXCLUDED_BY_RUN_STATE, true)
	assertState(superseded, skillsv1.SkillState_STATE_ACTIVE, true)
	audits, err := f.store.DeliveryAudits(context.Background(), testIssuer)
	if err != nil || len(audits) != 1 || audits[0].Refs != 10 {
		t.Fatalf("GetStatus audit = %v, %v; want one row with 10 refs", audits, err)
	}
}

func TestGetStatusStoppedInvisibleOmitted(t *testing.T) {
	f := newFixture(t)
	invisible := putVersion(t, f.store, "space/"+otherSpace+"/x", "v1", domain.VersionApproved, admittingPolicy())
	stopSkill(t, f.store, "space/"+otherSpace+"/x")
	response, err := status(t, f, validRunState(), ref(invisible))
	if err != nil {
		t.Fatalf("GetStatus: %v", err)
	}
	if len(response.Skills) != 0 {
		t.Fatalf("invisible stopped ref returned %v; want omission", response.Skills)
	}
}

func TestGetStatusBounds(t *testing.T) {
	f := newFixture(t)
	_, err := status(t, f, validRunState())
	for _, violation := range validationViolations(t, err) {
		if violation.Field != "skills" {
			t.Errorf("zero-ref violation field = %q; want skills", violation.Field)
		}
	}
	refs := make([]*skillsv1.SkillRef, delivery.MaxStatusRefs+1)
	for i := range refs {
		refs[i] = &skillsv1.SkillRef{Name: fmt.Sprintf("org/s%02d", i), Hash: string(skillHash("org/ref", fmt.Sprint(i)))}
	}
	_, err = status(t, f, validRunState(), refs...)
	_ = requireConnectCode(t, err, connect.CodeInvalidArgument)

	refs = []*skillsv1.SkillRef{
		{Name: "org/a", Hash: string(skillHash("org/a", "v1"))},
		{Name: "org/b", Hash: string(skillHash("org/b", "v1"))},
		{Name: "org/c", Hash: string(skillHash("org/c", "v1"))},
		{Name: "org/INVALID canary", Hash: string(skillHash("org/d", "v1"))},
	}
	_, err = status(t, f, validRunState(), refs...)
	violations := validationViolations(t, err)
	if len(violations) != 1 || violations[0].Field != "skills[3].name" || violations[0].Rule != "string.pattern" {
		t.Fatalf("violations = %v; want skills[3].name string.pattern", violations)
	}
	if strings.Contains(violations[0].Message, "INVALID canary") {
		t.Fatal("validation message echoed the invalid name")
	}

	_, err = status(t, f, validRunState(), &skillsv1.SkillRef{Name: "org/a", Hash: "not-a-hash-canary"})
	violations = validationViolations(t, err)
	if len(violations) != 1 || violations[0].Field != "skills[0].hash" || violations[0].Rule != "string.pattern" {
		t.Fatalf("hash violations = %v; want skills[0].hash string.pattern", violations)
	}
	if strings.Contains(violations[0].Message, "not-a-hash-canary") {
		t.Fatal("validation message echoed the invalid hash")
	}
}

// lookupSpy counts every store lookup keyed by a skill name, so a test can
// prove an invisible ref reaches none of them: not GetVersion, and not
// StopsFor either (a stop lookup before the visibility check would reveal
// whether an invisible name exists through its timing or errors).
type lookupSpy struct {
	store.Store
	getVersionCalls int
	stopsForCalls   int
}

func (s *lookupSpy) GetVersion(ctx context.Context, iss domain.Issuer, tenant domain.Tenant, name domain.QualifiedName, hash domain.SkillHash) (domain.Version, error) {
	s.getVersionCalls++
	return s.Store.GetVersion(ctx, iss, tenant, name, hash)
}

func (s *lookupSpy) StopsFor(ctx context.Context, iss domain.Issuer, tenant domain.Tenant, name domain.QualifiedName) ([]domain.Stop, error) {
	s.stopsForCalls++
	return s.Store.StopsFor(ctx, iss, tenant, name)
}

func TestNotVisibleNeverLooksUp(t *testing.T) {
	spy := &lookupSpy{Store: memstore.New()}
	f := newFixtureWithStore(t, spy)
	// One invisible ref that exists, is approved and is stopped, so a
	// lookup moved before the visibility check has something to find, and
	// one invisible ref that is absent.
	present := putVersion(t, f.store, "space/"+otherSpace+"/x", "v1", domain.VersionApproved, admittingPolicy())
	stopSkill(t, f.store, "space/"+otherSpace+"/x")
	spy.getVersionCalls, spy.stopsForCalls = 0, 0
	response, err := status(t, f, validRunState(),
		ref(present),
		&skillsv1.SkillRef{Name: "space/" + otherSpace + "/absent", Hash: string(skillHash("invisible", "v1"))},
	)
	if err != nil {
		t.Fatalf("GetStatus: %v", err)
	}
	if len(response.Skills) != 0 {
		t.Fatalf("invisible refs returned %v; want omission", response.Skills)
	}
	if spy.getVersionCalls != 0 || spy.stopsForCalls != 0 {
		t.Fatalf("GetVersion calls = %d, StopsFor calls = %d; want zero of each for invisible refs", spy.getVersionCalls, spy.stopsForCalls)
	}
}

func TestPolicyFromApprovedRecordOnly(t *testing.T) {
	f := newFixture(t)
	approved := admittingPolicy()
	approved.MaxClassification = domain.Label{Level: domain.LevelConfidential, Compartments: []string{"finance"}}
	approved.RequiresLocalModel = true
	approved.Tools = []string{"builtin/approved-only"}
	version := putVersion(t, f.store, "org/policy", "v1", domain.VersionApproved, approved)
	// The stored publication body deliberately conflicts with the approved record.
	// Delivery must not parse it for tools, labels or model requirements.
	runState := validRunState()
	runState.Model = threadsv1.ModelClass_MODEL_CLASS_LOCAL
	assertApprovedPolicy := func(policy *skillsv1.SkillPolicy) {
		t.Helper()
		if policy == nil || len(policy.Tools) != 1 || policy.Tools[0] != "builtin/approved-only" ||
			!policy.RequiresLocalModel || policy.MaxClassification.Level != "confidential" ||
			len(policy.MaxClassification.Compartments) != 1 || policy.MaxClassification.Compartments[0] != "finance" {
			t.Errorf("policy = %v; want the approved record", policy)
		}
	}
	suggestions := suggest(t, f, runState)
	if len(suggestions.Skills) != 1 {
		t.Fatalf("suggestions = %v; want one", suggestions.Skills)
	}
	assertApprovedPolicy(suggestions.Skills[0].Policy)
	statusResponse, err := status(t, f, runState, ref(version))
	if err != nil || len(statusResponse.Skills) != 1 {
		t.Fatalf("GetStatus = %v, %v", statusResponse, err)
	}
	assertApprovedPolicy(statusResponse.Skills[0].Policy)
	searchResponse, err := search(f.ctx, t, f.service, runState, "find", 0, "")
	if err != nil || len(searchResponse.Hits) != 1 {
		t.Fatalf("SearchSkills = %v, %v", searchResponse, err)
	}
	assertApprovedPolicy(searchResponse.Hits[0].Policy)
}

func TestSearchValidation(t *testing.T) {
	f := newFixture(t)
	for i := range 25 {
		putVersion(t, f.store, fmt.Sprintf("org/s%02d", i), "v1", domain.VersionApproved, admittingPolicy())
	}
	for name, request := range map[string]*skillsv1.SearchSkillsRequest{
		"empty":            {RunState: validRunState(), Query: ""},
		"too long":         {RunState: validRunState(), Query: strings.Repeat("é", 201)},
		"control":          {RunState: validRunState(), Query: "a\u0007b"},
		"invalid utf8":     {RunState: validRunState(), Query: string([]byte{'a', 0xff, 'b'})},
		"page size high":   {RunState: validRunState(), Query: "find", PageSize: 51},
		"page size low":    {RunState: validRunState(), Query: "find", PageSize: -1},
		"page token large": {RunState: validRunState(), Query: "find", PageToken: strings.Repeat("x", delivery.MaxPageTokenBytes+1)},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := f.service.SearchSkills(f.ctx, connect.NewRequest(request))
			_ = requireConnectCode(t, err, connect.CodeInvalidArgument)
		})
	}
	response, err := search(f.ctx, t, f.service, validRunState(), strings.Repeat("é", 200), 0, "")
	if err != nil {
		t.Fatalf("200 code points: %v", err)
	}
	if len(response.Hits) != 0 {
		t.Fatalf("200 code points returned %d unexpected hits", len(response.Hits))
	}
	response, err = search(f.ctx, t, f.service, validRunState(), "find", 0, "")
	if err != nil || len(response.Hits) != delivery.DefaultPageSize {
		t.Fatalf("default page hits = %d, err = %v; want 20", len(response.Hits), err)
	}
}

func TestSearchPaging(t *testing.T) {
	f := newFixture(t)
	for i := range 45 {
		putVersion(t, f.store, fmt.Sprintf("org/s%02d", i), "v1", domain.VersionApproved, admittingPolicy())
	}
	var names []string
	token := ""
	for page, want := range []int{20, 20, 5} {
		response, err := search(f.ctx, t, f.service, validRunState(), "find", 20, token)
		if err != nil {
			t.Fatalf("page %d: %v", page+1, err)
		}
		if len(response.Hits) != want {
			t.Fatalf("page %d hits = %d; want %d", page+1, len(response.Hits), want)
		}
		for _, hit := range response.Hits {
			names = append(names, hit.Skill.Name)
		}
		token = response.NextPageToken
		if page < 2 && token == "" {
			t.Fatalf("page %d has no continuation", page+1)
		}
	}
	if token != "" || len(names) != 45 {
		t.Fatalf("last token = %q, total hits = %d; want empty and 45", token, len(names))
	}
	seen := map[string]bool{}
	for _, name := range names {
		if seen[name] {
			t.Fatalf("duplicate search hit %s", name)
		}
		seen[name] = true
	}
}

func TestSearchPagingStopsAtMaxOffset(t *testing.T) {
	f := newFixture(t)
	for i := range 1100 {
		putVersion(t, f.store, fmt.Sprintf("org/boundary%04d", i), "v1", domain.VersionApproved, admittingPolicy())
	}

	token := ""
	pages, hits := 0, 0
	var exactBoundaryToken string
	for {
		response, err := search(f.ctx, t, f.service, validRunState(), "find", 50, token)
		if err != nil {
			t.Fatalf("page %d with an issued token was refused: %v", pages+1, err)
		}
		pages++
		if len(response.Hits) != 50 {
			t.Fatalf("page %d contains %d hits; want 50", pages, len(response.Hits))
		}
		hits += len(response.Hits)
		switch pages {
		case 20:
			// Offset 950 + page size 50 is exactly the accepted boundary.
			exactBoundaryToken = response.NextPageToken
			if exactBoundaryToken == "" {
				t.Fatal("the page ending at offset 1000 issued no token")
			}
		case 21:
			// Reaching this page proves the offset-1000 token decoded and was
			// accepted. Its own continuation would be 1050 and must not exist.
			if token != exactBoundaryToken || exactBoundaryToken == "" {
				t.Fatal("the exact-boundary token was not used for this page")
			}
			if response.NextPageToken != "" {
				t.Fatal("the page at offset 1000 issued a continuation past the cap")
			}
		}
		if response.NextPageToken == "" {
			break
		}
		token = response.NextPageToken
	}
	if pages != 21 || hits != 1050 {
		t.Fatalf("walked %d pages and %d hits; want 21 pages and 1050 hits ending at the cap", pages, hits)
	}
}

func TestSearchEmptyIdentical(t *testing.T) {
	f := newFixture(t)
	putVersion(t, f.store, "org/local-only", "v1", domain.VersionApproved, localOnlyPolicy())
	noMatch, err := search(f.ctx, t, f.service, validRunState(), "nothing-matches", 0, "")
	if err != nil {
		t.Fatal(err)
	}
	notAllowed, err := search(f.ctx, t, f.service, validRunState(), "find", 0, "")
	if err != nil {
		t.Fatal(err)
	}
	left, err := proto.Marshal(noMatch)
	if err != nil {
		t.Fatal(err)
	}
	right, err := proto.Marshal(notAllowed)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(left, right) {
		t.Fatalf("empty responses differ: %x versus %x", left, right)
	}
}
