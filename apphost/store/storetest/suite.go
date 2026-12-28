// Package storetest is the authoritative apphost store conformance suite.
// A factory provides fresh isolated state for every named subtest.
package storetest

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/apphost/domain"
	"github.com/laenenai/agent-runtime/apphost/store"
)

const (
	issuerA = domain.Issuer("https://a.example")
	issuerB = domain.Issuer("https://b.example")
	tenantA = domain.Tenant("tenant-a")
	tenantB = domain.Tenant("tenant-b")
	hash1   = domain.SkillHash("sha256:1111111111111111111111111111111111111111111111111111111111111111")
	hash2   = domain.SkillHash("sha256:2222222222222222222222222222222222222222222222222222222222222222")
	hash3   = domain.SkillHash("sha256:3333333333333333333333333333333333333333333333333333333333333333")
)

var (
	start      = time.Date(2026, 12, 27, 2, 0, 0, 0, time.UTC)
	basePolicy = domain.Policy{MaxClassification: domain.Label{Level: domain.LevelPublic}, Tools: []string{}}
	baseState  = domain.RunState{Label: domain.Label{Level: domain.LevelPublic}, Model: domain.ModelPublic}
)

type fixture struct {
	ctx context.Context
	s   store.Store
}

func newFixture(t *testing.T, factory func(*testing.T) store.Store) fixture {
	t.Helper()
	return fixture{ctx: context.Background(), s: factory(t)}
}

func newVersion(iss domain.Issuer, tenant domain.Tenant, name domain.QualifiedName, hash domain.SkillHash, at time.Time) store.NewVersion {
	return store.NewVersion{
		Issuer: iss, Tenant: tenant, Name: name, Hash: hash,
		SkillMD: "body", BlobKey: "bundle", SizeBytes: 1, Signature: make([]byte, ed25519.SignatureSize),
		PublishedBy: "publisher", PublishedAt: at,
	}
}

func create(t *testing.T, f fixture, iss domain.Issuer, tenant domain.Tenant, name domain.QualifiedName, hash domain.SkillHash, at time.Time) domain.Version {
	t.Helper()
	version, created, err := f.s.CreateVersion(f.ctx, newVersion(iss, tenant, name, hash, at))
	if err != nil || !created {
		t.Fatalf("CreateVersion() created=%v, err=%v", created, err)
	}
	return version
}

func approve(t *testing.T, f fixture, iss domain.Issuer, tenant domain.Tenant, name domain.QualifiedName, hash domain.SkillHash, at time.Time) domain.Version {
	t.Helper()
	version, err := f.s.Approve(f.ctx, iss, tenant, name, hash, basePolicy, "approver", at, false)
	if err != nil {
		t.Fatal(err)
	}
	return version
}

func publishApproved(t *testing.T, f fixture, iss domain.Issuer, tenant domain.Tenant, name domain.QualifiedName, hash domain.SkillHash, at time.Time) domain.Version {
	t.Helper()
	create(t, f, iss, tenant, name, hash, at)
	return approve(t, f, iss, tenant, name, hash, at.Add(time.Second))
}

func stop(t *testing.T, f fixture, iss domain.Issuer, tenant domain.Tenant, target domain.StopTarget, action domain.StopAction, at time.Time) domain.Stop {
	t.Helper()
	decision, err := f.s.ApplyStop(f.ctx, iss, tenant, store.StopRequest{
		Target: target, Action: action, Reason: "reason", By: "admin", Decided: at,
	})
	if err != nil {
		t.Fatal(err)
	}
	return decision
}

func usable(t *testing.T, f fixture, iss domain.Issuer, tenant domain.Tenant, at time.Time) []domain.Version {
	t.Helper()
	versions, _, err := f.s.Usable(f.ctx, store.UsableQuery{
		Issuer: iss, Caller: domain.Caller{Tenant: tenant}, RunState: baseState, Now: at, Limit: 100,
	})
	if err != nil {
		t.Fatal(err)
	}
	return versions
}

func usableFor(t *testing.T, f fixture, iss domain.Issuer, caller domain.Caller, at time.Time) []domain.Version {
	t.Helper()
	versions, _, err := f.s.Usable(f.ctx, store.UsableQuery{Issuer: iss, Caller: caller, RunState: baseState, Now: at, Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	return versions
}

func search(t *testing.T, f fixture, iss domain.Issuer, tenant domain.Tenant, query string) []store.ScoredVersion {
	t.Helper()
	versions, err := f.s.Search(f.ctx, store.SearchQuery{
		Issuer: iss, Caller: domain.Caller{Tenant: tenant}, RunState: baseState, Now: start.Add(time.Hour), Query: query, Limit: 100,
	})
	if err != nil {
		t.Fatal(err)
	}
	return versions
}

func publisherKey() ed25519.PublicKey {
	return ed25519.PublicKey([]byte("0123456789abcdef0123456789abcdef"))
}

// RunStoreSuite runs the complete conformance contract against a fresh store
// for each named subtest.
func RunStoreSuite(t *testing.T, newStore func(*testing.T) store.Store) {
	t.Run("IssuerSeparation_SameNameSameHash", func(t *testing.T) {
		f := newFixture(t, newStore)
		publishApproved(t, f, issuerA, tenantA, "org/x", hash1, start)
		create(t, f, issuerB, tenantA, "org/x", hash1, start)
		got, err := f.s.GetVersion(f.ctx, issuerB, tenantA, "org/x", hash1)
		if err != nil || got.State != domain.VersionPending {
			t.Fatalf("other issuer state = %s, %v", got.State, err)
		}
		if got := usable(t, f, issuerB, tenantA, start.Add(time.Hour)); len(got) != 0 {
			t.Errorf("other issuer Usable leaked %d versions", len(got))
		}
	})
	t.Run("IssuerSeparation_Stops", func(t *testing.T) {
		f := newFixture(t, newStore)
		create(t, f, issuerA, tenantA, "org/x", hash1, start)
		stop(t, f, issuerA, tenantA, domain.StopTarget{Name: "org/x"}, domain.ActionStop, start)
		publishApproved(t, f, issuerB, tenantA, "org/x", hash1, start)
		if got := usable(t, f, issuerB, tenantA, start.Add(time.Hour)); len(got) != 1 {
			t.Errorf("stop crossed issuer: %d versions", len(got))
		}
		stops, err := f.s.StopsFor(f.ctx, issuerB, tenantA, "org/x")
		if err != nil || len(stops) != 0 {
			t.Errorf("StopsFor(other issuer) = %v, %v", stops, err)
		}
	})
	t.Run("IssuerSeparation_PublisherKeys", func(t *testing.T) {
		f := newFixture(t, newStore)
		id, err := f.s.EnrollPublisherKey(f.ctx, issuerA, publisherKey(), "admin", start)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.s.PublisherKey(f.ctx, issuerB, id); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("PublisherKey(other issuer) error = %v", err)
		}
	})
	t.Run("IssuerSeparation_SpaceIDs", func(t *testing.T) {
		f := newFixture(t, newStore)
		name := domain.QualifiedName("space/spc_01ARZ3NDEKTSV4RRFFQ69G5FAV/x")
		caller := domain.Caller{Tenant: tenantA, Space: "spc_01ARZ3NDEKTSV4RRFFQ69G5FAV"}
		publishApproved(t, f, issuerA, tenantA, name, hash1, start)
		publishApproved(t, f, issuerB, tenantA, name, hash1, start)
		if got := usableFor(t, f, issuerA, caller, start.Add(time.Hour)); len(got) != 1 {
			t.Errorf("same-issuer space skill = %d", len(got))
		}
		if got := usable(t, f, issuerB, tenantA, start.Add(time.Hour)); len(got) != 0 {
			t.Errorf("space skill leaked across issuer with empty caller space")
		}
		if got := search(t, f, issuerB, tenantA, "body"); len(got) != 0 {
			t.Errorf("Search leaked across issuer with empty caller space")
		}
	})
	t.Run("CreateVersionIdempotent", func(t *testing.T) {
		f := newFixture(t, newStore)
		create(t, f, issuerA, tenantA, "org/x", hash1, start)
		replacement := newVersion(issuerA, tenantA, "org/x", hash1, start.Add(time.Hour))
		replacement.Description = "changed"
		got, created, err := f.s.CreateVersion(f.ctx, replacement)
		if err != nil || created || got.Description != "" || !got.PublishedAt.Equal(start) {
			t.Errorf("idempotent create changed version: created=%v, got=%+v, err=%v", created, got, err)
		}
		audit, err := f.s.AdminAudit(f.ctx, issuerA)
		if err != nil || len(audit) != 1 {
			t.Errorf("idempotent create wrote audit: len=%d, err=%v", len(audit), err)
		}
	})
	t.Run("TransitionsOnlyFromAllowedStates", func(t *testing.T) {
		f := newFixture(t, newStore)
		create(t, f, issuerA, tenantA, "org/approved", hash1, start)
		approve(t, f, issuerA, tenantA, "org/approved", hash1, start)
		assertTransition(t, f, false, "org/approved", "approve")
		retire, err := f.s.Retire(f.ctx, issuerA, tenantA, "org/approved", hash1, "admin", start)
		if err != nil || retire.State != domain.VersionRetired {
			t.Fatalf("Retire() = %+v, %v", retire, err)
		}
		assertTransition(t, f, false, "org/approved", "approve")
		create(t, f, issuerA, tenantA, "org/rejected", hash1, start)
		if _, err := f.s.Reject(f.ctx, issuerA, tenantA, "org/rejected", hash1, "admin", start); err != nil {
			t.Fatal(err)
		}
		assertTransition(t, f, false, "org/rejected", "approve")
		create(t, f, issuerA, tenantA, "org/pending-retire", hash1, start)
		assertTransition(t, f, false, "org/pending-retire", "retire")
		publishApproved(t, f, issuerA, tenantA, "org/still-approved", hash1, start)
		// Every transition other than pending->approved, pending->rejected and
		// approved->retired is ErrConflict and leaves the state unchanged.
		for _, tc := range []struct {
			name    domain.QualifiedName
			state   domain.VersionState
			actions []string
		}{
			{"org/still-approved", domain.VersionApproved, []string{"approve", "reject"}},
			{"org/approved", domain.VersionRetired, []string{"approve", "reject", "retire"}},
			{"org/rejected", domain.VersionRejected, []string{"approve", "reject", "retire"}},
		} {
			for _, action := range tc.actions {
				assertTransition(t, f, false, tc.name, action)
				got, err := f.s.GetVersion(f.ctx, issuerA, tenantA, tc.name, hash1)
				if err != nil || got.State != tc.state {
					t.Errorf("%s after illegal %s: state = %q, err = %v, want %q", tc.name, action, got.State, err, tc.state)
				}
			}
		}
	})
	t.Run("PolicyNilUntilApproved", func(t *testing.T) {
		f := newFixture(t, newStore)
		pending := create(t, f, issuerA, tenantA, "org/x", hash1, start)
		if pending.Policy != nil {
			t.Error("pending version has a policy")
		}
		approved := approve(t, f, issuerA, tenantA, "org/x", hash1, start)
		if approved.Policy == nil {
			t.Fatal("approved version has nil policy")
		}
		retired, err := f.s.Retire(f.ctx, issuerA, tenantA, "org/x", hash1, "admin", start)
		if err != nil || retired.Policy == nil {
			t.Errorf("retired version lost policy: %v", err)
		}
		create(t, f, issuerA, tenantA, "org/rejected", hash1, start)
		rejected, err := f.s.Reject(f.ctx, issuerA, tenantA, "org/rejected", hash1, "admin", start)
		if err != nil || rejected.Policy != nil {
			t.Errorf("rejected version has a policy: %v", err)
		}
	})
	t.Run("StopSeqStrictlyIncreasingPerTarget", func(t *testing.T) {
		f := newFixture(t, newStore)
		target := domain.StopTarget{Name: "org/x"}
		for i, action := range []domain.StopAction{domain.ActionStop, domain.ActionResume, domain.ActionStop} {
			if got := stop(t, f, issuerA, tenantA, target, action, start.Add(time.Duration(i)*time.Second)).Seq; got != int64(i+1) {
				t.Errorf("same target seq = %d, want %d", got, i+1)
			}
		}
		if got := stop(t, f, issuerA, tenantA, domain.StopTarget{Name: "org/x", Hash: hash1}, domain.ActionStop, start).Seq; got != 1 {
			t.Errorf("hash target seq = %d, want 1", got)
		}
		if got := stop(t, f, issuerB, tenantA, target, domain.ActionStop, start).Seq; got != 1 {
			t.Errorf("other issuer seq = %d, want 1", got)
		}
		if got := stop(t, f, issuerA, tenantA, domain.StopTarget{Name: "org/x", Space: "spc_A"}, domain.ActionStop, start).Seq; got != 1 {
			t.Errorf("space target seq = %d, want 1", got)
		}
	})
	t.Run("StopSeqIsPerTenant", func(t *testing.T) {
		f := newFixture(t, newStore)
		target := domain.StopTarget{Name: "org/x", Hash: hash1}
		for _, tenant := range []domain.Tenant{tenantA, tenantB} {
			if got := stop(t, f, issuerA, tenant, target, domain.ActionStop, start).Seq; got != 1 {
				t.Errorf("tenant %q first seq = %d", tenant, got)
			}
			if got := stop(t, f, issuerA, tenant, target, domain.ActionResume, start).Seq; got != 2 {
				t.Errorf("tenant %q second seq = %d", tenant, got)
			}
		}
	})
	t.Run("TimedStopEnds", func(t *testing.T) {
		f := newFixture(t, newStore)
		publishApproved(t, f, issuerA, tenantA, "org/x", hash1, start)
		if _, err := f.s.ApplyStop(f.ctx, issuerA, tenantA, store.StopRequest{
			Target: domain.StopTarget{Name: "org/x"}, Action: domain.ActionStop,
			Reason: "reason", Duration: time.Minute, Decided: start, By: "admin",
		}); err != nil {
			t.Fatal(err)
		}
		if got := usable(t, f, issuerA, tenantA, start.Add(time.Minute-time.Nanosecond)); len(got) != 0 {
			t.Error("timed stop ended too early")
		}
		if got := usable(t, f, issuerA, tenantA, start.Add(time.Minute)); len(got) != 1 {
			t.Error("timed stop did not end at exact deadline")
		}
	})
	t.Run("ResumeLiftsOnlyNamedTarget", func(t *testing.T) {
		f := newFixture(t, newStore)
		publishApproved(t, f, issuerA, tenantA, "org/x", hash1, start)
		stop(t, f, issuerA, tenantA, domain.StopTarget{Name: "org/x"}, domain.ActionStop, start)
		stop(t, f, issuerA, tenantA, domain.StopTarget{Name: "org/x", Hash: hash1}, domain.ActionStop, start)
		stop(t, f, issuerA, tenantA, domain.StopTarget{Name: "org/x", Hash: hash1}, domain.ActionResume, start)
		if got := usable(t, f, issuerA, tenantA, start.Add(time.Hour)); len(got) != 0 {
			t.Error("resuming hash lifted the name-wide stop")
		}
	})
	t.Run("SpaceScopedStop", func(t *testing.T) {
		f := newFixture(t, newStore)
		name := domain.QualifiedName("org/x")
		publishApproved(t, f, issuerA, tenantA, name, hash1, start)
		stop(t, f, issuerA, tenantA, domain.StopTarget{Name: name, Space: "spc_A"}, domain.ActionStop, start)
		if got := usableFor(t, f, issuerA, domain.Caller{Tenant: tenantA, Space: "spc_A"}, start.Add(time.Hour)); len(got) != 0 {
			t.Error("space-scoped stop did not apply")
		}
		if got := usableFor(t, f, issuerA, domain.Caller{Tenant: tenantA, Space: "spc_B"}, start.Add(time.Hour)); len(got) != 1 {
			t.Error("space-scoped stop crossed to another space")
		}
	})
	t.Run("NameStopCoversLaterVersion", func(t *testing.T) {
		f := newFixture(t, newStore)
		publishApproved(t, f, issuerA, tenantA, "org/x", hash1, start)
		stop(t, f, issuerA, tenantA, domain.StopTarget{Name: "org/x"}, domain.ActionStop, start.Add(time.Minute))
		publishApproved(t, f, issuerA, tenantA, "org/x", hash2, start.Add(2*time.Minute))
		if got := usable(t, f, issuerA, tenantA, start.Add(time.Hour)); len(got) != 0 {
			t.Error("name-wide stop did not cover a later version")
		}
	})
	t.Run("TenantsAreDisjoint", func(t *testing.T) {
		f := newFixture(t, newStore)
		create(t, f, issuerA, tenantA, "org/x", hash1, start)
		if _, err := f.s.GetVersion(f.ctx, issuerA, tenantB, "org/x", hash1); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("tenant B got tenant A's record: %v", err)
		}
		create(t, f, issuerA, tenantB, "org/x", hash1, start)
		approve(t, f, issuerA, tenantA, "org/x", hash1, start)
		got, err := f.s.GetVersion(f.ctx, issuerA, tenantB, "org/x", hash1)
		if err != nil || got.State != domain.VersionPending {
			t.Errorf("decision crossed tenant: state=%s, err=%v", got.State, err)
		}
	})
	t.Run("ListVersionsNeverCrossesTenant", func(t *testing.T) {
		f := newFixture(t, newStore)
		create(t, f, issuerA, tenantA, "org/x", hash1, start)
		create(t, f, issuerA, tenantA, "org/y", hash2, start)
		create(t, f, issuerA, tenantB, "org/x", hash1, start)
		create(t, f, issuerA, "", "platform/x", hash3, start)
		for _, tc := range []struct {
			tenant domain.Tenant
			name   domain.QualifiedName
			want   []string
		}{
			{tenantA, "", []string{"org/x", "org/y"}},
			{tenantA, "org/x", []string{"org/x"}},
			{tenantB, "", []string{"org/x"}},
			{tenantB, "org/y", nil},
			{"", "", []string{"platform/x"}},
			{"", "org/x", nil},
		} {
			got, err := f.s.ListVersions(f.ctx, issuerA, tc.tenant, tc.name)
			if err != nil {
				t.Fatalf("ListVersions(%q, %q): %v", tc.tenant, tc.name, err)
			}
			names := []string{}
			for _, version := range got {
				if version.Tenant != tc.tenant {
					t.Errorf("ListVersions(%q, %q) returned a row of tenant %q", tc.tenant, tc.name, version.Tenant)
				}
				names = append(names, string(version.Name))
			}
			if len(names) != len(tc.want) {
				t.Errorf("ListVersions(%q, %q) = %v, want %v", tc.tenant, tc.name, names, tc.want)
				continue
			}
			for i := range names {
				if names[i] != tc.want[i] {
					t.Errorf("ListVersions(%q, %q) = %v, want %v", tc.tenant, tc.name, names, tc.want)
					break
				}
			}
		}
	})
	t.Run("UsableNeverCrossesTenant", func(t *testing.T) {
		f := newFixture(t, newStore)
		publishApproved(t, f, issuerA, tenantA, "org/x", hash1, start)
		publishApproved(t, f, issuerA, tenantB, "org/x", hash1, start)
		publishApproved(t, f, issuerA, "", "platform/x", hash2, start)
		for _, tenant := range []domain.Tenant{tenantA, tenantB} {
			got := usable(t, f, issuerA, tenant, start.Add(time.Hour))
			if len(got) != 2 {
				t.Fatalf("tenant %q sees %d versions, want its org + platform", tenant, len(got))
			}
			for _, version := range got {
				if version.Name == "org/x" && version.Tenant != tenant {
					t.Errorf("tenant %q received tenant %q record", tenant, version.Tenant)
				}
				if version.Name == "platform/x" && version.Tenant != "" {
					t.Error("platform record used a non-sentinel tenant")
				}
			}
		}
	})
	t.Run("SearchNeverCrossesTenant", func(t *testing.T) {
		f := newFixture(t, newStore)
		publishApproved(t, f, issuerA, tenantA, "org/x", hash1, start)
		publishApproved(t, f, issuerA, tenantB, "org/x", hash1, start)
		publishApproved(t, f, issuerA, "", "platform/x", hash2, start)
		for _, tenant := range []domain.Tenant{tenantA, tenantB} {
			got := search(t, f, issuerA, tenant, "body")
			if len(got) != 2 {
				t.Fatalf("tenant %q search returned %d, want 2", tenant, len(got))
			}
			for _, version := range got {
				if version.Version.Name == "org/x" && version.Version.Tenant != tenant {
					t.Errorf("search crossed tenant to %q", version.Version.Tenant)
				}
			}
		}
	})
	t.Run("PlatformStopAppliesToEveryTenant", func(t *testing.T) {
		f := newFixture(t, newStore)
		publishApproved(t, f, issuerA, tenantA, "org/x", hash1, start)
		publishApproved(t, f, issuerA, tenantB, "org/x", hash1, start)
		publishApproved(t, f, issuerA, "", "platform/x", hash2, start)
		stop(t, f, issuerA, "", domain.StopTarget{Name: "platform/x"}, domain.ActionStop, start)
		for _, tenant := range []domain.Tenant{tenantA, tenantB} {
			got := usable(t, f, issuerA, tenant, start.Add(time.Hour))
			if len(got) != 1 || got[0].Name != "org/x" {
				t.Errorf("platform stop result for tenant %q = %+v", tenant, got)
			}
		}
	})
	t.Run("TenantStopIsLocal", func(t *testing.T) {
		f := newFixture(t, newStore)
		publishApproved(t, f, issuerA, tenantA, "org/x", hash1, start)
		publishApproved(t, f, issuerA, tenantB, "org/x", hash1, start)
		publishApproved(t, f, issuerA, "", "platform/x", hash2, start)
		stop(t, f, issuerA, tenantA, domain.StopTarget{Name: "org/x"}, domain.ActionStop, start)
		if got := usable(t, f, issuerA, tenantA, start.Add(time.Hour)); len(got) != 1 || got[0].Name != "platform/x" {
			t.Errorf("tenant stop result in A = %+v", got)
		}
		if got := usable(t, f, issuerA, tenantB, start.Add(time.Hour)); len(got) != 2 {
			t.Errorf("tenant stop affected B = %+v", got)
		}
	})
	t.Run("TenantLevelMismatchRefused", func(t *testing.T) {
		f := newFixture(t, newStore)
		for _, input := range []store.NewVersion{
			newVersion(issuerA, "", "org/x", hash1, start),
			newVersion(issuerA, tenantA, "platform/x", hash1, start),
		} {
			if _, _, err := f.s.CreateVersion(f.ctx, input); err == nil || errors.Is(err, store.ErrNotFound) {
				t.Errorf("tenant mismatch error = %v", err)
			}
		}
		// Both mismatch directions on every write. The addressed record does not
		// exist, so an adapter that skips validation answers ErrNotFound and fails.
		for _, m := range []struct {
			tenant domain.Tenant
			name   domain.QualifiedName
		}{{"", "org/x"}, {tenantA, "platform/x"}} {
			if _, err := f.s.Approve(f.ctx, issuerA, m.tenant, m.name, hash1, basePolicy, "admin", start, false); err == nil || errors.Is(err, store.ErrNotFound) {
				t.Errorf("Approve(%q, %q) tenant mismatch error = %v", m.tenant, m.name, err)
			}
			if _, err := f.s.Reject(f.ctx, issuerA, m.tenant, m.name, hash1, "admin", start); err == nil || errors.Is(err, store.ErrNotFound) {
				t.Errorf("Reject(%q, %q) tenant mismatch error = %v", m.tenant, m.name, err)
			}
			if _, err := f.s.Retire(f.ctx, issuerA, m.tenant, m.name, hash1, "admin", start); err == nil || errors.Is(err, store.ErrNotFound) {
				t.Errorf("Retire(%q, %q) tenant mismatch error = %v", m.tenant, m.name, err)
			}
			if _, err := f.s.ApplyStop(f.ctx, issuerA, m.tenant, store.StopRequest{Target: domain.StopTarget{Name: m.name}, Action: domain.ActionStop, Reason: "reason", Decided: start}); err == nil || errors.Is(err, store.ErrNotFound) {
				t.Errorf("ApplyStop(%q, %q) tenant mismatch error = %v", m.tenant, m.name, err)
			}
		}
		if stops, err := f.s.StopsFor(f.ctx, issuerA, tenantA, "platform/x"); err != nil || len(stops) != 0 {
			t.Errorf("refused stop was stored: %d, %v", len(stops), err)
		}
	})
	t.Run("EmptyCallerTenantRefused", func(t *testing.T) {
		f := newFixture(t, newStore)
		if _, _, err := f.s.Usable(f.ctx, store.UsableQuery{Issuer: issuerA, Caller: domain.Caller{}, RunState: baseState}); err == nil {
			t.Error("Usable accepted an empty tenant")
		}
		if _, err := f.s.Search(f.ctx, store.SearchQuery{Issuer: issuerA, Caller: domain.Caller{}, RunState: baseState, Query: "body"}); err == nil {
			t.Error("Search accepted an empty tenant")
		}
	})
	t.Run("StoppedLatestDoesNotFallBack", func(t *testing.T) {
		// Ruling (runtime lead, 2026-12-27): a stop on the latest approved
		// version removes the name; an older approved version is never served.
		f := newFixture(t, newStore)
		publishApproved(t, f, issuerA, tenantA, "org/x", hash1, start)
		publishApproved(t, f, issuerA, tenantA, "org/x", hash2, start.Add(time.Minute))
		target := domain.StopTarget{Name: "org/x", Hash: hash2}
		stop(t, f, issuerA, tenantA, target, domain.ActionStop, start.Add(2*time.Minute))
		if got := usable(t, f, issuerA, tenantA, start.Add(time.Hour)); len(got) != 0 {
			t.Errorf("Usable after stopping the latest = %d versions (first %q %q), want none", len(got), got[0].Name, got[0].Hash)
		}
		if got := search(t, f, issuerA, tenantA, "body"); len(got) != 0 {
			t.Errorf("Search after stopping the latest = %d results, want none", len(got))
		}
		stop(t, f, issuerA, tenantA, target, domain.ActionResume, start.Add(3*time.Minute))
		if got := usable(t, f, issuerA, tenantA, start.Add(time.Hour)); len(got) != 1 || got[0].Hash != hash2 {
			t.Errorf("Usable after resume = %+v, want only hash2", got)
		}
	})
	t.Run("UsableLatestApprovedPerName", func(t *testing.T) {
		f := newFixture(t, newStore)
		publishApproved(t, f, issuerA, tenantA, "org/x", hash1, start)
		publishApproved(t, f, issuerA, tenantA, "org/x", hash2, start.Add(time.Minute))
		if got := usable(t, f, issuerA, tenantA, start.Add(time.Hour)); len(got) != 1 || got[0].Hash != hash2 {
			t.Fatalf("latest = %+v", got)
		}
		if _, err := f.s.Retire(f.ctx, issuerA, tenantA, "org/x", hash2, "admin", start.Add(2*time.Minute)); err != nil {
			t.Fatal(err)
		}
		if got := usable(t, f, issuerA, tenantA, start.Add(3*time.Minute)); len(got) != 1 || got[0].Hash != hash1 {
			t.Errorf("retiring latest did not reveal older approved version: %+v", got)
		}
	})
	t.Run("UsableFiltersByRunState", func(t *testing.T) {
		f := newFixture(t, newStore)
		create(t, f, issuerA, tenantA, "org/x", hash1, start)
		if _, err := f.s.Approve(f.ctx, issuerA, tenantA, "org/x", hash1, domain.Policy{
			MaxClassification: domain.Label{Level: domain.LevelInternal}, RequiresLocalModel: true,
		}, "admin", start, false); err != nil {
			t.Fatal(err)
		}
		cases := []struct {
			state domain.RunState
			want  int
		}{
			{state: domain.RunState{Label: domain.Label{Level: domain.LevelInternal}, Model: domain.ModelLocal}, want: 1},
			{state: domain.RunState{Label: domain.Label{Level: domain.LevelInternal}, Model: domain.ModelPublic}, want: 0},
			{state: domain.RunState{Label: domain.Label{Level: domain.LevelRestricted}, Model: domain.ModelLocal}, want: 0},
		}
		for _, tc := range cases {
			got, _, err := f.s.Usable(f.ctx, store.UsableQuery{Issuer: issuerA, Caller: domain.Caller{Tenant: tenantA}, RunState: tc.state, Now: start, Limit: 100})
			if err != nil || len(got) != tc.want {
				t.Errorf("Usable(state=%+v) len=%d, want %d, err=%v", tc.state, len(got), tc.want, err)
			}
		}
	})
	t.Run("UsableVisibility", func(t *testing.T) {
		for _, tc := range []struct {
			name, space, sub string
			want             int
		}{
			{name: "platform/x", want: 1},
			{name: "org/x", want: 1},
			{name: "space/spc_A/x", space: "spc_A", want: 1},
			{name: "space/spc_A/x", space: "spc_B", want: 0},
			{name: "space/spc_A/x", want: 0},
			{name: "personal/idn_A/x", sub: "idn_A", want: 1},
			{name: "personal/idn_A/x", sub: "idn_B", want: 0},
			{name: "personal/idn_A/x", space: "idn_A", want: 0},
			{name: "space/spc_01ARZ3NDEKTSV4RRFFQ69G5FAV/x", space: "spc_01ARZ3NDEKTSV4RRFFQ69G5FA_", want: 0},
		} {
			t.Run(tc.name+"/"+tc.space+"/"+tc.sub, func(t *testing.T) {
				f := newFixture(t, newStore)
				tenant := tenantA
				if strings.HasPrefix(tc.name, "platform/") {
					tenant = ""
				}
				publishApproved(t, f, issuerA, tenant, domain.QualifiedName(tc.name), hash1, start)
				got := usableFor(t, f, issuerA, domain.Caller{Tenant: tenantA, Space: tc.space, Sub: tc.sub}, start.Add(time.Hour))
				if len(got) != tc.want {
					t.Errorf("visible versions = %d, want %d", len(got), tc.want)
				}
			})
		}
	})
	t.Run("UsableTotalBeforeLimit", func(t *testing.T) {
		f := newFixture(t, newStore)
		for i := 0; i < 20; i++ {
			publishApproved(t, f, issuerA, tenantA, domain.QualifiedName(fmt.Sprintf("org/x-%02d", i)), hash1, start.Add(time.Duration(i)*time.Second))
		}
		got, total, err := f.s.Usable(f.ctx, store.UsableQuery{Issuer: issuerA, Caller: domain.Caller{Tenant: tenantA}, RunState: baseState, Now: start.Add(time.Hour), Limit: 16})
		if err != nil || len(got) != 16 || total != 20 {
			t.Fatalf("Usable limit result len=%d, total=%d, err=%v", len(got), total, err)
		}
		for i := 1; i < len(got); i++ {
			if got[i-1].Name > got[i].Name {
				t.Errorf("Usable not sorted by name: %q > %q", got[i-1].Name, got[i].Name)
			}
		}
	})
	t.Run("SearchFindsByDescriptionTagAndSkillMD", func(t *testing.T) {
		f := newFixture(t, newStore)
		for _, tc := range []struct {
			name, description, skillMD string
			tags                       []string
		}{
			{name: "org/description", description: "shared needle", skillMD: "none"},
			{name: "org/tag", tags: []string{"shared", "needle"}, skillMD: "none"},
			{name: "org/body", skillMD: "shared needle"},
		} {
			input := newVersion(issuerA, tenantA, domain.QualifiedName(tc.name), hash1, start)
			input.Description, input.Tags, input.SkillMD = tc.description, tc.tags, tc.skillMD
			if _, created, err := f.s.CreateVersion(f.ctx, input); err != nil || !created {
				t.Fatalf("create search fixture: %v", err)
			}
			approve(t, f, issuerA, tenantA, domain.QualifiedName(tc.name), hash1, start)
		}
		got := search(t, f, issuerA, tenantA, "NeEdLe")
		if len(got) != 3 {
			t.Fatalf("Search matches = %d, want 3", len(got))
		}
		for _, version := range got {
			if version.Score <= 0 || version.Score > 1 {
				t.Errorf("Search score = %f", version.Score)
			}
		}
	})
	t.Run("SearchNeverCrossesIssuer", func(t *testing.T) {
		f := newFixture(t, newStore)
		publishApproved(t, f, issuerA, tenantA, "org/x", hash1, start)
		if got := search(t, f, issuerB, tenantA, "body"); len(got) != 0 {
			t.Errorf("Search crossed issuer: %d", len(got))
		}
	})
	t.Run("SearchEmptyForNoMatchAndNotAllowedIdentical", func(t *testing.T) {
		f := newFixture(t, newStore)
		publishApproved(t, f, issuerA, tenantA, "space/spc_B/x", hash1, start)
		noMatch := search(t, f, issuerA, tenantA, "absent")
		notAllowed := search(t, f, issuerA, tenantA, "body")
		if len(noMatch) != 0 || len(notAllowed) != 0 || !reflect.DeepEqual(noMatch, notAllowed) {
			t.Errorf("no-match=%v, not-allowed=%v", noMatch, notAllowed)
		}
	})
	t.Run("AdminAuditOnePerMutation", func(t *testing.T) {
		f := newFixture(t, newStore)
		create(t, f, issuerA, tenantA, "org/x", hash1, start)
		approve(t, f, issuerA, tenantA, "org/x", hash1, start)
		if _, err := f.s.Retire(f.ctx, issuerA, tenantA, "org/x", hash1, "admin", start); err != nil {
			t.Fatal(err)
		}
		create(t, f, issuerA, tenantA, "org/y", hash2, start)
		if _, err := f.s.Reject(f.ctx, issuerA, tenantA, "org/y", hash2, "admin", start); err != nil {
			t.Fatal(err)
		}
		target := domain.StopTarget{Name: "org/x", Hash: hash1}
		stop(t, f, issuerA, tenantA, target, domain.ActionStop, start)
		stop(t, f, issuerA, tenantA, target, domain.ActionResume, start)
		id, err := f.s.EnrollPublisherKey(f.ctx, issuerA, publisherKey(), "admin", start)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.s.RevokePublisherKey(f.ctx, issuerA, id, "admin", start); err != nil {
			t.Fatal(err)
		}
		audit, err := f.s.AdminAudit(f.ctx, issuerA)
		if err != nil {
			t.Fatal(err)
		}
		wantActions := []string{"publish", "approve", "retire", "publish", "reject", "stop", "resume", "key_enroll", "key_revoke"}
		wantTenants := []domain.Tenant{tenantA, tenantA, tenantA, tenantA, tenantA, tenantA, tenantA, "", ""}
		wantNames := []domain.QualifiedName{"org/x", "org/x", "org/x", "org/y", "org/y", "org/x", "org/x", "", ""}
		wantHashes := []domain.SkillHash{hash1, hash1, hash1, hash2, hash2, hash1, hash1, "", ""}
		if len(audit) != len(wantActions) {
			t.Fatalf("audit count = %d, want %d", len(audit), len(wantActions))
		}
		for i, action := range wantActions {
			entry := audit[i]
			if entry.Action != action {
				t.Errorf("audit[%d].Action = %q, want %q", i, entry.Action, action)
			}
			if entry.Tenant != wantTenants[i] {
				t.Errorf("audit[%d].Tenant = %q, want %q", i, entry.Tenant, wantTenants[i])
			}
			if entry.SkillName != wantNames[i] || entry.SkillHash != wantHashes[i] {
				t.Errorf("audit[%d] skill = %q %q, want %q %q", i, entry.SkillName, entry.SkillHash, wantNames[i], wantHashes[i])
			}
			if !strings.HasPrefix(action, "key_") && entry.KeyID != "" {
				t.Errorf("audit[%d].KeyID = %q on a non-key row", i, entry.KeyID)
			}
			if strings.HasPrefix(action, "key_") {
				if entry.KeyID != id {
					t.Errorf("key audit lost key id")
				}
			} else if entry.Admin == "" {
				t.Errorf("%s audit lost admin", action)
			}
		}
		if audit[5].Seq != 1 || audit[6].Seq != 2 {
			t.Errorf("stop audit seq values = %d, %d", audit[5].Seq, audit[6].Seq)
		}
	})
	t.Run("ApprovalAuditSelfFlag", func(t *testing.T) {
		f := newFixture(t, newStore)
		create(t, f, issuerA, tenantA, "org/x", hash1, start)
		create(t, f, issuerA, tenantA, "org/y", hash1, start)
		if _, err := f.s.Approve(f.ctx, issuerA, tenantA, "org/x", hash1, basePolicy, "approver", start, true); err != nil {
			t.Fatal(err)
		}
		if _, err := f.s.Approve(f.ctx, issuerA, tenantA, "org/y", hash1, basePolicy, "approver", start, false); err != nil {
			t.Fatal(err)
		}
		entries, err := f.s.AdminAudit(f.ctx, issuerA)
		if err != nil {
			t.Fatal(err)
		}
		var self []bool
		for _, entry := range entries {
			if entry.Action == "approve" {
				self = append(self, entry.SelfApprove)
			}
		}
		if !reflect.DeepEqual(self, []bool{true, false}) {
			t.Errorf("approval self flags = %v, want [true false]", self)
		}
	})
	t.Run("AdminAuditNamesTenant", func(t *testing.T) {
		f := newFixture(t, newStore)
		publishApproved(t, f, issuerA, tenantA, "org/x", hash1, start)
		publishApproved(t, f, issuerA, tenantB, "org/x", hash1, start)
		audit, err := f.s.AdminAudit(f.ctx, issuerA)
		if err != nil {
			t.Fatal(err)
		}
		approvals := make([]store.AdminAuditEntry, 0, 2)
		for _, entry := range audit {
			if entry.Action == "approve" {
				approvals = append(approvals, entry)
			}
		}
		if len(approvals) != 2 {
			t.Fatalf("approval audit rows = %d, want 2", len(approvals))
		}
		if approvals[0].Tenant != tenantA || approvals[1].Tenant != tenantB {
			t.Errorf("approval tenants = %q, %q", approvals[0].Tenant, approvals[1].Tenant)
		}
		// IDs are intentionally unique. Every other audit field except Tenant
		// must be identical for these same-time, same-name/hash approvals.
		approvals[0].ID, approvals[1].ID = 0, 0
		tenantOfFirst, tenantOfSecond := approvals[0].Tenant, approvals[1].Tenant
		approvals[0].Tenant, approvals[1].Tenant = "", ""
		if !reflect.DeepEqual(approvals[0], approvals[1]) {
			t.Errorf("approval audit rows differ beyond tenant: first tenant %q, second tenant %q", tenantOfFirst, tenantOfSecond)
		}
	})
	t.Run("TimestampsCanonical", func(t *testing.T) {
		f := newFixture(t, newStore)
		at := start.Add(123456789 * time.Nanosecond)
		create(t, f, issuerA, tenantA, "org/x", hash1, at)
		got, err := f.s.GetVersion(f.ctx, issuerA, tenantA, "org/x", hash1)
		if err != nil {
			t.Fatal(err)
		}
		if want := domain.CanonicalTime(at); !got.PublishedAt.Equal(want) {
			t.Errorf("PublishedAt = %v, want %v", got.PublishedAt, want)
		}
	})
	t.Run("RevokedKeyNotFound", func(t *testing.T) {
		f := newFixture(t, newStore)
		id, err := f.s.EnrollPublisherKey(f.ctx, issuerA, publisherKey(), "admin", start)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.s.RevokePublisherKey(f.ctx, issuerA, id, "admin", start); err != nil {
			t.Fatal(err)
		}
		if _, err := f.s.PublisherKey(f.ctx, issuerA, id); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("PublisherKey after revoke = %v", err)
		}
	})
	t.Run("DeliveryAuditOutcomes", func(t *testing.T) {
		f := newFixture(t, newStore)
		for index, outcome := range store.DeliveryOutcomes {
			entry := store.DeliveryAudit{Issuer: issuerA, At: start.Add(time.Duration(index) * time.Second), Outcome: outcome}
			if err := f.s.AppendDeliveryAudit(f.ctx, entry); err != nil {
				t.Fatalf("append allowed outcome %q: %v", outcome, err)
			}
		}
		if err := f.s.AppendDeliveryAudit(f.ctx, store.DeliveryAudit{Issuer: issuerA, At: start, Outcome: "unknown-outcome"}); err == nil {
			t.Fatal("unknown delivery outcome was accepted")
		}
		got, err := f.s.DeliveryAudits(f.ctx, issuerA)
		if err != nil || len(got) != len(store.DeliveryOutcomes) {
			t.Fatalf("delivery audits = %+v, %v; want the %d allowed outcomes", got, err, len(store.DeliveryOutcomes))
		}
		for index, outcome := range store.DeliveryOutcomes {
			if got[index].Outcome != outcome {
				t.Errorf("audit %d outcome = %q; want %q", index, got[index].Outcome, outcome)
			}
		}
	})
	t.Run("DeliveryAuditRoundTrip", func(t *testing.T) {
		f := newFixture(t, newStore)
		input := store.DeliveryAudit{
			Issuer: issuerA, At: start, Tenant: tenantA, Deployment: "deployment", Sub: "sub", Thread: "thread", MJTI: "mjti", JTI: "jti",
			Scope: "skills.search", Method: "SearchSkills", SkillName: "org/x", SkillHash: hash1, Refs: 2, Hits: 3, Outcome: "ok",
		}
		if err := f.s.AppendDeliveryAudit(f.ctx, input); err != nil {
			t.Fatal(err)
		}
		got, err := f.s.DeliveryAudits(f.ctx, issuerA)
		if err != nil || len(got) != 1 || !reflect.DeepEqual(got[0], input) {
			t.Errorf("DeliveryAudits = %+v, %v", got, err)
		}
		if got, err := f.s.DeliveryAudits(f.ctx, issuerB); err != nil || len(got) != 0 {
			t.Errorf("delivery audit crossed issuer: %v, %v", got, err)
		}
	})
}

func assertTransition(t *testing.T, f fixture, publish bool, name domain.QualifiedName, action string) {
	t.Helper()
	if publish {
		create(t, f, issuerA, tenantA, name, hash1, start)
	}
	var err error
	switch action {
	case "approve":
		_, err = f.s.Approve(f.ctx, issuerA, tenantA, name, hash1, basePolicy, "admin", start, false)
	case "reject":
		_, err = f.s.Reject(f.ctx, issuerA, tenantA, name, hash1, "admin", start)
	case "retire":
		_, err = f.s.Retire(f.ctx, issuerA, tenantA, name, hash1, "admin", start)
	}
	if !errors.Is(err, store.ErrConflict) {
		t.Errorf("illegal transition %s: error = %v, want ErrConflict", action, err)
	}
}
