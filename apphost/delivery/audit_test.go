package delivery_test

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/laenenai/agent-runtime/apphost/domain"
	"github.com/laenenai/agent-runtime/apphost/vhost"
)

func TestDeliveryAuditNoQuery(t *testing.T) {
	f := newFixture(t)
	for i := range 3 {
		putVersion(t, f.store, fmt.Sprintf("org/audit%02d", i), "v1", domain.VersionApproved, admittingPolicy())
	}
	const canary = "query-canary-r1-t8"
	response, err := search(f.ctx, t, f.service, validRunState(), "find "+canary, 20, "")
	if err != nil {
		t.Fatalf("SearchSkills: %v", err)
	}
	entries, err := f.store.DeliveryAudits(context.Background(), testIssuer)
	if err != nil {
		t.Fatalf("DeliveryAudits: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("audit rows = %d; want one per call", len(entries))
	}
	entry := entries[0]
	if entry.Hits != len(response.Hits) || entry.Hits != 3 {
		t.Fatalf("audit Hits = %d, response hits = %d; want 3", entry.Hits, len(response.Hits))
	}
	rendered := fmt.Sprintf("%+v", entry)
	if strings.Contains(rendered, canary) {
		t.Fatal("delivery audit contains the query canary")
	}
	call, _ := vhost.CallFromContext(f.ctx)
	for _, claim := range []string{call.Claims.Issuer, call.Claims.Tenant, call.Claims.Space, call.Claims.Sub, call.Claims.Thread, call.Claims.MJTI, call.Claims.JTI, call.Claims.Scope} {
		if claim != "" && strings.Contains(rendered, claim) {
			t.Fatal("delivery audit contains a claim value")
		}
	}
	if entry.Method != "SearchSkills" || entry.Outcome == "" {
		t.Fatalf("audit method/outcome = %q/%q", entry.Method, entry.Outcome)
	}
}
