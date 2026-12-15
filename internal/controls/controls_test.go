package controls

import (
	"errors"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/natsx"
)

func TestKeyRoundTrip(t *testing.T) {
	t.Parallel()

	names := []string{
		"mcp_erp_book_invoice",
		"zai-org/GLM-5.3",
		"with space",
		"dotted.name",
		"naïve-工具",
		"_x5f",
		"UPPER_lower-9",
	}
	tenants := []string{"", "finance", "t-1_A"}

	for _, name := range names {
		for _, tenant := range tenants {
			for _, kind := range []Kind{KindTool, KindSkill, KindModel} {
				key, err := Key(kind, name, tenant)
				if err != nil {
					t.Fatalf("Key(%q, %q, %q): %v", kind, name, tenant, err)
				}
				gotKind, gotName, gotTenant, err := ParseKey(key)
				if err != nil {
					t.Fatalf("ParseKey(%q): %v", key, err)
				}
				if gotKind != kind || gotName != name || gotTenant != tenant {
					t.Errorf("ParseKey(Key(%q, %q, %q)) = %q, %q, %q",
						kind, name, tenant, gotKind, gotName, gotTenant)
				}
			}
		}
	}

	for _, tenant := range tenants {
		key, err := Key(KindRuns, "", tenant)
		if err != nil {
			t.Fatalf("Key(runs, %q): %v", tenant, err)
		}
		want := "global.runs"
		if tenant != "" {
			want = "tenant." + tenant + ".runs"
		}
		if key != want {
			t.Errorf("runs key for %q = %q, want %q", tenant, key, want)
		}
		kind, name, gotTenant, err := ParseKey(key)
		if err != nil {
			t.Fatalf("ParseKey(%q): %v", key, err)
		}
		if kind != KindRuns || name != "" || gotTenant != tenant {
			t.Errorf("ParseKey(%q) = %q, %q, %q", key, kind, name, gotTenant)
		}
	}

	if key, err := Key(KindModel, "zai-org/GLM-5.3", ""); err != nil {
		t.Fatal(err)
	} else if key != "global.model.zai-org_x2fGLM-5_x2e3" {
		t.Errorf("escaped name = %q", key)
	}
	if key, err := Key(KindTool, "a_b", "t"); err != nil {
		t.Fatal(err)
	} else if key != "tenant.t.tool.a_x5fb" {
		t.Errorf("escaped _ = %q", key)
	}

	for _, tc := range []struct {
		kind   Kind
		name   string
		tenant string
	}{
		{KindTool, "x", "a.b"},
		{KindTool, "", ""},
		{KindRuns, "x", ""},
		{Kind("bogus"), "x", ""},
	} {
		if _, err := Key(tc.kind, tc.name, tc.tenant); err == nil {
			t.Errorf("Key(%q, %q, %q): want error", tc.kind, tc.name, tc.tenant)
		}
	}
	if _, err := Key(KindTool, "x", "a.b"); !errors.Is(err, natsx.ErrInvalidID) {
		t.Errorf("invalid tenant error = %v, want natsx.ErrInvalidID", err)
	}
}

func TestPrecedence(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 15, 18, 0, 0, 0, time.UTC)
	past := now.Add(-time.Minute)
	future := now.Add(time.Minute)
	sw := func(kind Kind, name, tenant, reason string, until *time.Time) Switch {
		return Switch{
			Kind:   kind,
			Name:   name,
			Tenant: tenant,
			State:  "stopped",
			Reason: reason,
			By:     "operator",
			At:     now.Add(-time.Hour),
			Until:  until,
		}
	}

	globalTool := sw(KindTool, "mcp_erp_book_invoice", "", "global stop", nil)
	tenantTool := sw(KindTool, "mcp_erp_book_invoice", "finance", "tenant stop", nil)
	otherTenantTool := sw(KindTool, "mcp_erp_book_invoice", "acme", "other tenant", nil)
	expiredTenantTool := sw(KindTool, "mcp_erp_book_invoice", "finance", "expired", &past)
	futureTenantTool := sw(KindTool, "mcp_erp_book_invoice", "finance", "future", &future)
	expiredGlobalTool := sw(KindTool, "mcp_erp_book_invoice", "", "expired global", &past)

	tests := []struct {
		name       string
		switches   []Switch
		kind       Kind
		item       string
		tenant     string
		want       bool
		wantTenant string
		wantReason string
	}{
		{
			name:       "global only",
			switches:   []Switch{globalTool},
			kind:       KindTool,
			item:       "mcp_erp_book_invoice",
			tenant:     "",
			want:       true,
			wantTenant: "",
			wantReason: "global stop",
		},
		{
			name:       "tenant only",
			switches:   []Switch{tenantTool},
			kind:       KindTool,
			item:       "mcp_erp_book_invoice",
			tenant:     "finance",
			want:       true,
			wantTenant: "finance",
			wantReason: "tenant stop",
		},
		{
			name:       "both, global wins",
			switches:   []Switch{globalTool, tenantTool},
			kind:       KindTool,
			item:       "mcp_erp_book_invoice",
			tenant:     "finance",
			want:       true,
			wantTenant: "",
			wantReason: "global stop",
		},
		{
			name:     "another tenant has no effect",
			switches: []Switch{otherTenantTool},
			kind:     KindTool,
			item:     "mcp_erp_book_invoice",
			tenant:   "finance",
			want:     false,
		},
		{
			name:     "expired tenant switch has no effect",
			switches: []Switch{expiredTenantTool},
			kind:     KindTool,
			item:     "mcp_erp_book_invoice",
			tenant:   "finance",
			want:     false,
		},
		{
			name:       "future until still stopped",
			switches:   []Switch{futureTenantTool},
			kind:       KindTool,
			item:       "mcp_erp_book_invoice",
			tenant:     "finance",
			want:       true,
			wantTenant: "finance",
			wantReason: "future",
		},
		{
			name:     "expired global only",
			switches: []Switch{expiredGlobalTool},
			kind:     KindTool,
			item:     "mcp_erp_book_invoice",
			tenant:   "",
			want:     false,
		},
		{
			name:       "expired global, live tenant",
			switches:   []Switch{expiredGlobalTool, futureTenantTool},
			kind:       KindTool,
			item:       "mcp_erp_book_invoice",
			tenant:     "finance",
			want:       true,
			wantTenant: "finance",
			wantReason: "future",
		},
		{
			name:       "live global, expired tenant",
			switches:   []Switch{globalTool, expiredTenantTool},
			kind:       KindTool,
			item:       "mcp_erp_book_invoice",
			tenant:     "finance",
			want:       true,
			wantTenant: "",
			wantReason: "global stop",
		},
		{
			name:     "different name has no effect",
			switches: []Switch{globalTool},
			kind:     KindTool,
			item:     "python",
			tenant:   "",
			want:     false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			snap := snapshotOf(t, tt.switches...)
			got, ok := snap.Stopped(tt.kind, tt.item, tt.tenant, now)
			if ok != tt.want {
				t.Fatalf("Stopped = %v, want %v", ok, tt.want)
			}
			if !ok {
				return
			}
			if got.Tenant != tt.wantTenant {
				t.Errorf("returned switch tenant = %q, want %q", got.Tenant, tt.wantTenant)
			}
			if got.Reason != tt.wantReason {
				t.Errorf("returned switch reason = %q, want %q", got.Reason, tt.wantReason)
			}
		})
	}

	globalRuns := sw(KindRuns, "", "", "all runs", nil)
	financeRuns := sw(KindRuns, "", "finance", "finance runs", nil)
	acmeRuns := sw(KindRuns, "", "acme", "acme runs", nil)
	expiredRuns := sw(KindRuns, "", "finance", "expired", &past)

	runsTests := []struct {
		name       string
		switches   []Switch
		tenant     string
		want       bool
		wantTenant string
	}{
		{"global runs", []Switch{globalRuns}, "finance", true, ""},
		{"tenant runs", []Switch{financeRuns}, "finance", true, "finance"},
		{"another tenant's runs", []Switch{acmeRuns}, "finance", false, ""},
		{"expired tenant runs", []Switch{expiredRuns}, "finance", false, ""},
		{"tool switch does not stop runs", []Switch{globalTool}, "finance", false, ""},
		{"both, global wins", []Switch{globalRuns, financeRuns}, "finance", true, ""},
	}
	for _, tt := range runsTests {
		t.Run("runs: "+tt.name, func(t *testing.T) {
			t.Parallel()
			snap := snapshotOf(t, tt.switches...)
			got, ok := snap.RunsStopped(tt.tenant, now)
			if ok != tt.want {
				t.Fatalf("RunsStopped = %v, want %v", ok, tt.want)
			}
			if ok && got.Tenant != tt.wantTenant {
				t.Errorf("returned switch tenant = %q, want %q", got.Tenant, tt.wantTenant)
			}
		})
	}
}

func TestSnapshotActive(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 15, 18, 0, 0, 0, time.UTC)
	past := now.Add(-time.Minute)
	sw := func(kind Kind, name, tenant, reason string, until *time.Time) Switch {
		return Switch{Kind: kind, Name: name, Tenant: tenant, State: "stopped", Reason: reason, By: "operator", At: now, Until: until}
	}

	snap := snapshotOf(t,
		sw(KindTool, "global-tool", "", "g", nil),
		sw(KindRuns, "", "", "all runs", nil),
		sw(KindTool, "finance-tool", "finance", "f", nil),
		sw(KindModel, "finance-model", "finance", "f", nil),
		sw(KindTool, "acme-tool", "acme", "a", nil),
		sw(KindSkill, "expired-finance", "finance", "expired", &past),
	)

	got := snap.Active("finance", now)
	seen := make(map[string]bool, len(got))
	for _, s := range got {
		seen[s.Tenant+"|"+string(s.Kind)+"|"+s.Name] = true
	}
	want := []string{
		"|runs|",
		"|tool|global-tool",
		"finance|model|finance-model",
		"finance|tool|finance-tool",
	}
	if len(got) != len(want) {
		t.Fatalf("Active(finance) returned %d switches, want %d: %+v", len(got), len(want), got)
	}
	for _, w := range want {
		if !seen[w] {
			t.Errorf("Active(finance) missing %q: %+v", w, got)
		}
	}

	acme := snap.Active("acme", now)
	if len(acme) != 3 {
		t.Fatalf("Active(acme) returned %d switches, want 3: %+v", len(acme), acme)
	}
}

func snapshotOf(t *testing.T, switches ...Switch) Snapshot {
	t.Helper()
	m := make(map[string]Switch, len(switches))
	for _, sw := range switches {
		key, err := Key(sw.Kind, sw.Name, sw.Tenant)
		if err != nil {
			t.Fatalf("Key(%q, %q, %q): %v", sw.Kind, sw.Name, sw.Tenant, err)
		}
		m[key] = sw
	}
	return Snapshot{switches: m}
}
