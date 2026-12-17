package controls

import (
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/tenancy"
)

// TestTenantStopIsPerIssuer is the review-focus case: a runs switch for
// (issuer A, t1) stops A's tenant only. B's tenant id is the same string, but
// its tenant key is different, so its runs proceed.
func TestTenantStopIsPerIssuer(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 17, 18, 0, 0, 0, time.UTC)
	a := tenancy.KeyFor("https://a.example", "t1")
	b := tenancy.KeyFor("https://b.example", "t1")
	if a == b {
		t.Fatal("two issuers derived the same tenant key")
	}

	key, err := Key(KindRuns, "", a)
	if err != nil {
		t.Fatalf("Key(runs, A): %v", err)
	}
	snap := snapshotOf(t, Switch{
		Kind: KindRuns, Tenant: a.String(), State: "stopped", Reason: "A stopped", By: "operator", At: now,
	})
	if _, ok := snap.RunsStopped(a, now); !ok {
		t.Fatalf("Key(%q) did not produce a switch that stops A's tenant", key)
	}
	if _, ok := snap.RunsStopped(b, now); ok {
		t.Fatal("A's runs switch stopped B's tenant with the same tenant id")
	}
}

// TestControlsParseKeyRefusesRawTenant proves a key built from a raw tenant id
// is refused: only a well-formed tenant key may be an address.
func TestControlsParseKeyRefusesRawTenant(t *testing.T) {
	t.Parallel()

	for _, key := range []string{
		"tenant.t1.runs",
		"tenant.t1.tool.python",
	} {
		if _, _, _, err := ParseKey(key); err == nil {
			t.Errorf("ParseKey(%q) = nil error, want a refusal", key)
		}
	}
}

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
	tenantKeys := []tenancy.Key{
		{},
		tenancy.KeyFor("https://a.example", "finance"),
		tenancy.KeyFor("https://a.example", "t-1_A"),
	}

	for _, name := range names {
		for _, k := range tenantKeys {
			for _, kind := range []Kind{KindTool, KindSkill, KindModel} {
				key, err := Key(kind, name, k)
				if err != nil {
					t.Fatalf("Key(%q, %q, %q): %v", kind, name, k, err)
				}
				gotKind, gotName, gotKey, err := ParseKey(key)
				if err != nil {
					t.Fatalf("ParseKey(%q): %v", key, err)
				}
				if gotKind != kind || gotName != name || gotKey != k {
					t.Errorf("ParseKey(Key(%q, %q, %q)) = %q, %q, %q",
						kind, name, k, gotKind, gotName, gotKey)
				}
			}
		}
	}

	for _, k := range tenantKeys {
		key, err := Key(KindRuns, "", k)
		if err != nil {
			t.Fatalf("Key(runs, %q): %v", k, err)
		}
		want := "global.runs"
		if !k.IsZero() {
			want = "tenant." + k.String() + ".runs"
		}
		if key != want {
			t.Errorf("runs key for %q = %q, want %q", k, key, want)
		}
		kind, name, gotKey, err := ParseKey(key)
		if err != nil {
			t.Fatalf("ParseKey(%q): %v", key, err)
		}
		if kind != KindRuns || name != "" || gotKey != k {
			t.Errorf("ParseKey(%q) = %q, %q, %q", key, kind, name, gotKey)
		}
	}

	if key, err := Key(KindModel, "zai-org/GLM-5.3", tenancy.Key{}); err != nil {
		t.Fatal(err)
	} else if key != "global.model.zai-org_x2fGLM-5_x2e3" {
		t.Errorf("escaped name = %q", key)
	}
	tenant := tenancy.KeyFor("https://a.example", "t")
	if key, err := Key(KindTool, "a_b", tenant); err != nil {
		t.Fatal(err)
	} else if want := "tenant." + tenant.String() + ".tool.a_x5fb"; key != want {
		t.Errorf("escaped _ = %q, want %q", key, want)
	}

	for _, tc := range []struct {
		kind Kind
		name string
	}{
		{KindTool, ""},
		{KindRuns, "x"},
		{Kind("bogus"), "x"},
	} {
		if _, err := Key(tc.kind, tc.name, tenancy.Key{}); err == nil {
			t.Errorf("Key(%q, %q): want error", tc.kind, tc.name)
		}
	}
	// A raw tenant id is not a key: a stored value that is not a well-formed
	// key is refused rather than used as an address.
	for _, key := range []string{
		"tenant.t1.runs",
		"tenant.t1.tool.python",
		"tenant.tn_XYZ.runs",
		"tenant." + tenant.String() + "x.runs",
	} {
		if _, _, _, err := ParseKey(key); err == nil {
			t.Errorf("ParseKey(%q): want error", key)
		}
	}
}

func TestPrecedence(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 15, 18, 0, 0, 0, time.UTC)
	past := now.Add(-time.Minute)
	future := now.Add(time.Minute)
	finance := tenancy.KeyFor("https://finance.example", "finance")
	acme := tenancy.KeyFor("https://acme.example", "acme")
	sw := func(kind Kind, name string, k tenancy.Key, reason string, until *time.Time) Switch {
		return Switch{
			Kind:   kind,
			Name:   name,
			Tenant: k.String(),
			State:  "stopped",
			Reason: reason,
			By:     "operator",
			At:     now.Add(-time.Hour),
			Until:  until,
		}
	}

	globalTool := sw(KindTool, "mcp_erp_book_invoice", tenancy.Key{}, "global stop", nil)
	tenantTool := sw(KindTool, "mcp_erp_book_invoice", finance, "tenant stop", nil)
	otherTenantTool := sw(KindTool, "mcp_erp_book_invoice", acme, "other tenant", nil)
	expiredTenantTool := sw(KindTool, "mcp_erp_book_invoice", finance, "expired", &past)
	futureTenantTool := sw(KindTool, "mcp_erp_book_invoice", finance, "future", &future)
	expiredGlobalTool := sw(KindTool, "mcp_erp_book_invoice", tenancy.Key{}, "expired global", &past)

	tests := []struct {
		name       string
		switches   []Switch
		kind       Kind
		item       string
		key        tenancy.Key
		want       bool
		wantKey    tenancy.Key
		wantReason string
	}{
		{
			name:       "global only",
			switches:   []Switch{globalTool},
			kind:       KindTool,
			item:       "mcp_erp_book_invoice",
			key:        tenancy.Key{},
			want:       true,
			wantKey:    tenancy.Key{},
			wantReason: "global stop",
		},
		{
			name:       "tenant only",
			switches:   []Switch{tenantTool},
			kind:       KindTool,
			item:       "mcp_erp_book_invoice",
			key:        finance,
			want:       true,
			wantKey:    finance,
			wantReason: "tenant stop",
		},
		{
			name:       "both, global wins",
			switches:   []Switch{globalTool, tenantTool},
			kind:       KindTool,
			item:       "mcp_erp_book_invoice",
			key:        finance,
			want:       true,
			wantKey:    tenancy.Key{},
			wantReason: "global stop",
		},
		{
			name:     "another tenant has no effect",
			switches: []Switch{otherTenantTool},
			kind:     KindTool,
			item:     "mcp_erp_book_invoice",
			key:      finance,
			want:     false,
		},
		{
			name:     "expired tenant switch has no effect",
			switches: []Switch{expiredTenantTool},
			kind:     KindTool,
			item:     "mcp_erp_book_invoice",
			key:      finance,
			want:     false,
		},
		{
			name:       "future until still stopped",
			switches:   []Switch{futureTenantTool},
			kind:       KindTool,
			item:       "mcp_erp_book_invoice",
			key:        finance,
			want:       true,
			wantKey:    finance,
			wantReason: "future",
		},
		{
			name:     "expired global only",
			switches: []Switch{expiredGlobalTool},
			kind:     KindTool,
			item:     "mcp_erp_book_invoice",
			key:      tenancy.Key{},
			want:     false,
		},
		{
			name:       "expired global, live tenant",
			switches:   []Switch{expiredGlobalTool, futureTenantTool},
			kind:       KindTool,
			item:       "mcp_erp_book_invoice",
			key:        finance,
			want:       true,
			wantKey:    finance,
			wantReason: "future",
		},
		{
			name:       "live global, expired tenant",
			switches:   []Switch{globalTool, expiredTenantTool},
			kind:       KindTool,
			item:       "mcp_erp_book_invoice",
			key:        finance,
			want:       true,
			wantKey:    tenancy.Key{},
			wantReason: "global stop",
		},
		{
			name:     "different name has no effect",
			switches: []Switch{globalTool},
			kind:     KindTool,
			item:     "python",
			key:      tenancy.Key{},
			want:     false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			snap := snapshotOf(t, tt.switches...)
			got, ok := snap.Stopped(tt.kind, tt.item, tt.key, now)
			if ok != tt.want {
				t.Fatalf("Stopped = %v, want %v", ok, tt.want)
			}
			if !ok {
				return
			}
			if got.Tenant != tt.wantKey.String() {
				t.Errorf("returned switch tenant = %q, want %q", got.Tenant, tt.wantKey.String())
			}
			if got.Reason != tt.wantReason {
				t.Errorf("returned switch reason = %q, want %q", got.Reason, tt.wantReason)
			}
		})
	}

	globalRuns := sw(KindRuns, "", tenancy.Key{}, "all runs", nil)
	financeRuns := sw(KindRuns, "", finance, "finance runs", nil)
	acmeRuns := sw(KindRuns, "", acme, "acme runs", nil)
	expiredRuns := sw(KindRuns, "", finance, "expired", &past)

	runsTests := []struct {
		name     string
		switches []Switch
		key      tenancy.Key
		want     bool
		wantKey  tenancy.Key
	}{
		{"global runs", []Switch{globalRuns}, finance, true, tenancy.Key{}},
		{"tenant runs", []Switch{financeRuns}, finance, true, finance},
		{"another tenant's runs", []Switch{acmeRuns}, finance, false, tenancy.Key{}},
		{"expired tenant runs", []Switch{expiredRuns}, finance, false, tenancy.Key{}},
		{"tool switch does not stop runs", []Switch{globalTool}, finance, false, tenancy.Key{}},
		{"both, global wins", []Switch{globalRuns, financeRuns}, finance, true, tenancy.Key{}},
	}
	for _, tt := range runsTests {
		t.Run("runs: "+tt.name, func(t *testing.T) {
			t.Parallel()
			snap := snapshotOf(t, tt.switches...)
			got, ok := snap.RunsStopped(tt.key, now)
			if ok != tt.want {
				t.Fatalf("RunsStopped = %v, want %v", ok, tt.want)
			}
			if ok && got.Tenant != tt.wantKey.String() {
				t.Errorf("returned switch tenant = %q, want %q", got.Tenant, tt.wantKey.String())
			}
		})
	}
}

func TestSnapshotActive(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 15, 18, 0, 0, 0, time.UTC)
	past := now.Add(-time.Minute)
	finance := tenancy.KeyFor("https://finance.example", "finance")
	acme := tenancy.KeyFor("https://acme.example", "acme")
	sw := func(kind Kind, name string, k tenancy.Key, reason string, until *time.Time) Switch {
		return Switch{Kind: kind, Name: name, Tenant: k.String(), State: "stopped", Reason: reason, By: "operator", At: now, Until: until}
	}

	snap := snapshotOf(t,
		sw(KindTool, "global-tool", tenancy.Key{}, "g", nil),
		sw(KindRuns, "", tenancy.Key{}, "all runs", nil),
		sw(KindTool, "finance-tool", finance, "f", nil),
		sw(KindModel, "finance-model", finance, "f", nil),
		sw(KindTool, "acme-tool", acme, "a", nil),
		sw(KindSkill, "expired-finance", finance, "expired", &past),
	)

	got := snap.Active(finance, now)
	seen := make(map[string]bool, len(got))
	for _, s := range got {
		seen[s.Tenant+"|"+string(s.Kind)+"|"+s.Name] = true
	}
	want := []string{
		"|runs|",
		"|tool|global-tool",
		finance.String() + "|model|finance-model",
		finance.String() + "|tool|finance-tool",
	}
	if len(got) != len(want) {
		t.Fatalf("Active(finance) returned %d switches, want %d: %+v", len(got), len(want), got)
	}
	for _, w := range want {
		if !seen[w] {
			t.Errorf("Active(finance) missing %q: %+v", w, got)
		}
	}

	acmeSwitches := snap.Active(acme, now)
	if len(acmeSwitches) != 3 {
		t.Fatalf("Active(acme) returned %d switches, want 3: %+v", len(acmeSwitches), acmeSwitches)
	}
}

func snapshotOf(t *testing.T, switches ...Switch) Snapshot {
	t.Helper()
	m := make(map[string]Switch, len(switches))
	for _, sw := range switches {
		var k tenancy.Key
		if sw.Tenant != "" {
			parsed, err := tenancy.ParseKey(sw.Tenant)
			if err != nil {
				t.Fatalf("switch tenant %q: %v", sw.Tenant, err)
			}
			k = parsed
		}
		key, err := Key(sw.Kind, sw.Name, k)
		if err != nil {
			t.Fatalf("Key(%q, %q, %q): %v", sw.Kind, sw.Name, k, err)
		}
		m[key] = sw
	}
	return Snapshot{switches: m}
}
