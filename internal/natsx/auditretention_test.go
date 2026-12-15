package natsx

import (
	"testing"
	"time"
)

// TestAuditRetention covers the operator's override of the audit stream's
// retention. A malformed or non-positive value is a startup error, not a
// silent default: an audit trail shorter than intended is a compliance
// failure, not a fallback.
func TestAuditRetention(t *testing.T) {
	cases := []struct {
		name    string
		value   string
		want    time.Duration
		wantErr bool
	}{
		{name: "default", want: 720 * time.Hour},
		{name: "override", value: "48h", want: 48 * time.Hour},
		{name: "malformed", value: "thirty days", wantErr: true},
		{name: "zero", value: "0s", wantErr: true},
		{name: "negative", value: "-1h", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("AUDIT_RETENTION", tc.value)
			got, err := auditRetention()
			if tc.wantErr {
				if err == nil {
					t.Fatalf("auditRetention() = %v, want an error", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("auditRetention(): %v", err)
			}
			if got != tc.want {
				t.Errorf("auditRetention() = %v, want %v", got, tc.want)
			}
		})
	}
}
