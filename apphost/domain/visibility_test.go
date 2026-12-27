package domain_test

import (
	"testing"

	"github.com/laenenai/agent-runtime/apphost/domain"
)

func TestVisible(t *testing.T) {
	for _, tc := range []struct {
		name, space, sub string
		want             bool
	}{
		{name: "platform/a", want: true},
		{name: "org/a", want: true},
		{name: "space/spc_A/a", space: "spc_A", want: true},
		{name: "space/spc_A/a", space: "spc_B", want: false},
		{name: "space/spc_A/a", want: false},
		{name: "personal/idn_A/a", sub: "idn_A", want: true},
		{name: "personal/idn_A/a", sub: "idn_B", want: false},
		{name: "personal/idn_A/a", want: false},
		{name: "personal/idn_A/a", space: "idn_A", want: false},
		{name: "space/spc_A/a", space: "idn_A", want: false},
	} {
		name := domain.QualifiedName(tc.name)
		caller := domain.Caller{Tenant: "tenant-a", Space: tc.space, Sub: tc.sub}
		if got := domain.Visible(name, caller); got != tc.want {
			t.Errorf("Visible(%q, %#v) = %v, want %v", name, caller, got, tc.want)
		}
	}
}
