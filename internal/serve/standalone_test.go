package serve

import (
	"errors"
	"testing"

	"github.com/spf13/pflag"
)

// standaloneComponent is a fake component that must run in its own process.
type standaloneComponent struct {
	fakeComponent
	configured *pflag.FlagSet
	configErr  error
}

func (*standaloneComponent) Standalone() bool { return true }

func (c *standaloneComponent) Configure(fs *pflag.FlagSet) error {
	c.configured = fs
	return c.configErr
}

func names(comps []Component) []string {
	out := make([]string, 0, len(comps))
	for _, c := range comps {
		out = append(out, c.Name())
	}
	return out
}

// TestSelectStandalone (R3 Task 16e): "all" never selects a standalone
// component, and a standalone component runs only alone, so the
// restate-query-proxy and the restate-exporter each get their own process.
func TestSelectStandalone(t *testing.T) {
	t.Parallel()
	a := &fakeComponent{name: "a"}
	b := &fakeComponent{name: "b"}
	proxy := &standaloneComponent{fakeComponent: fakeComponent{name: "proxy"}}
	exporter := &standaloneComponent{fakeComponent: fakeComponent{name: "exporter"}}
	comps := []Component{a, proxy, b, exporter}

	all, err := Select(comps, []string{"all"})
	if err != nil {
		t.Fatalf("Select(all): %v", err)
	}
	if got := names(all); len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Errorf("Select(all) = %v, want [a b]", got)
	}
	for _, args := range [][]string{{"proxy"}, {"exporter"}} {
		got, err := Select(comps, args)
		if err != nil || len(got) != 1 || got[0].Name() != args[0] {
			t.Errorf("Select(%v) = %v, %v; want it alone", args, names(got), err)
		}
	}
	for _, args := range [][]string{{"a", "proxy"}, {"proxy", "a"}, {"proxy", "exporter"}, {"exporter", "b"}} {
		if _, err := Select(comps, args); !errors.Is(err, ErrInvalidSelection) {
			t.Errorf("Select(%v) = %v, want ErrInvalidSelection", args, err)
		}
	}
}

// TestConfigure: Configure hands the flag set to every selected component
// that reads settings from it, and stops at the first error.
func TestConfigure(t *testing.T) {
	t.Parallel()
	fs := pflag.NewFlagSet("serve", pflag.ContinueOnError)
	ok := &standaloneComponent{fakeComponent: fakeComponent{name: "ok"}}
	plain := &fakeComponent{name: "plain"}
	if err := Configure([]Component{plain, ok}, fs); err != nil {
		t.Fatalf("Configure: %v", err)
	}
	if ok.configured != fs {
		t.Error("a Configurable component was not given the flag set")
	}
	bad := &standaloneComponent{fakeComponent: fakeComponent{name: "bad"}, configErr: errors.New("boom")}
	if err := Configure([]Component{bad}, fs); err == nil {
		t.Error("Configure ignored a component's configuration error")
	}
}
