package restatereg_test

import (
	"errors"
	"strings"
	"testing"

	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/restatereg"
	"github.com/laenenai/agent-runtime/internal/restatex"
)

func noop(restate.Context, string) (string, error) { return "", nil }

func noopObject(restate.ObjectContext, string) (string, error) { return "", nil }

// TestGuardRoutesOf (R3 Task 16h): only a handler that is public AND signed
// is a guard route; a private one is not even when its audience is signed;
// a signed public handler on a keyed object is refused.
func TestGuardRoutesOf(t *testing.T) {
	t.Parallel()
	svc := restatex.Configure(restate.NewService("Gate").
		Handler("Signed", restate.NewServiceHandler(noop)).
		Handler("Unsigned", restate.NewServiceHandler(noop)).
		Handler("PrivateSigned", restate.NewServiceHandler(noop)),
		map[string]restatex.Handler{
			"Signed":        {Public: true},
			"Unsigned":      {Public: true},
			"PrivateSigned": {Public: false},
		})
	signed := map[string]bool{"Gate/Signed": true, "Gate/PrivateSigned": true, "Obj/Signed": true}
	got, err := restatereg.GuardRoutesOf([]restate.ServiceDefinition{svc}, signed)
	if err != nil || strings.Join(got, ",") != "Gate/Signed" {
		t.Fatalf("GuardRoutesOf = %v, %v; want [Gate/Signed]", got, err)
	}
	obj := restatex.Configure(restate.NewObject("Obj").Handler("Signed", restate.NewObjectHandler(noopObject)),
		map[string]restatex.Handler{"Signed": {Public: true}})
	if _, err := restatereg.GuardRoutesOf([]restate.ServiceDefinition{svc, obj}, signed); !errors.Is(err, restatereg.ErrKeyedGate) {
		t.Fatalf("a signed public handler on an object: err = %v, want ErrKeyedGate", err)
	}
}
