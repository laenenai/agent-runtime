package main

import (
	"errors"
	"reflect"
	"sort"
	"testing"

	"github.com/laenenai/agent-runtime/internal/restatex"
)

// TestRegisteredHandlersMatchDefinitions (R3 Task 16e): restatex's registered
// handler set, which bounds the paused-invocation exporter's labels, is
// exactly the set the runtime registers.
func TestRegisteredHandlersMatchDefinitions(t *testing.T) {
	t.Parallel()
	var got []string
	for _, def := range restateDefinitions(testRestateServices()) {
		for name := range def.Handlers() {
			got = append(got, def.Name()+"/"+name)
		}
	}
	sort.Strings(got)
	if want := restatex.RegisteredHandlers().Pairs(); !reflect.DeepEqual(got, want) {
		t.Errorf("registered handlers differ from restatex.RegisteredHandlers:\n definitions %v\n restatex    %v", got, want)
	}
}

// TestRuntimeRefusesAdminSettings (R3 Task 16e): the runtime refuses to start
// when its environment holds any Restate admin setting; only the
// restate-query-proxy may reach the admin API.
func TestRuntimeRefusesAdminSettings(t *testing.T) {
	for _, name := range []string{"RESTATE_ADMIN_URL", "RESTATE_ADMIN_TOKEN_FILE"} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, "http://127.0.0.1:1")
			err := run()
			if !errors.Is(err, restatex.ErrAdminSettingPresent) {
				t.Fatalf("run() with %s set = %v, want ErrAdminSettingPresent", name, err)
			}
		})
	}
}
