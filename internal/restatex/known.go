package restatex

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
)

// registeredHandlers is every service and handler the runtime registers with
// Restate (cmd/runtime restateDefinitions). It is a plain list so a process
// that must not link the runtime's services (the paused-invocation exporter)
// can bound its labels by it; cmd/runtime TestRegisteredHandlersMatchDefinitions
// fails when the two differ.
var registeredHandlers = map[string][]string{
	"Run":                  {"Abandon", "Cancel", "DeliveryExhausted", "Run"},
	"RunGate":              {"Abandon", "Cancel"},
	"Thread":               {"Capabilities", "Complete", "CreateThread", "End", "Expire", "PutSettings", "Send", "SetIdleTimeout", "Settings", "StateKeys"},
	"ThreadIndex":          {"Claim", "Owner"},
	"ThreadGate":           {"Capabilities", "Claim", "CreateThread", "End", "Owner", "PutSettings", "Send", "Settings"},
	"RunSignals":           {"Ack", "Drop", "Enqueue", "Fail", "Head", "QueueState", "Rearm", "TransitionInternal"},
	"RunSignalsGate":       {"QueueState", "Transition"},
	"RunSignalDelivery":    {"Attempt"},
	"RunSignalAudit":       {"Publish"},
	"ApprovalDelivery":     {"Deliver"},
	"ApprovalDeliveryGate": {"Deliver"},
	"AppControl":           {"Cancel", "EndThread"},
	"SandboxSession": {
		"Archive", "CancelCommand", "DeliverResult", "Destroy", "Do", "Ensure", "Expire", "GetAssignment",
		"ImageView", "Interrupt", "MarkExpired", "RelayView", "SetIdleTimeout", "StopCommand",
	},
	"SandboxGate": {"DeliverResult", "GetAssignment", "StopCommand"},
}

// OtherLabel is the label value for a service or handler outside the known set.
const OtherLabel = "other"

// HandlerSet is a fixed set of Restate services and their handlers.
type HandlerSet struct {
	handlers map[string]map[string]bool
}

// RegisteredHandlers returns the handlers the runtime registers.
func RegisteredHandlers() HandlerSet {
	s := HandlerSet{handlers: make(map[string]map[string]bool, len(registeredHandlers))}
	for svc, hs := range registeredHandlers {
		s.handlers[svc] = make(map[string]bool, len(hs))
		for _, h := range hs {
			s.handlers[svc][h] = true
		}
	}
	return s
}

// NewHandlerSet returns a set of "Service/Handler" pairs. A malformed pair is
// an error.
func NewHandlerSet(pairs ...string) (HandlerSet, error) {
	s := HandlerSet{handlers: make(map[string]map[string]bool)}
	for _, p := range pairs {
		svc, h, ok := strings.Cut(p, "/")
		if !ok || svc == "" || h == "" || strings.Contains(h, "/") || svc == OtherLabel {
			return HandlerSet{}, fmt.Errorf("restatex: handler %q is not Service/Handler", p)
		}
		if s.handlers[svc] == nil {
			s.handlers[svc] = make(map[string]bool)
		}
		s.handlers[svc][h] = true
	}
	return s, nil
}

// Service reports whether service is in the set.
func (s HandlerSet) Service(service string) bool {
	_, ok := s.handlers[service]
	return ok
}

// Handler reports whether service/handler is in the set.
func (s HandlerSet) Handler(service, handler string) bool {
	return s.handlers[service][handler]
}

// Pairs returns every "Service/Handler" in the set, sorted.
func (s HandlerSet) Pairs() []string {
	var out []string
	for svc, hs := range s.handlers {
		for h := range hs {
			out = append(out, svc+"/"+h)
		}
	}
	sort.Strings(out)
	return out
}

// Labels bounds a service and handler name read from Restate to the set: a
// known pair is returned as is, a known service with an unknown handler keeps
// the service and gets OtherLabel as handler, and an unknown service is
// OtherLabel for both.
func (s HandlerSet) Labels(service, handler string) (string, string) {
	if !s.Service(service) {
		return OtherLabel, OtherLabel
	}
	if !s.Handler(service, handler) {
		return service, OtherLabel
	}
	return service, handler
}

// AdminSettingPrefix is the prefix of every setting that addresses or
// authenticates to the Restate admin API (RESTATE_ADMIN_URL,
// RESTATE_ADMIN_TOKEN_FILE). Only the restate-query-proxy holds them.
const AdminSettingPrefix = "RESTATE_ADMIN"

// restateCLIAdminSettings are the restate CLI's own variables that address
// or authenticate to the admin API, so a process holding one could reach it
// with the CLI. The names are the CLI's, verified against Restate v1.8.1:
// https://github.com/restatedev/restate/blob/v1.8.1/cli/src/cli_env.rs
// (RESTATE_ADMIN_URL is covered by AdminSettingPrefix; RESTATE_INGRESS_URL
// addresses the ingress, not the admin API, and is not refused).
var restateCLIAdminSettings = []string{
	"RESTATE_AUTH_TOKEN",      // bearer token for the admin API
	"RESTATE_HOST",            // derives the admin URL
	"RESTATE_HOST_SCHEME",     // scheme for RESTATE_HOST
	"RESTATE_ENVIRONMENT",     // selects a configured environment (its admin URL and token)
	"RESTATE_CLI_CONFIG",      // config file holding environments
	"RESTATE_CLI_CONFIG_HOME", // config directory holding environments
}

// ErrAdminSettingPresent is returned when a process that must never reach the
// Restate admin API finds an admin setting in its environment.
var ErrAdminSettingPresent = errors.New("restatex: a Restate admin setting is present; only the restate-query-proxy may hold the admin URL or its credentials")

// RefuseAdminSettings returns ErrAdminSettingPresent, naming each variable
// (never its value), when environ (os.Environ form) holds any variable that
// starts with AdminSettingPrefix or is one of the restate CLI's admin
// variables, even empty.
func RefuseAdminSettings(environ []string) error {
	var names []string
	for _, kv := range environ {
		name, _, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(name, AdminSettingPrefix) || slices.Contains(restateCLIAdminSettings, name) {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return nil
	}
	sort.Strings(names)
	return fmt.Errorf("%w: %s", ErrAdminSettingPresent, strings.Join(names, ", "))
}
