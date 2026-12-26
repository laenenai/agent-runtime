package apigw

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"unicode/utf8"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"
	"gopkg.in/yaml.v3"

	opsv1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/ops/v1"
	"github.com/laenenai/agent-runtime/internal/controls"
	"github.com/laenenai/agent-runtime/internal/natsx"
)

// maxOperatorNameChars bounds an operator's name: it is the `by` field of
// every switch the operator sets and of its audit records, so it is shown to
// the model and the user and must stay a sane label.
const maxOperatorNameChars = 128

// Operator is one pinned operator identity of the ops.v1 switch service
// (design D10). The certificate pins the break-glass and machine credential;
// PlatformAdmin gives any scope, and Tenants otherwise lists the operator's
// issuer-qualified tenant scopes (C-1), taken from this configuration and
// never from a request field. LoadOperators normalises ClientCertSHA256 to
// lowercase hex without colons; an empty pin is the one loopback development
// identity (operatorAuth accepts it only on a non-production deployment).
type Operator struct {
	Name             string
	ClientCertSHA256 string
	PlatformAdmin    bool
	Tenants          []OperatorTenant
}

// OperatorTenant is one tenant scope of an operator's registry entry: the
// issuer the tenant belongs to and the tenant id (C-1). Two issuers may mint
// the same tenant id; an operator pinned to one of them never reaches the
// other's data.
type OperatorTenant struct {
	Issuer string
	Tenant string
}

// operatorsConfig is the YAML file's shape.
type operatorsConfig struct {
	Operators []operatorConfig `yaml:"operators"`
}

// operatorConfig is one entry of the YAML file.
type operatorConfig struct {
	Name             string        `yaml:"name"`
	ClientCertSHA256 string        `yaml:"client_cert_sha256"`
	PlatformAdmin    bool          `yaml:"platform_admin"`
	Tenants          []tenantScope `yaml:"tenants"`
}

// tenantScope is one entry of an operator's tenants list in the YAML file.
type tenantScope struct {
	Issuer string `yaml:"issuer"`
	Tenant string `yaml:"tenant"`
}

// UnmarshalYAML accepts only an {issuer, tenant} mapping. The pre-C-1 shape —
// a bare tenant string — would let the operator act on that tenant under any
// trusted issuer, so it is refused at load with the expected shape named, and
// an unknown member inside the mapping is refused like an unknown member of
// the operator entry itself.
func (s *tenantScope) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind != yaml.MappingNode {
		return errors.New("a tenant scope must be {issuer: <iss>, tenant: <id>}")
	}
	for i := 0; i+1 < len(value.Content); i += 2 {
		switch value.Content[i].Value {
		case "issuer", "tenant":
		default:
			return fmt.Errorf("unknown member %q in a tenant scope", value.Content[i].Value)
		}
	}
	type plain tenantScope
	var raw plain
	if err := value.Decode(&raw); err != nil {
		return err
	}
	*s = tenantScope(raw)
	return nil
}

// LoadOperators reads the operator registry from path, the same way the
// gateway loads its issuer file: unknown members are refused, so a typo in the
// operator registry is a start-up error rather than a silently ignored
// credential. The returned pins are normalised.
func LoadOperators(path string) ([]Operator, error) {
	f, err := os.Open(path) // #nosec G304 -- the operator names this configuration file.
	if err != nil {
		return nil, fmt.Errorf("apigw: open operators: %w", err)
	}
	defer func() { _ = f.Close() }()

	dec := yaml.NewDecoder(f)
	dec.KnownFields(true)
	var cfg operatorsConfig
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("apigw: decode operators: %w", err)
	}
	ops, err := cfg.operators()
	if err != nil {
		return nil, fmt.Errorf("apigw: operators: %w", err)
	}
	return ops, nil
}

// operators validates the file and builds the registry. A registry the runtime
// cannot safely serve is refused here, at start-up, rather than at the first
// call: a duplicated pin would make one certificate act as two operators, two
// unpinned operators would make the loopback development identity ambiguous,
// and a tenant that fails natsx.ValidID could never become a tenant key.
func (c operatorsConfig) operators() ([]Operator, error) {
	if len(c.Operators) == 0 {
		return nil, errors.New("no operators configured")
	}
	seenNames := make(map[string]struct{}, len(c.Operators))
	seenPins := make(map[string]string, len(c.Operators))
	unpinned := ""
	out := make([]Operator, 0, len(c.Operators))
	for i, oc := range c.Operators {
		if oc.Name == "" {
			return nil, fmt.Errorf("operators[%d]: name is required", i)
		}
		if utf8.RuneCountInString(oc.Name) > maxOperatorNameChars {
			return nil, fmt.Errorf("operators[%d]: name must be at most 128 characters", i)
		}
		if _, dup := seenNames[oc.Name]; dup {
			return nil, fmt.Errorf("operators[%d]: name %q is duplicated", i, oc.Name)
		}
		seenNames[oc.Name] = struct{}{}

		pin := normalizeCertPin(oc.ClientCertSHA256)
		if oc.ClientCertSHA256 != "" && pin == "" {
			return nil, fmt.Errorf("operators[%d]: client_cert_sha256 must be the hex SHA-256 of the certificate", i)
		}
		switch {
		case pin != "":
			if prev, dup := seenPins[pin]; dup {
				return nil, fmt.Errorf("operators[%d]: client_cert_sha256 is duplicated with %s", i, prev)
			}
			seenPins[pin] = oc.Name
		case unpinned != "":
			return nil, fmt.Errorf("operators[%d]: at most one operator may omit client_cert_sha256 (the loopback development identity)", i)
		default:
			unpinned = oc.Name
		}

		if !oc.PlatformAdmin && len(oc.Tenants) == 0 {
			return nil, fmt.Errorf("operators[%d]: an operator needs platform_admin or at least one tenant", i)
		}
		tenants := make([]OperatorTenant, 0, len(oc.Tenants))
		for _, scope := range oc.Tenants {
			if scope.Issuer == "" {
				return nil, fmt.Errorf("operators[%d]: a tenant scope needs the issuer the tenant belongs to", i)
			}
			if !natsx.ValidID(scope.Tenant) {
				return nil, fmt.Errorf("operators[%d]: tenant: %w", i, natsx.ErrInvalidID)
			}
			pair := OperatorTenant(scope)
			if slices.Contains(tenants, pair) {
				return nil, fmt.Errorf("operators[%d]: tenant %q is duplicated under issuer %q", i, pair.Tenant, pair.Issuer)
			}
			tenants = append(tenants, pair)
		}
		out = append(out, Operator{
			Name:             oc.Name,
			ClientCertSHA256: pin,
			PlatformAdmin:    oc.PlatformAdmin,
			Tenants:          tenants,
		})
	}
	return out, nil
}

// normalizeCertPin lowercases a client-certificate SHA-256 pin and strips its
// colons, the same normalization the issuer registry applies. An input that is
// not 64 hex characters after normalization is not a pin (empty return).
func normalizeCertPin(raw string) string {
	pin := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(raw), ":", ""))
	if len(pin) != 64 {
		return ""
	}
	if _, err := hex.DecodeString(pin); err != nil {
		return ""
	}
	return pin
}

// operatorKey carries the verified operator from the auth middleware to the
// Connect handler.
type operatorKey struct{}

// operatorAuth authenticates one ops.v1 request: a peer presenting a client
// certificate is the operator whose pin matches its SHA-256, and nothing else.
// Without a certificate only a loopback peer of a non-production deployment is
// accepted, and only as the registry's one unpinned operator — the ListModels
// development rule, so dev artctl needs zero setup while production always
// requires the pinned certificate. The refusal is one message for every
// failure: which check failed is not the caller's to learn.
func operatorAuth(ops []Operator, prod bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		op, ok := operatorForRequest(ops, prod, r)
		if !ok {
			refuseOperator(w)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), operatorKey{}, op)))
	})
}

// operatorForRequest identifies the operator of one request: by the presented
// certificate's SHA-256 against the configured pins, or — the development rule
// — as the single unpinned operator for a loopback peer without a certificate
// on a non-production deployment.
func operatorForRequest(ops []Operator, prod bool, r *http.Request) (Operator, bool) {
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		sum := sha256.Sum256(r.TLS.PeerCertificates[0].Raw)
		got := hex.EncodeToString(sum[:])
		for _, op := range ops {
			if pin := normalizeCertPin(op.ClientCertSHA256); pin != "" &&
				subtle.ConstantTimeCompare([]byte(got), []byte(pin)) == 1 {
				return op, true
			}
		}
		return Operator{}, false
	}
	if prod || !loopbackPeer(r.RemoteAddr) {
		return Operator{}, false
	}
	for _, op := range ops {
		if normalizeCertPin(op.ClientCertSHA256) == "" {
			return op, true
		}
	}
	return Operator{}, false
}

// refuseOperator answers with the Connect protocol's error envelope, so a
// Connect client reads the code instead of a bare status. The ops service is
// served over the Connect protocol; the generated clients are its callers.
func refuseOperator(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_ = json.NewEncoder(w).Encode(struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	}{
		Code:    connect.CodeUnauthenticated.String(),
		Message: "the operator credential was refused",
	})
}

// operatorFrom returns the caller the operator middleware verified, as the
// controlCaller the switch bodies take: the operator's configured scope and
// name, nothing from the request. A tenant operator's scope is
// issuer-qualified (C-1): each registry entry pins the issuer as well as the
// tenant id, so two issuers that mint the same tenant id never meet.
func operatorFrom(ctx context.Context) (controlCaller, error) {
	op, ok := ctx.Value(operatorKey{}).(Operator)
	if !ok {
		return controlCaller{}, unauthenticated("the operator credential was refused")
	}
	role := controlRoleTenant
	if op.PlatformAdmin {
		role = controlRolePlatform
	}
	return controlCaller{role: role, scopes: op.Tenants, user: op.Name}, nil
}

// switchService serves laenenai.agentruntime.ops.v1.SwitchService: the same
// switch bodies ControlService serves, with the pinned operator in place of the
// run token's roles as the caller.
type switchService struct{ *api }

// Stop sets a switch on the operator's behalf.
func (s *switchService) Stop(
	ctx context.Context,
	req *connect.Request[opsv1.StopRequest],
) (*connect.Response[opsv1.StopResponse], error) {
	c, err := operatorFrom(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.stopSwitch(ctx, c,
		req.Msg.GetKind(), req.Msg.GetName(), req.Msg.GetTenant(), req.Msg.GetIssuer(),
		req.Msg.GetReason(), req.Msg.GetDurationSec()); err != nil {
		return nil, err
	}
	return connect.NewResponse(&opsv1.StopResponse{}), nil
}

// Resume removes a switch on the operator's behalf.
func (s *switchService) Resume(
	ctx context.Context,
	req *connect.Request[opsv1.ResumeRequest],
) (*connect.Response[opsv1.ResumeResponse], error) {
	c, err := operatorFrom(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.resumeSwitch(ctx, c,
		req.Msg.GetKind(), req.Msg.GetName(), req.Msg.GetTenant(), req.Msg.GetIssuer()); err != nil {
		return nil, err
	}
	return connect.NewResponse(&opsv1.ResumeResponse{}), nil
}

// List returns the switches visible to the operator.
func (s *switchService) List(
	ctx context.Context,
	req *connect.Request[opsv1.ListRequest],
) (*connect.Response[opsv1.ListResponse], error) {
	c, err := operatorFrom(ctx)
	if err != nil {
		return nil, err
	}
	switches, err := s.listSwitches(ctx, c, req.Msg.GetTenant(), req.Msg.GetIssuer())
	if err != nil {
		return nil, err
	}
	out := make([]*opsv1.Switch, 0, len(switches))
	for _, sw := range switches {
		out = append(out, toOpsSwitch(sw))
	}
	return connect.NewResponse(&opsv1.ListResponse{Switches: out}), nil
}

// toOpsSwitch maps a stored switch onto the ops wire type.
func toOpsSwitch(sw controls.Switch) *opsv1.Switch {
	out := &opsv1.Switch{
		Kind:   string(sw.Kind),
		Name:   sw.Name,
		Tenant: sw.Tenant,
		State:  sw.State,
		Reason: sw.Reason,
		By:     sw.By,
		At:     timestamppb.New(sw.At),
	}
	if sw.Until != nil {
		out.Until = timestamppb.New(*sw.Until)
	}
	return out
}
