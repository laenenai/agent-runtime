package callerauth

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

const transitionAud = "RunSignals/Transition"

type world struct {
	apigw, runtime, bridge *Signer
	reg                    *Registry
}

func newWorld(t *testing.T) world {
	t.Helper()
	mk := func(role Role, kid string) *Signer {
		s, err := NewEphemeralSigner(role, kid)
		if err != nil {
			t.Fatalf("NewEphemeralSigner: %v", err)
		}
		return s
	}
	w := world{
		apigw:   mk(RoleAPIGW, "apigw-1"),
		runtime: mk(RoleRuntimeInternal, "rt-1"),
		bridge:  mk(RoleBridge, "bridge-1"),
	}
	reg, err := RegistryFor(map[Role][]string{
		RoleAPIGW:           {transitionAud},
		RoleRuntimeInternal: {transitionAud},
	}, w.apigw, w.runtime, w.bridge)
	if err != nil {
		t.Fatalf("RegistryFor: %v", err)
	}
	w.reg = reg
	return w
}

// rawSign signs arbitrary claims with arbitrary headers, to build tokens the
// Signer refuses to make.
func rawSign(t *testing.T, key ed25519.PrivateKey, typ, kid string, c any) string {
	t.Helper()
	payload, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	opts := (&jose.SignerOptions{}).WithType(jose.ContentType(typ)).WithHeader(jose.HeaderKey("kid"), kid)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: key}, opts)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	out, err := signed.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func goodClaims(iss Role, body []byte, now time.Time) claims {
	return claims{Iss: string(iss), Aud: transitionAud, Key: "k1", BH: BodyHash(body), Iat: now.Unix(), Exp: now.Unix() + 30, JTI: "AAAAAAAAAAAAAAAAAAAAAA"}
}

func TestCallerTokenChecks(t *testing.T) {
	w := newWorld(t)
	body := []byte(`{"approval_key":"k"}`)
	now := time.Now()
	good, err := w.apigw.Sign(transitionAud, "k1", body)
	if err != nil {
		t.Fatal(err)
	}
	if c, o := w.reg.Check(good, transitionAud, "k1", body, now); o != OutcomeOK || c.Caller != RoleAPIGW {
		t.Fatalf("a genuine apigw token: outcome %q caller %q, want ok apigw", o, c.Caller)
	}
	if _, o := w.reg.Check("", transitionAud, "k1", body, now); o != OutcomeMissing {
		t.Errorf("no token: %q, want missing", o)
	}

	apigwKey := w.apigw.key
	runtimeKey := w.runtime.key
	expired, _ := w.apigw.signAt(now.Add(-2*time.Minute), MaxLifetime, transitionAud, "k1", body, "")
	future, _ := w.apigw.signAt(now.Add(2*time.Minute), MaxLifetime, transitionAud, "k1", body, "")
	tooLong, _ := w.apigw.signAt(now, 2*MaxLifetime, transitionAud, "k1", body, "")
	otherAud, _ := w.apigw.Sign("RunSignals/Enqueue", "k1", body)
	fromBridge, _ := w.bridge.Sign(transitionAud, "k1", body)

	cases := []struct {
		name  string
		token string
		want  Outcome
	}{
		{"wrong typ", rawSign(t, apigwKey, "JWT", "apigw-1", goodClaims(RoleAPIGW, body, now)), OutcomeInvalid},
		{"app-facing typ", rawSign(t, apigwKey, "app-approval+jwt", "apigw-1", goodClaims(RoleAPIGW, body, now)), OutcomeInvalid},
		{"unknown kid", rawSign(t, apigwKey, Typ, "nope", goodClaims(RoleAPIGW, body, now)), OutcomeInvalid},
		{"kid of another caller", rawSign(t, runtimeKey, Typ, "rt-1", goodClaims(RoleAPIGW, body, now)), OutcomeInvalid},
		{"signed by another key", rawSign(t, runtimeKey, Typ, "apigw-1", goodClaims(RoleAPIGW, body, now)), OutcomeInvalid},
		{"wrong aud", otherAud, OutcomeInvalid},
		{"body hash mismatch", func() string { s, _ := w.apigw.Sign(transitionAud, "k1", []byte(`{"other":1}`)); return s }(), OutcomeInvalid},
		{"expired", expired, OutcomeExpired},
		{"future iat", future, OutcomeExpired},
		{"lifetime over 60 s", tooLong, OutcomeInvalid},
		{"caller not listed for the handler", fromBridge, OutcomeForbidden},
		{"garbage", "a.b.c", OutcomeInvalid},
		{"another key", func() string { s, _ := w.apigw.Sign(transitionAud, "k2", body); return s }(), OutcomeInvalid},
		{"no key claim", rawSign(t, apigwKey, Typ, "apigw-1", map[string]any{
			"iss": "apigw", "aud": transitionAud, "bh": BodyHash(body), "iat": now.Unix(), "exp": now.Unix() + 30,
			"jti": "AAAAAAAAAAAAAAAAAAAAAA",
		}), OutcomeInvalid},
		{"unknown claim", rawSign(t, apigwKey, Typ, "apigw-1", map[string]any{
			"iss": "apigw", "aud": transitionAud, "key": "k1", "bh": BodyHash(body), "iat": now.Unix(), "exp": now.Unix() + 30,
			"jti": "AAAAAAAAAAAAAAAAAAAAAA", "role": "admin",
		}), OutcomeInvalid},
		{"short jti", rawSign(t, apigwKey, Typ, "apigw-1", func() claims { c := goodClaims(RoleAPIGW, body, now); c.JTI = "x"; return c }()), OutcomeInvalid},
	}
	for _, tc := range cases {
		if _, o := w.reg.Check(tc.token, transitionAud, "k1", body, now); o != tc.want {
			t.Errorf("%s: outcome %q, want %q", tc.name, o, tc.want)
		}
	}
}

func TestAlgorithmOtherThanEdDSARefused(t *testing.T) {
	w := newWorld(t)
	body := []byte(`{}`)
	payload, _ := json.Marshal(goodClaims(RoleAPIGW, body, time.Now()))
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	opts := (&jose.SignerOptions{}).WithType(jose.ContentType(Typ)).WithHeader(jose.HeaderKey("kid"), "apigw-1")
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.HS256, Key: secret}, opts)
	if err != nil {
		t.Fatal(err)
	}
	signed, _ := signer.Sign(payload)
	token, _ := signed.CompactSerialize()
	if _, o := w.reg.Check(token, transitionAud, "k1", body, time.Now()); o != OutcomeInvalid {
		t.Errorf("HS256 token: outcome %q, want invalid", o)
	}
}

func TestReplayRefusedSameInvocationPasses(t *testing.T) {
	w := newWorld(t)
	v := &Verifier{Registry: w.reg, Replay: NewMemoryReplay()}
	body := []byte(`{}`)
	token, err := w.apigw.Sign(transitionAud, "k1", body)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if o, err := v.Verify(ctx, token, transitionAud, "k1", body, "inv_1"); err != nil || o != OutcomeOK {
		t.Fatalf("first use: %q %v, want ok", o, err)
	}
	if o, _ := v.Verify(ctx, token, transitionAud, "k1", body, "inv_1"); o != OutcomeOK {
		t.Errorf("a retry of the same invocation: %q, want ok", o)
	}
	if o, _ := v.Verify(ctx, token, transitionAud, "k1", body, "inv_2"); o != OutcomeReplay {
		t.Errorf("the same jti in another invocation: %q, want replay", o)
	}
}

func TestEmptyVerifierRefuses(t *testing.T) {
	var v *Verifier
	if o, _ := v.Verify(context.Background(), "x", transitionAud, "", nil, "i"); o == OutcomeOK {
		t.Error("a nil verifier accepted a token")
	}
	v = &Verifier{Registry: &Registry{}, Replay: NewMemoryReplay()}
	if o, _ := v.Verify(context.Background(), "x", transitionAud, "", nil, "i"); o == OutcomeOK {
		t.Error("an empty registry accepted a token")
	}
}

func TestRegistryValidation(t *testing.T) {
	pub := func() string {
		p, _, _ := ed25519.GenerateKey(rand.Reader)
		return EncodePublicKey(p)
	}
	shared := pub()
	cases := map[string]string{
		"unknown caller":    `{"callers":{"admin":{"keys":{"k1":"` + pub() + `"},"allow":[]}}}`,
		"three keys":        `{"callers":{"apigw":{"keys":{"k1":"` + pub() + `","k2":"` + pub() + `","k3":"` + pub() + `"},"allow":[]}}}`,
		"no key":            `{"callers":{"apigw":{"keys":{},"allow":[]}}}`,
		"kid in two":        `{"callers":{"apigw":{"keys":{"k1":"` + pub() + `"}},"bridge":{"keys":{"k1":"` + pub() + `"}}}}`,
		"key in two":        `{"callers":{"apigw":{"keys":{"k1":"` + shared + `"}},"bridge":{"keys":{"k2":"` + shared + `"}}}}`,
		"bad allow":         `{"callers":{"apigw":{"keys":{"k1":"` + pub() + `"},"allow":["Transition"]}}}`,
		"bad key":           `{"callers":{"apigw":{"keys":{"k1":"abc"}}}}`,
		"unknown field":     `{"callers":{"apigw":{"keys":{"k1":"` + pub() + `"},"allow":[],"admin":true}}}`,
		"not json":          `callers: {}`,
		"bad kid character": `{"callers":{"apigw":{"keys":{"k 1":"` + pub() + `"}}}}`,
	}
	for name, doc := range cases {
		if _, err := ParseRegistry([]byte(doc)); err == nil {
			t.Errorf("%s: registry loaded, want an error", name)
		} else if strings.Contains(err.Error(), "BEGIN") {
			t.Errorf("%s: error carries key material", name)
		}
	}
	ok := `{"callers":{"apigw":{"keys":{"k1":"` + pub() + `","k2":"` + pub() + `"},"allow":["RunSignals/Transition"]}}}`
	reg, err := ParseRegistry([]byte(ok))
	if err != nil {
		t.Fatalf("a valid registry: %v", err)
	}
	if !reg.Allows(RoleAPIGW, transitionAud) || reg.Allows(RoleBridge, transitionAud) {
		t.Error("Allows does not follow the registry")
	}
}

// TestRotationBothKidsVerify proves the rotation steps: a registry listing the
// old and the new kid accepts both, and once the old kid is removed only the
// new one verifies.
func TestRotationBothKidsVerify(t *testing.T) {
	old, _ := NewEphemeralSigner(RoleAPIGW, "apigw-old")
	next, _ := NewEphemeralSigner(RoleAPIGW, "apigw-new")
	both, err := NewRegistry(RegistryDoc{Callers: map[string]CallerDoc{"apigw": {
		Keys:  map[string]string{"apigw-old": EncodePublicKey(old.PublicKey()), "apigw-new": EncodePublicKey(next.PublicKey())},
		Allow: []string{transitionAud},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	only, _ := RegistryFor(map[Role][]string{RoleAPIGW: {transitionAud}}, next)
	body := []byte(`{}`)
	oldTok, _ := old.Sign(transitionAud, "k1", body)
	newTok, _ := next.Sign(transitionAud, "k1", body)
	now := time.Now()
	if _, o := both.Check(oldTok, transitionAud, "k1", body, now); o != OutcomeOK {
		t.Errorf("old kid during rotation: %q", o)
	}
	if _, o := both.Check(newTok, transitionAud, "k1", body, now); o != OutcomeOK {
		t.Errorf("new kid during rotation: %q", o)
	}
	if _, o := only.Check(oldTok, transitionAud, "k1", body, now); o != OutcomeInvalid {
		t.Errorf("old kid after removal: %q, want invalid", o)
	}
}

// TestRegistryAllowedLists: Allowed lists a caller's handlers in a stable
// order, and nothing for a caller the registry does not name.
func TestRegistryAllowedLists(t *testing.T) {
	t.Parallel()
	s, err := NewEphemeralSigner(RoleAPIGW, "gw-1")
	if err != nil {
		t.Fatal(err)
	}
	reg, err := RegistryFor(map[Role][]string{RoleAPIGW: {"B/Two", "A/One"}}, s)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(reg.Allowed(RoleAPIGW), ","); got != "A/One,B/Two" {
		t.Errorf("Allowed(apigw) = %q, want A/One,B/Two", got)
	}
	if got := reg.Allowed(RoleBridge); len(got) != 0 {
		t.Errorf("Allowed(bridge) = %v, want none", got)
	}
	var nilReg *Registry
	if got := nilReg.Allowed(RoleAPIGW); len(got) != 0 {
		t.Errorf("nil registry Allowed = %v, want none", got)
	}
}
