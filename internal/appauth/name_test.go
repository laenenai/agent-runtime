package appauth

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

func writeNameTestRegistry(t *testing.T, doc string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "issuers.yaml")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatalf("write issuer file: %v", err)
	}
	return path
}

func issuerDoc(iss, name, ref string) string {
	doc := "deployment_id: agent-runtime:test\nissuers:\n  - iss: " + iss + "\n"
	if name != "" {
		doc += "    name: " + name + "\n"
	}
	if ref != "" {
		doc += "    litellm_key_ref: " + ref + "\n"
	}
	doc += "    jwks_url: " + iss + "/jwks.json\n    dev: true\n"
	return doc
}

func unvalidatedRegistry(issuers ...Issuer) *Registry {
	r := &Registry{
		issuers:   make(map[string]*issuerEntry, len(issuers)),
		keyOwners: map[string]string{},
	}
	for _, iss := range issuers {
		r.issuers[iss.Iss] = newIssuerEntry(r, iss)
	}
	return r
}

// TestIssuerNameRequiredAndUnique proves the required app name: missing,
// malformed and duplicate names are refused at file load and at KV apply, the
// diff shows a name change, and a name change needs --confirm.
func TestIssuerNameRequiredAndUnique(t *testing.T) {
	t.Parallel()

	missing := writeNameTestRegistry(t, issuerDoc("https://app.example", "", ""))
	if _, err := LoadIssuers(missing, false); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "name is required") {
		t.Fatalf("missing name: err = %v, want ErrRefused naming the missing name", err)
	}

	badNames := map[string]string{
		"capital":     "Kin",
		"one letter":  "a",
		"too long":    strings.Repeat("a", 32),
		"tn prefix":   "tn_app",
		"tm prefix":   "tm1_app",
		"ulid shaped": "app-01j9zq3w4x5y6z7a8b9c0d1e2f",
		"leading dig": "1app",
		"empty-ish":   "-",
		"reserved":    "legacy",
		"reserved 2":  "unknown",
	}
	for label, name := range badNames {
		t.Run("malformed/"+label, func(t *testing.T) {
			path := writeNameTestRegistry(t, issuerDoc("https://app.example", name, ""))
			_, err := LoadIssuers(path, false)
			if !errors.Is(err, ErrRefused) {
				t.Fatalf("name %q: err = %v, want ErrRefused", name, err)
			}
		})
	}

	duplicate := "deployment_id: agent-runtime:test\nissuers:\n" +
		"  - iss: https://a.example\n    name: same\n    jwks_url: https://a.example/jwks.json\n    dev: true\n" +
		"  - iss: https://b.example\n    name: same\n    jwks_url: https://b.example/jwks.json\n    dev: true\n"
	if _, err := LoadIssuers(writeNameTestRegistry(t, duplicate), false); !errors.Is(err, ErrRefused) {
		t.Fatalf("duplicate name: err = %v, want ErrRefused", err)
	}

	t.Run("KV apply refuses malformed name", func(t *testing.T) {
		_, js := testenv.NATS(t)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		bad := unvalidatedRegistry(Issuer{
			Iss: "https://app.example", Name: "Bad_Name", JWKSURL: "https://app.example/jwks.json",
			DeploymentID: "agent-runtime:test", Dev: true,
		})
		if err := ApplyIssuers(ctx, js, bad, false, io.Discard); !errors.Is(err, ErrRefused) {
			t.Fatalf("ApplyIssuers = %v, want ErrRefused", err)
		}
		kv, err := js.KeyValue(ctx, natsx.KVIssuers)
		if err != nil {
			t.Fatalf("open kv: %v", err)
		}
		keys, err := kv.Keys(ctx)
		if err != nil && !errors.Is(err, jetstream.ErrNoKeysFound) {
			t.Fatalf("list keys: %v", err)
		}
		if len(keys) != 0 {
			t.Fatalf("keys written by refused apply: %v", keys)
		}
	})

	t.Run("KV apply refuses the reserved names", func(t *testing.T) {
		_, js := testenv.NATS(t)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		for _, name := range []string{"legacy", "unknown"} {
			reserved := unvalidatedRegistry(Issuer{
				Iss: "https://app.example", Name: name, JWKSURL: "https://app.example/jwks.json",
				DeploymentID: "agent-runtime:test", Dev: true,
			})
			if err := ApplyIssuers(ctx, js, reserved, false, io.Discard); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "reserved") {
				t.Fatalf("ApplyIssuers(name %s) = %v, want ErrRefused naming the reserved name", name, err)
			}
		}
	})

	t.Run("KV apply refuses duplicate names", func(t *testing.T) {
		_, js := testenv.NATS(t)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		dup := unvalidatedRegistry(
			Issuer{Iss: "https://a.example", Name: "same", JWKSURL: "https://a.example/jwks.json", DeploymentID: "agent-runtime:test", Dev: true},
			Issuer{Iss: "https://b.example", Name: "same", JWKSURL: "https://b.example/jwks.json", DeploymentID: "agent-runtime:test", Dev: true},
		)
		if err := ApplyIssuers(ctx, js, dup, false, io.Discard); !errors.Is(err, ErrRefused) {
			t.Fatalf("ApplyIssuers = %v, want ErrRefused", err)
		}
	})

	t.Run("name change in diff needs confirm", func(t *testing.T) {
		_, js := testenv.NATS(t)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		first, err := LoadIssuers(writeNameTestRegistry(t, issuerDoc("https://app.example", "first", "")), false)
		if err != nil {
			t.Fatalf("load first: %v", err)
		}
		if err := ApplyIssuers(ctx, js, first, false, io.Discard); err != nil {
			t.Fatalf("apply first: %v", err)
		}
		second, err := LoadIssuers(writeNameTestRegistry(t, issuerDoc("https://app.example", "second", "")), false)
		if err != nil {
			t.Fatalf("load second: %v", err)
		}
		var out strings.Builder
		err = ApplyIssuers(ctx, js, second, false, &out)
		if err == nil || !strings.Contains(err.Error(), "--confirm") {
			t.Fatalf("name change without --confirm = %v, want --confirm error", err)
		}
		diff := out.String()
		if !strings.Contains(diff, "entry.name") || !strings.Contains(diff, "first") || !strings.Contains(diff, "second") {
			t.Fatalf("diff = %q, want the name change", diff)
		}
		node, err := LoadIssuersFromKV(ctx, js, false)
		if err != nil {
			t.Fatalf("LoadIssuersFromKV: %v", err)
		}
		got, ok := node.Lookup("https://app.example")
		if !ok || got.Name != "first" {
			t.Fatalf("name after refused apply = %q (found %v), want first", got.Name, ok)
		}
		if err := ApplyIssuers(ctx, js, second, true, io.Discard); err != nil {
			t.Fatalf("name change with --confirm: %v", err)
		}
		node, err = LoadIssuersFromKV(ctx, js, false)
		if err != nil {
			t.Fatalf("LoadIssuersFromKV after change: %v", err)
		}
		got, ok = node.Lookup("https://app.example")
		if !ok || got.Name != "second" {
			t.Fatalf("name after confirmed apply = %q (found %v), want second", got.Name, ok)
		}
	})
}

// TestLiteLLMKeyRefConfined proves litellm_key_ref is exactly
// model-keys/<the entry's own name>, refused at file load and at KV apply, and
// that a key value placed in YAML is refused as an unknown member without
// appearing in the error.
func TestLiteLLMKeyRefConfined(t *testing.T) {
	t.Parallel()
	refs := []string{
		"model-keys/other-app",
		"model-keys/app/x",
		"model-keys/",
		"conn/ap_0123456789abcdef/x",
		"kin-conn/x",
		"../model-keys/app",
		"/model-keys/app",
	}
	for _, ref := range refs {
		t.Run("refused/"+ref, func(t *testing.T) {
			path := writeNameTestRegistry(t, issuerDoc("https://app.example", "app", ref))
			_, err := LoadIssuers(path, false)
			if !errors.Is(err, ErrRefused) {
				t.Fatalf("LoadIssuers ref %q: err = %v, want ErrRefused", ref, err)
			}

			_, js := testenv.NATS(t)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			bad := unvalidatedRegistry(Issuer{
				Iss: "https://app.example", Name: "app", LiteLLMKeyRef: ref,
				JWKSURL: "https://app.example/jwks.json", DeploymentID: "agent-runtime:test", Dev: true,
			})
			if err := ApplyIssuers(ctx, js, bad, false, io.Discard); !errors.Is(err, ErrRefused) {
				t.Fatalf("ApplyIssuers ref %q: err = %v, want ErrRefused", ref, err)
			}
			kv, err := js.KeyValue(ctx, natsx.KVIssuers)
			if err != nil {
				t.Fatalf("open kv: %v", err)
			}
			keys, err := kv.Keys(ctx)
			if err != nil && !errors.Is(err, jetstream.ErrNoKeysFound) {
				t.Fatalf("list keys: %v", err)
			}
			if len(keys) != 0 {
				t.Fatalf("keys written after refused apply: %v", keys)
			}
		})
	}

	t.Run("accepted", func(t *testing.T) {
		path := writeNameTestRegistry(t, issuerDoc("https://app.example", "app", "model-keys/app"))
		reg, err := LoadIssuers(path, false)
		if err != nil {
			t.Fatalf("LoadIssuers valid ref: %v", err)
		}
		iss, ok := reg.Lookup("https://app.example")
		if !ok || iss.LiteLLMKeyRef != "model-keys/app" {
			t.Fatalf("litellm_key_ref = %q (found %v), want model-keys/app", iss.LiteLLMKeyRef, ok)
		}
	})

	for _, member := range []string{"key", "api_key"} {
		t.Run("key value in YAML/"+member, func(t *testing.T) {
			const secret = "CANARY-MODEL-KEY-VALUE" //nolint:gosec // a test canary, not a credential
			doc := "deployment_id: agent-runtime:test\nissuers:\n  - iss: https://app.example\n    name: app\n    " + member + ": " + secret + "\n    jwks_url: https://app.example/jwks.json\n    dev: true\n"
			_, err := LoadIssuers(writeNameTestRegistry(t, doc), false)
			if !errors.Is(err, ErrRefused) {
				t.Fatalf("LoadIssuers with %s: err = %v, want ErrRefused", member, err)
			}
			if strings.Contains(err.Error(), secret) {
				t.Fatalf("error carries the key value: %v", err)
			}
		})
	}
}
