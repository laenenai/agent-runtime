package conformance_test

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/laenenai/agent-runtime/apphost/domain"
	"github.com/laenenai/agent-runtime/apphost/registry"
)

func TestNoContentInLogs(t *testing.T) {
	for _, format := range []string{"json", "text"} {
		t.Run(format, func(t *testing.T) {
			var logs lockedBuffer
			var logger *slog.Logger
			options := &slog.HandlerOptions{Level: slog.LevelDebug}
			if format == "json" {
				logger = slog.New(slog.NewJSONHandler(&logs, options))
			} else {
				logger = slog.New(slog.NewTextHandler(&logs, options))
			}
			const jwksPath = "/canary-u5t3/jwks.json"
			lab := newLab(t, jwksPath)
			running := lab.start([]string{"appa"}, true, startOptions{logger: logger})
			const (
				name        = "org/canary-n4m2"
				description = "canary-d8x1"
				query       = "canary-q91k"
			)
			skill := running.seedSkill("appa", name, description, []string{"builtin/canary"}, false)
			statusToken := lab.token("appa", "skills.status", sharedMJTI, nil)
			searchToken := lab.token("appa", "skills.search", sharedMJTI, nil)
			fetchToken := lab.token("appa", "skills.fetch", sharedMJTI, nil)
			if _, err := running.suggestions("appa", statusToken); err != nil {
				t.Fatalf("suggestions: %v", err)
			}
			if _, err := running.status("appa", statusToken, name, skill.hash); err != nil {
				t.Fatalf("status: %v", err)
			}
			if _, err := running.search("appa", searchToken, query, ""); err != nil {
				t.Fatalf("search: %v", err)
			}
			if _, err := running.search("appa", searchToken, query, "canary-page-token"); connect.CodeOf(err) != connect.CodeInvalidArgument {
				t.Fatalf("invalid page token error = %v", err)
			}
			requireWireStatus(t, running.bundle("appa", fetchToken, name, skill.hash), http.StatusOK)
			requireWireStatus(t, running.rawApp("appa", http.MethodGet, "/skills/v1/bundles/org%2Fcanary-n4m2/"+skill.hash, "canary-token-v2m8"), http.StatusUnauthorized)
			missingHash := "sha256:" + strings.Repeat("0", 64)
			requireWireStatus(t, running.rawApp("appa", http.MethodGet, "/skills/v1/bundles/org%2Fcanary-n4m2/"+missingHash, fetchToken), http.StatusNotFound)
			requireWireStatus(t, running.publish("operator", "appa", name, description, "", skill.bundle), http.StatusForbidden)
			requireWireStatus(t, running.stopSkill("operator", "appa", name, skill.hash), http.StatusOK)
			requireWireStatus(t, running.health("/canary-health-path"), http.StatusNotFound)

			// Two earlier authenticated fetch calls used this bucket. These 58 stopped
			// answers bring it to 60; the next real-listener call must be the 429.
			for i := 0; i < 58; i++ {
				response := running.rawApp("appa", http.MethodGet, "/skills/v1/bundles/org%2Fcanary-n4m2/"+skill.hash, fetchToken)
				requireWireStatus(t, response, http.StatusForbidden) // the stop above is intentional: auth and limiting still run first.
			}
			requireWireStatus(t, running.rawApp("appa", http.MethodGet, "/skills/v1/bundles/org%2Fcanary-n4m2/"+skill.hash, fetchToken), http.StatusTooManyRequests)

			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+running.addrs.App+"/", nil)
			if err != nil {
				t.Fatal(err)
			}
			response, err := running.appClient("appb").Do(request)
			if response != nil {
				_ = response.Body.Close()
			}
			if err == nil {
				t.Fatal("unknown SNI completed a TLS handshake")
			}
			if err := running.stop(10 * time.Second); err != nil {
				t.Fatalf("stop log-capture server: %v", err)
			}

			publicKey := lab.publisher.Public().(ed25519.PublicKey)
			signature := base64.RawURLEncoding.EncodeToString(ed25519.Sign(lab.publisher, registry.PublishMessage(
				domain.Issuer(lab.apps["appa"].Issuer), sharedTenant, domain.QualifiedName(name), domain.SkillHash(skill.hash))))
			canaries := []string{
				name, "org%2Fcanary-n4m2", description, query, "canary-page-token", "canary-token-v2m8",
				lab.runtime.JWKSURL() + jwksPath, "canary-u5t3", base64.RawURLEncoding.EncodeToString(publicKey),
				string(lab.publisherIDs["appa"]), signature, skill.hash, strings.TrimPrefix(skill.hash, "sha256:"),
				sharedTenant, sharedSub, sharedThread, sharedMJTI, lab.runtime.DeploymentID,
				lab.apps["appa"].Issuer, lab.apps["appa"].SkillsAudience, "canary-health-path",
			}
			for _, token := range []string{statusToken, searchToken, fetchToken} {
				canaries = append(canaries, token)
				canaries = append(canaries, strings.Split(token, ".")...)
			}
			output := logs.String()
			if output == "" {
				t.Fatal("debug logger captured no output")
			}
			if !strings.Contains(output, "ephemeral") || !strings.Contains(output, "page-token key") {
				t.Fatalf("ephemeral page-key warning is missing: %q", output)
			}
			for _, line := range strings.Split(output, "\n") {
				if strings.Contains(line, "ephemeral") && (strings.Contains(line, "key_material=") || strings.Contains(line, "page_key=") || strings.Contains(line, "raw=")) {
					t.Fatalf("ephemeral key warning carries key material: %q", line)
				}
			}
			allEvidence := output + "\n" + lab.responses.String()
			for _, canary := range canaries {
				if canary != "" && strings.Contains(allEvidence, canary) {
					t.Errorf("content canary %q appeared in debug logs or an HTTP error body", redactedCanary(canary))
				}
			}
		})
	}
}

func redactedCanary(canary string) string {
	if len(canary) <= 12 {
		return fmt.Sprintf("len=%d", len(canary))
	}
	return fmt.Sprintf("prefix=%q len=%d", canary[:6], len(canary))
}
