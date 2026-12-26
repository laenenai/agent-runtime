package config

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

var (
	appNamePattern    = regexp.MustCompile(`^[a-z][a-z0-9-]{1,30}$`)
	identityPattern   = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
	lowerHex64Pattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// App is one hosted application's isolated issuer and transport identity.
type App struct {
	Name           string
	Issuer         string
	Host           string
	TLSCertFile    string
	TLSKeyFile     string
	SkillsAudience string
	Runtimes       []Runtime
}

// Runtime identifies one runtime deployment and its pinned JWKS location.
type Runtime struct {
	DeploymentID string
	JWKSURL      string
}

type appsDocument struct {
	Apps []appEntry `yaml:"apps"`
}

type appEntry struct {
	Name           string         `yaml:"name"`
	Issuer         string         `yaml:"issuer"`
	TLSCertFile    string         `yaml:"tls_cert_file"`
	TLSKeyFile     string         `yaml:"tls_key_file"`
	SkillsAudience string         `yaml:"skills_audience"`
	Runtimes       []runtimeEntry `yaml:"runtimes"`
}

type runtimeEntry struct {
	DeploymentID string `yaml:"deployment_id"`
	JWKSURL      string `yaml:"jwks_url"`
}

// LoadApps decodes and validates an apps YAML document without including
// configuration values in any returned error.
func LoadApps(raw []byte, production bool) ([]App, error) {
	var document appsDocument
	if err := decodeKnownYAML(raw, &document, "apps"); err != nil {
		return nil, err
	}
	if len(document.Apps) == 0 {
		return nil, invalidField("apps", "must contain at least one app")
	}

	apps := make([]App, 0, len(document.Apps))
	names := map[string]int{}
	issuers := map[string]int{}
	hosts := map[string]int{}
	audiences := map[string]int{}
	certificates := map[[sha256.Size]byte]int{}
	for i, entry := range document.Apps {
		if previous, ok := names[entry.Name]; ok {
			return nil, duplicateAppField(i, previous, "name")
		}
		if !appNamePattern.MatchString(entry.Name) {
			return nil, invalidAppField(i, "name", "has invalid syntax")
		}
		if previous, ok := issuers[entry.Issuer]; ok {
			return nil, duplicateAppField(i, previous, "issuer")
		}
		appURL, host, ok := parseIssuer(entry.Issuer)
		if !ok {
			return nil, invalidAppField(i, "issuer", "must be an HTTPS origin with a lowercase host and no path, query, fragment or userinfo")
		}
		if previous, ok := hosts[host]; ok {
			return nil, duplicateAppField(i, previous, "host")
		}
		if previous, ok := audiences[entry.SkillsAudience]; ok {
			return nil, duplicateAppField(i, previous, "skills_audience")
		}
		if !identityPattern.MatchString(entry.SkillsAudience) {
			return nil, invalidAppField(i, "skills_audience", "has invalid syntax")
		}
		if len(entry.Runtimes) == 0 {
			return nil, invalidAppField(i, "runtimes", "must not be empty")
		}

		app := App{
			Name: entry.Name, Issuer: appURL.String(), Host: host,
			TLSCertFile: entry.TLSCertFile, TLSKeyFile: entry.TLSKeyFile,
			SkillsAudience: entry.SkillsAudience,
			Runtimes:       make([]Runtime, 0, len(entry.Runtimes)),
		}
		deployments := map[string]bool{}
		for j, runtime := range entry.Runtimes {
			if !identityPattern.MatchString(runtime.DeploymentID) {
				return nil, invalidRuntimeField(i, j, "deployment_id", "has invalid syntax")
			}
			if deployments[runtime.DeploymentID] {
				return nil, invalidRuntimeField(i, j, "deployment_id", "is duplicated")
			}
			deployments[runtime.DeploymentID] = true
			if err := validateJWKSURL(runtime.JWKSURL, production); err != nil {
				return nil, invalidRuntimeField(i, j, "jwks_url", "has an unsupported scheme or host")
			}
			app.Runtimes = append(app.Runtimes, Runtime(runtime))
		}

		fingerprint, err := certificateFingerprint(app.TLSCertFile, app.TLSKeyFile, app.Host)
		if err != nil {
			return nil, invalidAppField(i, "tls_cert_file", "cannot load a key pair whose leaf verifies this app's host")
		}
		if previous, ok := certificates[fingerprint]; ok {
			return nil, duplicateAppField(i, previous, "tls_cert_file")
		}
		certificates[fingerprint] = i
		names[entry.Name] = i
		issuers[entry.Issuer] = i
		hosts[host] = i
		audiences[entry.SkillsAudience] = i
		apps = append(apps, app)
	}
	return apps, nil
}

func parseIssuer(raw string) (*url.URL, string, bool) {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.Opaque != "" || parsed.User != nil ||
		parsed.EscapedPath() != "" || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" ||
		parsed.Host != strings.ToLower(parsed.Host) || parsed.Hostname() == "" {
		return nil, "", false
	}
	return parsed, parsed.Hostname(), true
}

func validateJWKSURL(raw string, production bool) error {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" || parsed.Opaque != "" || parsed.User != nil {
		return errors.New("invalid URL")
	}
	if parsed.Scheme != "https" && parsed.Scheme != "http" {
		return errors.New("unsupported scheme")
	}
	if production && parsed.Scheme != "https" && !loopbackHost(parsed.Hostname()) {
		return errors.New("non-loopback HTTP in production")
	}
	return nil
}

func loopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func certificateFingerprint(certFile, keyFile, host string) ([sha256.Size]byte, error) {
	var zero [sha256.Size]byte
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil || len(pair.Certificate) == 0 {
		return zero, errors.New("invalid certificate pair")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return zero, errors.New("invalid leaf")
	}
	if err := leaf.VerifyHostname(host); err != nil {
		return zero, errors.New("hostname mismatch")
	}
	return sha256.Sum256(leaf.Raw), nil
}

func decodeKnownYAML(raw []byte, target any, field string) error {
	decoder := yaml.NewDecoder(bytes.NewReader(raw))
	decoder.KnownFields(true)
	if err := decoder.Decode(target); err != nil {
		return invalidField(field, "does not match the YAML schema")
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return invalidField(field, "must contain exactly one YAML document")
	}
	return nil
}

func invalidAppField(index int, field, reason string) error {
	return invalidField("apps["+strconv.Itoa(index)+"]."+field, reason)
}

func invalidRuntimeField(appIndex, runtimeIndex int, field, reason string) error {
	return invalidAppField(appIndex, "runtimes["+strconv.Itoa(runtimeIndex)+"]."+field, reason)
}

func duplicateAppField(index, previous int, field string) error {
	return invalidAppField(index, field, "duplicates apps["+strconv.Itoa(previous)+"]")
}
