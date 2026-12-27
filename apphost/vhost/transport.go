package vhost

import (
	"crypto/rand"
	"encoding/hex"
	"net"
	"net/http"
	"strings"

	skillsconnect "github.com/laenenai/agent-runtime/sdk/go/gen/app/skills/v1/v1connect"
)

// bundlePrefix is the one GET the app listener accepts (README §3.2), and
// bundleTemplate is the only form of that path a log line may carry.
const (
	bundlePrefix   = "/skills/v1/bundles/"
	bundleTemplate = "/skills/v1/bundles/{name}/{hash}"
)

// The route kinds one request can take.
type routeKind int

const (
	routeNone routeKind = iota
	routeRPC
	routeBundle
)

// procedurePaths are the three SkillDelivery procedures the app listener
// serves (README §3.3). The procedure path is itself the route template: it
// is fixed text with no request content in it.
var procedurePaths = map[string]bool{
	skillsconnect.SkillDeliveryGetSuggestedSkillsProcedure: true,
	skillsconnect.SkillDeliveryGetStatusProcedure:          true,
	skillsconnect.SkillDeliverySearchSkillsProcedure:       true,
}

// resolve maps one request to its route. The bundle prefix is matched on the
// escaped path so a bundle name's %2F is never decoded into a path separator
// before the bundle route owns the whole segment (README §3.2, §13).
func resolve(req *http.Request) (kind routeKind, template string) {
	if procedurePaths[req.URL.Path] {
		return routeRPC, req.URL.Path
	}
	if strings.HasPrefix(req.URL.EscapedPath(), bundlePrefix) {
		return routeBundle, bundleTemplate
	}
	return routeNone, ""
}

// hostname strips an optional port and lowercases a Host header value for
// comparison with App.Host, which is already a lowercase hostname with no
// port.
func hostname(host string) string {
	if bare, _, err := net.SplitHostPort(host); err == nil {
		return strings.ToLower(bare)
	}
	return strings.ToLower(host)
}

// freshRequestID returns 32 lowercase hex characters from 128 random bits.
// An inbound x-request-id is never read and never echoed: the answer's id
// is always freshly generated (lead's call, review).
func freshRequestID() string {
	var random [16]byte
	_, _ = rand.Read(random[:])
	return hex.EncodeToString(random[:])
}
