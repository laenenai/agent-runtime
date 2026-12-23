package natsx_test

import (
	"testing"

	"github.com/laenenai/agent-runtime/internal/testenv"
)

// TestNodeCannotAnswerRuntimeInbox proves that a compromised node cannot
// impersonate a JetStream response or another reply addressed to the runtime.
func TestNodeCannotAnswerRuntimeInbox(t *testing.T) {
	dev := testenv.NATSDevConfig(t)
	for _, node := range []string{"node-dev-1", "node-a", "node-b"} {
		t.Run(node, func(t *testing.T) {
			assertPublishDenied(t, dev, node, "_INBOX.runtime.response")
		})
	}
}

// TestBridgeAndGatewayPublishOnlyListed proves that neither public-facing
// identity can publish tenant data or sandbox commands outside its inventory.
func TestBridgeAndGatewayPublishOnlyListed(t *testing.T) {
	dev := testenv.NATSDevConfig(t)
	for _, identity := range []string{"bridge", "apigw"} {
		for _, subject := range []string{"sandbox.node.x.cmd", "$KV.threadkeys-x.k"} {
			t.Run(identity+"/"+subject, func(t *testing.T) {
				assertPublishDenied(t, dev, identity, subject)
			})
		}
	}
}
