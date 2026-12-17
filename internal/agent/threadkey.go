package agent

import "github.com/laenenai/agent-runtime/internal/tenancy"

// ThreadKey builds the Restate object key of a Thread from its tenant key and
// thread id. It is the only way to build a Thread object key, so a raw tenant
// id can never become one. A zero tenant key yields "", which no handler
// accepts.
func ThreadKey(k tenancy.Key, thread string) string {
	if k.IsZero() {
		return ""
	}
	return k.String() + "/" + thread
}
