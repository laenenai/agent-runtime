package session

import "github.com/laenenai/agent-runtime/internal/sandbox/proto"

// SetAfterSendForTest makes o's Do publish of cmd answer f(cmd, err) instead
// of err. f must decide from cmd alone, so a replay decides the same way.
func SetAfterSendForTest(o *Object, f func(cmd proto.Command, err error) error) { o.afterSend = f }

// AcceptedBackstopArchive exposes acceptedBackstopArchive.
func AcceptedBackstopArchive(a Assignment, r proto.Result) string {
	return acceptedBackstopArchive(a, r)
}

// SetBeforeStagingRetireForTest pauses immediately before the sweeper's
// retirement fence, allowing a deterministic finalize/GC interleaving.
func SetBeforeStagingRetireForTest(s *BackstopSweeper, f func()) { s.beforeStagingRetire = f }
