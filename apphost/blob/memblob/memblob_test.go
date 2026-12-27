package memblob_test

import (
	"testing"

	"github.com/laenenai/agent-runtime/apphost/blob"
	"github.com/laenenai/agent-runtime/apphost/blob/blobtest"
	"github.com/laenenai/agent-runtime/apphost/blob/memblob"
)

// TestMemblobConforms runs the blob conformance suite against a fresh
// in-memory store per subtest.
func TestMemblobConforms(t *testing.T) {
	blobtest.RunBlobSuite(t, func(_ *testing.T) blob.Store {
		return memblob.New()
	}, blobtest.WithRawWrite(func(_ *testing.T, s blob.Store, k blob.Key, data []byte) {
		s.(*memblob.Store).Replace(k, data)
	}))
}
