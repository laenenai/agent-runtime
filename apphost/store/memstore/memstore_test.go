package memstore_test

import (
	"testing"

	"github.com/laenenai/agent-runtime/apphost/store"
	"github.com/laenenai/agent-runtime/apphost/store/memstore"
	"github.com/laenenai/agent-runtime/apphost/store/storetest"
)

func TestMemStoreConforms(t *testing.T) {
	storetest.RunStoreSuite(t, func(t *testing.T) store.Store {
		t.Helper()
		return memstore.New()
	})
}
