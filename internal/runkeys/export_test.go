package runkeys

import "context"

// SetBeforeCreateForTest installs a hook between the missing-key read and the
// KV Create in ThreadKey, and returns a function that restores the previous
// hook. Tests use it to force the create race deterministically.
func SetBeforeCreateForTest(k *Keys, fn func(ctx context.Context, at string) error) (restore func()) {
	prev := k.beforeCreate
	k.beforeCreate = fn
	return func() { k.beforeCreate = prev }
}
