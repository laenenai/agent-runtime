package skills

// SetAfterStoreReadForTest sets the hook that runs after a stored copy failed
// its first read and before the second. src must be a *StoredSource.
func SetAfterStoreReadForTest(src Source, f func()) {
	src.(*StoredSource).afterStoreRead = f
}
