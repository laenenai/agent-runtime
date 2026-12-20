package skills

import (
	"io/fs"
	"reflect"
	"testing/fstest"
)

// SetAfterStoreReadForTest sets the hook that runs after a stored copy failed
// its first read and before the second. src must be a *StoredSource.
func SetAfterStoreReadForTest(src Source, f func()) {
	src.(*StoredSource).afterStoreRead = f
}

// LoadPeakForTest is the most memory src's loads have held reserved at once.
func LoadPeakForTest(src Source) int64 { return src.(*StoredSource).budget.peak.Load() }

// LoadInUseForTest is the memory src's loads hold reserved now.
func LoadInUseForTest(src Source) int64 { return src.(*StoredSource).budget.inUse.Load() }

// LoadWeightForTest is the reservation for a bundle of n uncompressed bytes.
func LoadWeightForTest(n int64) int64 { return loadWeight(n) }

// MaxBundleBytesForTest is the bundle cap.
const MaxBundleBytesForTest = maxBundleBytes

// SameBundleForTest reports whether two loaded bundles are one in-memory copy.
func SameBundleForTest(a, b fs.FS) bool {
	am, aok := a.(fstest.MapFS)
	bm, bok := b.(fstest.MapFS)
	return aok && bok && reflect.ValueOf(am).UnsafePointer() == reflect.ValueOf(bm).UnsafePointer()
}
