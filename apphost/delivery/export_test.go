package delivery

import "time"

// SetBundleWriteTimeoutForTest shortens the per-response write deadline while
// keeping the field itself unexported in production.
func SetBundleWriteTimeoutForTest(service *Service, timeout time.Duration) {
	service.bundleWriteTimeout = timeout
}
