package fortressmcp

import (
	"testing"
	"time"
)

// SetRetryAfter changes how soon a member that gave no list is asked again
// until t ends.
func SetRetryAfter(t testing.TB, d time.Duration) {
	old := retryAfter
	retryAfter = d
	t.Cleanup(func() { retryAfter = old })
}
