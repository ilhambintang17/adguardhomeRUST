package filteringoracle_test

import (
	"testing"

	"github.com/AdguardTeam/AdGuardHome/rust/oracle/runtime/golden"
)

// TestFilterCheckRuntimeCases compares the whole result of every case: reason,
// rewrite addresses, rule texts, filter list IDs, and service name.
func TestFilterCheckRuntimeCases(t *testing.T) {
	golden.Run(t)
}
