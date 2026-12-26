//go:build !windows

package agent

import (
	"strings"
	"testing"
)

// TestAgentExecTrustUnixOracle_TrailingSlashBoundary ensures every prefix in
// trustedUnixExecPrefixes ends with "/" so sibling directory names (e.g.
// "/usr/java-evil/bin/java" vs "/usr/java/") cannot bypass execution trust.
func TestAgentExecTrustUnixOracle_TrailingSlashBoundary(t *testing.T) {
	for _, p := range trustedUnixExecPrefixes {
		if !strings.HasSuffix(p, "/") {
			t.Fatalf("trustedUnixExecPrefixes entry %q lacks trailing '/' (sibling prefix bypass!)", p)
		}
	}
}
