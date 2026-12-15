// SPDX-FileCopyrightText: 2026 CERN
// SPDX-License-Identifier: Apache-2.0

package controlplane

import "testing"

func TestValidateNodeID(t *testing.T) {
	for _, ok := range []string{"h1", "bits-admin", "stratum1-a", "a.b_c", "ÿ"} {
		if err := ValidateNodeID(ok); err != nil {
			t.Errorf("%q should be a valid node id: %v", ok, err)
		}
	}
	// Each of these would re-anchor or widen a topic built from it.
	for _, bad := range []string{"", "a/b", "+", "#", "a+b", "a#b", "a\x00b", "/"} {
		if err := ValidateNodeID(bad); err == nil {
			t.Errorf("%q must not be a valid node id", bad)
		}
	}
}
