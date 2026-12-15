// SPDX-FileCopyrightText: 2026 CERN
// SPDX-License-Identifier: Apache-2.0

package controlplane

import (
	"fmt"
	"strings"
)

// ValidateNodeID returns an error unless id is usable as one MQTT topic
// segment. The level separator and the wildcards are refused because a topic
// built from such an id would be re-anchored or widened by it.
func ValidateNodeID(id string) error {
	if id == "" {
		return fmt.Errorf("node id must not be empty")
	}
	if strings.ContainsAny(id, "/+#\x00") {
		return fmt.Errorf("node id %q contains a character that is illegal in an MQTT topic segment (/ + # or NUL)", id)
	}
	return nil
}
