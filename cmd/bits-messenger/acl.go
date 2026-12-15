// SPDX-FileCopyrightText: 2026 CERN
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"strings"

	"github.com/bitsorg/bits-controlplane/controlplane"
)

// hostPrefix is where one host's control traffic lives, with the trailing
// separator: without it "h1/" would also match a host named "h1extra".
func hostPrefix(site, host string) string {
	return "bits/control/" + site + "/host/" + host + "/"
}

// hostACL is the messenger's rule, in three roles: the master may do anything; a
// host reads only under its own subtree and writes only its own state, metrics
// and replies; the collector reads every host's metrics and writes nothing. Ids
// are validated, or a "+" or "#" in one would widen the prefix to a wildcard.
// Shared subscriptions ($share/...) are refused for host and collector, since
// they do not carry the prefix; the master is exempt, as it is from everything.
func hostACL(site, master, collector string) controlplane.ACLRule {
	if controlplane.ValidateNodeID(site) != nil {
		return func(string, string, bool) bool { return false }
	}
	// Where every host's subtree starts. The collector's topics are matched
	// segment by segment from here: a prefix test on ".../host/+/" would hand it
	// every host's desired state as well.
	base := "bits/control/" + site + "/host/"
	return func(node, topic string, write bool) bool {
		if node == "" {
			return false
		}
		if node == master {
			return true
		}
		if node == collector {
			// The metrics path must never be in a position to command a host.
			if write {
				return false
			}
			// The rule authorizes the SUBSCRIBE filter and then every delivery by
			// its concrete topic name, so "<host>/metrics" has to pass as well as
			// "+/metrics". The leaf is matched whole: "metrics/x" is not metrics.
			rest, found := strings.CutPrefix(topic, base)
			if !found {
				return false
			}
			host, leaf, split := strings.Cut(rest, "/")
			if !split || leaf != "metrics" {
				return false
			}
			return host == "+" || controlplane.ValidateNodeID(host) == nil
		}
		if controlplane.ValidateNodeID(node) != nil {
			return false
		}
		own := hostPrefix(site, node)
		if !write {
			// A SUBSCRIBE filter must sit inside the host's own subtree.
			return strings.HasPrefix(topic, own)
		}
		return topic == own+"state" || topic == own+"metrics" ||
			strings.HasPrefix(topic, own+"reply/")
	}
}
