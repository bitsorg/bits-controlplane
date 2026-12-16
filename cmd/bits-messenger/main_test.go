// SPDX-FileCopyrightText: 2026 CERN
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"io"
	"log/slog"
	"math"
	"path/filepath"
	"strings"
	"testing"
)

// Every refusal returns before anything is opened or bound, so a listener that
// is ever moved above them fails this test.
func TestRunRefusals(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	type args struct {
		site, ws, cert, key, control, tokens, revoked, master, collector string
		expiry, maxConn                                                  uint64
	}
	base := func(t *testing.T) args {
		return args{
			site: "cern", ws: ":0", cert: "cert.pem", key: "key.pem", control: "127.0.0.1:0",
			tokens: "pairing.json", revoked: filepath.Join(t.TempDir(), "revoked.json"),
			master: "bits-admin", collector: "vmreceiver", expiry: defaultSessionExpiry,
			maxConn: defaultMaxConnections,
		}
	}
	for _, tc := range []struct {
		name   string
		mutate func(*args)
		want   string
	}{
		{"no site", func(a *args) { a.site = "" }, "site id is required"},
		{"a site that is not a topic segment", func(a *args) { a.site = "a/b" }, "site id"},
		{"no master", func(a *args) { a.master = "" }, "master node id is required"},
		{"a master that is not a topic segment", func(a *args) { a.master = "a/b" }, "master node id"},
		{"no certificate", func(a *args) { a.cert = "" }, "tls-cert"},
		{"no key", func(a *args) { a.key = "" }, "tls-key"},
		{"no pairing tokens", func(a *args) { a.tokens = "" }, "enroll-tokens"},
		{"no revocation list", func(a *args) { a.revoked = "" }, "revoked"},
		{"a collector that is not a topic segment", func(a *args) { a.collector = "a/b" }, "collector node id"},
		{"the collector is the master", func(a *args) { a.collector = a.master }, "must not be the master"},
		{"a session expiry wider than the broker's field", func(a *args) { a.expiry = math.MaxUint32 + 1 }, "out of range"},
		{"no connections allowed at all", func(a *args) { a.maxConn = 0 }, "max connections"},
		{"more connections than the field holds", func(a *args) { a.maxConn = math.MaxInt64 + 1 }, "max connections"},
	} {
		a := base(t)
		tc.mutate(&a)
		t.Setenv("BITS_CONTROL_TOKEN_SECRET", "0123456789abcdef0123456789abcdef")
		err := run(a.site, a.ws, a.cert, a.key, a.control, a.tokens, a.revoked, a.master, a.collector, a.expiry, a.maxConn, log)
		if err == nil {
			t.Errorf("%s: must be refused", tc.name)
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error should mention %q: %v", tc.name, tc.want, err)
		}
	}

	// No collector is a legal configuration: it must fail later, on the files,
	// not on the collector id.
	a0 := base(t)
	a0.collector = ""
	t.Setenv("BITS_CONTROL_TOKEN_SECRET", "0123456789abcdef0123456789abcdef")
	if err := run(a0.site, a0.ws, a0.cert, a0.key, a0.control, a0.tokens, a0.revoked,
		a0.master, a0.collector, a0.expiry, a0.maxConn, log); err == nil || strings.Contains(err.Error(), "collector") {
		t.Errorf("an unset collector must be accepted: %v", err)
	}

	// The token secret is checked too, after the paths.
	a := base(t)
	t.Setenv("BITS_CONTROL_TOKEN_SECRET", "tooshort")
	if err := run(a.site, a.ws, a.cert, a.key, a.control, a.tokens, a.revoked, a.master, a.collector, a.expiry, a.maxConn, log); err == nil ||
		!strings.Contains(err.Error(), "BITS_CONTROL_TOKEN_SECRET") {
		t.Errorf("a short token secret must be refused: %v", err)
	}
}
