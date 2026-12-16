// SPDX-FileCopyrightText: 2026 CERN
// SPDX-License-Identifier: Apache-2.0

package controlplane

import (
	"log/slog"
	"net"
	"sync/atomic"
	"time"

	"github.com/mochi-mqtt/server/v2/listeners"
)

// connectDeadline is how long a connection has to send its CONNECT. The broker
// arms its own deadline only once CONNECT is accepted, and the WebSocket upgrade
// clears whatever the HTTP server had, so until then a socket that says nothing
// is held with its goroutines for ever. Latency sets this, not scale: it has to
// cover a handshake, which is milliseconds on a LAN.
const connectDeadline = 10 * time.Second

// connGuard bounds what connections cost before they have authenticated. The
// broker's own MaximumClients counts authenticated clients only, so it does not
// limit sockets that never get that far.
//
// It wraps the listener after the WebSocket upgrade, which is where mochi hands
// the connection over. A TCP connection that never completes the upgrade is
// therefore still unbounded: mochi builds that HTTP server itself and offers no
// way to give it timeouts.
type connGuard struct {
	listeners.Listener
	max      int64
	deadline time.Duration
	log      *slog.Logger
	open     atomic.Int64
}

func (g *connGuard) Serve(establish listeners.EstablishFn) {
	g.Listener.Serve(func(id string, c net.Conn) error {
		if n := g.open.Add(1); n > g.max {
			g.open.Add(-1)
			g.log.Warn("broker: connection refused (listener at its limit)",
				"limit", g.max, "listener", id)
			return c.Close()
		}
		// establish runs the connection's read loop, so it returns when the
		// connection ends and the count falls then.
		defer g.open.Add(-1)
		_ = c.SetReadDeadline(time.Now().Add(g.deadline))
		return establish(id, c)
	})
}
