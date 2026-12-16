// SPDX-FileCopyrightText: 2026 CERN
// SPDX-License-Identifier: Apache-2.0

// Package controlplane holds the MQTT control plane: the embedded broker, the
// token authentication and topic ACL of its clients, and the revocation
// denylist. The services of a bits site share it, and a CVMFS publisher shares
// it with its receivers.
package controlplane

import (
	"crypto/tls"
	"log/slog"

	mqttbroker "github.com/mochi-mqtt/server/v2"
	"github.com/mochi-mqtt/server/v2/hooks/auth"
	"github.com/mochi-mqtt/server/v2/listeners"
)

// maxInflight bounds the QoS-1 messages one kept session may hold, and
// maxWritesPending the packets queued for one connection. Together with
// MaxPacketSize they set what a single session can cost: 1024 × 256 KiB.
const (
	maxInflight      = 1024
	maxWritesPending = 1024
)

// MaxPacketSize bounds a single MQTT packet: fixed header, topic name and any
// properties, not just the payload, so a sender's own budget is a little under
// it. A sender that exceeds it is disconnected and has its last will published,
// so a publisher with a variable-length field shortens that field before
// marshalling, and marks it as shortened — cutting the encoded message instead
// would deliver something the receiver cannot parse.
//
// Far above this control plane's traffic, and the same order as the
// per-connection write buffer mochi already allocates.
const MaxPacketSize = 256 << 10

// StartBroker starts an in-process Mochi MQTT broker exposing a single
// WebSocket listener, so the pull control plane runs ON Stratum 0 with no
// separate broker (mosquitto) container. Receivers connect over ws:// (dev) or
// wss:// (prod) and the publisher connects to the same listener on localhost.
//
// With no authHook the listener is allow-all (dev/testbed); production passes a
// token-auth hook. Caller must call the returned func on shutdown.
//
// Every packet is capped at MaxPacketSize; a client that declares more has its
// connection dropped (and its last will published), so the cap must stay above
// the largest payload any rule here permits.
//
// maxConnections bounds both the open sockets on the listener and the clients
// the broker will authenticate.
//
// sessionExpiry is how many seconds a session outlives its socket. Mochi's own
// default is MaxUint32, under which nothing is ever expired: a dropped session
// keeps its client id, its subscriptions and its queued messages for the life of
// the process, and OnClientExpired never fires. It is a ceiling too — a v5
// client asking for longer is clamped to it.
func StartBroker(wsAddr string, tlsCfg *tls.Config, authHook *AuthHook, sessionExpiry uint32,
	maxConnections int64, log *slog.Logger) (func(), *mqttbroker.Server, error) {
	caps := mqttbroker.NewDefaultServerCapabilities()
	caps.MaximumSessionExpiryInterval = sessionExpiry
	// Mochi defaults this to 0, which skips its size check, and it allocates the
	// declared length before the body arrives and before the sender has
	// authenticated. The budget covers topic and properties too, so the usable
	// payload is a little under it.
	caps.MaximumPacketSize = MaxPacketSize
	// Mochi's defaults are 8192 each. A kept session may hold MaximumInflight
	// QoS-1 messages of up to MaxPacketSize, so the default is a 2 GiB ceiling
	// per session; MaximumClientWritesPending is a channel of that many packet
	// pointers allocated per connection, 64 KiB before any traffic.
	// Counts authenticated clients only, so connGuard bounds the sockets that
	// never get that far; both take the same number.
	caps.MaximumClients = maxConnections
	caps.MaximumInflight = maxInflight
	caps.MaximumClientWritesPending = maxWritesPending
	// Give the broker our logger, or it writes its own lines to stdout while the
	// service writes to stderr.
	server := mqttbroker.New(&mqttbroker.Options{
		InlineClient: false, Capabilities: caps, Logger: log,
	})
	if authHook != nil {
		if err := server.AddHook(authHook, nil); err != nil {
			return nil, nil, err
		}
	} else {
		if err := server.AddHook(new(auth.AllowHook), nil); err != nil {
			return nil, nil, err
		}
	}
	if err := server.AddHook(&expirySweep{srv: server}, nil); err != nil {
		return nil, nil, err
	}
	ws := &connGuard{
		Listener: listeners.NewWebsocket(listeners.Config{
			ID: "cp-ws", Address: wsAddr, TLSConfig: tlsCfg}),
		max: maxConnections, deadline: connectDeadline, log: log,
	}
	if err := server.AddListener(ws); err != nil {
		return nil, nil, err
	}
	go func() {
		if err := server.Serve(); err != nil {
			log.Error("embedded broker serve error", "error", err)
		}
	}()
	scheme := "ws"
	if tlsCfg != nil {
		scheme = "wss"
	}
	log.Info("embedded MQTT broker started", "transport", scheme, "ws_addr", wsAddr,
		"session_expiry_s", sessionExpiry, "max_connections", maxConnections)
	return func() { _ = server.Close() }, server, nil
}

// expirySweep finishes what the broker's own session expiry leaves undone. Its
// sweep deletes the session but, unlike the ordinary teardown, never
// unsubscribes it or clears its inflight queue — so a kept session's filters
// would sit in the topic index for the life of the process, still matching for
// whoever next holds that client id, and two of the server's counters would
// drift. Nothing is reachable through them (every delivery is re-authorized
// against the reader's own identity), but nothing frees them either.
type expirySweep struct {
	mqttbroker.HookBase
	srv *mqttbroker.Server
}

func (h *expirySweep) ID() string { return "cvmfs-control-expiry-sweep" }

func (h *expirySweep) Provides(b byte) bool { return b == mqttbroker.OnClientExpired }

func (h *expirySweep) OnClientExpired(cl *mqttbroker.Client) {
	h.srv.UnsubscribeClient(cl)
	cl.ClearInflights()
}
