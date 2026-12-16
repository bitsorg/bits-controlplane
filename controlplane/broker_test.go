// SPDX-FileCopyrightText: 2026 CERN
// SPDX-License-Identifier: Apache-2.0

package controlplane

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/mochi-mqtt/server/v2/packets"

	"github.com/bitsorg/bits-controlplane/credential"
)

// TestBrokerExpiresKeptSession pins the capability StartBroker sets. Mochi's
// default session expiry is MaxUint32, under which a dropped session is kept
// for the life of the process: its client id is never released, its queued
// messages never freed, and OnClientExpired never called. Nothing in a hook
// test can show that, because the hook is reached either way.
func TestBrokerExpiresKeptSession(t *testing.T) {
	secret := []byte("test-secret-at-least-32-bytes-long!!")
	m := credential.NewMinter(secret)
	aTok, _, _ := m.Mint("stratum1-a", "control", "n1", time.Minute)

	const filter = "own/stratum1-a/#"
	const topic = "own/stratum1-a/a"

	// dropKept opens a non-clean session, subscribes it, drops its socket, and
	// reports whether the broker released the client id within d and whether the
	// subscription went with it.
	dropKept := func(t *testing.T, expiry uint32, d time.Duration) (released, swept bool) {
		t.Helper()
		h := NewAuthHook(credential.NewVerifier(secret), testACL("publisher"), NewRevocation(), discardLogger())
		stop, srv, err := StartBroker("127.0.0.1:0", nil, h, expiry, 64, discardLogger())
		if err != nil {
			t.Fatalf("start broker: %v", err)
		}
		defer stop()
		code, conn := connectRawSession(t, srv, "kept-id", aTok, "", false, false)
		if code != 0 {
			t.Fatalf("the holder must connect, got connack code %#x", code)
		}
		sub := packets.Packet{
			FixedHeader: packets.FixedHeader{Type: packets.Subscribe, Qos: 1},
			PacketID:    1,
			Filters:     packets.Subscriptions{{Filter: filter, Qos: 0}},
		}
		var buf bytes.Buffer
		if err := sub.SubscribeEncode(&buf); err != nil {
			t.Fatalf("encode subscribe: %v", err)
		}
		if _, err := conn.Write(buf.Bytes()); err != nil {
			t.Fatalf("write subscribe: %v", err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		ack := make([]byte, 5)
		if _, err := io.ReadFull(conn, ack); err != nil {
			t.Fatalf("read suback: %v", err)
		}
		if ack[4] == 0x80 {
			t.Fatal("the holder must be allowed to subscribe under its own prefix")
		}
		if len(srv.Topics.Subscribers(topic).Subscriptions) == 0 {
			t.Fatal("the subscription did not reach the topic index")
		}
		_ = conn.Close()
		deadline := time.Now().Add(d)
		for time.Now().Before(deadline) {
			if len(h.ClientsForNode("stratum1-a")) == 0 {
				return true, len(srv.Topics.Subscribers(topic).Subscriptions) == 0
			}
			time.Sleep(20 * time.Millisecond)
		}
		return false, false
	}

	// The sweep runs about once a second, so an expiry of zero releases the id
	// on the next tick.
	released, swept := dropKept(t, 0, 3*time.Second)
	if !released {
		t.Error("with a finite expiry the broker must release the kept session")
	}
	// The broker's own sweep deletes the session but leaves its filters in the
	// topic index; StartBroker adds a hook to finish the job.
	if released && !swept {
		t.Error("an expired session's subscriptions must leave the topic index with it")
	}

	// And the default mochi would have used keeps it indefinitely.
	if released, _ := dropKept(t, ^uint32(0), 2*time.Second); released {
		t.Error("with MaxUint32 nothing should be released: the test is not measuring the capability")
	}
}

// TestBrokerRefusesOversizePacket pins the other capability StartBroker sets.
// Mochi's MaximumPacketSize defaults to 0, which skips its size check: it then
// allocates the declared length before the body arrives and before the sender
// has authenticated. With the cap the fixed header alone is enough to refuse.
func TestBrokerRefusesOversizePacket(t *testing.T) {
	h := NewAuthHook(credential.NewVerifier([]byte("test-secret-at-least-32-bytes-long!!")),
		testACL("publisher"), NewRevocation(), discardLogger())
	stop, srv, err := StartBroker("127.0.0.1:0", nil, h, 60, 64, discardLogger())
	if err != nil {
		t.Fatalf("start broker: %v", err)
	}
	defer stop()

	// A CONNECT fixed header declaring 200 MB, with no body to follow.
	hdr := []byte{byte(packets.Connect) << 4}
	for n := 200 * 1024 * 1024; ; n >>= 7 {
		if n < 0x80 {
			hdr = append(hdr, byte(n))
			break
		}
		hdr = append(hdr, byte(n&0x7f|0x80))
	}

	srvConn, clConn := net.Pipe()
	// Closed before the broker stops (defers run last-in-first-out): without the
	// cap EstablishConnection is still blocked on the body, and stop() would
	// wait for it, hanging the binary instead of failing this test.
	defer func() { _ = clConn.Close() }()
	done := make(chan error, 1)
	go func() { done <- srv.EstablishConnection("test", srvConn) }()
	if _, err := clConn.Write(hdr); err != nil {
		t.Fatalf("write header: %v", err)
	}
	select {
	case err := <-done:
		// The reason matters: any early return would satisfy a bare timing test.
		if !errors.Is(err, packets.ErrPacketTooLarge) {
			t.Errorf("refused for the wrong reason: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the broker waited for a 200 MB body from an unauthenticated socket")
	}
	// Senders size their payloads from the exported constant, so it must be the
	// number the broker actually enforces.
	if got := srv.Options.Capabilities.MaximumPacketSize; got != MaxPacketSize {
		t.Errorf("the broker enforces %d, senders are told %d", got, MaxPacketSize)
	}
}

// TestBrokerBoundsSessionCost pins the two capabilities that decide what one
// session and one connection can cost. Mochi defaults both to 8192, which with
// the packet cap is a 2 GiB ceiling per kept session and 64 KiB of channel per
// connection before anything is published.
func TestBrokerBoundsSessionCost(t *testing.T) {
	h := NewAuthHook(credential.NewVerifier([]byte("test-secret-at-least-32-bytes-long!!")),
		testACL("publisher"), NewRevocation(), discardLogger())
	stop, srv, err := StartBroker("127.0.0.1:0", nil, h, 60, 64, discardLogger())
	if err != nil {
		t.Fatalf("start broker: %v", err)
	}
	defer stop()
	if got := srv.Options.Capabilities.MaximumInflight; got != maxInflight {
		t.Errorf("MaximumInflight=%d, want %d", got, maxInflight)
	}
	if got := srv.Options.Capabilities.MaximumClientWritesPending; got != maxWritesPending {
		t.Errorf("MaximumClientWritesPending=%d, want %d", got, maxWritesPending)
	}
}
