// SPDX-FileCopyrightText: 2026 CERN
// SPDX-License-Identifier: Apache-2.0

package controlplane

import (
	"log/slog"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/mochi-mqtt/server/v2/listeners"
)

// handOver stands in for a real listener: it hands the guard the connections a
// test asks for, as the WebSocket listener does after an upgrade.
type handOver struct {
	conns []net.Conn
	done  sync.WaitGroup
}

func (h *handOver) Init(_ *slog.Logger) error { return nil }
func (h *handOver) ID() string                { return "hand-over" }
func (h *handOver) Address() string           { return "" }
func (h *handOver) Protocol() string          { return "hand-over" }
func (h *handOver) Close(_ listeners.CloseFn) {}
func (h *handOver) Serve(e listeners.EstablishFn) {
	for _, c := range h.conns {
		h.done.Add(1)
		go func(c net.Conn) { defer h.done.Done(); _ = e("hand-over", c) }(c)
	}
}

// TestConnGuardRefusesBeyondItsLimit: the broker's own MaximumClients counts
// authenticated clients, so without this a socket that never authenticates is
// not counted at all.
func TestConnGuardRefusesBeyondItsLimit(t *testing.T) {
	const limit = 2
	var mu sync.Mutex
	admitted := 0
	release := make(chan struct{})

	srvConns := make([]net.Conn, 0, 3)
	clConns := make([]net.Conn, 0, 3)
	for range 3 {
		s, c := net.Pipe()
		srvConns = append(srvConns, s)
		clConns = append(clConns, c)
	}
	h := &handOver{conns: srvConns}
	g := &connGuard{Listener: h, max: limit, deadline: time.Minute, log: discardLogger()}
	g.Serve(func(_ string, _ net.Conn) error {
		mu.Lock()
		admitted++
		mu.Unlock()
		<-release // hold the slot, as a live connection would
		return nil
	})
	time.Sleep(200 * time.Millisecond)
	mu.Lock()
	got := admitted
	mu.Unlock()
	if got != limit {
		t.Errorf("admitted %d connections, want %d", got, limit)
	}
	// Exactly one is closed rather than left hanging. Which one is up to the
	// scheduler, so count instead of guessing: an admitted peer is still open
	// and its read times out, a refused one reports a closed pipe.
	closed := 0
	for _, c := range clConns {
		_ = c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		if _, err := c.Read(make([]byte, 1)); err != nil && !os.IsTimeout(err) {
			closed++
		}
	}
	if closed != len(clConns)-limit {
		t.Errorf("%d connections closed, want %d", closed, len(clConns)-limit)
	}
	close(release)
	for _, c := range clConns {
		_ = c.Close()
	}
	h.done.Wait()
}

// TestConnGuardDeadlinesTheConnect: mochi arms no deadline until CONNECT is
// accepted and the WebSocket upgrade clears the HTTP server's, so a socket that
// says nothing would otherwise be held for ever.
func TestConnGuardDeadlinesTheConnect(t *testing.T) {
	srvConn, clConn := net.Pipe()
	defer func() { _ = clConn.Close() }()
	h := &handOver{conns: []net.Conn{srvConn}}
	g := &connGuard{Listener: h, max: 8, deadline: 100 * time.Millisecond, log: discardLogger()}

	readErr := make(chan error, 1)
	g.Serve(func(_ string, c net.Conn) error {
		// The client sends nothing, exactly as the case this bounds.
		_, err := c.Read(make([]byte, 1))
		readErr <- err
		return nil
	})
	select {
	case err := <-readErr:
		if !os.IsTimeout(err) {
			t.Errorf("the read must time out, got %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("a silent connection was held past its deadline")
	}
	h.done.Wait()
}
