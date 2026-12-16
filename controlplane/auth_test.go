// SPDX-FileCopyrightText: 2026 CERN
// SPDX-License-Identifier: Apache-2.0

package controlplane

import (
	"bytes"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	mqttbroker "github.com/mochi-mqtt/server/v2"
	"github.com/mochi-mqtt/server/v2/packets"

	"github.com/bitsorg/bits-controlplane/credential"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// testACL tells the publisher from any other node, and lets a node write its own
// topic and anything under it — the shape the real rules have, so a wildcard
// topic reaches the hook's own filter check. prepub's real rule lives with prepub.
func testACL(publisher string) ACLRule {
	return func(node, topic string, write bool) bool {
		if node != "" && node == publisher {
			return true
		}
		if !write {
			return true
		}
		if node == "" {
			return false
		}
		own := "own/" + node
		return topic == own || strings.HasPrefix(topic, own+"/")
	}
}

func TestAuthHook(t *testing.T) {
	secret := []byte("test-secret-at-least-32-bytes-long!!")
	m := credential.NewMinter(secret)
	h := NewAuthHook(credential.NewVerifier(secret), testACL("publisher"), NewRevocation(), discardLogger())

	pubTok, _, _ := m.Mint("publisher", "control", "n1", time.Minute)
	recvTok, _, _ := m.Mint("stratum1-a", "control", "n2", time.Minute)
	expTok, _, _ := m.Mint("stratum1-b", "control", "n3", -time.Minute) // already expired

	// Authentication
	if n, ok := h.authNode(pubTok); !ok || n != "publisher" {
		t.Fatalf("publisher token should authenticate, got %q ok=%v", n, ok)
	}
	if n, ok := h.authNode(recvTok); !ok || n != "stratum1-a" {
		t.Fatalf("receiver token should authenticate, got %q ok=%v", n, ok)
	}
	if _, ok := h.authNode(expTok); ok {
		t.Error("expired token must be rejected")
	}
	if _, ok := h.authNode("garbage.token"); ok {
		t.Error("garbage token must be rejected")
	}

	// Revocation
	h.revoke("stratum1-a")
	if _, ok := h.authNode(recvTok); ok {
		t.Error("revoked node must be rejected even with a valid token")
	}
}

// TestAuthHookConnectionIdentity locks in the fix for the announce-ACL
// race: the authenticated node must be derived from the verified token and
// stored on the connection (cl.Properties.Username), NOT from a client-supplied
// username and NOT from a separate map that OnDisconnect can clear out from
// under an inflight publish on a reconnecting client.
func TestAuthHookConnectionIdentity(t *testing.T) {
	secret := []byte("test-secret-at-least-32-bytes-long!!")
	m := credential.NewMinter(secret)
	h := NewAuthHook(credential.NewVerifier(secret), testACL("publisher"), NewRevocation(), discardLogger())

	recvTok, _, _ := m.Mint("stratum1-a", "control", "n1", time.Minute)
	pubTok, _, _ := m.Mint("publisher", "control", "n2", time.Minute)

	// A receiver connects but FORGES the CONNECT username as "publisher".
	recvCl := &mqttbroker.Client{}
	recvCl.ID = "recv-1"
	recvCl.Properties.Username = []byte("publisher") // forged; must be overwritten
	var recvPk packets.Packet
	recvPk.Connect.Password = []byte(recvTok)
	if ok := h.OnConnectAuthenticate(recvCl, recvPk); !ok {
		t.Fatal("valid receiver token must authenticate")
	}
	if got := string(recvCl.Properties.Username); got != "stratum1-a" {
		t.Fatalf("verified node must overwrite forged username: got %q", got)
	}
	// Despite the forged "publisher" username, the receiver must NOT be able to
	// publish announce, and CAN publish its own presence.
	if h.OnACLCheck(recvCl, "cvmfs/repos/r/announce", true) {
		t.Error("receiver (forged username) must NOT be authorized to publish announce")
	}
	if !h.OnACLCheck(recvCl, "own/stratum1-a", true) {
		t.Error("receiver must be authorized to publish under its own prefix")
	}

	// The real publisher authenticates and CAN publish announce — and this still
	// holds after an OnDisconnect of a *different* client id (the old map-race
	// would have cleared shared state).
	pubCl := &mqttbroker.Client{}
	pubCl.ID = "pub-1"
	var pubPk packets.Packet
	pubPk.Connect.Password = []byte(pubTok)
	if ok := h.OnConnectAuthenticate(pubCl, pubPk); !ok {
		t.Fatal("valid publisher token must authenticate")
	}
	h.OnDisconnect(recvCl, nil, true) // unrelated disconnect must not affect pubCl
	if !h.OnACLCheck(pubCl, "cvmfs/repos/r/announce", true) {
		t.Error("publisher must remain authorized to publish announce after an unrelated disconnect")
	}

	// The race itself: the same client id reconnects, then the stale connection's
	// OnDisconnect fires. Reading the node from a shared map would see nothing.
	again := &mqttbroker.Client{}
	again.ID = recvCl.ID
	if ok := h.OnConnectAuthenticate(again, recvPk); !ok {
		t.Fatal("the reconnecting receiver must authenticate")
	}
	h.OnDisconnect(recvCl, nil, true)
	if !h.OnACLCheck(again, "own/stratum1-a", true) {
		t.Error("a reconnected client must keep its rights when the stale session disconnects")
	}
}

// A bad token is refused, and refusing it logs — the path that dereferences the
// logger.
func TestAuthHookRejectsBadToken(t *testing.T) {
	secret := []byte("test-secret-at-least-32-bytes-long!!")
	h := NewAuthHook(credential.NewVerifier(secret), testACL("publisher"), NewRevocation(), discardLogger())
	cl := &mqttbroker.Client{}
	cl.ID = "recv-bad"
	var pk packets.Packet
	pk.Connect.Password = []byte("garbage.token")
	if h.OnConnectAuthenticate(cl, pk) {
		t.Fatal("a garbage token must not authenticate")
	}
	if got := string(cl.Properties.Username); got != "" {
		t.Errorf("a refused connection must carry no node identity, got %q", got)
	}
}

// A hook with no rule denies every topic, rather than falling open.
func TestAuthHookNoRuleDenies(t *testing.T) {
	secret := []byte("test-secret-at-least-32-bytes-long!!")
	m := credential.NewMinter(secret)
	h := NewAuthHook(credential.NewVerifier(secret), nil, NewRevocation(), discardLogger())
	tok, _, _ := m.Mint("publisher", "control", "n1", time.Minute)
	cl := &mqttbroker.Client{}
	cl.ID = "pub-1"
	var pk packets.Packet
	pk.Connect.Password = []byte(tok)
	if !h.OnConnectAuthenticate(cl, pk) {
		t.Fatal("a valid token must still authenticate")
	}
	for _, write := range []bool{false, true} {
		if h.OnACLCheck(cl, "cvmfs/repos/r/announce", write) {
			t.Errorf("write=%v: no rule must mean no access, even for the publisher", write)
		}
	}
}

// TestAuthHookRefusesForeignWill locks in the last-will hole: the broker
// publishes a will with no ACL check on the publish side, so the will topic has
// to be authorized at CONNECT or a host could plant one — retained, even — on
// another host's topic.
func TestAuthHookRefusesForeignWill(t *testing.T) {
	secret := []byte("test-secret-at-least-32-bytes-long!!")
	m := credential.NewMinter(secret)
	newHook := func() *AuthHook {
		return NewAuthHook(credential.NewVerifier(secret), testACL("publisher"), NewRevocation(), discardLogger())
	}
	recvTok, _, _ := m.Mint("stratum1-a", "control", "n1", time.Minute)
	pubTok, _, _ := m.Mint("publisher", "control", "n2", time.Minute)

	// A fresh hook per case: a shared one would let an earlier accepted connect
	// decide what ClientsForNode returns below.
	connect := func(h *AuthHook, id, tok, willTopic string, will bool) (*mqttbroker.Client, bool) {
		cl := &mqttbroker.Client{}
		cl.ID = id
		var pk packets.Packet
		pk.Connect.Password = []byte(tok)
		pk.Connect.WillFlag = will
		if will { // retain with no will is a protocol violation, refused before the hook
			pk.Connect.WillTopic = willTopic
			pk.Connect.WillRetain = true
		}
		return cl, h.OnConnectAuthenticate(cl, pk)
	}

	// A will on another host's topic is refused, and the refused connection is
	// left with no identity and no entry in the clients map.
	h := newHook()
	cl, ok := connect(h, "recv-foreign", recvTok, "own/stratum1-b", true)
	if ok {
		t.Error("a will on another node's topic must refuse the connection")
	}
	if got := string(cl.Properties.Username); got == "stratum1-a" {
		t.Error("a refused connection must not be granted the verified node identity")
	}
	if ids := h.ClientsForNode("stratum1-a"); len(ids) != 0 {
		t.Errorf("a refused connection must not be registered, got %v", ids)
	}

	// A wildcard will topic is refused whatever the rule says: the broker would
	// publish it under that literal name to every wildcard subscriber.
	for _, topic := range []string{"own/stratum1-a/+", "own/stratum1-a/#"} {
		if _, ok := connect(newHook(), "recv-wild", recvTok, topic, true); ok {
			t.Errorf("a wildcard will topic %q must refuse the connection", topic)
		}
	}

	// Its own topic is fine, retained: that is how presence works.
	if _, ok := connect(newHook(), "recv-own", recvTok, "own/stratum1-a", true); !ok {
		t.Error("a will on the node's own topic must be accepted")
	}

	// No will at all stays accepted.
	if _, ok := connect(newHook(), "recv-nowill", recvTok, "", false); !ok {
		t.Error("a connection without a will must be accepted")
	}

	// The publisher may write anywhere under this rule, so its will is accepted.
	if _, ok := connect(newHook(), "pub-will", pubTok, "cvmfs/repos/r/announce", true); !ok {
		t.Error("the publisher's will must be accepted")
	}

	// With no rule configured, a will is denied like every other topic.
	nh := NewAuthHook(credential.NewVerifier(secret), nil, NewRevocation(), discardLogger())
	if _, ok := connect(nh, "norule", recvTok, "own/stratum1-a", true); ok {
		t.Error("no rule must deny a will topic too")
	}
}

// connectRaw drives a real CONNECT through the broker's own connection path and
// returns the CONNACK reason code; 0 is success. Mochi reports every refusal
// from the hook as a bad credential, so only accepted/refused is asserted.
func connectRaw(t *testing.T, srv *mqttbroker.Server, id, token, willTopic string, will bool) byte {
	t.Helper()
	code, conn := connectRawSession(t, srv, id, token, willTopic, will, true)
	_ = conn.Close()
	return code
}

// connectRawSession is connectRaw with the session flag exposed and the
// connection handed back open; the caller closes it to drop the socket. net.Pipe
// is synchronous, so a caller that keeps it open must drain it or the broker's
// write loop blocks on the first packet it sends.
func connectRawSession(t *testing.T, srv *mqttbroker.Server, id, token, willTopic string,
	will, clean bool) (byte, net.Conn) {
	t.Helper()
	pk := packets.Packet{
		FixedHeader:     packets.FixedHeader{Type: packets.Connect},
		ProtocolVersion: 4, // 3.1.1: a four-byte CONNACK
		Connect: packets.ConnectParams{
			ProtocolName:     []byte("MQTT"),
			ClientIdentifier: id,
			Clean:            clean,
			Keepalive:        30,
			PasswordFlag:     true,
			Password:         []byte(token),
			WillFlag:         will,
		},
	}
	if will {
		pk.Connect.WillTopic = willTopic
		pk.Connect.WillPayload = []byte(`{"online":false}`)
		pk.Connect.WillQos = 1
		pk.Connect.WillRetain = true
	}
	var buf bytes.Buffer
	if err := pk.ConnectEncode(&buf); err != nil {
		t.Fatalf("encode connect: %v", err)
	}
	srvConn, clConn := net.Pipe()
	go func() { _ = srv.EstablishConnection("test", srvConn) }()
	if _, err := clConn.Write(buf.Bytes()); err != nil {
		t.Fatalf("write connect: %v", err)
	}
	_ = clConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	ack := make([]byte, 4)
	if _, err := io.ReadFull(clConn, ack); err != nil {
		t.Fatalf("read connack: %v", err)
	}
	return ack[3], clConn
}

// TestBrokerRefusesForeignWill is the end-to-end proof. The hook test above
// builds the CONNECT by hand; this one hands real bytes to the broker, so it
// also shows that the will fields reach the hook at all.
func TestBrokerRefusesForeignWill(t *testing.T) {
	secret := []byte("test-secret-at-least-32-bytes-long!!")
	m := credential.NewMinter(secret)
	h := NewAuthHook(credential.NewVerifier(secret), testACL("publisher"), NewRevocation(), discardLogger())
	srv := mqttbroker.New(&mqttbroker.Options{InlineClient: false, Logger: discardLogger()})
	if err := srv.AddHook(h, nil); err != nil {
		t.Fatalf("add hook: %v", err)
	}
	defer srv.Close()

	tok, _, _ := m.Mint("stratum1-a", "control", "n1", time.Minute)

	if code := connectRaw(t, srv, "c-own", tok, "own/stratum1-a", true); code != 0 {
		t.Fatalf("a will on the node's own topic must connect, got connack code %#x", code)
	}
	if code := connectRaw(t, srv, "c-foreign", tok, "own/stratum1-b", true); code == 0 {
		t.Error("a will on another node's topic must be refused at CONNECT")
	}
	if code := connectRaw(t, srv, "c-wild", tok, "own/stratum1-a/+", true); code == 0 {
		t.Error("a wildcard will topic must be refused at CONNECT")
	}
}

// TestAuthHookClientIDBelongsToOneNode covers the takeover path: the broker
// hands a session to whoever presents its client id and fires the victim's will
// on the way, without an ACL check. A second node must not get that far.
func TestAuthHookClientIDBelongsToOneNode(t *testing.T) {
	secret := []byte("test-secret-at-least-32-bytes-long!!")
	m := credential.NewMinter(secret)
	h := NewAuthHook(credential.NewVerifier(secret), testACL("publisher"), NewRevocation(), discardLogger())

	aTok, _, _ := m.Mint("stratum1-a", "control", "n1", time.Minute)
	bTok, _, _ := m.Mint("stratum1-b", "control", "n2", time.Minute)

	connect := func(id, tok string) (*mqttbroker.Client, bool) {
		cl := &mqttbroker.Client{}
		cl.ID = id
		var pk packets.Packet
		pk.Connect.Password = []byte(tok)
		return cl, h.OnConnectAuthenticate(cl, pk)
	}

	a, ok := connect("shared-id", aTok)
	if !ok {
		t.Fatal("the first node must authenticate")
	}

	// A different node presenting the same client id is refused, and the victim
	// keeps its registration, so a revoke can still find the live session.
	b, ok := connect("shared-id", bTok)
	if ok {
		t.Error("a second node must not take over another node's client id")
	}
	if got := string(b.Properties.Username); got == "stratum1-b" {
		t.Error("a refused connection must not be granted the verified node identity")
	}
	if live := h.ClientsForNode("stratum1-a"); len(live) != 1 || live[0] != a {
		t.Errorf("the holder must keep its registration, got %d entries", len(live))
	}
	if ids := h.ClientsForNode("stratum1-b"); len(ids) != 0 {
		t.Errorf("a refused node must not be registered, got %v", ids)
	}

	// The same node reconnecting on the same id is a legitimate takeover. The
	// successor registers first, then the stale connection disconnects: the live
	// session must survive that, or a revoke afterwards drops nothing.
	again, ok := connect("shared-id", aTok)
	if !ok {
		t.Fatal("the same node must be allowed to reconnect on its own client id")
	}
	h.OnDisconnect(a, nil, true)
	if live := h.ClientsForNode("stratum1-a"); len(live) != 1 || live[0] != again {
		t.Errorf("the reconnected session must survive the stale disconnect, got %d entries", len(live))
	}

	// Once the session itself has expired the id is free again, for another node
	// too. That is deliberate: the binding lasts as long as the session, not
	// forever, or one blip would park an id on a node that never comes back.
	h.OnDisconnect(again, nil, true) // expire=true: the broker dropped the session
	if ids := h.ClientsForNode("stratum1-a"); len(ids) != 0 {
		t.Errorf("a disconnected node must be forgotten, got %v", ids)
	}
	if _, ok := connect("shared-id", bTok); !ok {
		t.Error("a client id released with its session must be available again")
	}

	// A session the broker keeps (expire=false) keeps its binding, socket or no
	// socket: TestBrokerKeepsBindingWhileSessionLives drives the same case
	// through the real broker.
	h2 := NewAuthHook(credential.NewVerifier(secret), testACL("publisher"), NewRevocation(), discardLogger())
	kept := &mqttbroker.Client{}
	kept.ID = "kept-id"
	var keptPk packets.Packet
	keptPk.Connect.Password = []byte(aTok)
	if !h2.OnConnectAuthenticate(kept, keptPk) {
		t.Fatal("the holder must authenticate")
	}
	h2.OnDisconnect(kept, nil, false) // the broker keeps the session
	foreign := &mqttbroker.Client{}
	foreign.ID = "kept-id"
	var foreignPk packets.Packet
	foreignPk.Connect.Password = []byte(bTok)
	if h2.OnConnectAuthenticate(foreign, foreignPk) {
		t.Error("a session the broker still holds must keep its client id bound")
	}
}

// TestBrokerKeepsBindingWhileSessionLives is the case a hook-level test cannot
// reach. The broker keeps a non-clean session after the socket drops, and every
// cvmfs-bits client connects that way. If the hook forgets the id then, a
// foreign node takes the session over and inherits its subscriptions — which
// inheritClientSession re-registers without any ACL check.
func TestBrokerKeepsBindingWhileSessionLives(t *testing.T) {
	secret := []byte("test-secret-at-least-32-bytes-long!!")
	m := credential.NewMinter(secret)
	h := NewAuthHook(credential.NewVerifier(secret), testACL("publisher"), NewRevocation(), discardLogger())
	srv := mqttbroker.New(&mqttbroker.Options{InlineClient: false, Logger: discardLogger()})
	if err := srv.AddHook(h, nil); err != nil {
		t.Fatalf("add hook: %v", err)
	}
	defer srv.Close()

	aTok, _, _ := m.Mint("stratum1-a", "control", "n1", time.Minute)
	bTok, _, _ := m.Mint("stratum1-b", "control", "n2", time.Minute)

	code, connA := connectRawSession(t, srv, "shared-id", aTok, "", false, false)
	if code != 0 {
		t.Fatalf("the holder must connect, got connack code %#x", code)
	}
	_ = connA.Close() // the socket goes, but a non-clean session stays with the broker

	// Wait for the broker to notice, so the test exercises the state after
	// OnDisconnect rather than before it.
	deadline := time.Now().Add(5 * time.Second)
	for {
		if cl, ok := srv.Clients.Get("shared-id"); ok && cl.Closed() {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the broker did not keep the dropped session")
		}
		time.Sleep(5 * time.Millisecond)
	}

	code, connB := connectRawSession(t, srv, "shared-id", bTok, "", false, false)
	_ = connB.Close()
	if code == 0 {
		t.Error("a foreign node must not inherit a session the broker still holds")
	}

	// The rightful node gets its own session back.
	code, connA2 := connectRawSession(t, srv, "shared-id", aTok, "", false, false)
	_ = connA2.Close()
	if code != 0 {
		t.Errorf("the holder must be able to resume its own session, got connack code %#x", code)
	}
}

// TestAuthHookForgetsExpiredSession covers the other end of the binding. A
// session the broker keeps holds its client id here too, so the broker's expiry
// callback is what releases it. This drives the callback directly; whether the
// broker ever reaches it depends on its MaximumSessionExpiryInterval.
func TestAuthHookForgetsExpiredSession(t *testing.T) {
	secret := []byte("test-secret-at-least-32-bytes-long!!")
	m := credential.NewMinter(secret)
	h := NewAuthHook(credential.NewVerifier(secret), testACL("publisher"), NewRevocation(), discardLogger())
	aTok, _, _ := m.Mint("stratum1-a", "control", "n1", time.Minute)
	bTok, _, _ := m.Mint("stratum1-b", "control", "n2", time.Minute)

	connect := func(id, tok string) (*mqttbroker.Client, bool) {
		cl := &mqttbroker.Client{}
		cl.ID = id
		var pk packets.Packet
		pk.Connect.Password = []byte(tok)
		return cl, h.OnConnectAuthenticate(cl, pk)
	}

	a, ok := connect("kept-id", aTok)
	if !ok {
		t.Fatal("the holder must authenticate")
	}
	h.OnDisconnect(a, nil, false) // the broker keeps the session
	if live := h.ClientsForNode("stratum1-a"); len(live) != 1 {
		t.Fatalf("a kept session must stay registered, got %d entries", len(live))
	}

	h.OnClientExpired(a) // the broker has now dropped it
	if live := h.ClientsForNode("stratum1-a"); len(live) != 0 {
		t.Errorf("an expired session must be forgotten, still holding %d", len(live))
	}
	if _, ok := connect("kept-id", bTok); !ok {
		t.Error("the id of an expired session must be available again")
	}

	// Expiry of a connection that is no longer the holder must leave the
	// holder alone — the same guard the stale disconnect needs.
	b2, ok := connect("taken-id", bTok)
	if !ok {
		t.Fatal("the holder must authenticate")
	}
	stale := &mqttbroker.Client{}
	stale.ID = "taken-id"
	h.OnClientExpired(stale)
	held := false
	for _, cl := range h.ClientsForNode("stratum1-b") {
		if cl == b2 {
			held = true
		}
	}
	if !held {
		t.Error("expiry of a stale connection must not forget the holder of that id")
	}

	// An id the hook never held is not an error, and takes nothing with it.
	before := len(h.ClientsForNode("stratum1-b"))
	unknown := &mqttbroker.Client{}
	unknown.ID = "never-seen"
	h.OnClientExpired(unknown)
	if after := len(h.ClientsForNode("stratum1-b")); after != before {
		t.Errorf("expiry of an unknown id changed the registry: %d then %d", before, after)
	}
}

// The hook only receives a callback it advertises, so the set is part of the
// contract: dropping one here would quietly disable the behaviour it carries.
func TestAuthHookProvides(t *testing.T) {
	h := NewAuthHook(nil, nil, NewRevocation(), discardLogger())
	for _, b := range []byte{
		mqttbroker.OnConnectAuthenticate,
		mqttbroker.OnACLCheck,
		mqttbroker.OnDisconnect,
		mqttbroker.OnClientExpired,
	} {
		if !h.Provides(b) {
			t.Errorf("the hook must advertise callback %d", b)
		}
	}
}

// TestAuthRequiresControlScope: a token's signature is not on its own a licence
// to connect. Enrolment mints credential.ScopeControl; anything else the same
// secret signs must be refused at CONNECT.
func TestAuthRequiresControlScope(t *testing.T) {
	secret := []byte("test-secret-at-least-32-bytes-long!!")
	m := credential.NewMinter(secret)
	h := NewAuthHook(credential.NewVerifier(secret), testACL("publisher"), NewRevocation(), discardLogger())

	for _, tc := range []struct {
		scope string
		want  bool
	}{
		{credential.ScopeControl, true},
		{"metrics", false},
		{"admin", false},
	} {
		tok, _, err := m.Mint("stratum1-a", tc.scope, "n1", time.Minute)
		if err != nil {
			t.Fatalf("mint %q: %v", tc.scope, err)
		}
		if _, ok := h.authNode(tok); ok != tc.want {
			t.Errorf("scope %q: accepted=%v, want %v", tc.scope, ok, tc.want)
		}
	}
}

// TestAuthRechecksRevokedWhileConnecting drives the window M1 describes: the
// revoke's flag goes up after authNode has looked, and its pass over the
// clients map happens before this connection is in it. Without the second check
// the session is admitted, and since no session ends at token expiry it would
// outlive the revocation indefinitely.
//
// The second case is the one a naive rollback gets wrong. Mochi stops a
// superseded client only AFTER this hook returns, so when the same node
// reconnects on an id it already holds and is refused here, the earlier
// connection is still live: deleting the binding outright would leave a live
// session unbound and claimable by another node.
func TestAuthRechecksRevokedWhileConnecting(t *testing.T) {
	secret := []byte("test-secret-at-least-32-bytes-long!!")
	m := credential.NewMinter(secret)
	tok, _, err := m.Mint("stratum1-a", credential.ScopeControl, "n1", time.Minute)
	if err != nil {
		t.Fatalf("mint: %v", err)
	}
	pk := packets.Packet{Connect: packets.ConnectParams{Password: []byte(tok)}}

	t.Run("no predecessor", func(t *testing.T) {
		revoc := NewRevocation()
		h := NewAuthHook(credential.NewVerifier(secret), testACL("publisher"), revoc, discardLogger())
		h.beforeRevokeRecheck = func() { _ = revoc.Revoke("stratum1-a") }

		cl := &mqttbroker.Client{}
		cl.ID = "stratum1-a"
		if h.OnConnectAuthenticate(cl, pk) {
			t.Error("a node revoked during its own CONNECT must not be admitted")
		}
		if n := len(h.ClientsForNode("stratum1-a")); n != 0 {
			t.Errorf("the refused connection must leave no binding, found %d", n)
		}
	})

	t.Run("takeover keeps the predecessor bound", func(t *testing.T) {
		revoc := NewRevocation()
		h := NewAuthHook(credential.NewVerifier(secret), testACL("publisher"), revoc, discardLogger())

		first := &mqttbroker.Client{}
		first.ID = "stratum1-a"
		if !h.OnConnectAuthenticate(first, pk) {
			t.Fatal("the first connection must be admitted")
		}
		h.beforeRevokeRecheck = func() { _ = revoc.Revoke("stratum1-a") }

		second := &mqttbroker.Client{}
		second.ID = "stratum1-a"
		if h.OnConnectAuthenticate(second, pk) {
			t.Error("the takeover must be refused once the node is revoked")
		}
		held := h.ClientsForNode("stratum1-a")
		if len(held) != 1 || held[0] != first {
			t.Errorf("the still-live predecessor must keep its binding, got %d entries", len(held))
		}
	})
}

// TestAuthCapsSessionsPerNode: one node held any number of client ids, each
// able to queue messages until the session expiry ran out. The cap must still
// let a node reconnect on an id it already holds — that replaces its own entry
// rather than adding one, and refusing it would lock the node out for the whole
// expiry after a restart.
func TestAuthCapsSessionsPerNode(t *testing.T) {
	secret := []byte("test-secret-at-least-32-bytes-long!!")
	m := credential.NewMinter(secret)
	tok, _, err := m.Mint("stratum1-a", credential.ScopeControl, "n1", time.Minute)
	if err != nil {
		t.Fatalf("mint: %v", err)
	}
	pk := packets.Packet{Connect: packets.ConnectParams{Password: []byte(tok)}}
	h := NewAuthHook(credential.NewVerifier(secret), testACL("publisher"), NewRevocation(), discardLogger())

	connect := func(id string) bool {
		cl := &mqttbroker.Client{}
		cl.ID = id
		return h.OnConnectAuthenticate(cl, pk)
	}

	for i := range maxSessionsPerNode {
		if !connect(fmt.Sprintf("stratum1-a-%d", i)) {
			t.Fatalf("connection %d must be admitted, below the cap", i)
		}
	}
	if connect("stratum1-a-one-too-many") {
		t.Errorf("a node must not hold more than %d sessions", maxSessionsPerNode)
	}
	// At the cap, reclaiming an id it already holds must still work.
	if !connect("stratum1-a-0") {
		t.Error("a node at the cap must still be able to reconnect on its own id")
	}
}
