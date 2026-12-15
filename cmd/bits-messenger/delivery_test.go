// SPDX-FileCopyrightText: 2026 CERN
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	mqttbroker "github.com/mochi-mqtt/server/v2"
	"github.com/mochi-mqtt/server/v2/packets"

	"github.com/bitsorg/bits-controlplane/controlplane"
	"github.com/bitsorg/bits-controlplane/credential"
)

// dial opens one MQTT session against srv and returns its connection once the
// CONNACK says the token was accepted.
func dial(t *testing.T, srv *mqttbroker.Server, id, token string) net.Conn {
	t.Helper()
	pk := packets.Packet{
		FixedHeader:     packets.FixedHeader{Type: packets.Connect},
		ProtocolVersion: 4,
		Connect: packets.ConnectParams{
			ProtocolName: []byte("MQTT"), ClientIdentifier: id, Clean: true,
			Keepalive: 30, PasswordFlag: true, Password: []byte(token),
		},
	}
	var buf bytes.Buffer
	if err := pk.ConnectEncode(&buf); err != nil {
		t.Fatalf("encode connect: %v", err)
	}
	srvConn, cl := net.Pipe()
	go func() { _ = srv.EstablishConnection("test", srvConn) }()
	if _, err := cl.Write(buf.Bytes()); err != nil {
		t.Fatalf("write connect: %v", err)
	}
	_ = cl.SetReadDeadline(time.Now().Add(5 * time.Second))
	ack := make([]byte, 4)
	if _, err := io.ReadFull(cl, ack); err != nil {
		t.Fatalf("read connack: %v", err)
	}
	if ack[3] != 0 {
		t.Fatalf("%s: connack refused with %#x", id, ack[3])
	}
	return cl
}

// TestCollectorReceivesHostMetrics is the test that a rule-level table cannot
// be: the broker asks the rule again for every delivery, with the concrete
// topic name rather than the filter it subscribed to. A rule that authorizes
// only the filter subscribes cleanly and then receives nothing, and the broker
// reports that at debug level, so the symptom is an empty dashboard.
func TestCollectorReceivesHostMetrics(t *testing.T) {
	const site, master, collector = "cern", "bits-admin", "vmreceiver"
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	secret := []byte("test-secret-at-least-32-bytes-long!!")
	m := credential.NewMinter(secret)
	hook := controlplane.NewAuthHook(credential.NewVerifier(secret),
		hostACL(site, master, collector), controlplane.NewRevocation(), log)
	srv := mqttbroker.New(&mqttbroker.Options{InlineClient: false, Logger: log})
	if err := srv.AddHook(hook, nil); err != nil {
		t.Fatalf("add hook: %v", err)
	}
	defer srv.Close()

	collTok, _, _ := m.Mint(collector, "control", "n1", time.Minute)
	hostTok, _, _ := m.Mint("h1", "control", "n2", time.Minute)

	coll := dial(t, srv, "coll-1", collTok)
	defer coll.Close()

	filter := "bits/control/" + site + "/host/+/metrics"
	sub := packets.Packet{
		FixedHeader: packets.FixedHeader{Type: packets.Subscribe, Qos: 1},
		PacketID:    1,
		Filters:     packets.Subscriptions{{Filter: filter, Qos: 0}},
	}
	var sbuf bytes.Buffer
	if err := sub.SubscribeEncode(&sbuf); err != nil {
		t.Fatalf("encode subscribe: %v", err)
	}
	if _, err := coll.Write(sbuf.Bytes()); err != nil {
		t.Fatalf("write subscribe: %v", err)
	}
	_ = coll.SetReadDeadline(time.Now().Add(5 * time.Second))
	suback := make([]byte, 5)
	if _, err := io.ReadFull(coll, suback); err != nil {
		t.Fatalf("read suback: %v", err)
	}
	if suback[4] == 0x80 {
		t.Fatal("the collector must be allowed to subscribe to the metrics filter")
	}

	host := dial(t, srv, "h1", hostTok)
	defer host.Close()
	topic := "bits/control/" + site + "/host/h1/metrics"
	pub := packets.Packet{
		FixedHeader: packets.FixedHeader{Type: packets.Publish},
		TopicName:   topic,
		Payload:     []byte("node_load1 0.5"),
	}
	var pbuf bytes.Buffer
	if err := pub.PublishEncode(&pbuf); err != nil {
		t.Fatalf("encode publish: %v", err)
	}
	if _, err := host.Write(pbuf.Bytes()); err != nil {
		t.Fatalf("write publish: %v", err)
	}

	_ = coll.SetReadDeadline(time.Now().Add(5 * time.Second))
	got := make([]byte, 256)
	n, err := coll.Read(got)
	if err != nil {
		t.Fatalf("the collector received nothing: %v", err)
	}
	if !strings.Contains(string(got[:n]), topic) || !strings.Contains(string(got[:n]), "node_load1") {
		t.Errorf("the collector got %q, want the host's metrics on %s", got[:n], topic)
	}
}
