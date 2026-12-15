// SPDX-FileCopyrightText: 2026 CERN
// SPDX-License-Identifier: Apache-2.0

package controlplane

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	mqttbroker "github.com/mochi-mqtt/server/v2"

	"github.com/bitsorg/bits-controlplane/credential"
)

// TestRevokeDropsLiveSessions exercises the loop the other revoke tests never
// reach: they pass no hook and no broker, so nothing there shows that a revoke
// actually drops the node's session or that the count it reports is the truth.
func TestRevokeDropsLiveSessions(t *testing.T) {
	secret := []byte("test-secret-at-least-32-bytes-long!!")
	m := credential.NewMinter(secret)
	revoc := NewRevocation()
	h := NewAuthHook(credential.NewVerifier(secret), testACL("publisher"), revoc, discardLogger())
	srv := mqttbroker.New(&mqttbroker.Options{InlineClient: false, Logger: discardLogger()})
	if err := srv.AddHook(h, nil); err != nil {
		t.Fatalf("add hook: %v", err)
	}
	defer srv.Close()

	tok, _, _ := m.Mint("stratum1-a", "control", "n1", time.Minute)
	other, _, _ := m.Mint("stratum1-b", "control", "n2", time.Minute)

	// net.Pipe blocks a writer until someone reads, so each session is drained.
	live := func(id, tok string) net.Conn {
		t.Helper()
		code, conn := connectRawSession(t, srv, id, tok, "", false, true)
		if code != 0 {
			t.Fatalf("%s refused with %#x", id, code)
		}
		go func() { _, _ = io.Copy(io.Discard, conn) }()
		return conn
	}

	// Two live sessions for the revoked node, one for a bystander.
	defer live("a-1", tok).Close()
	defer live("a-2", tok).Close()
	defer live("b-1", other).Close()

	// And a third of the node's sessions whose socket is gone but which the
	// broker keeps, because it was not a clean session. It is still bound here,
	// and disconnecting it drops nothing, so the count must leave it out.
	code, kept := connectRawSession(t, srv, "a-3", tok, "", false, false)
	if code != 0 {
		t.Fatalf("a-3 refused with %#x", code)
	}
	_ = kept.Close()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if cl, ok := srv.Clients.Get("a-3"); ok && cl.Closed() {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the broker did not keep the dropped session")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if len(h.ClientsForNode("stratum1-a")) != 3 {
		t.Fatalf("the node should have three bound sessions, got %d",
			len(h.ClientsForNode("stratum1-a")))
	}

	handler := RevokeHandler(revoc, h, srv, "bits-admin", discardLogger(), false)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/control/revoke",
		strings.NewReader(`{"node":"stratum1-a"}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("revoke answered %d: %s", rec.Code, rec.Body.String())
	}
	var got struct {
		Revoked string `json:"revoked"`
		Dropped int    `json:"sessions_dropped"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.Revoked != "stratum1-a" || got.Dropped != 2 {
		t.Errorf("revoke reported %+v, want stratum1-a with 2 of its 3 sessions dropped", got)
	}

	// Both of the node's sessions are gone and the bystander's is untouched.
	for _, id := range []string{"a-1", "a-2"} {
		if cl, ok := srv.Clients.Get(id); ok && !cl.Closed() {
			t.Errorf("%s: the revoked node's session is still open", id)
		}
	}
	if cl, ok := srv.Clients.Get("b-1"); !ok || cl.Closed() {
		t.Error("revoking one node must not drop another's session")
	}
	if !revoc.IsRevoked("stratum1-a") {
		t.Error("the node must be on the denylist")
	}

	// A second revoke finds the sessions already closed, so it drops none.
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, httptest.NewRequest(http.MethodPost, "/control/revoke",
		strings.NewReader(`{"node":"stratum1-a"}`)))
	var again struct {
		Dropped int `json:"sessions_dropped"`
	}
	_ = json.Unmarshal(rec2.Body.Bytes(), &again)
	if again.Dropped != 0 {
		t.Errorf("a repeated revoke reported %d sessions dropped, want 0", again.Dropped)
	}
}
