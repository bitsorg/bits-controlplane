// SPDX-FileCopyrightText: 2026 CERN
// SPDX-License-Identifier: Apache-2.0

package controlplane

import (
	"bytes"
	"log/slog"
	"sync"

	mqttbroker "github.com/mochi-mqtt/server/v2"
	"github.com/mochi-mqtt/server/v2/packets"

	"github.com/bitsorg/bits-controlplane/credential"
)

// AuthHook authenticates and authorizes control-plane MQTT clients with
// the credential token scheme — no certificates. A client presents its scoped
// bearer token (obtained via the challenge/response enrollment) as the MQTT
// CONNECT password; the hook verifies the HMAC signature + expiry, records the
// node identity, and enforces per-role topic ACLs on publish, subscribe and on
// the last will declared at CONNECT. A revocation denylist plus
// active disconnect (in-process broker) gives immediate cut-off.
type AuthHook struct {
	mqttbroker.HookBase
	verifier *credential.Verifier
	acl      ACLRule
	log      *slog.Logger

	mu      sync.RWMutex
	clients map[string]clientConn // mqtt client-id -> the connection holding it
	revoc   *Revocation           // shared revocation denylist

	// beforeRevokeRecheck runs between binding the client id and the second
	// revoked check, and is set only by tests on their own hook, so the window
	// that check closes can be hit deterministically rather than raced for.
	beforeRevokeRecheck func()
}

// maxSessionsPerNode bounds the client ids one node may hold at once. A host
// runs a couple of clients, and a restart leaves the old session alive for the
// expiry while the new one connects, so the limit is the steady count doubled
// with room to spare — not a number that grows with the size of the fleet.
const maxSessionsPerNode = 8

// clientConn is who holds one mqtt client id. The connection itself identifies
// the entry, so a stale disconnect can tell its own entry from a successor's.
type clientConn struct {
	node string
	cl   *mqttbroker.Client
}

// NewAuthHook builds the hook. log must not be nil: a refused connection is
// logged, so a nil logger panics on the first bad token, not at startup.
// A nil acl denies every topic.
func NewAuthHook(v *credential.Verifier, acl ACLRule, revoc *Revocation, log *slog.Logger) *AuthHook {
	if acl == nil {
		log.Error("control plane: no ACL rule given; every topic will be denied")
	}
	return &AuthHook{
		verifier: v, acl: acl, log: log,
		clients: map[string]clientConn{}, revoc: revoc,
	}
}

func (h *AuthHook) ID() string { return "cvmfs-control-auth" }

func (h *AuthHook) Provides(b byte) bool {
	return bytes.Contains([]byte{
		mqttbroker.OnConnectAuthenticate,
		mqttbroker.OnACLCheck,
		mqttbroker.OnDisconnect,
		mqttbroker.OnClientExpired,
	}, []byte{b})
}

// authNode verifies a token and returns the authenticated node id. It is the
// pure, testable core of OnConnectAuthenticate.
func (h *AuthHook) authNode(token string) (string, bool) {
	// The signature alone is not a licence to connect: a token the same secret
	// mints for another purpose must not open a session.
	claims, err := h.verifier.Verify(token, credential.ScopeControl)
	if err != nil {
		return "", false
	}
	if h.revoc.IsRevoked(claims.Node) {
		return "", false
	}
	return claims.Node, true
}

// ACLRule decides whether an authenticated node may read or write a topic; each
// service supplies its own. It is called on every publish, on every subscribe
// with the filter, on every delivery to a subscriber with the concrete topic
// name, and once per CONNECT that declares a last will (write=true on the will
// topic), where a refusal rejects the connection. A rule that passes a filter
// but not the topics it matches subscribes fine and then receives nothing.
// Called from many goroutines, so it must be fast, non-blocking and must not
// panic. The will is checked once, so a session keeps the will it was admitted
// with.
type ACLRule func(node, topic string, write bool) bool

// willAllowed reports whether node may publish to the will topic it declared.
// It consults the rule directly, not OnACLCheck, which would read the identity
// off cl.Properties.Username — still the client-supplied CONNECT username here.
// A nil rule denies, exactly as OnACLCheck does.
func (h *AuthHook) willAllowed(node, topic string) bool {
	if h.acl == nil {
		return false
	}
	// The broker validates a publish topic but not a will topic, so a will on
	// "a/+" would be published under that literal name and reach every wildcard
	// subscriber of the subtree. Hold it to what a publish must satisfy.
	if !mqttbroker.IsValidFilter(topic, true) {
		return false
	}
	return h.acl(node, topic, true)
}

func (h *AuthHook) OnConnectAuthenticate(cl *mqttbroker.Client, pk packets.Packet) bool {
	node, ok := h.authNode(string(pk.Connect.Password))
	if !ok {
		h.log.Warn("broker: connection rejected (bad/expired/revoked token)", "client", cl.ID)
		return false
	}
	// The broker publishes a last will without an ACL check on the publish side,
	// so a will on another node's topic is refused here instead. Refusing the
	// connection costs the client a confusing bad-credential code, but a will
	// dropped in silence would leave a host believing presence works.
	if pk.Connect.WillFlag && !h.willAllowed(node, pk.Connect.WillTopic) {
		h.log.Warn("broker: connection rejected (will topic not allowed)",
			"client", cl.ID, "node", node, "will_topic", pk.Connect.WillTopic)
		return false
	}
	// A client id stays with the node holding it. Without this a node could
	// present another's id: the broker hands over the session, publishes the
	// victim's will on a path with no ACL check, and re-registers the victim's
	// subscriptions for the newcomer without checking those either.
	h.mu.Lock()
	// A node holding many sessions at once is either misbehaving or leaking
	// one-shot clients; either way each costs a queue until the expiry runs out.
	// Its own reconnect is not counted, since that replaces the entry it holds.
	if _, taking := h.clients[cl.ID]; !taking && h.sessionsFor(node) >= maxSessionsPerNode {
		h.mu.Unlock()
		h.log.Warn("broker: connection rejected (too many sessions for this node)",
			"client", cl.ID, "node", node, "limit", maxSessionsPerNode)
		return false
	}
	prev, hadPrev := h.clients[cl.ID]
	if hadPrev && prev.node != node {
		h.mu.Unlock()
		h.log.Warn("broker: connection rejected (client id held by another node)",
			"client", cl.ID, "node", node, "held_by", prev.node)
		return false
	}
	h.clients[cl.ID] = clientConn{node: node, cl: cl}
	h.mu.Unlock()

	if h.beforeRevokeRecheck != nil {
		h.beforeRevokeRecheck()
	}
	// A revoke that began after authNode's check set its flag and then read the
	// clients map before this entry was in it, so it disconnected nothing.
	// Checked again here: either the revoke's pass saw this entry, or its flag
	// was already up when we look. Nothing closes a session when its token
	// expires, so a revoke missed here would never take effect.
	//
	// Outside the lock on purpose: Revoke holds its own lock across an fsync,
	// and waiting for that while holding h.mu would stall every connect and
	// disconnect in the broker.
	if h.revoc.IsRevoked(node) {
		h.mu.Lock()
		// Only this connection's own entry, and a predecessor goes back: mochi
		// stops a superseded client AFTER this hook, so on a takeover by the
		// same node the earlier connection may still be live, and leaving its id
		// unbound would let another node claim it.
		if held, ok := h.clients[cl.ID]; ok && held.cl == cl {
			if hadPrev {
				h.clients[cl.ID] = prev
			} else {
				delete(h.clients, cl.ID)
			}
		}
		h.mu.Unlock()
		h.log.Warn("broker: connection rejected (revoked while connecting)",
			"client", cl.ID, "node", node)
		return false
	}
	// Stash the TOKEN-VERIFIED node on the client connection object itself, so
	// authorization is tied to the connection's own lifetime. This overwrites
	// any client-supplied CONNECT username (which is untrusted) with the node
	// proven by the bearer token, so it cannot be forged. OnACLCheck reads it
	// from here rather than from a separate map, which a reconnect/takeover plus
	// OnDisconnect could clear out from under an inflight QoS-1 publish.
	cl.Properties.Username = []byte(node)
	return true
}

func (h *AuthHook) OnACLCheck(cl *mqttbroker.Client, topic string, write bool) bool {
	// The authenticated node is stored on the connection (set from the verified
	// token in OnConnectAuthenticate), so it is correct for the whole connection
	// lifetime and immune to the clients-map / OnDisconnect reconnect race.
	if h.acl == nil { // no rule configured: deny, never allow
		return false
	}
	return h.acl(string(cl.Properties.Username), topic, write)
}

// OnDisconnect forgets the connection once the broker is done with it. expire is
// the broker's own verdict on the session: while it is false the session lives on
// without its socket, so the id stays bound or another node would inherit it.
// Only this connection's own entry goes, never a successor's after a takeover.
func (h *AuthHook) OnDisconnect(cl *mqttbroker.Client, _ error, expire bool) {
	if !expire {
		return
	}
	h.mu.Lock()
	if held, ok := h.clients[cl.ID]; ok && held.cl == cl {
		delete(h.clients, cl.ID)
	}
	h.mu.Unlock()
}

// OnClientExpired is the other end of OnDisconnect: the broker calls it when it
// drops a session it had kept, and that is the only thing that releases the id
// of a session whose socket died without its read loop ever starting. The broker
// only expires sessions if its MaximumSessionExpiryInterval is finite; left at
// the default of MaxUint32 nothing expires and nothing here is released.
func (h *AuthHook) OnClientExpired(cl *mqttbroker.Client) {
	h.mu.Lock()
	if held, ok := h.clients[cl.ID]; ok && held.cl == cl {
		delete(h.clients, cl.ID)
	}
	h.mu.Unlock()
}

// revoke marks a node revoked (future connects refused) without dropping live
// sessions; production goes through Revocation.Revoke, beside the disconnect loop.
func (h *AuthHook) revoke(node string) error { return h.revoc.Revoke(node) }

// ClientsForNode returns the connections currently authenticated as node, for
// the revoke command to drop. It hands back the connections themselves, not
// their ids: an id the broker's registry no longer lists cannot be resolved
// again, and that session would escape the revoke.
// sessionsFor counts the client ids node holds. The caller holds h.mu.
func (h *AuthHook) sessionsFor(node string) int {
	n := 0
	for _, held := range h.clients {
		if held.node == node {
			n++
		}
	}
	return n
}

func (h *AuthHook) ClientsForNode(node string) []*mqttbroker.Client {
	h.mu.RLock()
	defer h.mu.RUnlock()
	var live []*mqttbroker.Client
	for _, held := range h.clients {
		if held.node == node {
			live = append(live, held.cl)
		}
	}
	return live
}
