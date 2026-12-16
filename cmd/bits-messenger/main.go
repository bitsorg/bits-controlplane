// SPDX-FileCopyrightText: 2026 CERN
// SPDX-License-Identifier: Apache-2.0

// bits-messenger carries the control plane's messages: an MQTT broker over
// WebSocket/TLS that hosts connect to, with the enrolment and revocation
// endpoints beside it. It decides nothing: bits-admin signs each message and
// seals its secrets, so a compromised messenger cannot read or forge their
// contents. It does hold the token secret, so it is not outside the trust
// boundary for the transport itself.
package main

import (
	"crypto/tls"
	"flag"
	"fmt"
	"log/slog"
	"math"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"

	"github.com/bitsorg/bits-controlplane/controlplane"
	"github.com/bitsorg/bits-controlplane/credential"
)

// masterNode is bits-admin's control-plane identity: the one the ACL privileges,
// the administrator of the control endpoints, and the one nobody may enrol as.
const masterNode = "bits-admin"

// defaultSessionExpiry is how long a session outlives its socket, in seconds.
// Long enough for a host to restart and resume its subscriptions and queued
// messages, short enough that one which is not coming back gives up its client
// id, and its queue, within the quarter hour. It covers the host restarting,
// not this service: no session survives a messenger restart, since none is
// written down. The clock starts when the broker notices the socket is gone,
// which for a host that vanishes without closing is about 1.5 keepalives later.
const defaultSessionExpiry = 900

// defaultMaxConnections bounds the open connections on the broker listener and
// the clients it will authenticate. Sized for a fleet of elastic build hosts
// plus a little infrastructure, doubled for the overlap while a restarted
// host's previous session is still expiring.
const defaultMaxConnections = 512

// collectorNode is the name vmreceiver is expected to enrol under. It is not a
// default: naming a collector grants cross-host metrics reads, and it would
// silently demote a host that already answers to this name, so --collector has
// to be given. The collector may write nothing, a last will included, so it
// connects without one.
const collectorNode = "vmreceiver"

func env(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

// envUint reads a non-negative integer from the environment, falling back to def
// when it is unset. A value that is set but unusable is an error rather than a
// silent fallback: every other setting here goes through flag, which refuses a
// bad value, and this is the one that would otherwise be ignored.
func envUint(name string, def uint64) (uint64, error) {
	v := os.Getenv(name)
	if v == "" {
		return def, nil
	}
	n, err := strconv.ParseUint(v, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%s=%q: not a non-negative number", name, v)
	}
	return n, nil
}

func main() {
	site := flag.String("site", env("BITS_SITE", ""),
		"Site id, the <site> in bits/control/<site>/... Env: BITS_SITE")
	wsAddr := flag.String("ws-addr", env("BITS_MESSENGER_WS_ADDR", ":8883"),
		"Bind address of the MQTT WebSocket listener hosts connect to")
	tlsCert := flag.String("tls-cert", env("BITS_MESSENGER_TLS_CERT", ""), "PEM server certificate")
	tlsKey := flag.String("tls-key", env("BITS_MESSENGER_TLS_KEY", ""), "PEM private key for --tls-cert")
	controlAddr := flag.String("control-addr", env("BITS_MESSENGER_CONTROL_ADDR", "127.0.0.1:8884"),
		"Bind address of the enrol/revoke endpoints; reachable from the site's services only")
	tokensPath := flag.String("enroll-tokens", env("BITS_MESSENGER_ENROLL_TOKENS", ""),
		"JSON file of host id to hex pairing token")
	revokedPath := flag.String("revoked", env("BITS_MESSENGER_REVOKED", ""),
		"Where the revocation denylist is kept")
	master := flag.String("master", env("BITS_MESSENGER_MASTER", masterNode),
		"Control-plane identity of bits-admin")
	collector := flag.String("collector", env("BITS_MESSENGER_COLLECTOR", ""),
		"Control-plane identity of vmreceiver, conventionally "+collectorNode+". "+
			"Unset leaves the cross-host metrics filter closed to everyone")
	connDefault, err := envUint("BITS_MESSENGER_MAX_CONNECTIONS", defaultMaxConnections)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	maxConnections := flag.Uint64("max-connections", connDefault,
		"Open connections allowed on the broker listener, and clients it will "+
			"authenticate; scales with the fleet, not with one host")
	expiryDefault, err := envUint("BITS_MESSENGER_SESSION_EXPIRY", defaultSessionExpiry)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	sessionExpiry := flag.Uint64("session-expiry", expiryDefault,
		"Seconds a disconnected session is kept, with its client id and queued "+
			"messages; 0 drops every one of them at once")
	flag.Parse()

	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	if err := run(*site, *wsAddr, *tlsCert, *tlsKey, *controlAddr, *tokensPath, *revokedPath,
		*master, *collector, *sessionExpiry, *maxConnections, log); err != nil {
		log.Error("bits-messenger", "error", err)
		os.Exit(1)
	}
}

func run(site, wsAddr, tlsCert, tlsKey, controlAddr, tokensPath, revokedPath, master, collector string,
	sessionExpiry, maxConnections uint64, log *slog.Logger) error {

	// The site id goes into every topic, so it has to be a legal segment. It is
	// refused rather than defaulted: a default would put a testbed and the
	// production site on one topic tree.
	if site == "" {
		return fmt.Errorf("a site id is required (--site or BITS_SITE)")
	}
	if err := controlplane.ValidateNodeID(site); err != nil {
		return fmt.Errorf("site id: %w", err)
	}
	if master == "" {
		return fmt.Errorf("a master node id is required (--master)")
	}
	if err := controlplane.ValidateNodeID(master); err != nil {
		return fmt.Errorf("master node id: %w", err)
	}
	// The broker's field is 32 bits wide; a wider value would wrap, and 2^32
	// itself would wrap to zero, which keeps no session at all.
	if sessionExpiry > math.MaxUint32 {
		return fmt.Errorf("session expiry %d is out of range (max %d)", sessionExpiry, uint32(math.MaxUint32))
	}
	// Zero would refuse every connection; the ceiling keeps the signed field it
	// lands in from wrapping negative, which would do the same.
	if maxConnections == 0 || maxConnections > math.MaxInt64 {
		return fmt.Errorf("max connections %d is out of range (1..%d)", maxConnections, int64(math.MaxInt64))
	}
	// The collector is optional: with none, no node may read across hosts. With
	// one, it must not be the master, which would give the metrics path
	// everything instead of one read filter.
	if collector != "" {
		if err := controlplane.ValidateNodeID(collector); err != nil {
			return fmt.Errorf("collector node id: %w", err)
		}
		if collector == master {
			return fmt.Errorf("the collector must not be the master node id %q", master)
		}
	}
	if tlsCert == "" || tlsKey == "" {
		return fmt.Errorf("--tls-cert and --tls-key are required: hosts connect over wss")
	}
	if tokensPath == "" {
		return fmt.Errorf("--enroll-tokens is required: no host can pair without one")
	}
	if revokedPath == "" {
		return fmt.Errorf("--revoked is required: a revocation must survive a restart")
	}
	if err := os.MkdirAll(filepath.Dir(revokedPath), 0o700); err != nil {
		return fmt.Errorf("revocation list: %w", err)
	}
	secret := []byte(os.Getenv("BITS_CONTROL_TOKEN_SECRET"))
	if len(secret) < 16 {
		return fmt.Errorf("BITS_CONTROL_TOKEN_SECRET (16 bytes or more) is required")
	}

	cert, err := tls.LoadX509KeyPair(tlsCert, tlsKey)
	if err != nil {
		return fmt.Errorf("loading the certificate: %w", err)
	}
	tlsCfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}

	revoc, err := controlplane.LoadRevocation(revokedPath, log)
	if err != nil {
		return fmt.Errorf("revocation list: %w", err)
	}
	tokens, err := loadEnrollTokens(tokensPath, master, revoc, log)
	if err != nil {
		return err
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)

	minter := credential.NewMinter(secret)
	verifier := credential.NewVerifier(secret)
	hook := controlplane.NewAuthHook(verifier, hostACL(site, master, collector), revoc, log)
	if l, lerr := net.Listen("tcp", wsAddr); lerr != nil {
		return fmt.Errorf("the broker cannot bind %s: %w", wsAddr, lerr)
	} else if cerr := l.Close(); cerr != nil {
		return fmt.Errorf("probing %s: %w", wsAddr, cerr)
	}
	closeBroker, srv, err := controlplane.StartBroker(wsAddr, tlsCfg, hook, uint32(sessionExpiry), int64(maxConnections), log)
	if err != nil {
		return fmt.Errorf("starting the broker: %w", err)
	}
	defer closeBroker()

	enroll := credential.NewEnrollServer(tokens, minter,
		func(m string, a ...any) { log.Info(m, a...) })
	enroll.Scope = "control"
	rl := credential.NewIPRateLimiter(5, 10, 4096, 100, 200) // prepub's values
	closeControl, err := controlplane.StartControlTLS(controlplane.ControlTLSConfig{
		Addr: controlAddr, TLSConfig: tlsCfg, Enroll: enroll, RateLimit: rl.Middleware,
		Verifier: verifier, AdminNode: master,
		Revocation: revoc, Hook: hook, Broker: srv, Logger: log})
	if err != nil {
		return fmt.Errorf("starting the control endpoints: %w", err)
	}
	defer closeControl()

	log.Info("bits-messenger started", "site", site, "ws_addr", wsAddr,
		"control_addr", controlAddr, "master", master, "collector", collector)

	log.Info("bits-messenger stopping", "signal", (<-sig).String())
	return nil
}
