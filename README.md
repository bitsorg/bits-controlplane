# bits-controlplane

MQTT control plane shared by bits services, and the messenger that runs it: TLS transport, challenge–response enrolment, revocation and per-topic authorization.

`bits-controlplane` carries messages between a bits master and the hosts it
manages, and between a CVMFS publisher and its Stratum-1 receivers. It
authenticates each node with a scoped bearer token obtained by
challenge–response, enforces a per-topic authorization rule supplied by the
caller, and keeps a revocation denylist that cuts a node off immediately.

**It decides nothing.** Callers sign and seal what they send through it, so a
compromised control plane cannot read or forge message contents — though it does
hold the token-signing secret, so it is inside the trust boundary for the
transport itself.

## Packages

| Path | What it is |
|---|---|
| `controlplane` | the embedded MQTT broker over WebSocket/TLS, the token authentication hook with its injectable ACL rule, the revocation denylist, and the HTTPS enrol/revoke endpoints |
| `credential` | challenge–response enrolment, scoped token minting and verification, and the per-IP rate limiter |
| `cmd/bits-messenger` | the service that runs the control plane for a bits site |

## The authorization rule

The hook holds no policy of its own: `ACLRule` is supplied by the caller and is
the entire authorization decision. Two exist today.

- **bits-messenger** (`cmd/bits-messenger/acl.go`): the master may do anything;
  a host may read only under `bits/control/<site>/host/<its id>/` and write only
  its own `state`, `metrics` and `reply/…`; the collector may read every host's
  `metrics`, by the `bits/control/<site>/host/+/metrics` filter and by each
  concrete topic it is delivered, and may write nothing anywhere — a last will
  included, so it connects without one. `--collector` names it and has no
  default, since naming one grants cross-host reads; unset, that filter is
  closed to everyone.
- **cvmfs-prepub** (in that repository): the publisher may do anything; a
  receiver may subscribe freely but publish only to its own presence topic.

A rule runs on every publish, on every subscribe with the filter, on every
delivery to a subscriber with the concrete topic name, and once per CONNECT that
declares a last will — a will the rule refuses rejects the connection, since the
broker publishes a will without consulting the rule. A rule that authorizes a
filter but not the topics it matches subscribes fine and receives nothing. It
runs from many goroutines, so it must be fast, non-blocking and must not panic. Validate any identifier you interpolate
into a topic with `ValidateNodeID`: a `+` or `#` in one would widen the prefix
the rule compares against.


## Session retention

An MQTT 3.1.1 client that connects with `CleanSession=0` keeps its session when
its socket goes: its client id, its subscriptions and its queued QoS 1 messages
survive, and `--session-expiry` seconds later the broker drops all three. The
default is 900. Mochi's own default is `MaxUint32`, under which nothing is ever
dropped — a host that disappears holds its id for the life of the process, no
other node can use it, and the queue behind it is never freed.

The clock starts when the broker notices the socket is gone, so for a host that
vanishes without closing, add about 1.5 of its keepalive intervals. The value is
read live but is not safe to write while the broker runs, so changing it means
restarting bits-messenger — which drops every session anyway, since none is
written to disk. `0` is accepted and keeps nothing.

For MQTT 5 it is a ceiling rather than a default: a client that asks for longer
is clamped to it and told so in its CONNACK, and one that asks for nothing at
all keeps no session in the first place. Every cvmfs-bits client is 3.1.1 today.

## Running the messenger

    bits-messenger --site cern \
      --tls-cert cert.pem --tls-key key.pem \
      --enroll-tokens pairing.json \
      --revoked /var/lib/bits/revoked-nodes.json

`BITS_CONTROL_TOKEN_SECRET` (16 bytes or more) signs the tokens. Hosts connect
to `--ws-addr` (default `:8883`); the enrol and revoke endpoints listen on
`--control-addr` (default `127.0.0.1:8884`) and are meant to stay reachable from
the site's own services only. Every setting also takes an environment variable;
`--help` lists them.

`pairing.json` maps a host id to a hex pairing token of at least 16 bytes. The
administrator may not appear in it: a token under that name would enrol as the
administrator.

## Licence

Apache-2.0. See `LICENSE`, `COPYRIGHT`, `NOTICE`.
