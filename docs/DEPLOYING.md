# Running a Stillpost relay

A relay holds encrypted letters until their recipients collect them. It
cannot read them. Anyone can run one; people need an account on your relay to
write to your users, and relays do not forward to each other.

## Reference deployment

Stillpost currently runs at:

- Web client: <https://web.stillpost.dev> (Vercel, serving `web/dist`)
- Relay: <https://stillpost.dev> (Fly.io, region `sin`)

Addresses are `handle@stillpost.dev`. `fly.toml` in the repository is the
exact configuration: TLS is terminated by Fly's proxy, so the relay runs
`-plaintext`; TURN listens on `fly-global-services:3478` and relays through
ports 50000–50019, each published as a Fly UDP service. Fly also serves the
relay at `stillpost-relay.fly.dev`, and `web.stillpost.dev` is a Cloudflare
CNAME to `cname.vercel-dns.com` (DNS-only, so Vercel can issue its certificate).

## What you need

- A host with a public IP and a DNS name (`relay.example.org`)
- A TLS certificate for that name (Let's Encrypt is fine)
- TCP **and UDP** on the relay's port (UDP carries STUN/TURN for calls)
- Disk for letters and attachments (see quotas below)

## Run it

```sh
stillpost-server \
  -addr :8443 \
  -base-url https://relay.example.org:8443 \
  -rp-id example.org \
  -tls-cert fullchain.pem -tls-key privkey.pem \
  -turn-ip 203.0.113.10 \
  -transfer-quota 64GiB \
  -data /var/lib/stillpost
```

| Flag | Meaning |
|---|---|
| `-base-url` | The public URL clients use. It is part of the relay's signed descriptor. |
| `-rp-id` | The relay's host name: the TURN realm for calls, and the TLS certificate common name (`example.org` for `relay.example.org`). |
| `-tls-cert`, `-tls-key` | Your certificate. Without them the relay makes a self-signed one, which browsers will refuse. |
| `-turn-ip` | Public IP the TURN service relays through (calls). `-turn=false` turns calls' media relay off. |
| `-turn-listen` | Address TURN binds to (default `:3478`). On Fly: `fly-global-services:3478`, because Fly only routes UDP to a socket bound to that name. |
| `-turn-relay-bind` | Local address for relayed media sockets (default `0.0.0.0`). On Fly: `fly-global-services`. |
| `-turn-ports` | Port range for relayed media (default: the kernel picks). On Fly: `50000-50019`, matched by one published UDP service per port. |
| `-transfer-quota` | Live attachment storage per account: `500MiB`, `64GiB`, `1TiB`, or `unlimited`. Files have no size limit of their own. |
| `-store` | `sqlite` (default, durable) or `memory` (tests). |
| `-data` | Server keys and `relay.db`. **Back this up** and keep it private: it holds the relay's signing key. |
| `-plaintext` | Plain HTTP. Use only behind a proxy that terminates TLS (Fly's does); otherwise pass `-tls-cert`/`-tls-key`. |

Docker: `deploy/Dockerfile.relay`, `deploy/Dockerfile.web`, and
`deploy/docker-compose.yml` as a starting point. (These have not been built in
CI yet; check them before relying on them.)

## Discovery records (SPT/1.1 §13)

Clients find your relay through two DNS TXT records. Both are optional on
v1.0 relays, but publishing them lets v1.1 clients discover you by your
identity domain instead of a pasted endpoint.

**Forward record — on your identity domain** (the domain people type,
e.g. `stillpost.example.org`):

```
_spt1.stillpost.example.org.  TXT  "v=spt1 root=<96-hex relay SPKI> endpoint=https://relay.example.org"
```

**Reverse record — on the endpoint host** (where the relay actually
listens):

```
_spt1.relay.example.org.  TXT  "v=spt1 root=<96-hex relay SPKI> serves=stillpost.example.org label=<your relay name>"
```

The `root` value is your relay's identity fingerprint — the 96-hex
`server_id` in `GET /descriptor` — and it must be identical in both
records. The forward record carries the endpoint URL clients connect at;
the reverse record names the identity domain the endpoint serves
(`serves=`, required — a reverse record without it is ignored) and may carry
a display label. A v1.1 client looks up the forward record, parses the
endpoint, then checks the reverse record **names the identity domain back**
— if the two disagree, the client refuses the relay. A client given the
endpoint host instead reads the reverse record and then REQUIRES the forward
record on the identity domain (§13.2 step 3). Keep both records in sync when
you rotate keys. Keep `-base-url` on the **identity** host (and set `-turn-host` to the endpoint host, or call URLs keep pointing at the identity host): addresses are
`user@<identity host>`, and the relay refuses lookups for any other host.

Moving an existing relay behind an endpoint host: add the endpoint name to
the same deployment (for Fly, `fly certs add <endpoint host>`) and publish
both records, but keep the old name resolving to the relay for as long as
v1.0 clients, which have no discovery and store the address they were given,
must keep working.

## The web client

`web/dist` is a static site. Serve it over HTTPS with the headers in
`deploy/nginx.conf`. `sw.js` must not be cached:
it provides streaming video playback and a stale copy would keep an old client
alive.

Users add your relay by address, compare its fingerprint with the one you
publish, and create an account. The keys are the account; there is no separate
sign-in credential.

## Operating notes

- **Retention.** Letters and attachments are kept for 7 days unless collected
  sooner. SQLite runs with `secure_delete` on, so expired data is overwritten.
- **Quotas.** Each device's queue holds at most 10 000 items / 256 MiB
  (`QUEUE_FULL`). Attachment storage is per account (`-transfer-quota`).
- **Calls.** Media goes peer to peer when it can and through your TURN service
  when it cannot. The TURN service sees only SFrame ciphertext. Open the UDP
  port, set `-turn-ip`, and do not run it behind NAT without forwarding.
- **Restarts.** TURN credentials are signed with a per-process secret, so a
  restart ends calls in progress. Letters are unaffected.
- **Updates.** Run `govulncheck ./...` against the version you deploy, and
  read `CHANGELOG.md`.

## What the relay learns

Who is writing to whom and when, message and file sizes, and each account's
IP address while it is connected. Not content, not file names, not media keys.
Read `SECURITY.md` for the limits of this release.
