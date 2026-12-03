# Security

## Status

Stillpost and the SPT/1 protocol have **not** had an independent
cryptographic or security review. Treat this relay as early software for
evaluation. If you operate a relay for other people, read
`docs/DEPLOYING.md` first and assume every advisory applies to you.

The relay is designed so that it cannot decrypt peer-message content: it
sees sealed envelopes, account registrations, and routing metadata, and
nothing more. Its security surface is therefore the control plane
(registration, manifests, prekeys, directory), the transport, and the
availability of the service.

## Reporting a vulnerability

Please do not open a public issue. Use GitHub's **private vulnerability
reporting** on this repository (Security tab → Report a vulnerability).

Include a description, the version or commit, and steps to reproduce. You
will get an acknowledgement within 7 days. We ask for 90 days before
public disclosure and will credit you unless you prefer not to be named.

## What is in scope

- Control-plane authentication and authorisation: device manifests,
  registration, re-registration, revocation, pairing.
- Envelope routing: replay protection, expiry, queue isolation, quota
  enforcement.
- The web-push wake-up path and the landing page served at the root.
- Anything that would let the relay (or someone standing in for it) learn
  or corrupt peer content.

## Out of scope

- Compromised endpoints.
- Denial of service by sheer volume (mitigated operationally; report
  logic flaws, not floods).
- Traffic analysis by a network observer between sender and relay.
