# Contributing to the Stillpost relay

The relay is the part of Stillpost that moves sealed envelopes without
being able to read them. Changes here are held to a high bar because every
relay operator — not just this project — ships this code.

## Ground rules

- **The relay never learns peer content.** Any change that would require
  decrypting a peer message, correlating recipients beyond what routing
  already requires, or retaining more metadata than the specification
  allows is out of bounds. The specification (`SPECIFICATION.md` in the
  [protocol repository](https://github.com/stillpost/protocol)) is the
  contract.
- **Backwards compatibility is a hard rule.** New operations take new
  codes; codes are never reused. Stored state is additive: schema changes
  must keep existing databases working, and no upgrade may require a
  wipe. Accounts must survive relay upgrades the way they survive a
  wiped store — by re-registration, not by data loss.
- **Fail closed, degrade gracefully.** An unknown control operation from
  an older client is an error; an unknown field is tolerated.

## Pull requests

1. Fork, branch, make the change.
2. `go test ./...` must pass, including the conformance tests.
3. Keep pull requests atomic: one behavioural change per PR.

## Reporting vulnerabilities

Do not open a public issue. Use GitHub's private vulnerability reporting
on this repository (Security tab → Report a vulnerability). See SECURITY.md.
