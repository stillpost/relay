---
title: "Stillpost — clients"
section: "Clients"
---

# Clients

Stillpost clients are thin interfaces over one shared Rust core: every
protocol decision — sealing, verification, groups, calls, attachments — is
made in the core, and the conformance suite holds each port to the same
behaviour. A feature exists on a platform when the core and that port both
say so.

## Available

| Client | Platform | Status | Source |
|---|---|---|---|
| [Web](https://web.stillpost.dev) | Browser (WebAssembly) | Live | [client-web](https://github.com/stillpost/client-web) |
| macOS | Native (SwiftUI) | Live | [client-macos](https://github.com/stillpost/client-macos) |

## In development

| Client | Platform | Status |
|---|---|---|
| Android | Native (Kotlin) | _Coming soon_ |
| Terminal | Rust / ratatui | _Coming soon_ |
| Linux (GTK4) | Native | _Coming soon_ |
| Linux (Iced) | Native (Rust) | _Coming soon_ |
| Linux (Qt 6) | Native | _Coming soon_ |
| iOS | Native (SwiftUI) | _Coming soon_ |
| Windows | Native | _Coming soon_ |

Ports are built in the priority order above. Private repositories are not
linked because they are not published; they become available when their
port ships.

The protocol logic and the storage layer live in [client-core](https://github.com/stillpost/client-core) and [protocol](https://github.com/stillpost/protocol).
