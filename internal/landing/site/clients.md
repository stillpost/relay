---
title: "Stillpost — clients"
---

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

| Client | Platform | Source |
|---|---|---|
| Android | Native (Kotlin) | [client-android](https://github.com/stillpost/client-android) |
| Terminal | Rust / ratatui | [client-tui](https://github.com/stillpost/client-tui) |
| Linux (GTK4) | Native | [client-linux-gtk4](https://github.com/stillpost/client-linux-gtk4) |
| Linux (Iced) | Native (Rust) | [client-linux-iced](https://github.com/stillpost/client-linux-iced) |
| Linux (Qt 6) | Native | [client-linux-qt6](https://github.com/stillpost/client-linux-qt6) |
| iOS | Native (Swift) | [client-ios](https://github.com/stillpost/client-ios) |
| Windows | WinUI 3 | [client-windows](https://github.com/stillpost/client-windows) |

Ports arrive in the order above as they reach release quality. The shared
core, the protocol crate, and the conformance vectors they all build against
live in [client-core](https://github.com/stillpost/client-core) and
[protocol](https://github.com/stillpost/protocol).
