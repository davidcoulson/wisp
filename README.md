> **This is a fork of [zen1f/wisp](https://github.com/zen1f/wisp)** (GPL-3.0, same licence). It adds failover between direct UDP and WebSocket, an internal-network check, split DNS by domain, auto-connect and start at login, a native macOS menu panel, a tabbed settings window, the helper as a Login Items background item, and signed self-updates. Releases here are built for Apple Silicon Macs only.

# Wisp

English | [简体中文](README.zh-CN.md)

Native macOS menu bar WireGuard client with optional embedded `wstunnel` WebSocket tunneling, built as a lightweight desktop UI paired with an isolated privileged helper daemon.

## Features

- **Dual-Mode Transport**: Runs native WireGuard over UDP by default and switches to WebSocket tunneling (embedded [erebe/wstunnel](https://github.com/erebe/wstunnel) `v11.1.0`, `ring` TLS backend) on demand from the menu bar.
- **Native AppKit UI & Live Transfer Rates**:
  - Displays 1-second kernel-sampled upload/download speeds in the dropdown menu and optionally beside the menu bar icon (toggleable and persisted).
  - Native translucent dialogs for managing multiple WireGuard profiles (including standard `.conf` import) and WebSocket tunnel settings; local loopback UDP ports are allocated ephemerally.
  - 4-state `@2x` Retina template icons (`Off`, `Connecting`, `ConnectedUdp`, `ConnectedWs`) adapting automatically to macOS light and dark menu bars.
- **Loop-Free Routing & Deterministic Cleanup**: Supports split-tunnel and full-tunnel (`0.0.0.0/0` expanded into `0.0.0.0/1` + `128.0.0.0/1` with an automatic `/32` bypass route via the physical default gateway for the outer server IP). All `utun` routes are removed on disconnect or exit via RAII `Drop`.
- **Strict Dependency Isolation**: `Wisp` (~1.3 MB) links zero `tokio`, `boringtun`, `tun`, `wstunnel`, or `rustls` crates; `wisp-helper` (~8.2 MB) links zero GUI or `toml` crates. Targets **macOS 12.0+**.

## Workspace Layout

```text
wisp/
├── Cargo.toml                  # Workspace root and shared release/edition settings
├── .cargo/config.toml          # macOS deployment target (12.0)
├── rustfmt.toml
├── conf/
│   ├── config.toml.example     # Sample TOML configuration
│   └── wg0.conf.example        # Sample WireGuard .conf (with wstunnel comment extensions)
├── assets/                     # AppIcon and 4-state menu bar SVG/RGBA assets
├── Makefile                    # Builds wisp-app and wisp-helper separately, signs Wisp.app, and packages .dmg
│
├── wisp-helper-ctl/            # Helper control plane (sync Client, feature-gated async Server, private wire protocol)
│   └── src/
│       ├── lib.rs              # Public facade (Client, Server/SessionHandler, runtime models)
│       ├── model.rs            # ServerStatus, ServiceStatus, TrafficSpeed, Snapshot, SessionSpec
│       ├── client.rs           # Client (helper status probing, install/update/uninstall, session control)
│       ├── server.rs           # Async Server and SessionHandler (tokio + SIGTERM/SIGINT shutdown)
│       └── wire.rs             # Private JSON control frames and system path constants
│
├── wisp-helper/                # Privileged background LaunchDaemon (binary: wisp-helper)
│   └── src/
│       ├── main.rs             # --version / rustls + tracing + Tokio entrypoint
│       ├── log_time.rs         # Local-timezone ISO 8601 tracing timer
│       ├── state.rs            # StateStore
│       ├── session.rs          # SessionManager and ActiveSession (implements SessionHandler)
│       └── transport/
│           ├── mod.rs
│           ├── wstunnel.rs     # Embedded wstunnel::Client
│           └── wireguard/
│               ├── mod.rs      # wireguard::Metrics (1s speed sampling) and Engine
│               └── tun.rs      # macOS utun device and route RAII guard
│
└── wisp-app/                   # Native macOS menu bar application (binary: wisp)
    └── src/
        ├── main.rs             # --version / --import / SimpleLogger / AppKit entrypoint
        ├── config.rs           # Independent AppConfig persistence, TryFrom<&AppConfig> for SessionSpec, ProfileStore
        ├── controller.rs       # Controller implementing view handler traits
        └── views/
            ├── mod.rs
            ├── i18n.rs         # Static bilingual message catalogs and NSLocale detection
            ├── icon.rs         # StatusIcon and IconState
            ├── menu.rs         # MenuBarView, LogKind, and ConnectionHandler
            ├── form.rs         # Native AppKit translucent form controls and dialogs
            ├── profile_dialog.rs
            └── wstunnel_dialog.rs
```

## Build & Bundle

Requires macOS with Xcode Command Line Tools and Rust 1.85+ (Edition 2024):

```bash
# Run Clippy lints and unit tests across all workspace crates
make lint
make test

# Build release binaries separately, sign target/Wisp.app, and package target/dist/*.dmg + .sha256
make dmg

# Build only target/Wisp.app (without .dmg) or build and launch directly
make app
make run

# Build and package both Apple Silicon (arm64) and Intel (x86_64) .dmg images
# (requires: rustup target add aarch64-apple-darwin x86_64-apple-darwin)
make dmg-all

# Verify minimum macOS deployment target (12.0) and binary versions
vtool -show-build target/Wisp.app/Contents/MacOS/Wisp
target/Wisp.app/Contents/MacOS/Wisp --version
target/Wisp.app/Contents/MacOS/wisp-helper --version
```

Launch the bundle directly or open the `.dmg` and drag `Wisp.app` into `/Applications` (for downloaded unnotarized builds, run `xattr -cr /Applications/Wisp.app` once before launching):

```bash
open target/Wisp.app
```

## Usage

1. **Install or Update the Helper Service**
   - On first launch (or after a helper version / plist update), the menu bar reports that installation or an update is required and disables **Connect**.
   - Click **Install Helper Service...** (or **Update Helper Service...**) and authorize once to deploy and start `io.coulson.wisp.helper`.
2. **Import a WireGuard Profile**
   - Click the Wisp menu bar icon → **WireGuard Profiles...** → **Import .conf...**, pick a standard `.conf` file, and click **Apply**.
   - Optional `# wstunnel_*` comment directives in `.conf` files are recognized on import:
     ```ini
     # wstunnel_url = wss://your.ddns.com:8443
     # wstunnel_prefix = MySecretPath2026
     # wstunnel_remote_addr = 127.0.0.1:51820
     # wstunnel_enabled = true
     # wstunnel_failover = true
     # internal_host = 10.0.0.1 gw.internal.example.com
     ```
   - CLI import is also supported:
     ```bash
     ./target/Wisp.app/Contents/MacOS/Wisp --import /path/to/wg0.conf
     ```
3. **Configure WebSocket Tunneling & Menu Bar Speed (Optional)**
   - Open **WebSocket Settings...** to configure the server URL, HTTP upgrade path prefix, remote WireGuard target (`127.0.0.1:51820` on the same host, or an internal `host:port`), and TLS certificate verification, then toggle **Enable WebSocket Tunnel**.
   - Toggle **Show Speed in Menu Bar** to show or hide live transfer rates beside the status icon.
4. **Paths**
   - User configuration & profiles: `~/Library/Application Support/Wisp/`
   - Core tunnel log (English, local timezone): `~/Library/Logs/Wisp/tunnel.log`
   - Menu bar app log (English, local timezone): `~/Library/Logs/Wisp/app.log`
   - Privileged helper (`io.coulson.wisp.helper`):
     - `/Library/PrivilegedHelperTools/io.coulson.wisp.helper`
     - `/Library/LaunchDaemons/io.coulson.wisp.helper.plist`
   - Uninstall: click **Uninstall Helper Service...** when the helper is ready to stop any active tunnel and remove the system helper files.

## Failover & Internal Network Detection

- **Failover** (`# wstunnel_failover = true`, or the switch in the WebSocket settings): Wisp tries the direct UDP `Endpoint` first and moves to the WebSocket tunnel when a handshake stays unanswered for 6 seconds. It tries direct UDP again every 5 minutes and after each network change. Addresses and routes stay the same, so open connections survive. Both ways must lead to the same WireGuard server.
- **Internal network detection** (`# internal_host = <IPv4 address> <host name>`, repeatable): before connecting, Wisp asks the DNS servers of the current network for the name of that address. If any of them returns the given name, you are on the internal network and Wisp opens no tunnel connection at all. It asks again after each network change and disconnects when you arrive on the internal network; it reconnects after you leave only when the tunnel is set to connect automatically. No answer counts as external. Implemented on macOS and, through `/etc/resolv.conf`, on Linux.
- **Automatic connection** (**Connect automatically and stay connected** in the tunnel settings): Wisp connects the tunnel when it starts and again after a connection loss or network change. Failed attempts repeat after 10 seconds, then more slowly, up to every 5 minutes. Disconnecting the tunnel yourself pauses this until you connect it again or restart Wisp. On macOS, **Start Wisp at login** in the general settings makes it always on.
- **DNS for single domains** (`DNS = 10.0.0.1, ~home.example`, also in the tunnel settings): with at least one `~` entry, only the listed domains and their subdomains use the DNS servers of the tunnel, and all other names keep using the DNS of the current network. Without one, all names use the tunnel. An entry without `~` is a search domain as well. Implemented on macOS.
- **Menu bar icon**: a dimmed W means not connected, a shield with a W means connected over direct UDP, and a shield with a cloud means connected over WebSocket.
- **Keys on macOS**: private keys, preshared keys and HTTP headers are stored in the login Keychain and existing profile files are migrated on first start. With an ad-hoc signed build, macOS asks for access to them again after each update.

---

## WebSocket Tunneling (`wstunnel`) & Server Setup

### What is `wstunnel`?

[wstunnel](https://github.com/erebe/wstunnel) is an open-source tunneling tool (written in Rust) that encapsulates UDP/TCP traffic inside WebSocket (`wss://`) or HTTP/2 (`https://`) streams. Wisp embeds the official `wstunnel` client (`v11.1.0`, `ring` TLS backend) so you can carry WireGuard UDP packets over standard HTTPS/WebSocket ports when corporate or public firewalls block or throttle UDP:

```text
Wisp (WireGuard) -> 127.0.0.1:<ephemeral UDP> -> embedded wstunnel client
  --[wss:// TLS]--> wstunnel server -> WireGuard server (UDP 51820)
```

Direct UDP mode requires only a standard WireGuard server. If you want to use Wisp's WebSocket tunneling mode, deploy a `wstunnel` server alongside (or in front of) your WireGuard server.

### Deploying the `wstunnel` Server

Download a prebuilt binary from [erebe/wstunnel Releases](https://github.com/erebe/wstunnel/releases) or use the official container image (`ghcr.io/erebe/wstunnel`):

**Option 1: Standalone binary (same host as WireGuard on UDP `51820`)**

```bash
wstunnel server wss://[::]:8443 \
  --websocket-mask-frame \
  --restrict-to 127.0.0.1:51820 \
  --restrict-http-upgrade-path-prefix MySecretPath2026
```

**Option 2: Docker**

```bash
docker run -d --name wstunnel --restart unless-stopped \
  --network host \
  ghcr.io/erebe/wstunnel:v11.1.0 \
  server wss://[::]:8443 \
  --websocket-mask-frame \
  --restrict-to 127.0.0.1:51820 \
  --restrict-http-upgrade-path-prefix MySecretPath2026
```

> Always configure `--restrict-to` and `--restrict-http-upgrade-path-prefix` on public servers so your `wstunnel` instance cannot be abused as an open relay.

### TLS & Parameter Mapping

- **Frame masking**: Wisp masks its WebSocket frames, as RFC 6455 requires of clients. Start `wstunnel server` with `--websocket-mask-frame`; without it, no traffic passes.
- **TLS certificates**: `wstunnel server wss://...` uses a built-in self-signed certificate by default (turn off **Verify TLS Certificate** in Wisp; custom HTTP headers then stop working, because anyone in between could read them). For trusted CA certificates (e.g. Let's Encrypt), either pass `--tls-certificate /path/to/fullchain.pem --tls-private-key /path/to/privkey.pem` to `wstunnel server`, or terminate TLS in Caddy/Nginx and proxy to `wstunnel server ws://127.0.0.1:8443`, and keep **Verify TLS Certificate** enabled in Wisp (the default).
- **Cross-host / container WireGuard**: If WireGuard runs on another host or container instead of `127.0.0.1:51820`, update both `--restrict-to` on the server and **Remote WireGuard Address** in Wisp to that reachable `host:port`.

| `wstunnel server` Option | Wisp Setting | `.conf` Comment Directive |
| :--- | :--- | :--- |
| Listening address (`wss://[::]:8443`) | **Server URL** (`wss://your.domain.com:8443`) | `# wstunnel_url` |
| `--restrict-http-upgrade-path-prefix` | **Path Prefix** (`MySecretPath2026`) | `# wstunnel_prefix` |
| `--restrict-to` | **Remote WireGuard Address** (`127.0.0.1:51820`) | `# wstunnel_remote_addr` |
| Trusted CA cert vs. built-in self-signed | **Verify TLS Certificate** (`true` / `false`) | `# wstunnel_tls_verify` |
| - (needs a direct `Endpoint` for the same server) | **Try direct UDP first, WebSocket if it fails** | `# wstunnel_failover = true` |
| Headers required by a proxy in front (e.g. Cloudflare Access) | **HTTP Headers** (`Name: Value \| Name: Value`) | `# wstunnel_header = Name: Value` (repeatable) |

## Versioning & Release Policy

Wisp uses a two-layer SemVer strategy—external releases are anchored to `wisp-app`, while internal crates bump independently on demand:

- **`wisp-app/Cargo.toml` (canonical release version)**: Defines the Git tag (`X.Y.Z`, no `v`), `Info.plist` `CFBundleShortVersionString` (`CFBundleVersion` uses the Git commit count), `.dmg` filename, and GitHub Release version. Every release bumps `wisp-app`; `scripts/release.sh` then builds it on a Mac over SSH, signs the disk image, pushes the matching tag and publishes the Apple Silicon `.dmg`, its `.sha256` and its Ed25519 signature `.sig`. The app looks for a newer release once a day (switch in Settings → General) and from the menu, and installs only a download whose signature matches the built-in key.
- **`wisp-helper/Cargo.toml` (daemon version)**: Intentionally decoupled from the Git tag. Bump only when WireGuard, `wstunnel`, routing, daemon logging, or control-plane behavior changes so the menu bar prompts for a one-click helper update.
- **`wisp-helper-ctl/Cargo.toml` (control-plane version)**: Bump only on IPC wire protocol or `LaunchDaemon` plist template changes, and bump both `wisp-helper` and `wisp-app` alongside it.

| Change Scope | `wisp-app` & Git Tag & DMG | `wisp-helper` | `wisp-helper-ctl` | Upgrade Experience |
| :--- | :--- | :--- | :--- | :--- |
| UI / app logging / packaging only | Bump | Unchanged | Unchanged | Drop-in app replacement, no admin prompt |
| `wisp-helper` tunnel / routing / logs | Bump | Bump | Unchanged | Menu bar prompts for one-click helper update |
| `wisp-helper-ctl` protocol / plist | Bump | Bump | Bump | Menu bar prompts for one-click helper update |

Record the component version matrix in annotated release tags for traceability:

```bash
git tag -a v1.0.1 -m "v1.0.1 (app 1.0.1 / helper 1.0.0 / ctl 1.0.0): <summary>"
```

## License

Licensed under the [GNU General Public License v3.0](LICENSE) (`GPL-3.0-only`).
