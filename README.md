# Omnitun

[![CI](https://github.com/GarageDeveloper/omnitun/actions/workflows/ci.yml/badge.svg)](https://github.com/GarageDeveloper/omnitun/actions/workflows/ci.yml)

One VPN client for macOS, Windows and Linux, written in Rust, for the VPNs
of many vendors.

Vendor clients can be buggy and restrictive, and each vendor needs its
own, so connecting to several companies means installing several of them.
Omnitun aims to cover as many protocols as possible from a single
application, and to add the advanced features those clients lack.

Supported protocols:

- **Fortinet SSL VPN**: password, FortiToken (code or push), SAML in the
  browser, client certificates;
- **IPsec**: IKEv2, and IKEv1 main or aggressive mode with XAuth and
  Mode-Config, as FortiClient does;
- **OpenVPN** 2.4 to 2.6 servers;
- **L2TP over IPsec**, the one built into macOS and Windows (Meraki Client
  VPN, Windows Server and the like);
- **WireGuard**;
- **AnyConnect** (experimental): Cisco Secure Client / AnyConnect SSL VPN
  and ocserv, over TLS or DTLS: password, second factor, browser login
  (SAML), groups, client certificates.

Beyond connecting:

- **VPN chaining**: a VPN can run through another one, which is automagically
  connected first if needed;
- **split mode on demand**: a VPN that takes all traffic can also be
  connected with only a list of networks through it;
- **routes by domain**: `*.corp-saas.com` through a split tunnel, or
  `*.zoom.us` kept outside a full one, whatever addresses these names
  resolve to (see [Routes by domain](#routes-by-domain));
- **several VPNs at once**, each with its own routes and DNS, with
  conflicts between them detected; a VPN can also be marked as a company
  VPN that never runs alongside another;
- automatic reconnection, folders to organize many VPNs, and a diagnostic
  report that leaves out secrets and addresses.

On macOS a menu bar app, on Windows an app in the notification area (both
in English and French) create, import and run the VPNs; `omnitunctl` does
the same from a terminal, on macOS, Windows and Linux.
It imports the VPNs of FortiClient, Viscosity, OpenVPN Connect, AnyConnect,
System Settings (Cisco IPSec and L2TP), `.ovpn` files, WireGuard `.conf`
files and AnyConnect `.xml` profiles; on Windows, those of Viscosity,
OpenVPN Connect, AnyConnect and FortiClient's SSL VPNs
(from the registry; not its IPsec VPNs yet), and the files.

> Omnitun is an independent project. It is not affiliated with or endorsed
> by Fortinet, Cisco, OpenVPN Inc., Jason A. Donenfeld (WireGuard) or any
> other vendor; their names are trademarks of their owners, used here only
> to say what Omnitun connects to. Every protocol is implemented from its
> RFCs and public documentation, and tested against open-source servers.

## Install

### Download (macOS)

Prebuilt packages, signed with a Developer ID and notarized by Apple, are
published on the GitHub Releases page:
**[download the latest release](https://github.com/GarageDeveloper/omnitun/releases/latest)**
(earlier versions are under [all releases](https://github.com/GarageDeveloper/omnitun/releases)).

The package (`Omnitun-<version>.pkg`) installs the app, the service and
`omnitunctl` with its bash and zsh completions; the app then offers updates (Sparkle) and the user decides.
macOS 14 or later.

### Download (Windows)

Windows 11 and later, x64 and ARM64: `Omnitun-<version>-x64.msi` and
`Omnitun-<version>-arm64.msi` on the same Releases page. The Windows
versions are pre-releases for now:
**[download 0.5.3](https://github.com/GarageDeveloper/omnitun/releases/tag/v0.5.3)**.
The installer is not signed yet, so SmartScreen warns before running it
("More info", then "Run anyway").

It installs the service (`omnitund`, started at boot), the engine, the
Omnitun app (Start menu, and the notification area at sign-in),
`omnitunctl` (on the PATH) and Wintun's driver DLL into
`C:\Program Files\Omnitun`; the app then offers updates (WinSparkle) and
the user decides. It creates the `omnitun` group with the user
who installed it: other users are added with
`net localgroup omnitun <user> /add` (they take effect at their next
sign-in). The service's log is `C:\ProgramData\Omnitun\omnitund.log`
(administrators only). Client certificates come from the personal
certificate store: open a `.p12` file, or
`certutil -user -importpfx file.p12`, then `omnitunctl identities`. For
PowerShell completions, add
`omnitunctl completions powershell | Out-String | Invoke-Expression` to
`$PROFILE`.

### From source

Rust 1.95 or later is needed; on Linux, also `pkg-config` and the D-Bus
headers (`libdbus-1-dev` on Debian and Ubuntu). At run time on Linux,
`omnitunctl` needs the D-Bus library (`libdbus-1-3` on Debian and Ubuntu,
installed with `libdbus-1-dev`) for the Secret Service keyring. The macOS
app also needs Xcode 16.
See [apple/README.md](apple/README.md) for the app and the package.

```sh
cargo build --release
# The daemon and the engine in a folder only root can change (the daemon
# refuses to start otherwise).
sudo install -o root -m 755 target/release/omnitund target/release/omnitun-engine /Library/PrivilegedHelperTools/   # macOS
# Linux: sudo install -o root -m 755 target/release/omnitund target/release/omnitun-engine /usr/local/sbin/
sudo install target/release/omnitunctl /usr/local/bin/

# Only members of the omnitun group drive the daemon.
sudo dseditgroup -o create omnitun && sudo dseditgroup -o edit -a "$USER" -t user omnitun   # macOS
# Linux: sudo groupadd --system omnitun && sudo usermod -aG omnitun "$USER" (then log in again)

# The engines run as the _omnitun account, without a shell or a home; the
# daemon does not start without it.
# macOS: create it as the package does (the dscl block of
# apple/pkg/scripts/postinstall).
# Linux: sudo useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin _omnitun

# macOS. The log names servers and accounts: root and the administrators.
sudo touch /var/log/omnitund.log && sudo chown root:admin /var/log/omnitund.log && sudo chmod 640 /var/log/omnitund.log
sudo cp packaging/com.root42.omnitun.daemon.plist /Library/LaunchDaemons/
sudo launchctl bootstrap system /Library/LaunchDaemons/com.root42.omnitun.daemon.plist
# Linux (systemd-resolved required)
sudo cp packaging/omnitund.service /etc/systemd/system/ && sudo systemctl enable --now omnitund
```

On Windows, `packaging\windows\build-msi.ps1` builds the installer (see
its header for the tools it needs; the "Windows installers" workflow builds
both and attaches them to a release; `apple/release.sh --publish` then
runs `packaging/windows/appcast.sh`, which signs them with Sparkle's key and
attaches `appcast-windows.xml`, and `packaging/windows/winget.sh`
writes the winget manifests to submit); to try the service from a build, run
`target\debug\omnitund.exe --allow-writable-binaries` in an
administrator terminal, with `wintun.dll` (from wintun.net) next to it.

To try it without installing (the `_omnitun` user only exists after the
package):
`sudo OMNITUN_SOCKET=/tmp/omnitund.sock target/debug/omnitund --group staff --engine-user nobody --allow-writable-binaries`,
then `OMNITUN_SOCKET=/tmp/omnitund.sock target/debug/omnitunctl connect paris`.

## Use

Profiles live in `~/.config/omnitun/profiles.toml`
(`%APPDATA%\omnitun\profiles.toml` on Windows); see
[examples/profiles.toml](examples/profiles.toml).

```sh
omnitunctl import forticlient --write      # FortiClient's VPNs (Windows: SSL VPNs)
omnitunctl secret set paris                # password in the Keychain or Credential Manager (optional)
omnitunctl connect paris branch            # two tunnels side by side
omnitunctl status                          # uptime, gateway, DNS, drops, traffic
omnitunctl watch                           # follows state changes
omnitunctl log paris --since 2h -f         # the service log (administrators)
omnitunctl diagnose -o report.txt          # a report to share, without secrets or addresses
omnitunctl disconnect --all
omnitunctl app restart                     # relaunch the menu bar app; the VPNs stay up (macOS)
omnitunctl duplicate paris --name paris-test  # a copy to try other settings
```

### What goes through the VPN

The Network tab of Manage VPNs offers three modes; in `profiles.toml`:

| Mode | Keys |
| --- | --- |
| As the gateway decides | no `full_tunnel`; `extra_routes` add networks to those the gateway announces |
| Everything through the VPN | `full_tunnel = true`; `excluded_domains` stay outside |
| Only these networks (split tunnel) | `full_tunnel = false` and `routes = [...]`, which replace the gateway's networks, or `extra_routes = [...]` on top of them |

`split_routes` offer a split mode besides, chosen when connecting (the
menu's "Connect in Split Mode", `omnitunctl connect --split`): only those
networks go through the VPN for that connection.

```toml
# A split tunnel, whatever the gateway announces.
full_tunnel = false
routes = ["10.20.0.0/16", { domain = "*.corp.example", note = "Intranet" }]
```

### Routes by domain

A route list (`routes`, `split_routes`, `extra_routes`) may hold
domains besides networks; `excluded_domains` keeps names outside a full
tunnel. `crm.example` is that name only, `*.corp-saas.com` that domain and
every name under it.

```toml
split_routes = ["10.20.0.0/16", { domain = "*.corp-saas.com", note = "CRM" }]
excluded_domains = ["*.zoom.us", { domain = "*.teams.microsoft.com", note = "Teams" }]
```

An AnyConnect gateway may name such domains itself (Cisco's dynamic split
tunneling, Meraki's Dynamic Client Routing). They are followed only with
`gateway_domains = true` in the profile, or the option in its Network tab;
otherwise the app lists them, and the log says that there are some. Names
under each of them are covered too. A rule that would take names of
another connected VPN is ignored.

Only a connection with such domains runs a DNS proxy (unprivileged, as
the engines): the system resolver sends it the names under those domains,
it relays them to the resolvers that answered before (the tunnel's for its
own domains, otherwise those in place before the VPN, so DNS filtering by
an antivirus goes on), and has the addresses of each answer routed before
returning it: through the tunnel, or outside it, for at least 10 minutes.
`omnitunctl status` counts them. If the proxy fails, the DNS goes back to
how it is without it. Limits:

- names resolved by an application on its own (DNS over HTTPS in a
  browser, iCloud Private Relay) get no route; the proxy tells Firefox to
  keep the system's DNS;
- names kept outside a full tunnel are resolved by the local network's DNS:
  on a network you do not trust, whoever answers for them chooses addresses
  that then stay outside the VPN, for an hour at most;
- an address shared by several names (a CDN) follows the first rule that
  routed it;
- IPv4 only: routed names get no IPv6 address;
- through the tunnel, the gateway must accept those destinations (a
  WireGuard peer with `AllowedIPs = 0.0.0.0/0`, IPsec traffic selectors
  that cover them); outside a full tunnel, only public addresses.

### Web logins (SAML) and passkeys

When the gateway logs you in on a web page, the page opens in a place that
depends on the VPN and on the system:

| VPN | Where | The page opens in | Passkeys |
|---|---|---|---|
| Fortinet | app and `omnitunctl` | your default browser, whichever it is | as in that browser |
| AnyConnect | macOS app, at first | a window of Omnitun | **no** |
| AnyConnect | macOS app, "Open in Google Chrome" (or Edge, Brave, Chromium) | that browser, in a window of its own | **yes** |
| AnyConnect | Windows app | a window of Omnitun (Microsoft Edge WebView2) | expected, not tested yet |
| AnyConnect | `omnitunctl` on macOS and Linux | the first installed of Chrome, Edge, Brave and Chromium; required | yes |
| AnyConnect | `omnitunctl` on Windows | not supported: use the app | |

So **on macOS, a passkey for an AnyConnect VPN takes Chrome, Edge, Brave or
Chromium**. Without one of them, the login still works in Omnitun's window
with the other methods: password, code, approval on a phone.

- **Why not Safari or Firefox:** an AnyConnect gateway leaves the result of
  the login in a cookie of the browser. Omnitun can only read it from a
  browser made from Chromium, which it starts itself and talks to through a
  private channel. Fortinet gateways send the result back to Omnitun, so any
  browser does.
- **The browser is installed by you**, Omnitun brings none. Chrome is the one
  tested so far; the others work the same way. The app shows a
  button for the first two it finds, and remembers your choice for each VPN;
  "Use Omnitun's Window" goes back.
- **It is not your usual browser session:** the window uses a profile kept
  for this VPN alone, without your accounts, extensions or saved passwords.
  The first login is a complete one; the next ones are shorter as long as the
  identity provider keeps you signed in. Passkeys kept only in your usual
  browser profile are not there. A passkey on a phone, through the QR code,
  works (Bluetooth on).
- **To forget these sessions:** "Forget the Sessions" in the app's settings,
  or `omnitunctl secret forget-logins`. Deleting a VPN forgets its own. On
  Windows nothing is kept: each login is a complete one.

### Shell completions

`omnitunctl completions bash|zsh|powershell` prints a script that completes the
subcommands, the options, the files, and the profile names (read from the
profiles file, the one given with `--config` included). The macOS package
installs both: zsh finds `/usr/local/share/zsh/site-functions/_omnitunctl`
once `compinit` runs in `.zshrc`, and bash-completion 2 (Homebrew's
`bash-completion@2`) loads `/usr/local/share/bash-completion/completions/omnitunctl`.
On Windows, add
`omnitunctl completions powershell | Out-String | Invoke-Expression` to
`$PROFILE`. From source, or on Linux:

```sh
omnitunctl completions zsh > "${fpath[1]}/_omnitunctl"   # a folder of your fpath you can write to
mkdir -p ~/.local/share/bash-completion/completions
omnitunctl completions bash > ~/.local/share/bash-completion/completions/omnitunctl
```

## Architecture

```
 user                                 root (SYSTEM on Windows)
┌──────────────────┐  Unix socket   ┌────────────────────────────────────────┐
│ app, omnitunctl  │  JSON lines    │ omnitund                               │
│  TOML profiles   │ ─────────────▶ │  Manager ── Registry (conflicts)       │
│  Keychain        │ ◀───────────── │   │                                    │
│  browser (SAML)  │ prompts, state │   ├─ session "paris"  ─ omnitun-engine │
└──────────────────┘                │   │     utun4 · routes · split DNS     │
                                    │   ├─ session "branch" ─ omnitun-engine │
                                    │   │     utun5 · routes · split DNS     │
                                    │   └─ …                                 │
                                    └────────────────────────────────────────┘
```

On Windows the socket is a named pipe, the tun interfaces are Wintun's,
and the service keeps them: each engine gets its packets over a pipe.

| Crate | Role |
|---|---|
| `vpn-core` | `Engine` trait, `TunnelSettings`, profiles, `Prompter`, IPC protocol |
| `vpn-platform` | One tun interface per session, routes, split DNS, conflict registry (macOS, Linux, Windows) |
| `vpn-transport` | Local channels between the service and its clients: Unix sockets, or named pipes with an ACL on Windows |
| `vpn-fortissl` | Fortinet SSL VPN: portal login, XML configuration, PPP over TLS |
| `vpn-ipsec` | IKEv1 and IKEv2 initiators, ESP in user space (UDP 4500) |
| `vpn-openvpn` | OpenVPN client (TLS mode, `dev tun`): TLS control channel (tls-auth, tls-crypt, tls-crypt-v2), AES-GCM / ChaCha20-Poly1305 data channel, renegotiation |
| `vpn-l2tp` | L2TP over IPsec (RFC 3193): transport mode IPsec SA, L2TP tunnel and session, PPP (PAP, CHAP, MS-CHAPv2, IPCP) |
| `vpn-wireguard` | WireGuard client (one peer) on boringtun |
| `vpn-anyconnect` | AnyConnect SSL VPN client (Cisco, ocserv): XML login forms, CSTP tunnel over TLS, DTLS 1.2 |
| `vpn-tls` | Shared by the TLS engines: client certificates whose key stays with the user (the client signs), P-521, the gateway's certificate check, HTTP requests |
| `daemon` → `omnitund` | Privileged service (root, or SYSTEM as a Windows service): sessions, reconnection, conflicts, tunnel interfaces, routes and DNS; no protocol code |
| `engine` → `omnitun-engine` | One connection attempt (TLS, SAML, IKE, ESP…), started by the daemon as the `_omnitun` user in a sandbox; on Windows as LocalService with a restricted token, at low integrity, in a job object |
| `vpn-client` | Shared user side: profiles, Keychain or Credential Manager, talking to the daemon, imports |
| `vpn-ffi` | Swift bindings of `vpn-client` (UniFFI) for the macOS app |
| `cli` → `omnitunctl` | Command-line client |
| `apps/windows` | The Windows app (Tauri 2): window, notification area menu, VPN editor, WinSparkle updates |

Principles:

- **Independent engines behind one trait.** Each protocol implements
  `connect → run → disconnect` and exchanges IP packets over channels; it
  knows nothing of tun interfaces or routes.
- **Privilege separation.** Only `omnitund` runs as root, and it contains
  no protocol code: engines run unprivileged and sandboxed. Secrets stay in
  the user's Keychain, Credential Manager on Windows (OpenVPN keys excepted,
  see Limitations) and reach an
  engine only when it asks; one-time codes are never stored. The SAML browser opens in the user's session.
- **Several VPNs at once.** Each session has its own tun interface, routes
  and DNS resolver (a dedicated `scutil` key on macOS, NRPT rules on
  Windows, per-link DNS with `resolvectl` on Linux). The registry refuses what would divert another
  session's traffic (two full tunnels, the same route, the same DNS
  domain) and warns about partial overlaps. Each gateway keeps a host route
  through the physical interface. A VPN can also run *through* another one
  (chaining), or be marked as a company VPN that never runs alongside
  another.
- **Reconnection.** A tunnel that drops is started again (5 attempts,
  exponential backoff) with the secrets kept in memory for the session.

## Development

What CI checks (clippy and the tests on Linux, macOS and Windows; the
Windows app's with `--manifest-path apps/windows/Cargo.toml`):

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo deny check licenses
```

`cargo test -p vpn-ipsec` tests one crate, `cargo test -p vpn-ipsec eap`
the tests whose name contains `eap`. The app's text is in English and
French: a new string needs its entry in
`apple/Resources/fr.lproj/Localizable.strings`, and in the Windows app's
`apps/windows/ui/*.js` and `tr()` calls. See
[apple/README.md](apple/README.md) to build the app.

The tests are unit tests and loopback tests against fake gateways. The
`interop/` folders run the engines against real servers
in Docker: strongSwan 5.9 (IKEv1, IKEv2), OpenVPN 2.6, strongSwan + xl2tpd
+ pppd (L2TP), the Linux kernel's WireGuard and ocserv 1.3 (AnyConnect); `interop/service` installs
the service under systemd as described above and connects through it.
Each has a README.

## Limitations

- No IPv6 inside the tunnels. A full tunnel blocks IPv6 (reject routes for
  `::/1` and `8000::/1` on the tunnel interface), so applications fall back
  to IPv4 instead of leaving outside the tunnel; a split tunnel leaves IPv6
  on the local network.
- IKEv1: pre-shared keys only (no certificates). Aggressive mode exposes
  the group PSK to an offline dictionary attack: it must be long and
  random.
- IKEv2: no IKE SA rekey (the client reconnects before it ends), no IKE
  fragmentation, no MOBIKE. With EAP and a gateway authenticated by a group
  PSK, anyone holding the PSK can capture MSCHAPv2 answers: prefer the
  gateway's certificate.
- Certificates: no revocation check (CRL, OCSP).
- Client keys: RSA (2048 to 4096 bits), ECDSA P-256, P-384 and P-521, and
  Ed25519; for IKEv2, RSA, P-256 and P-384 only. The macOS Keychain and the
  Windows certificate store do not sign with Ed25519: keep the key in the
  profile.
- Fortinet SSL VPN: no DTLS, no host check. During a browser (SAML)
  login, up to 5 minutes, a web page open in the browser could send the
  local listener a session of another account; finish the login without
  browsing elsewhere.
- OpenVPN: no browser login (WEB_AUTH), no CBC ciphers, no static key
  mode, no `dev tap`, no tls-crypt-v2 key inside a `<connection>` block;
  compressed packets from the server are dropped (VORACLE). The client key
  and the tls-auth, tls-crypt or tls-crypt-v2 key of a profile are kept in
  `profiles.toml` (readable by the user only), as in the `.ovpn` file it
  came from: do not sync or share that file.
- AnyConnect: passkeys depend on the browser (see [Web logins (SAML) and
  passkeys](#web-logins-saml-and-passkeys)). DTLS 1.2 with
  AES-GCM only (TLS otherwise), no host scan (posture), no IPsec (IKEv2)
  servers, no gateway older than the XML login forms. A gateway that binds
  sessions to a key (STRAP, as Meraki MX do) needs TLS 1.3. Tested against
  ocserv and a Meraki MX, not against an ASA. A backup server
  of a profile is not tried. Some gateways only answer clients with
  a name they know: "Client Name" in the VPN's advanced options, or
  `user_agent` in `profiles.toml`, changes ours.
- L2TP: the group PSK authenticates the server, and only MS-CHAPv2 proves
  that it knows the password. PAP (off unless the profile asks for it, as
  Meraki needs) sends the password in clear inside IPsec; once a server
  has proved itself with MS-CHAPv2, its profile accepts nothing weaker.
- A reconnection that needs a code or a browser login needs the app
  running. A client certificate signs each renegotiation and reconnection
  from the app, or from `omnitunctl connect`, which then stays in the
  foreground.
- Windows: the installer and the binaries are not signed yet; FortiClient's
  IPsec VPNs are not imported.
- Linux: command line only, and the engines are not sandboxed yet.

## Security

Please report vulnerabilities privately through GitHub's
[security advisories](https://github.com/GarageDeveloper/omnitun/security/advisories/new),
not in public issues.

## License

Free software, under the MIT license ([LICENSE-MIT](LICENSE-MIT)) or the
Apache License 2.0 ([LICENSE-APACHE](LICENSE-APACHE)), at your option.
The licenses of the third-party components are produced by
`scripts/third-party-notices.sh` and shipped with the app.

Unless you state otherwise, any contribution you submit for inclusion in
Omnitun is dual licensed as above, without any additional terms.
