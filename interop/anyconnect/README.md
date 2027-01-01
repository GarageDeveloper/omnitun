# AnyConnect interoperability tests

`./run.sh` builds an ocserv 1.3 server image (Debian's `ocserv` package)
and a Linux build of the `anyconnect-interop` example
(`crates/vpn-anyconnect/examples/anyconnect-interop.rs`), then runs every
scenario of `profiles.toml`: connect, ping the server through the tunnel,
log out. `./run.sh otp split` runs only those; `KEEP=1` keeps the server
running, `KEEP_LOGS=1` keeps the logs of the scenarios that passed
(`last-*.log`, the client's then the server's), `CARGO_BUILD_JOBS` limits
the build.

`CLIENT=openconnect ./run.sh` runs the scenarios it can with the stock
`openconnect` client instead (`stock-client.sh`, in a container of the
server image): it checks the bench itself.

Both sides run in containers on the `omnitun-anyconnect-net` network,
where the server is `vpn.omnitun.test`. One container runs a server
instance per scenario family (`servers/NN-*.conf`, on top of
`common.conf`): instance N listens on port 4400+N and its tunnel address
10.9.N.1 answers ping.

| Instance | Scenarios | What it tests |
|---|---|---|
| 01-password | `password`, `ask-username`, `flood`, `reject-password`, `reject-changed` | User name then password; 5000 large pings at once; a pinned certificate that changed |
| 02-otp | `otp`, `reject-otp` | A one-time code (HOTP) after the password |
| 03-group | `group-profile`, `group-asked`, `group-url`, `reject-group` | A group from the profile, asked, or from the address's path; each has its own routes |
| 04-certificate | `certificate-rsa`, `certificate-p256`, `reject-no-certificate`, `reject-rogue-certificate` | Certificate only, signed for by the client |
| 05-certificate-password | `certificate-password` | Certificate and password |
| 06-split | `split` | Routes, excluded routes, DNS servers and domains; an address behind the route is pinged |
| 07 to 09 | `rekey-tls12`, `rekey-tls13`, `rekey-new-tunnel` | New keys every 20 s while the tunnel is used |
| 10-restart | `connection-lost`, `reject-server-restart` | The connection's process killed: the session resumes with its cookie, without a login. The server restarted: it does not |
| 11-other-certificate | `pinned`, `trusted`, `reject-untrusted` | A certificate of no known authority: pinned, accepted by the user, refused |
| 12-session-timeout | `reject-session-timeout` | The server ends the session |
| 13-rekey-certificate | `rekey-certificate` | `rekey-new-tunnel` with a client certificate |
| 01-password | `dtls`, `dtls-flood` | Packets over DTLS |
| 14-tls-only | `tls-only` | A server without DTLS |
| 15-udp-lost | `dtls-lost` | UDP answers lost halfway: packets go over TLS again |
| 16-dtls-rekey | `dtls-rekey` | New DTLS keys while the tunnel is used |

The user is `alice`, the password `alice-password`; `make-pki.sh` makes
the certificates in `pki/` (not in git). Scenarios named `reject-*` must
fail with the error `run.sh` gives. No client output may hold the
password.

What ocserv does not do (an ASA's forms, redirects, host scan, dead
peers) is played by a fake gateway in
`crates/vpn-anyconnect/tests/fake_gateway.rs`.
