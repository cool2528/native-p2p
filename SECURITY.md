# Security policy

## Reporting a vulnerability

Please report suspected vulnerabilities privately through GitHub's
private vulnerability reporting for this repository
(**Security → Advisories → Report a vulnerability**), rather than opening a
public issue. Include:

- affected version/commit and platform,
- reproduction steps and impact assessment,
- any proof-of-concept code or traces (do not include private keys,
  credentials, or signaling tokens).

We aim to acknowledge reports within a week. Fixes are released as patch
versions with the fix described in the changelog; please do not publish
details until a fix is available.

## Scope notes for deployers

- Signaling is TLS by default; `--plain` is restricted to loopback
  (`127.0.0.1`, `::1`, `localhost`, and the Android emulator host alias
  `10.0.2.2`) in this codebase.
- The broker only forwards opaque, end-to-end-encrypted frames, but it can
  observe connection metadata (rooms, timing, sizes). Treat a signaling
  server as privacy-sensitive infrastructure.
- Room keys / identity seeds / TURN passwords are secrets: load them from
  the environment or OS keychain, never embed long-term credentials in
  shipped applications, and rotate them if exposed.
- Manual pairing codes carry the session PSK and ICE credentials: exchange
  them only over a private channel, as documented in
  `docs/manual-pairing.md`.
