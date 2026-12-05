# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/). From 1.0 the CLI flags, scenario keys and `--json` field names do
not change in a breaking way within 1.x. Dates are tag dates. Entries come from the git history.

## Unreleased

## 1.0.9 - 2026-12-05

- No code changes. Docs and `interop/`: the SNI-routing read-limit write-up (`docs/findings/`), a `SWEEP`/`PCAP` mode in
  `interop/inspect.sh`, `interop/squid-503.sh`, the inspect and Squid results rerun with 1.0.8, `CHANGELOG.md` and `SECURITY.md`.

## 1.0.8 - 2026-12-05

- Interop scripts pin image versions (no `:latest`); results refreshed from the pinned runs.
- New `interop/personas.sh` (curl and `openssl s_client` against the personas) and `interop/firefox.sh` (Firefox with ML-KEM on and off),
  with a new fixture `firefox-classical-alert.pcap` and test.
- README: crates.io badge and a recorded quick-start GIF. `action.yml` branding.
- HAProxy and nginx inspecting the ClientHello (SNI routing in TCP mode): script, configs, results.

## 1.0.7 - 2026-12-05

- Interop with a stock OPNsense 26.7 and pfSense CE 2.7.2 under QEMU (scripts, results, a real LAN-side split capture with test).

## 1.0.6 - 2026-12-04

- Removed non-test `unwrap()` from the QUIC and pcap code: malformed input now returns an error; added a truncation/corruption test.
- **Docker image now runs as an unprivileged user** (uid 10001).
- CI: `cargo fmt --check` and `cargo audit`.
- Reproducible interop runs for Traefik, HAProxy, nginx, Apache, Caddy, Envoy (current and older versions), Squid, Tailscale
  and cloudflared; README reduced to a pitch, with the evidence table in `docs/interop.md`.

## 1.0.5 - 2026-12-04

- cargo-fuzz targets for the ClientHello parser, pcap reader and QUIC Initial; run in CI.
- **Fixed a panic in QUIC Initial parsing** when the length field was shorter than the packet number (found by fuzzing).

## 1.0.4 - 2026-12-04

- The release workflow publishes to crates.io (Trusted Publishing).

## 1.0.3 - 2026-12-04

- crates.io metadata (readme, keywords, categories, `rust-version` 1.89).
- Verified through WireGuard, Tailscale and cloudflared; Traefik HelloRetryRequest fixture and test.

## 1.0.2 - 2026-12-04

- **`strip_groups` (used by `proxy --strip-pq`) now returns an error instead of truncating** a hello that does not fit one record.
- Tests for pcap, replay and proxy.

## 1.0.1 - 2026-12-04

- Verified with OpenSSL 3.5, curl 8.23, Chromium 158 and Firefox 161; valid HRR retry fixture.

## 1.0.0 - 2026-12-04

- `quic`: decrypts QUIC v1 Initial packets and reports the ClientHello. Scenario catalog, release workflow.

## 0.x - 2026-12-04

- 0.1 `serve` with a hand-written ClientHello parser; 0.2 personas `hrr`, `reset-unknown-group`, `first-segment-only`;
  0.3 `analyze`; 0.4 `proxy`; 0.5 `run` (TOML scenarios), `replay`, Dockerfile, GitHub Action.
