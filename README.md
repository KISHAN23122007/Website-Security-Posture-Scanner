# Website Security Posture Scanner

A cross-platform, browser-based web application with a Python backend and Python CLI for monitoring website security-configuration posture and regressions across managed sites.

## Planned capabilities

- Multi-site registration with ownership verification (DNS TXT or file-token) and explicit local lab support.
- Safe, passive configuration checks: HTTP security headers, cookie flags, TLS protocols/ciphers, certificate validity/hostname/chain/expiry, HTTP-to-HTTPS redirects, landing-page mixed content, and a small fixed list of exposed paths.
- Weighted posture scoring (distinct from CVSS v4.0) with Nginx and Apache remediation guidance.
- Individual and batch scans, daily scheduled monitoring, scan history, finding lifecycle tracking, regression alerts, printable reports, and a CI-friendly Python CLI.

## Repository guide

- `docs/` — architecture, requirements traceability, data model, security design and user documentation.
- `src/` — application source code.
- `tests/` — automated tests and expected-result fixtures.
- `lab/` — intentionally good and bad local Nginx and Apache test sites.
- `scripts/` — repeatable development, test and release scripts.
- `reports/sample-reports/` — generated sample client reports.
- `evidence/` — test evidence, screenshots and verification notes.
- `releases/` — versioned release archives and checksums.

## Non-negotiable safety rules

1. Scan external websites only after successful ownership verification, except explicitly configured local lab targets.
2. Enforce SSRF protections (URL validation, IP/redirect verification, DNS-rebinding guards, and metadata/private-range blocking outside narrow lab allowlists).
3. No exploitation, full crawling, or downloading/retaining exposed file contents.
4. Use polite request limits, timeouts and clear error handling.
5. Never store or commit secrets, cookie values, verification tokens or private client information.
6. Never claim a test passed unless it was actually run and its result recorded.

## Current state

This repository is an initial planning scaffold. It is not yet an installable scanner. Features will be marked complete only after implementation and verification.
