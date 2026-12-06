# Architecture — initial design workspace

This document is a design workspace, not a claim that implementation is complete. Finalize the architecture during the Day 1 design milestone.

## Confirmed product direction

Build a **cross-platform browser-based web application with a Python backend and Python CLI**.

- **Explicitly in scope:** a browser-accessible dashboard for desktop browsers, backed by a Python scanning service, shared database, daily scheduler, printable reports, and a Python CLI.
- **Explicitly out of scope:** an npm/Node CLI, desktop application wrappers (e.g., Electron, Tauri), and native Android/mobile applications.

## Core components

1. **Backend security-scanning service:** site registry, ownership verification gate, SSRF guardrails, safe scan coordinator, check modules, scoring engine, and regression detector.
2. **Browser-based dashboard:** light corporate UI for managing sites, triggering individual/batch scans, inspecting scan coverage and finding details, viewing history trends, and opening printable reports (provisional palette, pending validation: navy `#172B4D`, blue `#2563EB`, teal `#0D9488`, background `#F5F7FA`).
3. **Database:** persistence for `sites`, `scans`, `check_results`, `finding_observations`, and supporting records (`ownership_challenges`, `scan_batches`, `scan_schedules`, `regression_events`, `notifications`).
4. **Daily scheduler and mail-catcher integration:** default one scan per day per eligible site (configurable per site), regression alert dispatch to a local mail catcher (e.g., Mailpit), and suppression of repeated daily alerts for unchanged persistent findings.
5. **Python CLI:** one-off scans, batch scans, and CI-friendly exit codes using the same scan engine.
6. **Printable security posture reports:** client-ready scan summaries with evidence, coverage/failed-check disclosure, and Nginx/Apache remediation snippets.
7. **Local test lab:** intentionally hardened (`good`) and misconfigured (`bad`) Nginx and Apache sites.

## Individual check modules

- HTTP security headers (`CSP`, `HSTS` on HTTPS responses, frame protection accepting `CSP frame-ancestors` or `X-Frame-Options` without duplicate reporting, `Referrer-Policy`, `Permissions-Policy`).
- Cookie flags (`Secure`, `HttpOnly`, `SameSite`, evaluated by cookie sensitivity without storing cookie values).
- TLS protocol versions and cipher suites (flagging TLS 1.0/1.1 and weak ciphers).
- Certificate validity, hostname identity, trust chain, and expiry (provisional expiry thresholds, not yet client-approved: `>30` days ok, `8–30` days Medium, `1–7` days High, expired Critical).
- HTTP-to-HTTPS redirects (redirect chain, final hostname, loop/downgrade/unapproved-host detection).
- Mixed content (initial scope: registered landing page only; no full-site crawling).
- Exposed files (small fixed path list using minimal safe indicators; HTTP 200 alone is insufficient proof; never download or retain file contents).

## Batch scanning and concurrency model

- Support both **individual scans** (one site) and **batch scans** (multiple selected sites) through the same scan engine.
- Represent a batch as a parent operation (`scan_batches`) containing separate per-site `scans`.
- Enforce **failure isolation**: one site failing must not prevent other sites in the batch from being scanned.
- Start with **sequential execution** during development and validation; introduce **bounded concurrency** (per-site request limits, global worker limits, connection/response timeouts, polite request rates, and fair scheduling) only after reliability is verified. Never use unlimited parallel scanning.
- Never treat a failed or incomplete scan as a clean scan; always surface scan coverage and failed checks.

## Finding lifecycle, scoring, and CVSS v4.0 separation

- **Finding lifecycle:** track findings across scans using stable fingerprints (`site + check type + affected resource` and required stable attributes) across four states: `new`, `persistent`, `resolved`, and `reappeared` (regression).
- **Failure safety rule:** a failed check or failed scan must never mark an earlier finding as `resolved`.
- **CVSS v4.0 vs posture scoring:**
  - Use **CVSS v4.0** (storing vector and score) **only** where a finding genuinely qualifies as a vulnerability; do not invent CVSS scores for ordinary configuration observations.
  - Maintain a separate weighted **configuration posture score**. Provisional weights (not yet calibrated or client-approved): Critical `-25`, High `-15`, Medium `-8`, Low `-3`, Informational `0`; `score = max(0, 100 - total deductions)`.
  - Provisional posture labels (not yet calibrated): `90–100` Strong, `75–89` Good, `60–74` Needs improvement, `40–59` Poor, `0–39` Critical posture.
  - Deduplicate findings by stable fingerprint and affected resource; highlight Critical findings independently of the aggregate score.

## Security boundaries and SSRF protection

- **Ownership gate:** external target scans are blocked at the scanner service layer until DNS TXT or file-token ownership verification succeeds.
- **Narrow local-lab exception:** explicitly configured local lab targets may bypass external ownership verification, without creating general permission to scan arbitrary localhost, private, link-local, or internal IP addresses.
- **SSRF & redirect guardrails:** validate URLs, resolve and validate destination IPs at connection time, re-validate every redirect hop (blocking redirects to unapproved destinations), prevent DNS rebinding bypasses, block cloud metadata endpoints, and reject prohibited ranges outside the narrow lab allowlist.
- **Non-intrusive boundaries:** no exploitation, no full crawling, and no unbounded directory brute forcing.
- **Secret and evidence minimization:** never download or retain exposed backup/configuration file contents; never store cookie values, credentials, verification tokens, or other secrets in logs, evidence, or reports; store only the minimal evidence needed to explain a finding.

## Open design questions for Day 1

- Exact `sites`, `scans`, `check_results`, `finding_observations`, `scan_batches`, and supporting schema/migrations.
- Exact local-lab allowlist rules and DNS-rebinding/connection-time IP validation mechanics.
- Calibrated header, cookie, TLS/cipher, and certificate expiry rules and minimal evidence formats.
- Calibrated weighted posture scoring formula and full-score criteria for the hardened lab.
- Scheduler implementation compatible with Docker Compose, Python CLI, and SQLite concurrency.
- Role/client-access scope confirmation against the original Cehpoint brief (current recommendation: report-only sharing for the first release unless client logins are explicitly required).
