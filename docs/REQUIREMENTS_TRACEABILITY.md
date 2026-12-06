# Cehpoint Requirements Traceability

**Project:** Website Security Posture Scanner
**Specification source:** Cehpoint project brief supplied by the candidate
**Status:** Planning baseline — implementation and test evidence must be added as work is completed.

This document maps each client requirement to the planned product behavior and the evidence needed to verify it. A requirement is not complete merely because code exists; its acceptance test must pass.

## 1. Client problem and intended users

Cehpoint needs to monitor multiple managed client websites for security-configuration drift. Engineers must be able to identify which site needs attention, understand what changed, prioritize the issue, and apply a precise configuration fix.

Primary user: a Cehpoint engineer managing authorized client websites.

## 2. Functional requirements and acceptance evidence

| ID | Requirement | Planned behavior | Acceptance evidence |
|---|---|---|---|
| FR-01 | Register and manage multiple websites | Add, list, view and manage registered sites with ownership/verification state | Automated tests and UI walkthrough with multiple local sites |
| FR-02 | Verify external website ownership | Require DNS TXT or file-token proof before scanning external sites | Tests prove unverified external targets are blocked until verified |
| FR-03 | Permit explicitly configured local lab targets | Allow explicitly configured local lab targets without expanding access to arbitrary local/private addresses | Tests prove configured lab targets are allowed while unapproved local/private targets are rejected |
| FR-04 | Security headers | Inspect CSP, HSTS (on HTTPS), frame protection (`frame-ancestors` or `X-Frame-Options` without duplicate reporting), Referrer-Policy and Permissions-Policy | Good/bad Nginx and Apache fixtures produce expected findings |
| FR-05 | Cookie flags | Inspect relevant Secure, HttpOnly and SameSite attributes by cookie sensitivity without storing cookie values | Fixture tests for missing, paired (`SameSite=None; Secure`), and correctly set flags |
| FR-06 | TLS protocol and cipher configuration | Assess supported TLS versions and cipher strength using a TLS library | Controlled TLS lab tests and recorded expected outcomes |
| FR-07 | Certificate validity, hostname identity, trust chain and expiry | Check certificate validity, hostname identity, trust chain and expiry against documented policy | Valid, hostname-mismatch, invalid-chain and expiry test fixtures where practical |
| FR-08 | HTTP-to-HTTPS redirection | Detect whether HTTP redirects to HTTPS properly, recording redirect chain/final host and detecting loops or downgrades | Redirect/no-redirect/downgrade lab tests |
| FR-09 | Mixed content (landing-page scope) | Identify insecure HTTP resources referenced on the registered landing page without full-site crawling | Local fixture containing mixed and clean references |
| FR-10 | Exposed files (limited fixed path list) | Check a limited, fixed list such as `/.env`, `/.git/HEAD`, `/backup.zip`, `/backup.sql`, `/config.php.bak` using minimal safe indicators without downloading/retaining contents | Lab fixtures return expected exposed/not-exposed results without storing file contents |
| FR-11 | Weighted website posture score and findings | Assign documented severity/weights (provisional until calibrated) and calculate a reproducible site score; highlight Critical findings independently | Unit tests for weights, deduplication, boundaries and hardened-site full score |
| FR-12 | Nginx and Apache remediation | Provide accurate Nginx and Apache remediation examples where applicable | Snippet review and tests/documentation examples |
| FR-13 | Schedule scans | Schedule periodic scans for registered eligible sites | Scheduler integration test and execution log |
| FR-14 | Preserve scan history | Preserve scans, check results and findings over time without overwriting prior evidence | Database and UI tests showing successive scans |
| FR-15 | Finding lifecycle detection | Detect `new`, `persistent`, `resolved` and `reappeared` (regression) findings using stable fingerprints; failed checks/scans never resolve prior findings | Remove/restore/re-remove a lab security header across scans and verify lifecycle transitions and failed-check behavior |
| FR-16 | Regression notifications | Deliver meaningful regression notifications through a local mail catcher for demonstration/testing | Captured message in Mailpit with correct site/finding details |
| FR-17 | Web UI | Provide browser-based UI for sites, latest scan, scan history/trend and finding details | End-to-end UI walkthrough in desktop browser |
| FR-18 | Printable reports | Generate a printable client-ready report for a site/scan | Generated sample report reviewed for accuracy and print layout |
| FR-19 | Python CLI | Provide a Python CLI for one-off scans, batch scans and CI-friendly exit codes | CLI tests for success, findings, batch scans and operational errors |
| FR-20 | CVSS v4.0, only for genuine vulnerabilities | Use CVSS v4.0 (vector and score) only when a finding genuinely qualifies as a vulnerability; do not invent CVSS scores for configuration observations; keep separate from posture score | Finding schema and documentation distinguish CVSS v4.0 from product-specific posture severity |
| FR-21 | Batch scanning, failure isolation and controlled concurrency | Support batch scans as a parent operation over per-site scans using the shared engine; isolate site failures; start sequential and enforce bounded concurrency, rate limits and fair scheduling | Batch tests verify one failing site does not block others and request/worker limits hold |
| FR-22 | SSRF protection, redirect validation and evidence/secret minimization | Validate URLs and resolved IPs at connection time, re-validate redirects, prevent DNS rebinding, block cloud metadata and prohibited private/loopback/link-local ranges outside narrow lab allowlist, and never log/store secrets, tokens or cookie/file contents | Security tests verify SSRF/redirect/private-IP blocking and clean evidence/logs |
| FR-23 | Daily monitoring, alert deduplication and scan coverage visibility | Default to one scheduled scan per day per configured site (configurable), suppress repeated daily alerts for unchanged persistent findings, and display scan coverage and failed checks so incomplete scans never appear reassuring | Scheduler/alert tests confirm no repeat alerts for unchanged findings and UI/report coverage indicators for failed checks |

## 3. Non-functional and safety requirements

| ID | Requirement | Acceptance evidence |
|---|---|---|
| NFR-01 | Clean installation from README in under 15 minutes | Timed clean-machine installation using README only |
| NFR-02 | End-to-end operation on included sample data and new reviewer-provided data | Recorded walkthrough and test results |
| NFR-03 | Safe, polite scanning | Configured request limits, timeouts, conservative request behavior and clear errors; tests verify limits |
| NFR-04 | No unauthorized scanning | Ownership gate enforced by the scanner service, not merely hidden in the UI |
| NFR-05 | Clear observability | Useful logs, health/status information and visible error states |
| NFR-06 | No secrets in source | Repository secret/configuration review; sample environment file contains placeholders only |
| NFR-07 | Free tools and ₹0 budget | Verify tool licence and free-use constraints before adoption; no paid APIs, hosting or subscriptions |
| NFR-08 | Complete and consistent delivery | No placeholder screens, unfinished documentation or unexplained generated code |

## 4. Cehpoint's official five-day sequence

This sequence is authoritative for official assessment milestones. Preparatory implementation may happen earlier, but daily reports and milestone records must state the actual work and dates.

- **Day 1 — Design and thin slice:** design sites, scans, findings and checks; set up local Nginx good/bad sites; demonstrate the header check end-to-end.
- **Day 2 — Checks:** implement TLS, certificate, cookie, redirect and exposed-file checks; remediation snippets; ownership verification.
- **Day 3 — UI, history and reports:** sites/scan/finding pages; scheduler; history and regression alerts; printable report.
- **Day 4 — Packaging and tests:** Docker Compose and Python (`pip`) CLI; rate limits, timeouts, clear errors; tests against good/bad local sites.
- **Day 5 — Polish, documentation and release:** scan all lab sites; manually verify findings; polish report; README and CHANGELOG; versioned release; clean-machine install; 5–8 minute demo; final ZIP and video in Google Drive.

## 5. Required hand-in

1. Installable scanner with local lab sites.
2. Sample client report.
3. Versioned release ZIP or installer containing source, README and CHANGELOG.
4. 5–8 minute demo video showing installation and real use.

## 6. Completion rule

For each requirement, record:

- implementation location (file/module or UI page),
- test command or manual test procedure,
- expected result,
- actual result and pass/fail,
- evidence file path and date,
- unresolved defects, if any.

Do not mark a requirement as passed until the test has actually been run and its result reviewed.
