# Execution Plan

## Schedule

2 December is repository setup and preparation. The nine planned development days run from 3 to 11 December 2026. The official Cehpoint assessment remains five working days, targeted for 7–11 December 2026, subject to portal confirmation.

| Date | Workstream | Official submission |
|---|---|---|
| 2 Dec | Repository scaffold, planning, environment readiness | None |
| 3 Dec | Architecture, data model, scanner foundation | None |
| 4 Dec | Header scanner and Nginx good/bad lab | None |
| 5 Dec | TLS, certificate, cookie, redirect and exposed-file checks | None |
| 6 Dec | Ownership verification, remediation, integration and pre-test | None |
| 7 Dec | Review/finalize design and working header thin slice; verify Nginx lab | Day 1: Design and thin slice |
| 8 Dec | Verify and finalize all remaining security checks, fixes and ownership gate | Day 2: Checks |
| 9 Dec | UI, scan history, scheduler, regression alerts and printable report | Day 3: UI, history and reports |
| 10 Dec | Docker Compose, CLI, rate limits, timeouts and automated tests | Day 4: Packaging and tests |
| 11 Dec | Full regression, manual finding verification, docs, release ZIP and demo | Day 5: Polish, documentation and release |

## Important sequencing rule

Preparation and implementation may happen before the official assessment. However, Cehpoint's five official milestone packages and daily reports must follow its exact order and be submitted on their scheduled dates. On each official day, perform and record the corresponding review, integration, verification and milestone finalization. Do not backdate work or describe earlier work as newly performed that day.

## Official milestone contents

### Day 1 — Design and thin slice
- Architecture and data-model design.
- Local Nginx good/bad configurations.
- Working HTTP security-header check end-to-end.
- Scan outputs and finding checks with expected-versus-actual results.
- Day 1 report and evidence.

### Day 2 — Checks
- TLS protocol and cipher assessment.
- Certificate validity, hostname identity, trust chain and expiry.
- Cookie flags, HTTP-to-HTTPS redirects, landing-page mixed content and exposed files (minimal safe indicators, no content retention).
- Nginx and Apache remediation snippets.
- DNS TXT or file-token ownership verification, narrow local lab exception, and SSRF/redirect guardrails.
- Day 2 report and evidence.

### Day 3 — UI, history and reports
- Sites, latest scan and finding-detail views (including scan coverage and failed-check visibility).
- Scan history and chart, with 4-state finding lifecycle (`new`, `persistent`, `resolved`, `reappeared`) and stable fingerprints.
- Daily default scheduler and regression detection with alert deduplication.
- Regression email alert through local mail catcher.
- Printable client-ready report.
- Day 3 report and evidence.

### Day 4 — Packaging and tests
- Docker Compose and Python (`pip`) CLI installation path (no npm CLI).
- One-off scans, batch scans with failure isolation, and CI CLI behavior with exit codes.
- Rate limits, bounded concurrency, timeouts and clear errors.
- Automated tests against deliberately bad and hardened local sites.
- Day 4 report and evidence.

### Day 5 — Polish, documentation and release
- Scan all local lab sites and manually verify every finding.
- Confirm hardened site receives full score under documented scoring rules.
- README: install, configure, use, troubleshoot and uninstall.
- CHANGELOG and versioned release artifact.
- Clean-machine install test from README alone, target under 15 minutes.
- 5–8 minute demo showing installation and real use.
- Final Google Drive link and Day 5 report.

## Definition of done

A feature is complete only when it is implemented, tested against expected cases, its result is reviewed, and evidence is saved. Each milestone is backed up to Google Drive on its official date before the corresponding GitHub milestone push. Git commits before then are allowed and must retain their actual dates.
