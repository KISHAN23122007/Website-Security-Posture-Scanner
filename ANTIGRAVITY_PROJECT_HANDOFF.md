# Antigravity Project Handoff — Website Security Posture Scanner

## 1. Your role and collaboration rules

You are assisting with the implementation of Cehpoint's Website Security Posture Scanner.

**Do not build the entire application autonomously.** The project owner wants to learn and contribute meaningfully. Work in small, reviewable steps.

- Explain the purpose of each file, module, dependency and meaningful code change.
- Before editing, state what you intend to change and why.
- Do not overwrite or restructure existing files without approval.
- Do not generate large amounts of code in one pass.
- Prefer a small implementation task, then let the owner review, run and understand it.
- Do not claim a feature, test, upload, release or integration is complete unless it has actually been performed and verified.
- When debugging, explain the cause and the fix, not just provide replacement code.
- Keep a decision log for choices that materially affect architecture or scope.
- Ask one focused question when a decision genuinely blocks progress; do not repeatedly ask questions already answered here.

ChatGPT is the technical mentor/reviewer. Antigravity is a coding assistant. The owner must understand and approve the final implementation.

## 2. Product direction — confirmed decision

Build a **cross-platform web application with a CLI**, not a separately installed desktop software application and not a native Android application.

The owner specifically considered the Windows/macOS/Linux compatibility problem. The decision is to use a browser-based application so the same application can be accessed from different operating systems without building and maintaining separate desktop installers.

The application consists of:
1. A backend security-scanning service.
2. A browser-based dashboard for Cehpoint engineers.
3. A database for sites, scans, findings and history.
4. A daily scheduler for configured, verified sites.
5. A CLI for one-off scans, batch scans and CI-friendly exit codes.
6. Printable security posture reports.

### Why web application
- One web application can be accessed from Windows, macOS and Linux through supported browsers.
- The team can use a shared dashboard and shared scan history.
- Backend scheduling can run independently of an engineer's browser being open.
- Updates are made to the centrally deployed application rather than distributing separate desktop builds.
- A CLI remains available for terminal workflows and automation.

### Deployment and cost
- Develop and demonstrate locally using free tools.
- Do not assume paid cloud hosting or a public deployment is required.
- Deployment location (Cehpoint-managed server, local machine or another approved free environment) remains to be confirmed against the client brief and available infrastructure.
- Do not introduce Electron, Tauri or other desktop wrappers unless Cehpoint later requests a desktop distribution.

The dashboard should work in a normal desktop browser. Responsive/mobile-browser access may be considered, but a native Android app is not part of the current scope.

The scanner is a website security-posture/configuration monitoring tool. It is **not** a live intrusion detection system, malware scanner, exploitation framework or full-site vulnerability crawler.

## 3. Client problem to solve

Cehpoint manages multiple small client websites and needs to identify security-posture regressions such as:
- Security headers disappearing after website or server updates.
- TLS certificates approaching expiry.
- Insecure cookie attributes.
- HTTP endpoints no longer redirecting to HTTPS.
- Mixed content on the agreed landing-page scope.
- Backup, configuration or repository files accidentally exposed in the web root.

Engineers need to answer:
1. Which site needs attention?
2. What changed since the previous successful scan?
3. What needs urgent attention?
4. What evidence supports the finding?
5. How should the engineer fix it?

Prioritize actionable, low-noise findings and useful remediation over a large number of superficial checks.

## 4. Agreed scanning behaviour

Support both:
- **Individual scan:** an engineer scans one registered website.
- **Batch scan:** an engineer selects multiple registered websites.

Both modes must use the same scan engine. A batch is a parent operation containing separate per-site scans. A failure on one site must not prevent the other sites in the batch from being processed.

Start with sequential execution while the scanner is being developed and validated. Add bounded concurrency only after reliability is demonstrated. Never use unlimited parallel scanning.

Apply:
- Per-site request limits.
- Global worker/concurrency limits.
- Connection and response timeouts.
- Polite request rates.
- Clear scan and check error states.
- Fair scheduling between sites.

Do not treat a failed or incomplete scan as a clean scan.

## 5. Daily monitoring

The intended default is **one scheduled scan per day per configured site**, not continuous 24/7 scanning. The schedule should be configurable per site, with manual scans also available.

Daily workflow:
1. Select active sites with successful ownership verification (or explicitly permitted local lab targets).
2. Run checks using bounded concurrency and safe limits.
3. Store the results of each site scan.
4. Compare with the previous successful scan for that site.
5. Identify new, persistent, resolved and reappearing findings.
6. Notify the team about meaningful new high-priority findings or regressions.
7. Update dashboard and report data.

Avoid sending a repeated alert every day for an unchanged finding. A finding that was fixed and later reappears should be recognized as a regression. Do not describe this as real-time attack detection.

## 6. Scope and security boundaries

### In scope
- Multiple website registration and management.
- Ownership verification.
- Safe HTTP/TLS configuration checks.
- Findings with evidence, severity rationale and remediation.
- Posture scoring.
- Scan history and regression tracking.
- Daily scheduling and meaningful notifications.
- Dashboard, printable reports and CLI.
- Local good/bad Nginx and Apache test environments.
- Packaging, automated tests and clean-install documentation.

### Out of scope unless Cehpoint explicitly approves a change
- Native Android application.
- Exploitation or intrusive penetration testing.
- Full-site crawling.
- Malware detection.
- Live attack or packet-level monitoring.
- Arbitrary network/IP scanning.
- Unbounded directory brute forcing.
- Paid hosting, paid APIs, subscriptions or paid-only features.

### Authorization rules
- Never scan an external website until ownership has been successfully verified.
- Proposed ownership methods: DNS TXT token or a file-based token placed at a specified path.
- Local lab targets may bypass external ownership verification only when explicitly configured as approved lab targets.
- Local-lab exceptions must not become a general permission to scan arbitrary localhost, private, link-local or internal IP addresses.
- Build robust SSRF protections: validate URLs, resolve and validate destination IPs, re-check redirects, prevent DNS rebinding bypasses, block cloud metadata endpoints and reject prohibited address ranges except narrowly defined lab allowlist entries.
- Do not follow redirects to an unapproved destination.
- Do not download or retain exposed backup/configuration file contents.
- Never store cookie values, credentials, verification tokens or other secrets in logs, evidence or reports.
- Minimize evidence to what is necessary to explain the finding.

## 7. Functional requirements

Treat these as the current requirements baseline. Confirm against the original Cehpoint brief before declaring them final.

- FR-01: Register and manage multiple websites.
- FR-02: Verify external website ownership using DNS TXT or file-token verification.
- FR-03: Permit explicitly configured local lab targets.
- FR-04: Inspect CSP, HSTS, frame protection, Referrer-Policy and Permissions-Policy.
- FR-05: Inspect relevant cookie attributes: Secure, HttpOnly and SameSite.
- FR-06: Inspect supported TLS protocol versions and cipher configuration.
- FR-07: Inspect certificate validity, hostname identity, trust chain and expiry.
- FR-08: Check HTTP-to-HTTPS redirection.
- FR-09: Check mixed content within the agreed landing-page scope.
- FR-10: Check a limited, fixed set of exposed-file paths such as `.git`, `.env` and backup files.
- FR-11: Produce a weighted website posture score and findings.
- FR-12: Provide actionable Nginx and Apache remediation examples where applicable.
- FR-13: Schedule scans.
- FR-14: Preserve scan history.
- FR-15: Detect new, persistent, resolved and reappearing findings.
- FR-16: Send meaningful regression notifications through a local mail catcher for demonstration/testing.
- FR-17: Provide UI for sites, latest scan, scan history/trend and finding details.
- FR-18: Generate printable reports.
- FR-19: Provide CLI for one-off scans and CI-friendly exit codes.

## 8. Non-functional requirements

- NFR-01: Target a clean installation in under 15 minutes.
- NFR-02: Include safe sample data for demonstration/review.
- NFR-03: Use polite request limits, timeouts and clear error handling.
- NFR-04: Prevent unauthorized scans.
- NFR-05: Provide useful logging/observability without exposing secrets.
- NFR-06: Do not hard-code or commit secrets.
- NFR-07: Use tools and services that are genuinely free for the intended use.
- NFR-08: Deliver consistent, tested, documented and reproducible output.

## 9. Security checks — proposed initial rules

These are design proposals. Validate them against good/bad local lab sites and avoid false positives.

### HTTP security headers
- CSP: assess presence and policy quality; a present but dangerously permissive policy may still be a finding.
- HSTS: evaluate on HTTPS responses; inspect max-age and relevant directives. Do not demand HSTS from an HTTP-only response.
- Frame protection: accept CSP `frame-ancestors` or X-Frame-Options as protection. Do not report missing X-Frame-Options separately when an effective CSP frame-ancestors policy provides equivalent protection.
- Referrer-Policy: inspect presence and value. A reasonable baseline is `strict-origin-when-cross-origin`, subject to application requirements.
- Permissions-Policy: inspect policy and relevant directives; do not blindly require every browser feature to be disabled.

### Cookies
- Parse Set-Cookie headers safely.
- Evaluate Secure, HttpOnly and SameSite based on cookie purpose and sensitivity.
- Secure is expected for sensitive/session cookies.
- HttpOnly is recommended for session cookies.
- Lax or Strict is a reasonable default for many session cookies, subject to application flows.
- SameSite=None must be paired with Secure.
- Do not apply identical requirements to every analytics or non-session cookie.
- Never store cookie values in evidence or logs.

### TLS and certificates
- TLS 1.0 and 1.1 should be flagged as obsolete/insecure.
- TLS 1.2 may be acceptable with suitable cipher suites.
- TLS 1.3 is preferred.
- Flag weak or unsuitable cipher suites using a documented rule set.
- Check certificate expiry, trust chain and hostname identity.
- Proposed expiry policy (not yet client-approved): more than 30 days = no expiry warning; 8–30 days = Medium; 1–7 days = High; expired = Critical. Calibrate and document this policy.

### HTTPS redirects
- Test the HTTP endpoint.
- Check whether it redirects to HTTPS.
- Record the redirect chain and final hostname.
- Detect loops, downgrade redirects and redirects to unapproved hosts.

### Mixed content
- Initial scope: inspect the registered landing page only.
- Identify HTTP-loaded scripts, stylesheets, images and other relevant resources.
- Do not implement full-site crawling in the initial release.

### Exposed files
- Use a small fixed path list, for example `/.env`, `/.git/HEAD`, `/backup.zip`, `/backup.sql` and `/config.php.bak`.
- Do not brute-force directories.
- Do not download or retain file contents.
- HTTP 200 alone is not sufficient proof of exposure; inspect only minimal safe indicators and avoid retaining sensitive content.

## 10. Findings, severity and scoring

Keep two concepts separate:

### CVSS v4.0
CVSS v4.0 is accepted for findings that genuinely qualify as vulnerabilities and where a defensible CVSS assessment can be made. Store the vector and score where applicable. Do **not** assign CVSS scores to ordinary configuration observations just to make the report look more technical.

### Configuration posture score
Use a separate documented weighted posture model for configuration findings. A provisional model to test is:
- Critical: subtract 25 points.
- High: subtract 15 points.
- Medium: subtract 8 points.
- Low: subtract 3 points.
- Informational: subtract 0 points.
- Final score: `max(0, 100 - total deductions)`.

Provisional labels:
- 90–100: Strong
- 75–89: Good
- 60–74: Needs improvement
- 40–59: Poor
- 0–39: Critical posture

These weights and labels are not yet calibrated or client-approved. Test them against lab scenarios before finalizing. Deduplicate findings by stable fingerprint and affected resource. Always highlight Critical findings independently of the overall score.

Show scan coverage and failed checks so an incomplete scan cannot appear reassuring. Phrase results accurately, for example: “No findings were detected within the implemented checks and assessment scope.” Never claim a site is completely secure.

## 11. History and regression model

Preserve each scan and its observations; do not overwrite prior evidence.

Stable finding fingerprints should identify the same issue across scans, using site + check type + affected resource (and any necessary stable attributes).

Example lifecycle:
- Monday: missing HSTS appears as a new finding.
- Tuesday: same issue remains persistent.
- Wednesday: check confirms it is fixed; mark resolved.
- Thursday: issue returns; mark as reappeared/regression.

A failed check or failed scan must not resolve an earlier finding.

## 12. Proposed data model — not yet locked

Core entities:
1. `sites`: site ID, name, normalized base URL, verification status, created timestamp, active state.
2. `scans`: scan ID, site ID, status, trigger type, start and completion timestamps.
3. `check_results`: check ID, scan ID, check type, status and safe details.
4. `finding_observations`: finding ID, scan ID, stable fingerprint, severity, evidence and remediation.

Potential supporting entities:
- `users`
- `roles`
- `site_access`
- `ownership_challenges` (verification method, token hash and expiry)
- `scan_batches` (parent batch operation)
- `scan_schedules`
- `regression_events`
- `notifications`

Do not add complex multi-tenant/client authentication unless required by the original brief or approved by the project owner.

## 13. Roles and client access — decision still open

A single application with role-based permissions is preferable to five separate applications if roles are required.

Possible personas:
- Security engineer: manage assigned sites, scans, findings, regressions and remediation.
- Pentester: inspect assessment results, evidence and technical details.
- Administrator: manage users/roles, site registration, ownership verification and schedules.
- Client/report recipient: view only their own posture and reports, if client access is required.

The original brief's exact requirement for separate roles/client logins must be checked. The current recommendation is **report-only sharing for the first release**, unless Cehpoint explicitly requires client logins. Do not silently implement a large authentication/tenant system.

## 14. UI direction

- Build a browser-based dashboard, not a native mobile app.
- Keep it practical for security engineers: sites, latest scan, scan status, posture, findings, scan history/trend and finding detail.
- A light theme with a corporate/cybersecurity visual style is preferred.
- Previously discussed palette (not finalized): navy `#172B4D`, blue `#2563EB`, teal `#0D9488`, background `#F5F7FA`.
- Do not start UI work before the designated UI phase in the official sequence.
- Avoid decorative dashboards that hide failed checks, scope limitations or evidence.

## 15. Five-day Cehpoint sequence — preserve exactly

Preparatory work may be done early, but the official deliverables and reports must truthfully follow the required sequence. Never backdate or fabricate daily work.

### Day 1 — Design and thin slice
- Design sites, scans, findings and checks.
- Set up local Nginx good/bad configurations.
- Demonstrate one header check end-to-end.
- Prepare actual Day 1 report/evidence on the official day.

### Day 2 — Checks
- Implement TLS, certificate, cookie, redirect and exposed-file checks.
- Add remediation snippets.
- Implement ownership verification.
- Prepare actual Day 2 report/evidence.

### Day 3 — UI, history and reports
- Build sites, scan and finding pages.
- Add scheduler, history and regression alerts.
- Add printable report.
- Prepare actual Day 3 report/evidence.

### Day 4 — Packaging and tests
- Docker Compose and pip or npm CLI/package path, as appropriate.
- Rate limits, timeouts and clear errors.
- Tests against good and bad local sites.
- Prepare actual Day 4 report/evidence.

### Day 5 — Polish, documentation and release
- Scan all lab sites and manually verify findings.
- Polish reports.
- Complete README (install, configure, use, troubleshoot, uninstall) and CHANGELOG.
- Build versioned release artifact.
- Perform clean-machine installation using README alone.
- Record a 5–8 minute demo showing installation and real use.
- Create release ZIP with source and README.
- Upload ZIP/video to Google Drive and submit the Drive link in Cehpoint portal.
- Prepare actual Day 5 report.

## 16. Project tools and environment

Known development environment:
- Kali Linux.
- Antigravity IDE.
- Python 3.14.8.
- Git 2.53.0.
- Project root on owner's machine: `~/Projects/cehpoint-website-security-posture-scanner/`.

Python 3.14 compatibility must be checked before selecting dependencies. If a required dependency is not ready for Python 3.14, choose a stable supported Python version rather than forcing an unstable combination.

Candidate technologies discussed, not yet locked:
- Python backend.
- SQLite.
- FastAPI.
- HTTP/TLS libraries.
- Nginx and Apache local labs.
- Docker Compose.
- Pytest.
- Mailpit or another genuinely free local mail catcher.
- Git/GitHub.

Before recommending any tool/dependency/service:
- Verify it is free for this intended use.
- Prefer maintained open-source options.
- Check compatibility and licence.
- Avoid paid APIs, paid hosting, paid subscriptions and trial-only dependencies.
- Keep the project budget at ₹0.

## 17. Repository layout already scaffolded

Project root:
`~/Projects/cehpoint-website-security-posture-scanner/`

Known directories/files:
- `planning/EXECUTION_PLAN.md`
- `planning/DECISION_LOG.md`
- `planning/PROJECT_LOG.md`
- `planning/ACCEPTANCE_CHECKLIST.md`
- `scripts/`
- `tests/`
- `evidence/preparation/`
- `reports/sample-reports/`
- `docs/ARCHITECTURE.md`
- `docs/REQUIREMENTS_TRACEABILITY.md`
- `releases/`
- `src/`
- `lab/nginx/good/`
- `lab/nginx/bad/`
- `lab/apache/good/`
- `lab/apache/bad/`
- `submissions/day-1-design-thin-slice/{deliverables,evidence,README.md}`
- `submissions/day-2-security-checks/{deliverables,evidence,README.md}`
- `submissions/day-3-ui-history-reports/{deliverables,evidence,README.md}`
- `submissions/day-4-packaging-tests/{deliverables,evidence,README.md}`
- `submissions/day-5-final-release/{deliverables,evidence,README.md}`
- `.gitignore`
- `README.md`

The repository has been initialized with Git but had no commit at the last confirmed check. Re-check actual current state before acting.

The `.gitignore` already includes Python caches, virtual environments, `.env`, SQLite/database files, pytest coverage outputs, build/dist outputs, logs and `.DS_Store`. Do not assume it protects secrets that were already committed.

## 18. Documentation and evidence rules

- Google Drive is the primary project evidence/submission repository.
- GitHub is secondary source control and public portfolio presentation.
- Never claim a Drive upload, portal submission or remote GitHub push occurred unless verified.
- Keep internal assessment dates, budget and private planning details out of public-facing GitHub README/docs.
- The public README should describe the client-focused product, supported functionality, installation/use, safety boundaries and honest implementation status.
- Internal planning files may contain the official schedule and project logistics.
- Preserve genuine screenshots, logs and test outputs. Do not manufacture evidence.
- Record only work actually performed on the date claimed.

## 19. Required development workflow

Follow the Cehpoint five-day sequence. Within each phase:
1. Review the relevant requirements and acceptance criteria.
2. Explain the proposed design and the smallest next implementation task.
3. Wait for the owner's approval before significant edits.
4. Implement a small slice.
5. Explain the code and security implications.
6. Ask the owner to run it locally.
7. Review actual output and debug based on evidence.
8. Add/update tests.
9. Update docs and decision log when appropriate.
10. Mark complete only when verified.

Do not skip requirements/design and jump straight to UI. Do not add features merely because they are technically interesting.

## 20. Current open decisions

Do not silently decide these:
1. Does the original Cehpoint brief explicitly require client logins, multiple roles or multi-tenant access? Current recommendation: report-only client sharing for first release unless required.
2. Final backend/UI framework and dependency versions after free-use and Python compatibility checks.
3. Final database schema and stable finding fingerprint design.
4. Final severity rules, posture deductions and certificate-expiry thresholds after lab calibration.
5. Exact scope and safe indicators for exposed-file checks.
6. Exact scheduler and notification behaviour within the free local environment.

## 21. Immediate project-start preparation

When the owner returns, begin the project with a short repository and requirements review—not by generating the full application.

First session sequence:
1. Confirm the current working directory and inspect the actual Git status. Do not assume the repository is unchanged.
2. Read the original Cehpoint brief and the existing `README.md`, `docs/ARCHITECTURE.md`, `docs/REQUIREMENTS_TRACEABILITY.md` and planning files.
3. Compare the repository and original brief against this handoff. Identify contradictions, missing items and outdated statements.
4. Present a concise discrepancy report and proposed documentation-only changes.
5. Wait for the owner's approval before editing.
6. Confirm the web-application + CLI direction in the architecture and decision log, without adding a desktop app.
7. Confirm the Day 1 thin-slice acceptance criteria and choose the smallest first implementation task.
8. Only then begin implementation in small, explained steps.

Do not start generating the whole application or add dependencies before the owner approves the design and the first task.

**The project owner is still learning Python and web security. Explain concepts in plain language and make the owner an active implementer and tester.**
