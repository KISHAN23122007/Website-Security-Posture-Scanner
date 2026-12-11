# Requirements Traceability

**Project:** Website Security Posture Scanner  
**Document status:** Implementation traceability  
**Product version:** 0.1.0

## 1. Purpose and scope

This document maps the scanner's functional, non-functional, and safety requirements to the implemented application behavior and its verification approach.

The scanner is designed to assess the security configuration of authorized websites, preserve scan history, identify changes in findings, and present actionable remediation guidance.

A completed implementation does not, by itself, establish that a requirement has passed acceptance testing. Test results and manual evidence must be recorded separately and must reflect work actually performed.

## 2. Functional requirements

| ID | Requirement | Implemented behavior | Status |
|---|---|---|---|
| FR-01 | Register and manage websites | Website registration, listing, scan history, and ownership state are supported through the application. | Implemented |
| FR-02 | Verify external website ownership | DNS TXT and HTTPS file-token ownership challenges are supported. Unverified external targets are blocked. | Implemented |
| FR-03 | Permit configured local lab targets | Explicitly configured local lab origins are permitted without generally allowing arbitrary private or loopback targets. | Implemented |
| FR-04 | Inspect security headers | Evaluates CSP, HSTS, frame protection, Referrer-Policy, and Permissions-Policy. | Implemented |
| FR-05 | Inspect cookie attributes | Evaluates Secure, HttpOnly, SameSite, and cookie-prefix invariants according to cookie sensitivity. Cookie values are not retained. | Implemented |
| FR-06 | Assess TLS protocols and cipher strength | Evaluates supported TLS protocol versions and the negotiated cipher suite. TLS 1.3 forward secrecy is explicitly left unassessed. | Implemented with documented limitation |
| FR-07 | Validate certificates | Checks certificate validity, hostname identity, trust, expiry windows, and SAN presence where certificate details are available. | Implemented with documented limitations |
| FR-08 | Check HTTPS redirection | Detects missing upgrades, downgrade behavior, loops, excessive redirect chains, malformed destinations, and unapproved redirect targets. | Implemented |
| FR-09 | Detect mixed content | Inspects insecure resource references in the registered landing page, including supported HTML and CSS references. | Implemented with documented limitation |
| FR-10 | Detect exposed files | Checks five fixed sensitive paths using bounded, path-specific indicators. File contents are not retained. | Implemented |
| FR-11 | Calculate posture score and findings | Produces severity-weighted findings and a reproducible score when all expected checks complete successfully. | Implemented |
| FR-12 | Provide Nginx and Apache remediation | Provides remediation guidance for relevant findings and the included server configurations. | Implemented |
| FR-13 | Schedule scans | Supports scheduled scans with configurable intervals and a default daily interval. | Implemented |
| FR-14 | Preserve scan history | Stores scan records, check results, findings, and historical observations without overwriting earlier scan evidence. | Implemented |
| FR-15 | Track finding lifecycle | Supports new, persistent, resolved, and reappeared finding states using stable fingerprints. Incomplete checks do not establish resolution. | Implemented |
| FR-16 | Send regression notifications | Supports SMTP notification delivery through a persistent notification workflow, including retry and delivery states. | Implemented |
| FR-17 | Provide a browser dashboard | Provides a browser-based interface for website and scan information, findings, history, and posture visibility. | Implemented |
| FR-18 | Generate printable reports | Generates scan reports and downloadable report artifacts. | Implemented |
| FR-19 | Provide a Python CLI | Supports individual scans, batch scans, and CI-friendly exit codes. | Implemented |
| FR-20 | Apply CVSS only to genuine vulnerabilities | Configuration observations are not represented as CVSS-rated vulnerabilities. Findings explicitly distinguish configuration observations from genuine vulnerability claims. | Implemented as a safety constraint; CVSS scoring not implemented |
| FR-21 | Support batch scans | Supports parent batch operations, per-site scan tracking, failure isolation, and bounded worker concurrency. | Implemented |
| FR-22 | Prevent SSRF and minimize sensitive evidence | Uses URL and resolved-address validation, connection-time checks, redirect revalidation, bounded transport behavior, and evidence redaction. | Implemented |
| FR-23 | Support daily monitoring and coverage visibility | Supports scheduled scans, notification state handling, scan status, and incomplete-scan visibility. | Implemented; alert deduplication and coverage behavior should be assessed against the relevant recorded test evidence |

## 3. Non-functional and safety requirements

| ID | Requirement | Implemented behavior / verification approach | Status |
|---|---|---|---|
| NFR-01 | Installation in under 15 minutes | Python package metadata and installation instructions are provided. A timed clean-machine installation is a separate acceptance activity. | Documentation provided; timed acceptance not recorded here |
| NFR-02 | End-to-end operation | The application includes local Nginx and Apache vulnerable/hardened demonstration targets. | Implemented |
| NFR-03 | Safe, polite scanning | Uses bounded requests, timeouts, redirect limits, response-size limits, and controlled batch concurrency. | Implemented |
| NFR-04 | Prevent unauthorized scanning | Ownership verification and local-lab authorization are enforced by the scanner's service and transport policy. | Implemented |
| NFR-05 | Clear observability | Scan states, check outcomes, findings, operational errors, and notification states are represented in application data and the dashboard. | Implemented |
| NFR-06 | Keep secrets out of source and evidence | Configuration examples use placeholders. Sensitive values and response contents are excluded or redacted from retained evidence. | Implemented; final repository review remains a release activity |
| NFR-07 | Use free tools and avoid paid services | The project uses a locally installable Python application and local demonstration services. | Implemented design; external licence review is a release activity |
| NFR-08 | Complete and consistent delivery | Core application, dashboard, CLI, reports, tests, and supporting documentation are included. | Implemented; final packaging and delivery organization remain |

## 4. Implemented security checks

The application includes seven bounded check areas:

1. **Security headers** — CSP, HSTS, frame protection, Referrer-Policy, and Permissions-Policy.
2. **Cookie security** — Secure, HttpOnly, SameSite, and cookie-prefix invariants.
3. **TLS configuration** — protocol support, negotiated cipher strength, and assessable forward-secrecy properties.
4. **Certificate validation** — validity period, hostname, trust, and SAN presence.
5. **HTTPS redirection** — HTTP upgrade behavior and unsafe redirect conditions.
6. **Mixed content** — insecure references found in the registered landing page.
7. **Exposed paths** — a fixed set of sensitive file locations using bounded indicators.

The individual check scope, behavior, limitations, and remediation considerations are documented in `docs/SECURITY_CHECKS.md`.

## 5. Scoring and finding interpretation

The posture score uses project-defined severity deductions:

| Severity | Score deduction |
|---|---:|
| Critical | 25 |
| High | 15 |
| Medium | 8 |
| Low | 3 |
| Informational | 0 |

The score is calculated as:

`max(0, 100 - total applicable deductions)`

Duplicate findings are deduplicated using their stable fingerprint.

A score is published only when every expected check has completed with an acceptable completed result. Missing, failed, skipped, or incomplete checks result in an unscored scan rather than a misleading reassuring score.

The score labels are project-defined categories, not an industry certification or CVSS rating. Configuration findings are not automatically classified as vulnerabilities.

## 6. Demonstration environment

The local demonstration environment includes four explicitly configured targets:

| Demonstration target | Address | Intended behavior |
|---|---|---|
| Nginx vulnerable | `http://127.0.0.1:8081` | Demonstrates missing or weak security configuration |
| Nginx hardened | `http://127.0.0.1:8082` | Demonstrates improved security configuration |
| Apache vulnerable | `http://127.0.0.1:8083` | Demonstrates missing or weak security configuration |
| Apache hardened | `http://127.0.0.1:8084` | Demonstrates improved security configuration |

The dashboard is available locally at `http://127.0.0.1:8000` when the application is running.

Previously recorded demonstration results:

- Vulnerable targets: 28/100 posture score and eight open findings.
- Hardened targets: 85/100 posture score and one open finding.
- Recorded comparison: 57-point difference.
- Recorded check coverage: 28 of 28 checks completed.

These are recorded demonstration results, not a guarantee that every website will receive the same score. The hardened demonstration target retains a finding and must not be described as perfectly secure.

## 7. Verification record

The project has undergone implementation testing and manual demonstration work. A previously recorded full-suite result was **734 passed, with one warning, in 110.46 seconds**.

This result is historical evidence. It is not a claim that the test suite was rerun after the documentation changes.

For detailed acceptance records, retain the original test output, screenshots, generated reports, and demonstration evidence in their existing locations. Do not invent execution dates, test outcomes, or evidence paths.

Recommended verification commands for a future reviewer:

- Run the automated test suite using the project's configured test environment.
- Install the package in a clean Python environment using the README.
- Start the application and open the local dashboard.
- Register the four demonstration targets and run scans.
- Compare vulnerable and hardened results.
- Inspect scan history, finding lifecycle, reports, batch behavior, and notification evidence.

## 8. Known scope limitations

- Mixed-content inspection covers the registered landing page; it does not crawl the full website or execute JavaScript.
- Exposed-file detection checks a fixed list of five paths; it does not perform directory brute forcing.
- TLS cipher assessment evaluates the negotiated cipher rather than exhaustively enumerating all server-supported suites.
- TLS 1.3 forward secrecy is reported as unassessed where the available runtime interface cannot reliably expose the required key-exchange property.
- Certificate assessment does not currently cover key-size policy, signature-hash policy, or OCSP/CRL revocation status.
- The posture score is a project-specific configuration assessment and is not a substitute for a penetration test, vulnerability assessment, or security certification.

## 9. Delivery checklist

- [x] Installable Python application and CLI implemented.
- [x] Local Nginx and Apache demonstration targets available.
- [x] Website ownership verification implemented.
- [x] Security checks and remediation guidance implemented.
- [x] Scan history and finding lifecycle implemented.
- [x] Batch scanning and scheduled scanning implemented.
- [x] Dashboard and report generation implemented.
- [x] README and architecture documentation prepared.
- [ ] Finish remaining supporting documentation.
- [ ] Organize and review the final repository contents.
- [ ] Prepare and record the 5–8 minute demonstration video.
- [ ] Assemble the final release package.
- [ ] Upload the approved deliverables to the designated storage location.

## 10. Completion rule

A requirement may be marked as acceptance-tested only when its test or manual procedure has actually been performed and the result reviewed.

For each acceptance record, retain:

- Requirement ID.
- Test command or manual procedure.
- Expected result.
- Actual result and pass/fail outcome.
- Evidence file path.
- Execution date.
- Any unresolved defect or limitation.

Implementation status and acceptance-test status must remain distinct. A requirement can be implemented while its final release evidence is still pending.
