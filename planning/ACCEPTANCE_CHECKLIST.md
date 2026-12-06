# Cehpoint Acceptance Checklist

Use this checklist only with actual test results. Do not mark an item complete based on code inspection alone.

## Install and end-to-end functionality — 25%
- [ ] Clean-machine installation using README alone takes under 15 minutes.
- [ ] Included sample data works end-to-end.
- [ ] Reviewer-provided new site data works end-to-end after ownership verification.
- [ ] Every main web UI and Python CLI flow (including one-off and batch scans) works without manual fixes.

## Usefulness and completeness — 20%
- [ ] Multiple sites can be managed.
- [ ] Batch scans isolate per-site failures so one failed site does not abort the rest of the batch.
- [ ] Findings explain what is wrong, why it matters, and separate CVSS v4.0 (genuine vulnerabilities only) from posture scoring.
- [ ] Changes between scans are identified across the full lifecycle (`new`, `persistent`, `resolved`, `reappeared`), and failed checks never resolve prior findings.
- [ ] Exact, applicable Nginx and Apache remediation is provided.
- [ ] Daily scheduler and regression alerts work without repeating alerts daily for unchanged persistent findings.

## Code quality and structure — 20%
- [ ] Clear source layout and sensible data model.
- [ ] Inputs and configuration are validated.
- [ ] No secrets in source, repository history or release.
- [ ] No dead or unexplained generated code.

## UX and writing — 15%
- [ ] Consistent labels, severity terminology and navigation.
- [ ] Useful empty, loading and error states, including visible scan coverage and failed checks (incomplete scans never appear clean).
- [ ] Precise, understandable findings and report wording.

## Reliability, tests and observability — 10%
- [ ] Automated tests pass.
- [ ] Deliberately bad lab sites produce expected findings.
- [ ] Hardened lab site receives full score under documented scoring rules.
- [ ] Unverified external target is blocked; permitted local lab address is allowed.
- [ ] Removing a lab security header and rescanning triggers a regression alert in mail catcher.
- [ ] Logs, health/status and visible error handling are present.

## Documentation and demo — 10%
- [ ] README covers install, configure, use, troubleshoot and uninstall.
- [ ] CHANGELOG is accurate.
- [ ] Versioned release ZIP/installer includes source and docs.
- [ ] Sample client report is included.
- [ ] 5–8 minute demo honestly shows installation and real use.

## Safety and budget
- [ ] No unauthorized scans, exploitation or full crawling.
- [ ] External scans require proof of ownership.
- [ ] SSRF protections block private/loopback/link-local/metadata IPs, DNS rebinding and unapproved redirects outside narrow lab allowlist entries.
- [ ] Exposed-file checks do not download or retain file contents; logs, evidence and reports never store cookie values, credentials or verification tokens.
- [ ] Rate limits, bounded concurrency, timeouts and polite behavior are implemented.
- [ ] All adopted tools and dependencies are free for the intended use and licence-compatible.
- [ ] No paid API, subscription, hosting or service is required.
