# Changelog

All notable project changes are documented in this file.

## [0.1.0] - Initial implementation

### Added
- Python-based website security posture scanner.
- FastAPI application and browser dashboard.
- Command-line interface for individual and batch scans.
- Website registration and ownership verification.
- Explicit authorization for configured local demonstration targets.
- Seven security check areas:
  - Security headers.
  - Cookie security.
  - TLS configuration.
  - Certificate validation.
  - HTTPS redirection.
  - Mixed content.
  - Exposed sensitive paths.
- Severity-weighted posture scoring with incomplete-scan protection.
- Scan history and finding lifecycle tracking.
- Scheduled scans and regression notification workflow.
- Batch scanning with bounded concurrency and failure isolation.
- Printable security reports.
- Evidence redaction and bounded response handling.
- Local vulnerable and hardened Nginx and Apache demonstration environments.
- Automated test suite and supporting documentation.

### Security and reliability
- URL and resolved-address validation.
- Redirect destination revalidation.
- Bounded network timeouts and response sizes.
- Restricted local-lab authorization.
- Sensitive evidence minimization.
- Database schema migrations and transactional scan persistence.

### Documentation
- Installation and usage instructions.
- Application architecture.
- Requirements traceability.
- Application workflow.
- Security checks and limitations.

### Known limitations
- Mixed-content analysis is limited to the registered landing page.
- Exposed-file detection uses a fixed five-path list.
- TLS cipher evaluation is based on the negotiated cipher.
- TLS 1.3 forward secrecy is not assessed.
- Certificate key-size, signature-hash, and revocation checks are outside the current scope.
- Posture scores are project-defined configuration assessments, not CVSS ratings or security certifications.
