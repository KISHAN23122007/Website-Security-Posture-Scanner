# System Architecture

## 1. Overview

The Website Security Posture Scanner is a full-stack security assessment and monitoring application built with Python.

It provides a browser-based dashboard, REST API, command-line interface, security assessment engine, SQLite persistence layer, scheduled monitoring and printable assessment reports.

The architecture separates target authorization, safe network communication, security checks, scan orchestration, scoring, persistence and presentation.

The application is designed for bounded defensive security assessments rather than unrestricted penetration testing.

## 2. Technology Stack

| Component | Technology |
|---|---|
| Backend | Python |
| Web framework | FastAPI |
| ASGI server | Uvicorn |
| Database | SQLite |
| ORM | SQLAlchemy |
| HTTP client | HTTPX with bounded transport integration |
| Dashboard | HTML, CSS and JavaScript |
| CLI | Python |
| Automated testing | Pytest |
| Notifications | SMTP |

The application requires Python 3.12 or newer.

## 3. High-Level Architecture

The system consists of the following logical layers:

1. **Presentation layer:** Browser dashboard and command-line interface.
2. **API layer:** FastAPI application, request validation and operator access restrictions.
3. **Application layer:** Site management, ownership verification, scan orchestration, batch processing and scheduling.
4. **Security assessment layer:** Seven independent security checks and the scoring engine.
5. **Network safety layer:** URL validation, connection-time IP validation, redirect validation and bounded HTTP transport.
6. **Persistence layer:** SQLAlchemy repositories and SQLite database.
7. **Output layer:** Scan reports, dashboard metrics and notification delivery.

## 4. Application Components

### 4.1 FastAPI backend

The backend is the central application entry point.

Responsibilities include:

- Serving the dashboard.
- Exposing REST API functionality.
- Validating incoming requests.
- Managing registered websites.
- Enforcing ownership and local-lab authorization policies.
- Coordinating scans and batch operations.
- Retrieving scan history and findings.
- Providing report and monitoring functionality.

The backend integrates the scanning engine, repositories, ownership verification, safe transport, scoring, scheduling and reporting modules.

### 4.2 Browser dashboard

The dashboard is a browser-based interface implemented using HTML, CSS and JavaScript.

Its responsibilities include:

- Displaying the security posture overview.
- Managing registered websites.
- Presenting scan history and assessment results.
- Displaying finding details and severity.
- Visualizing security metrics and historical trends.
- Presenting posture scores.
- Providing access to assessment reports.

The dashboard communicates with the backend through the REST API.

### 4.3 Command-line interface

The Python CLI provides an alternative interface to the application.

It supports:

- Individual website scans.
- Batch scans.
- Selection of specific security checks.
- Database configuration.
- JSON output.
- Severity-based exit codes.
- Scheduler operations.

The CLI uses the application's scanning and persistence components rather than implementing a separate scanning engine.

### 4.4 Security assessment engine

The scan engine coordinates the execution of the requested checks.

The seven registered checks are:

| Module | Responsibility |
|---|---|
| `security_headers.py` | HTTP security-header evaluation |
| `cookies.py` | Cookie security-attribute evaluation |
| `tls.py` | TLS protocol and negotiated cipher evaluation |
| `certificate.py` | Certificate validation and expiry assessment |
| `https_redirect.py` | HTTP-to-HTTPS redirect assessment |
| `mixed_content.py` | Mixed-content detection on the registered landing page |
| `exposed_paths.py` | Fixed exposed-resource path assessment |

The checks produce structured results with status, severity, evidence, remediation guidance and completion information.

The scan engine coordinates results and sends them to the scoring and persistence layers.

## 5. Network Safety Architecture

Network safety is enforced independently of individual security checks.

### 5.1 Target validation

The target validation layer performs static URL validation before network access.

It checks:

- Supported HTTP and HTTPS schemes.
- Valid hostname and IP address formats.
- Permitted ports.
- URL credentials and malformed components.
- Ambiguous numeric host representations.
- Prohibited URL structures.

Static URL validation does not itself authorize a network connection.

### 5.2 Safe HTTP transport

The connection-time transport layer enforces network access restrictions.

Its responsibilities include:

- Resolving DNS for each request hop.
- Validating all resolved IP addresses.
- Rejecting unsafe or mixed safe/unsafe DNS results.
- Pinning the selected validated IP address for the connection.
- Preserving the logical hostname for HTTP Host and TLS SNI.
- Enforcing certificate verification.
- Disabling automatic redirect handling.
- Revalidating every redirect destination.
- Blocking HTTPS-to-HTTP downgrades.
- Disabling environment proxy inheritance.
- Avoiding `.netrc` credentials and cookie-jar persistence.
- Restricting request methods to GET and HEAD.
- Enforcing request timeouts and response-size limits.

Important default transport limits include:

| Limit | Default |
|---|---:|
| Connection timeout | 5 seconds |
| Read timeout | 10 seconds |
| Write timeout | 5 seconds |
| Connection-pool timeout | 5 seconds |
| Maximum redirects | 5 |
| Maximum raw response size | 1 MiB |
| Maximum decoded response size | 1 MiB |

Response handling is bounded to reduce resource-exhaustion risks.

### 5.3 Redirect protection

Automatic redirects are disabled.

Each redirect destination is validated independently before another connection is made.

The transport rejects unapproved destinations and unsafe transitions, including HTTPS-to-HTTP downgrades.

### 5.4 Local demonstration authorization

Local demonstration targets are authorized through an explicit trusted-origin configuration.

The local demonstration factory configures four specific loopback origins for the Nginx and Apache vulnerable and hardened environments.

A database flag alone does not grant network authorization.

## 6. Ownership Verification

External websites must complete ownership verification before scanning.

The application supports two verification methods:

1. DNS TXT record verification.
2. HTTPS file-token verification.

The ownership workflow uses time-limited challenges, attempt limits and verification-state tracking.

Challenge processing includes:

- Challenge creation.
- Challenge expiration.
- Attempt counting.
- Verification result handling.
- Superseding older pending challenges.
- Protection against changes to the registered target during verification.

Verification tokens are handled as sensitive data. The application stores verification material in protected forms rather than retaining plaintext tokens.

Local demonstration targets use a separate explicit authorization policy and do not create general permission to scan private or internal networks.

## 7. Scan Lifecycle

Individual scans and batch scans share the same assessment engine.

A typical individual scan follows this workflow:

1. The operator registers a website.
2. The application validates the target.
3. The application checks ownership or local-lab authorization.
4. A scan is enqueued.
5. The scan transitions into its execution state.
6. The requested security checks execute.
7. Check results are evaluated.
8. Findings and observations are persisted.
9. The posture score is calculated when assessment coverage permits.
10. The scan reaches a terminal state.
11. The dashboard and reporting components retrieve the results.

### Scan states

| State | Meaning |
|---|---|
| `queued` | Waiting for execution |
| `running` | Scan execution is in progress |
| `completed` | Scan completed successfully |
| `partial` | Scan completed with incomplete assessment coverage |
| `failed` | Scan failed |
| `aborted` | Scan was interrupted or cancelled |

A failed or incomplete scan is never treated as a clean assessment.

## 8. Batch Scanning

Batch scanning provides a parent operation containing individual website scans.

The implementation supports:

- 1–50 distinct registered site identifiers.
- 1–4 concurrent workers.
- Configurable delay between site scans.
- Independent scan records for individual websites.
- Failure isolation between batch items.
- Batch-level status and progress tracking.

A failure affecting one website does not automatically prevent other eligible batch items from being processed.

Individual scan records preserve their own assessment results and lifecycle.

## 9. Finding Lifecycle and Persistence

The persistence layer distinguishes between a finding's long-term identity and its occurrence in an individual scan.

### Finding lifecycle

| State | Meaning |
|---|---|
| `new` | Finding detected for the first time |
| `persistent` | Finding remains present in subsequent scans |
| `resolved` | Finding is no longer detected in a sufficiently complete assessment |
| `reappeared` | Previously resolved finding is detected again |

Stable finding fingerprints associate repeated observations with the same underlying finding.

The application maintains:

- First detection information.
- Last detection information.
- Resolution information.
- Occurrence counts.
- Reappearance counts.
- Per-scan finding observations.

Failed or incomplete checks must not incorrectly resolve existing findings.

Historical scan records and observations are retained independently of the current finding state.

## 10. Security Posture Scoring

The scoring engine calculates a weighted posture score using finding severity deductions.

| Severity | Deduction |
|---|---:|
| Critical | 25 |
| High | 15 |
| Medium | 8 |
| Low | 3 |
| Informational | 0 |

The calculation is:

`score = max(0, 100 - total deductions)`

Duplicate findings are accounted for using their stable fingerprints.

### Score labels

| Score | Label |
|---|---|
| 90–100 | Strong |
| 75–89 | Good |
| 60–74 | Needs improvement |
| 40–59 | Poor |
| 0–39 | Critical posture |

The score is published only when all expected requested checks have completed sufficiently to produce a complete assessment.

Missing, failed, skipped or incomplete checks prevent publication of a final posture score.

These weights and labels are project-defined assessment rules. They are not an industry certification or CVSS calculation.

### CVSS separation

The current version treats its findings as security posture observations rather than CVSS-rated vulnerabilities.

The finding model does not assign invented CVSS scores or vectors to ordinary configuration weaknesses.

## 11. Database Architecture

The application uses SQLite with SQLAlchemy ORM models and repository-based data access.

The database layer includes:

- Schema migration tracking.
- Database integrity constraints.
- Foreign-key relationships.
- Transaction management.
- Write-lock handling and bounded retries.
- Historical scan persistence.
- Finding and observation lifecycle records.

The current database schema version is 7.

### Main data entities

| Entity | Purpose |
|---|---|
| Sites | Registered website targets and authorization state |
| Scans | Individual scan execution records |
| Check results | Results from individual security checks |
| Findings | Canonical finding records and lifecycle state |
| Finding observations | Per-scan finding snapshots |
| Ownership challenges | Ownership verification workflow |
| Scan batches | Parent records for batch operations |
| Batch items | Individual site operations within batches |
| Scan schedules | Scheduled monitoring configuration |
| Regression events | Records of new and reappearing findings |
| Notifications | Notification delivery and retry state |

Database transactions and integrity constraints protect important state transitions and historical records.

## 12. Scheduled Monitoring and Notifications

The scheduler coordinates eligible scheduled scans and notification dispatch.

The scheduling layer supports configured monitoring intervals and records schedule execution status.

The notification workflow uses an outbox-style persistence model.

Notification processing supports:

- Pending, sent and failed states.
- Bounded delivery attempts.
- Retry delays.
- Worker leases.
- SMTP delivery.
- Regression-related notifications.

Actual delivery depends on the configured SMTP receiver and should be confirmed at that receiver.

## 13. Reporting

The reporting component generates printable security assessment reports.

Reports are based on persisted scan information and include assessment results, findings, evidence and remediation guidance.

Sensitive information is minimized during report generation.

Report handling includes redaction of sensitive values and exclusion of inappropriate raw response content.

Historical reports represent the assessment state associated with their scan rather than silently changing when later scans are performed.

## 14. Project Module Organization

The primary Python application package is organized into the following areas:

| Module or directory | Responsibility |
|---|---|
| `main.py` | FastAPI application and API integration |
| `cli.py` | Command-line interface |
| `scan_engine.py` | Individual scan orchestration |
| `batch_scanner.py` | Batch execution |
| `target_safety.py` | Static target URL validation |
| `safe_transport.py` | Connection-time network safety |
| `ownership_verification.py` | Website ownership verification |
| `scoring.py` | Posture score calculation |
| `scheduler.py` | Scheduled scans and notification processing |
| `reports.py` | Assessment report generation |
| `checks/` | Individual security checks and shared result models |
| `storage/` | Database models, repositories and transaction handling |
| `dashboard/` | Browser dashboard assets |

## 15. Architectural Limitations

The current implementation has defined assessment boundaries:

- No unrestricted website crawling.
- No exploitation or brute-force testing.
- Mixed-content analysis is limited to the registered landing page.
- JavaScript execution and runtime-injected content are not assessed.
- Exposed-path checks use a fixed list of five paths.
- TLS cipher evaluation focuses on the negotiated cipher rather than exhaustive cipher enumeration.
- TLS 1.3 forward secrecy is not independently assessed.
- Certificate key strength, signature algorithms and revocation status are outside the current certificate check scope.
- The application uses SQLite for its current persistence implementation.

These limitations define the scope of the current version and should be considered when interpreting assessment results.

## 16. Design Principles

The architecture follows these principles:

1. Authorization before assessment.
2. Network safety enforced at connection time.
3. Bounded requests and resource consumption.
4. Independent and reusable security-check modules.
5. Explicit scan completeness and failure states.
6. Historical finding and scan traceability.
7. Separation of posture scoring from vulnerability scoring.
8. Minimal retention of sensitive assessment data.
9. Reusable application services shared by the dashboard and CLI.
10. Clear disclosure of assessment limitations.
