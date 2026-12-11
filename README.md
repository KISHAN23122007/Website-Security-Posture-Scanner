# Website Security Posture Scanner

A full-stack website security posture monitoring application that helps website owners assess security configurations, monitor findings, identify regressions and track security posture over time.

The application combines a Python FastAPI backend, interactive browser-based dashboard, REST API, command-line interface, SQLite database, scheduled monitoring and printable security assessment reports.

**Application type:** Full-stack web application  
**Backend:** Python and FastAPI  
**Frontend:** Interactive browser-based dashboard  
**Interfaces:** REST API and command-line interface  
**Database:** SQLite  
**Package version:** 0.1.0  
**Python requirement:** 3.12 or newer

## 1. Features

### Dashboard and web application

- Browser-based security monitoring dashboard.
- Website registration and management.
- Security posture overview and score visualization.
- Interactive charts and security metrics.
- Scan history and finding details.
- Finding lifecycle and regression tracking.
- Printable security assessment reports.

### Website security assessment

The scanner implements seven bounded security checks:

| Check | Description |
|---|---|
| HTTP security headers | Evaluates important HTTP security headers and policies. |
| Cookie security | Checks Secure, HttpOnly, SameSite and cookie prefix attributes. |
| TLS configuration | Assesses supported TLS protocols and the negotiated cipher suite. |
| Certificate validation | Evaluates certificate validity, hostname, trust chain and expiry. |
| HTTPS redirect | Checks HTTP-to-HTTPS redirect behavior and unsafe redirect conditions. |
| Mixed content | Identifies insecure resource references in the registered landing page. |
| Exposed paths | Checks a fixed list of potentially exposed files and resources. |

### Monitoring and reporting

- Individual website scans.
- Bounded batch scanning.
- Severity-weighted security posture scoring.
- Finding severity and lifecycle tracking.
- Detection of new and reappearing findings.
- Scheduled monitoring.
- SMTP-based notification workflow.
- Nginx and Apache remediation guidance.
- Printable assessment reports.

### Ownership verification and safety

- DNS TXT ownership verification.
- HTTPS file-token ownership verification.
- Explicit authorization for local demonstration environments.
- URL validation and connection-time IP validation.
- Redirect-hop revalidation.
- SSRF protection.
- Bounded response sizes, request timeouts and redirect limits.
- Local operator access restrictions.

## 2. Requirements

- Python 3.12 or newer.
- pip.
- A supported operating system.
- Network access to explicitly authorized targets.
- An SMTP mail catcher or SMTP relay if email notifications are required.

## 3. Installation

Clone or extract the repository and enter its root directory:

```bash
cd website-security-posture-scanner
```

Create a virtual environment:

```bash
python3 -m venv .venv
```

Activate it on Linux:

```bash
source .venv/bin/activate
```

On Windows PowerShell:

```powershell
.venv\Scripts\Activate.ps1
```

Upgrade pip and install the application:

```bash
python -m pip install --upgrade pip
python -m pip install -e .
```

For development and automated testing:

```bash
python -m pip install -e ".[dev]"
```

## 4. Environment Configuration

The repository includes `.env.example` as a reference configuration.

Create a local configuration file:

```bash
cp .env.example .env
```

**Important:** The application does not automatically load `.env` files. Export the selected environment variables before starting the application.

On Linux:

```bash
set -a
source .env
set +a
```

Configuration covers:

- Database connection.
- Trusted local demonstration origins.
- SMTP enablement and server settings.
- Notification sender and recipient.
- Notification retry limits and timing.

Keep credentials, passwords, tokens and other secrets out of version control.

## 5. Starting the Web Application

Start the FastAPI application using the installed application's ASGI entry point and Uvicorn.

Bind the server to the local machine on port `8000`.

Open the dashboard:

```text
http://127.0.0.1:8000
```

The application uses local operator security restrictions and SSRF protections. Do not expose the operator dashboard directly to the public internet.

The exact ASGI module path is defined by the installed Python package.

## 6. Website Ownership Verification and Local Labs

External websites must pass ownership verification before scanning.

Supported verification methods:

- DNS TXT record verification.
- HTTPS file-token verification.

Local demonstration targets require explicit authorization through the trusted local-lab origin allowlist.

The default trusted local-lab allowlist is empty.

### Local demonstration environment

The demonstration factory authorizes four specific loopback origins:

| Demonstration target | Origin |
|---|---|
| Nginx vulnerable | `http://127.0.0.1:8081` |
| Nginx hardened | `http://127.0.0.1:8082` |
| Apache vulnerable | `http://127.0.0.1:8083` |
| Apache hardened | `http://127.0.0.1:8084` |

The demonstration application uses a dedicated application factory. The factory file must be present in the project root, and the corresponding local demonstration services must already be running.

## 7. Command-Line Interface

The application includes a command-line interface for individual scans, batch scans and scheduled monitoring.

The installed command provides help and version information.

### Individual scanning

A scan can be started using a registered website identifier.

The CLI supports:

- Selecting a database.
- Authorizing a registered local demonstration origin.
- Selecting individual security checks.
- Producing machine-readable JSON output.
- Configuring severity thresholds for automated workflows.

### Batch scanning

Batch scanning supports:

- 1–50 distinct registered website identifiers.
- 1–4 concurrent workers.
- Configurable delay between website scans.

### Supported check identifiers

| Identifier | Description |
|---|---|
| `security_headers` | HTTP security headers |
| `tls` | TLS protocol and cipher checks |
| `certificate` | Certificate validation |
| `cookies` | Cookie security attributes |
| `https_redirect` | HTTPS redirect behavior |
| `mixed_content` | Mixed content detection |
| `exposed_paths` | Fixed exposed-path checks |

### CI exit codes

| Exit code | Meaning |
|---|---|
| `0` | Complete scan with no findings meeting or exceeding the selected severity. |
| `1` | Complete scan with findings meeting or exceeding the selected severity. |
| `2` | Incomplete or failed scan, authorization failure, invalid input or operational error. |

## 8. Scheduled Monitoring and Notifications

The application includes a scheduler for scheduled scans and notification outbox dispatch.

SMTP configuration supports local mail catchers such as Mailpit and authorized SMTP relays.

Regression notifications are generated through the notification workflow. Actual email delivery should be confirmed through the configured SMTP receiver.

## 9. Local Demonstration Environment

The application was demonstrated using four local websites:

| Web server | Configuration |
|---|---|
| Nginx | Vulnerable |
| Nginx | Hardened |
| Apache | Vulnerable |
| Apache | Hardened |

The demonstration services use loopback addresses and explicit trusted-origin authorization.

The vulnerable and hardened configurations provide a practical comparison of website security posture.

## 10. Demonstration Results

The following results were observed during the four-site demonstration scans:

| Demonstration website | Security score | Open findings |
|---|---:|---:|
| Nginx Vulnerable | 28/100 | 8 |
| Nginx Hardened | 85/100 | 1 |
| Apache Vulnerable | 28/100 | 8 |
| Apache Hardened | 85/100 | 1 |

### Observations

- Both vulnerable configurations scored 28/100.
- Both hardened configurations scored 85/100.
- The hardened configurations improved the observed score by 57 points.
- Each hardened configuration retained one open finding.
- The four demonstration websites completed 28 out of 28 configured checks.

These results represent the specific local demonstration configurations. They do not establish that a website is completely secure.

The demonstration websites use HTTP on loopback interfaces. Consequently, the live four-site demonstration does not demonstrate HTTPS certificate and live TLS assessment behavior.

## 11. Security Posture Scoring

The application calculates a weighted security posture score using finding severity deductions.

| Severity | Score deduction |
|---|---:|
| Critical | 25 |
| High | 15 |
| Medium | 8 |
| Low | 3 |
| Informational | 0 |

The score is calculated from a maximum of 100, with a minimum of zero. Duplicate findings are accounted for through finding fingerprints.

The score is published only when all requested checks have completed successfully enough to produce a complete assessment. Incomplete assessments are marked unscored.

The score is a project-defined posture indicator. It is not a CVSS score, certification or guarantee of security.

## 12. Automated Testing

Install development dependencies:

```bash
python -m pip install -e ".[dev]"
```

Run the automated test suite:

```bash
python -m pytest -q
```

### Previously recorded test result

The recorded final project-copy test run reported:

```text
```

- Passed tests: 734.
- Failed tests: 0.
- Runtime: 110.46 seconds.
- Warning: Starlette deprecation warning concerning `httpx` integration with `starlette.testclient`.

This is a previously recorded test result, not a claim that tests were rerun after documentation changes.

## 13. Project Structure

```text
website-security-posture-scanner/
│
├── docs/
│   ├── ARCHITECTURE.md
│   ├── REQUIREMENTS_TRACEABILITY.md
│   ├── APPLICATION_WORKFLOW.md
│   └── SECURITY_CHECKS.md
│
├── lab/
├── reports/
├── releases/
├── scripts/
├── evidence/
│
├── src/
│   └── <python-package>/
│       ├── dashboard/
│       ├── checks/
│       ├── storage/
│       ├── main.py
│       ├── cli.py
│       ├── batch_scanner.py
│       ├── scheduler.py
│       ├── reports.py
│       ├── scan_engine.py
│       ├── safe_transport.py
│       ├── target_safety.py
│       ├── scoring.py
│       └── ownership_verification.py
│
├── tests/
├── .env.example
├── MANIFEST.in
├── CHANGELOG.md
├── README.md
└── pyproject.toml
```

Additional project files and demonstration assets may be present depending on the repository distribution.

## 14. Security Limitations

The scanner is designed for bounded security posture assessment, not unrestricted penetration testing.

1. External websites must pass ownership verification before scanning.
2. Local demonstration targets must be explicitly authorized.
3. The scanner does not perform exploitation or unrestricted crawling.
4. Mixed-content analysis is limited to the registered landing page; it does not execute JavaScript or inspect runtime-injected content.
5. Exposed-path assessment probes five predefined paths rather than performing directory brute force.
6. TLS cipher assessment evaluates the negotiated cipher rather than exhaustively enumerating all server-supported cipher suites.
7. TLS 1.3 forward secrecy is not independently assessed.
8. Certificate key strength, signature algorithms and revocation status are outside the current certificate check scope.
9. Exposed response content is not retained or persisted.
10. Security posture scores are assessment indicators, not proof of security.

Only assess websites and infrastructure for which you have explicit authorization.

## 15. Responsible Use

This application is intended for authorized defensive security assessment, configuration monitoring and educational demonstration.

Users are responsible for ensuring that they have permission to assess their targets and comply with applicable laws, policies and service agreements.

Never commit credentials, verification tokens, private keys or sensitive assessment information to version control.

## 16. Documentation

Additional technical documentation:

- `docs/ARCHITECTURE.md` — application components and technical architecture.
- `docs/REQUIREMENTS_TRACEABILITY.md` — requirement implementation and evidence mapping.
- `docs/APPLICATION_WORKFLOW.md` — application usage and scan workflow.
- `docs/SECURITY_CHECKS.md` — detailed explanation of the seven security checks.
- `CHANGELOG.md` — project development history and notable changes.

## 17. Project Information

**Project:** Website Security Posture Scanner  
**Category:** Web Application Security / Security Posture Monitoring  
**Application:** Full-stack web application  
**Backend:** Python and FastAPI  
**Frontend:** Browser-based interactive dashboard  
**Database:** SQLite  
**Interfaces:** REST API and command-line interface  
**Version:** 0.1.0

The `trusted_local_lab_origins` policy controls explicitly approved local lab targets. Configure it using `CEHPOINT_TRUSTED_LOCAL_LAB_ORIGINS` and leave it empty unless authorizing known local targets.

The `trusted_local_lab_origins` policy controls explicitly approved local lab targets. Configure it using `CEHPOINT_TRUSTED_LOCAL_LAB_ORIGINS` and leave it empty unless authorizing known local targets.
