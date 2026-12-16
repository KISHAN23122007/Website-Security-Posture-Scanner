# Website Security Posture Scanner

A Python-based website security assessment tool with a web dashboard, command-line interface, scheduled monitoring, batch scanning, finding history, and report generation.

The project helps website owners assess common security configuration weaknesses and monitor changes in their website security posture.

---

## 1. Features

- **Web dashboard:** View registered websites, scan results, findings, security scores, and historical trends.
- **CLI:** Run individual scans, batch scans, and the automatic scheduler.
- **Security checks:** Perform seven categories of website security checks.
- **Ownership verification:** Verify control of external websites before assessment.
- **Target safety:** Apply URL validation, IP restrictions, redirect revalidation, and bounded network requests.
- **Batch scanning:** Scan multiple registered websites with bounded concurrency.
- **Monitoring:** Track finding status and changes between scans.
- **Reporting:** Generate reports with sensitive evidence redaction.
- **Notifications:** Support scheduled notification processing and SMTP-based delivery.
- **Local demonstration:** Includes a demonstration application factory for authorized loopback lab targets.

## 2. Security checks

The scanner performs the following checks:

| Check | What it assesses |
|---|---|
| HTTP security headers | Presence and configuration of important security headers |
| Cookie security | Cookie attributes such as Secure, HttpOnly, and SameSite |
| TLS configuration | Supported TLS protocols and negotiated cipher information |
| Certificate validation | HTTPS certificate validity and verification |
| HTTPS redirect | Whether HTTP requests are redirected to HTTPS |
| Mixed content | Mixed-content references detected on the landing page |
| Exposed paths | Responses from a predefined set of potentially sensitive paths |

The scanner is designed for security configuration assessment. It does not attempt to exploit vulnerabilities.

## 3. Technology stack

- Python 3.12 or later
- FastAPI
- Uvicorn
- SQLAlchemy
- SQLite
- HTTPX
- HTML, CSS, and JavaScript
- Pytest

## 4. Requirements

Before installation, ensure that you have:

- Python 3.12 or later (including the `venv` module; on Debian/Kali install it with `sudo apt install python3-venv`)
- pip (installed with Python; always invoked as `python -m pip`)
- Git (if cloning the repository)
- A terminal (Linux/Kali) or PowerShell (Windows)
- Optional: a current OpenSSL, only needed for the complete automated test suite (see [Testing](#15-testing))

Check your Python installation:

```bash
python3 --version
```

On Windows:

```powershell
python --version
```

## 5. Download the project

### Option A: Clone using Git

```bash
git clone https://github.com/KISHAN23122007/Website-Security-Posture-Scanner.git
cd Website-Security-Posture-Scanner
```

### Option B: Download ZIP

1. Open the [GitHub repository](https://github.com/KISHAN23122007/Website-Security-Posture-Scanner).
2. Select **Code → Download ZIP**.
3. Extract the downloaded archive.
4. Open a terminal inside the extracted project directory.

## 6. Installation

### Linux

Create a virtual environment:

```bash
python3 -m venv .venv
```

Activate it:

```bash
source .venv/bin/activate
```

Upgrade pip and install the project:

```bash
python -m pip install --upgrade pip
python -m pip install -e .
```

To install development and testing dependencies as well:

```bash
python -m pip install -e ".[dev]"
```

### Windows PowerShell

Create a virtual environment (the `py` launcher ships with the python.org installer):

```powershell
py -m venv .venv
```

Activate it:

```powershell
.\.venv\Scripts\Activate.ps1
```

Install the project:

```powershell
python -m pip install --upgrade pip
python -m pip install -e .
```

For development and testing dependencies:

```powershell
python -m pip install -e ".[dev]"
```

#### Windows troubleshooting

- **`py` or `python` is not found:** install Python 3.12 or later from python.org (tick *Add python.exe to PATH* and keep *py launcher* selected). To pick a specific version, use `py -3.12 -m venv .venv`. Once the environment is activated, `python` refers to it.
- **PowerShell refuses to run `Activate.ps1` ("running scripts is disabled"):** allow scripts for the current PowerShell window only, then activate again:

  ```powershell
  Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned
  .\.venv\Scripts\Activate.ps1
  ```

  You can also skip activation entirely and call the environment's interpreter directly, for example `.\.venv\Scripts\python.exe -m pip install -e .`.
- **Windows Application Control / Smart App Control blocks `pip.exe`, `pytest.exe`, `uvicorn.exe` or `wsps-scanner.exe`:** do not run the launcher executables. Run every tool through the interpreter instead, which is why all commands in this guide use `python -m pip`:

  | Instead of | Use |
  |---|---|
  | `pip install ...` | `python -m pip install ...` |
  | `pytest` | `python -m pytest` |
  | `uvicorn ...` | `python -m uvicorn ...` |
  | `wsps-scanner ...` | `python -m website_security_posture_scanner ...` |

### Verify the installation

With the virtual environment activated (Linux/Kali and Windows):

```bash
python -c "import website_security_posture_scanner as p; print(p.__version__)"
python -m website_security_posture_scanner --version
```

On Linux/Kali, and on Windows where launcher executables are allowed, `wsps-scanner --version` does the same.

### Database initialization

There is no separate initialization command. The dashboard backend and every CLI command create the SQLite schema automatically on first use. The step is idempotent, so an existing database is opened unchanged. The database location comes from `WSPS_DATABASE_URL` (or `--db` on CLI commands); a relative path such as `sqlite:///./posture_scanner.db` is created in the directory you run the command from. See [Database configuration](#database-configuration).

## 7. Start the web application

The repository includes a local demonstration application factory that starts the FastAPI backend and dashboard.

After installing the project, activate the virtual environment and run the following command from the project root.

### Linux

```bash
source .venv/bin/activate
export WSPS_DATABASE_URL="sqlite:///./posture_scanner.db"
uvicorn --factory wsps_demo_factory:create_local_lab_app --host 127.0.0.1 --port 8000
```

### Windows PowerShell

```powershell
.\.venv\Scripts\Activate.ps1
$env:WSPS_DATABASE_URL = "sqlite:///./posture_scanner.db"
python -m uvicorn --factory wsps_demo_factory:create_local_lab_app --host 127.0.0.1 --port 8000
```

Once the server starts, open the dashboard:

**http://127.0.0.1:8000**

Keep the terminal running while using the application. Press `Ctrl+C` to stop the server.

### Running the API module directly

Instead of the demonstration factory you can start the application module itself:

```bash
python -m uvicorn website_security_posture_scanner.main:app --host 127.0.0.1 --port 8000
```

In this mode the database comes from `WSPS_DATABASE_URL`, and the explicitly trusted local lab origins come from `WSPS_TRUSTED_LOCAL_LAB_ORIGINS` (a comma-separated list such as `http://127.0.0.1:8081,http://127.0.0.1:8082`). Programmatic callers can pass the same list as `ScannerPolicyConfig(trusted_local_lab_origins=(...))` to `create_app()`; the demonstration factory does exactly this for its four fixed local origins.

**Important:** This command starts the included local demonstration application. It is not a general production deployment configuration. The dashboard is deliberately bound to the local loopback interface. Do not expose the operator dashboard directly to the public internet.

## 8. Configuration

The repository includes an `.env.example` file as a reference for configuration.

The application reads configuration from environment variables. Creating an `.env` file does not automatically load those variables; export or set them in your environment before starting the application.

### Database configuration

The `WSPS_DATABASE_URL` variable selects the database connection.

Example using SQLite:

```bash
export WSPS_DATABASE_URL="sqlite:///./posture_scanner.db"
```

PowerShell:

```powershell
$env:WSPS_DATABASE_URL = "sqlite:///./posture_scanner.db"
```

### Trusted local demonstration origins

The `WSPS_TRUSTED_LOCAL_LAB_ORIGINS` setting controls explicitly approved local lab origins. Use only the origins intended for your authorized local demonstration.

Do not add arbitrary external websites or private network destinations to bypass target-safety restrictions.

### Notification (SMTP) settings

| Variable | Default | Purpose |
| --- | --- | --- |
| `WSPS_SMTP_ENABLED` | `1` | Enable or disable SMTP delivery. |
| `WSPS_SMTP_HOST` / `WSPS_SMTP_PORT` | `127.0.0.1` / `1025` | SMTP server (a local mail catcher by default). |
| `WSPS_SMTP_STARTTLS` | `0` | Use STARTTLS. Credentials are only allowed when this is `1`. |
| `WSPS_SMTP_TIMEOUT` | `5.0` | Connection timeout in seconds. |
| `WSPS_SMTP_SENDER` | `scanner@posture-scanner.local` | Sender address. |
| `WSPS_ALERT_RECIPIENT` | `security-alerts@posture-scanner.local` | Default alert recipient. |
| `WSPS_SMTP_USERNAME` / `WSPS_SMTP_PASSWORD` | empty | Optional credentials for an authenticated TLS relay. |
| `WSPS_NOTIFICATION_MAX_ATTEMPTS` | `3` | Delivery attempts per notification. |
| `WSPS_NOTIFICATION_RETRY_BACKOFF_SECONDS` | `60.0` | Delay between attempts. |
| `WSPS_NOTIFICATION_LEASE_SECONDS` | `300.0` | Worker lease duration. |

### Upgrading from earlier installations

Installations created before the project received its current name keep working during a transition period:

- Environment variables under the previous prefix are still read; the `WSPS_` name wins if both are set.
- The previous command name, import path and demonstration-factory module still work.
- Ownership-verification challenges and tokens issued earlier remain valid, and existing databases open unchanged; no data migration is required.

Each use of a previous name prints a deprecation notice that names the exact replacement. Switch to the `WSPS_` variables, the `wsps-scanner` command, the `website_security_posture_scanner` package and `wsps_demo_factory` when convenient. Newly issued ownership challenges use the DNS name `_wsps-verification.<host>` and the file `/.well-known/wsps-verification.txt`.

Keep local environment files, credentials, and database files out of version control.

## 9. Local demonstration targets

The demonstration factory authorizes four specific loopback origins:

| Target | URL |
|---|---|
| Nginx vulnerable | `http://127.0.0.1:8081` |
| Nginx hardened | `http://127.0.0.1:8082` |
| Apache vulnerable | `http://127.0.0.1:8083` |
| Apache hardened | `http://127.0.0.1:8084` |

The corresponding local web services must be running before scanning these targets.

The demonstration uses HTTP on loopback. It does not demonstrate live HTTPS certificate or TLS assessment.

## 10. First use

1. Start the local demonstration application.
2. Open the dashboard at `http://127.0.0.1:8000`.
3. Review the available dashboard features.
4. Register or select an authorized website.
5. Complete ownership verification where required.
6. Run a scan.
7. Review the security score, findings, and check results.
8. Use scan history and reports to review changes.

Only assess websites that you own or have explicit authorization to test.

## 11. Command-line interface

The project provides a CLI for individual scans, batch scans, and scheduled monitoring.

Display general help:

```bash
wsps-scanner --help
```

Display the installed version:

```bash
wsps-scanner --version
```

View command-specific help:

```bash
wsps-scanner scan --help
wsps-scanner batch --help
wsps-scanner scheduler --help
```

The CLI provides:

| Command | Purpose |
|---|---|
| `scan` | Execute an individual scan for a registered website |
| `batch` | Execute a failure-isolated batch scan |
| `scheduler` | Run scheduled scanning and notification processing |

### Batch scanning

- Supports 1–50 registered websites per batch.
- Uses bounded concurrency of up to four workers.
- Isolates failures between individual batch items.

### Exit codes

| Exit code | Meaning |
|---|---|
| `0` | Complete scan with no findings meeting or exceeding the configured failure threshold |
| `1` | Complete scan with findings meeting or exceeding the configured failure threshold |
| `2` | Incomplete or failed scan, authorization failure, invalid input, or operational error |

Use the command-specific help output for available arguments and options.

## 12. Notifications

The project includes scheduled notification processing and SMTP-based delivery.

A local SMTP mail catcher can be used during development and demonstration to inspect outgoing messages without delivering them to real recipients.

SMTP configuration and notification behavior depend on the environment settings supplied to the application.

Never commit real SMTP credentials or mail account passwords.

## 13. Scoring methodology

The scanner uses a project-defined security posture score.

Finding deductions:

| Severity | Deduction |
|---|---:|
| Critical | 25 |
| High | 15 |
| Medium | 8 |
| Low | 3 |
| Informational | 0 |

The score is calculated as:

`Score = max(0, 100 - total finding deductions)`

The dashboard uses the following score bands:

| Score | Assessment |
|---|---|
| 90–100 | Strong |
| 75–89 | Good |
| 60–74 | Needs improvement |
| 40–59 | Poor |
| 0–39 | Critical posture |

Finding fingerprints help prevent duplicate observations from being counted as separate issues. Incomplete checks do not receive a misleading completed-scan score.

**Scoring note:** This is a project-defined posture score. It is not a CVSS score and should not be interpreted as one.

## 14. Demonstration results

The following results are recorded from the configured local demonstration environment:

| Demonstration target | Score | Open findings | Completed checks |
|---|---:|---:|---:|
| Nginx vulnerable | 28/100 | 8 | 28/28 |
| Nginx hardened | 85/100 | 1 | 28/28 |
| Apache vulnerable | 28/100 | 8 | 28/28 |
| Apache hardened | 85/100 | 1 | 28/28 |

These are recorded demonstration results, not guaranteed results for other environments. Actual findings and scores depend on the target configuration and scan conditions.

## 15. Testing

The project uses Pytest for automated testing.

Install development dependencies:

```bash
python -m pip install -e ".[dev]"
```

Run the test suite (the `python -m` form works everywhere, including Windows systems that block `pytest.exe`):

```bash
python -m pytest
```

The suite is expected to pass in full on a system with a current OpenSSL. Several TLS and certificate tests generate throw-away certificates by running `openssl x509 -req ... -not_before ... -not_after ...`. On systems whose `openssl` does not support those options (for example OpenSSL 3.0.x), those tests fail during fixture generation with a `CalledProcessError`; this is an environment limitation, not a scanner defect. Run the suite on your own installation to obtain its current result.

## 16. Project structure

```text
Website-Security-Posture-Scanner/
│
├── src/
│   └── website_security_posture_scanner/
│       ├── __init__.py
│       ├── __main__.py
│       ├── _compat.py
│       ├── main.py
│       ├── cli.py
│       ├── batch_scanner.py
│       ├── scan_engine.py
│       ├── safe_transport.py
│       ├── target_safety.py
│       ├── ownership_verification.py
│       ├── scoring.py
│       ├── scheduler.py
│       ├── reports.py
│       │
│       ├── checks/
│       │   ├── certificate.py
│       │   ├── cookies.py
│       │   ├── exposed_paths.py
│       │   ├── https_redirect.py
│       │   ├── mixed_content.py
│       │   ├── security_headers.py
│       │   ├── tls.py
│       │   └── models.py
│       │
│       ├── storage/
│       │   ├── batch_repository.py
│       │   ├── db.py
│       │   ├── models.py
│       │   ├── repository.py
│       │   ├── sanitization.py
│       │   └── schedule_repository.py
│       │
│       └── dashboard/
│           ├── index.html
│           ├── styles.css
│           ├── api.js
│           ├── app.js
│           ├── charts.js
│           ├── dom.js
│           └── views.js
│
├── docs/
│   ├── ARCHITECTURE.md
│   ├── APPLICATION_WORKFLOW.md
│   ├── REQUIREMENTS_TRACEABILITY.md
│   └── SECURITY_CHECKS.md
│
├── tests/
├── wsps_demo_factory.py
├── pyproject.toml
├── .env.example
├── .gitignore
├── CHANGELOG.md
├── README.md
└── DEVELOPMENT.md
```

The exact files included in a release may vary by version.

## 17. Security design

The scanner incorporates safeguards intended to reduce the risk of unsafe network assessment:

- URL and target validation.
- DNS resolution and private or restricted IP checks.
- IP pinning while preserving the intended Host and TLS SNI values.
- Redirect validation instead of blindly following redirects.
- Blocking HTTPS-to-HTTP downgrade redirects.
- Bounded connection and response timeouts.
- Response-size limits.
- Restricted request methods.
- Disabled automatic proxy inheritance.
- Ownership verification for external targets.
- Local operator restrictions for sensitive actions.
- Redaction of sensitive evidence in reports.

These safeguards do not make unrestricted scanning safe. Use the scanner only within an authorized scope.

## 18. Known limitations

The current version has the following limitations:

- It does not exploit vulnerabilities or execute attack payloads.
- It does not perform unrestricted website crawling.
- Mixed-content assessment is limited to the registered landing page.
- It does not execute JavaScript to discover dynamically generated content.
- Exposed-path assessment uses a predefined list of paths.
- TLS assessment reports negotiated connection information but does not independently establish every TLS security property.
- TLS 1.3 forward secrecy is not independently assessed.
- Certificate key strength, signature algorithm, and revocation status are outside the current assessment scope.
- The scanner does not retain exposed response content as report evidence.
- A local HTTP demonstration cannot validate real HTTPS certificate behavior.

A clean scan should not be interpreted as proof that a website is completely secure.

## 19. Responsible use

Use this project only on:

- Websites and infrastructure you own.
- Local lab environments.
- Systems for which you have explicit written authorization.

Do not use the scanner to probe third-party websites without permission. Respect the approved assessment scope and applicable laws and policies.

## 20. Documentation

Additional project documentation:

- [Architecture](docs/ARCHITECTURE.md)
- [Application workflow](docs/APPLICATION_WORKFLOW.md)
- [Requirements traceability](docs/REQUIREMENTS_TRACEABILITY.md)
- [Security checks](docs/SECURITY_CHECKS.md)
- [Changelog](CHANGELOG.md)
- [Development guide](DEVELOPMENT.md)

## 21. Repository

**GitHub:** https://github.com/KISHAN23122007/Website-Security-Posture-Scanner

---

**Website Security Posture Scanner**  
A practical website security assessment and monitoring project.
