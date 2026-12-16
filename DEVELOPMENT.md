# Development Guide

This document explains how to set up the development environment, understand the project structure, run tests, and safely contribute to the Website Security Posture Scanner.

For installation and normal usage, see [README.md](README.md).

---

## 1. Development prerequisites

The development environment requires:

- Python 3.12 or later
- pip
- Git
- A terminal or command prompt
- An internet connection for installing dependencies

Check the installed versions:

```bash
python3 --version
python3 -m pip --version
git --version
```

On Windows, use `python` instead of `python3` where appropriate.

## 2. Get the source code

Clone the repository:

```bash
git clone https://github.com/KISHAN23122007/Website-Security-Posture-Scanner.git
cd Website-Security-Posture-Scanner
```

For an existing local checkout:

```bash
git pull
```

Create and activate a virtual environment.

### Linux

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### Windows PowerShell

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

Upgrade pip and install the project in editable mode with development dependencies:

```bash
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

Editable installation allows changes to the source package to be used without reinstalling the project after every modification.

## 3. Project architecture

The application is organized into several logical layers.

| Layer | Responsibility |
|---|---|
| Dashboard | Browser-based user interface and visualizations |
| API | Application endpoints and request handling |
| Application logic | Scan orchestration, batches, scheduling and reporting |
| Security checks | Individual website security assessments |
| Network safety | Target validation and safe HTTP communication |
| Ownership verification | Verification of authorized external targets |
| Storage | Database models, persistence and repositories |
| Tests | Automated unit, integration and regression coverage |

### Main components

- **FastAPI:** Provides the backend API.
- **Uvicorn:** Runs the ASGI application.
- **SQLAlchemy:** Handles database models and persistence.
- **HTTPX:** Performs HTTP communication.
- **SQLite:** Provides the default lightweight database option.
- **HTML, CSS and JavaScript:** Power the browser dashboard.
- **Pytest:** Runs the automated test suite.

## 4. Source code organization

The main application package is located under `src/`.

```text
src/
└── website_security_posture_scanner/
    ├── __init__.py
    ├── __main__.py
    ├── _compat.py
    ├── main.py
    ├── cli.py
    ├── batch_scanner.py
    ├── scan_engine.py
    ├── safe_transport.py
    ├── target_safety.py
    ├── ownership_verification.py
    ├── scoring.py
    ├── scheduler.py
    ├── reports.py
    │
    ├── checks/
    │   ├── certificate.py
    │   ├── cookies.py
    │   ├── exposed_paths.py
    │   ├── https_redirect.py
    │   ├── mixed_content.py
    │   ├── security_headers.py
    │   ├── tls.py
    │   └── models.py
    │
    ├── storage/
    │   ├── batch_repository.py
    │   ├── db.py
    │   ├── models.py
    │   ├── repository.py
    │   ├── sanitization.py
    │   └── schedule_repository.py
    │
    └── dashboard/
        ├── index.html
        ├── styles.css
        ├── api.js
        ├── app.js
        ├── charts.js
        ├── dom.js
        └── views.js
```

Additional project directories:

- `tests/` — automated tests.
- `wsps_demo_factory.py` — demonstration application factory used in the README.
- A second package directory under `src/` and a second module in the project root — deprecated compatibility aliases for installations created before the rename (see below).
- `docs/` — architecture, workflow, requirements and security documentation.
- `releases/` — release artifacts, where applicable.

Refer to the source files for the current implementation details.

### Backward-compatibility layer

Installations that predate the current project name remain supported for a transition period. Do not remove or extend these pieces without discussion:

- `_compat.py` — `get_env()` reads a `WSPS_*` variable and falls back to the previous prefix with a one-time `FutureWarning`. Always read configuration through it.
- The alias package under `src/` (named after the previous project name) — import alias. Its meta-path finder maps each submodule to the same module object as the current package (no duplicate copies).
- `cli.legacy_entrypoint` — deprecated console-script alias.
- `ownership_verification.py` — `LEGACY_*` constants. `verify_challenge()` accepts the stored legacy-form DNS/file location, and probes the stored location.
- `storage/repository.py` — `_CHALLENGE_HASH_DOMAIN` is **frozen**. Changing it invalidates every stored challenge hash.

Tests: `tests/test_legacy_env_compat.py`, `tests/test_legacy_verification_compat.py`, `tests/test_legacy_package_alias.py`.

## 5. Running the test suite

Run the complete test suite from the repository root:

```bash
pytest
```

Run tests with more detailed output:

```bash
pytest -v
```

Run a specific test module:

```bash
pytest tests/test_reports.py -v
```

Run tests matching a keyword:

```bash
pytest -k "ownership" -v
```

When modifying application code, run the relevant focused tests first and then run the complete regression suite.

Record the actual test result, including the number of passed, failed and skipped tests. Do not report an earlier test result as a new execution result.

## 6. Command-line development

The project provides a CLI for individual scans, batch scans and scheduled processing.

Display available commands:

```bash
wsps-scanner --help
```

Display command-specific arguments:

```bash
wsps-scanner scan --help
wsps-scanner batch --help
wsps-scanner scheduler --help
```

The main CLI operations are:

| Command | Responsibility |
|---|---|
| `scan` | Runs an individual scan for a registered website |
| `batch` | Runs scans across multiple registered websites |
| `scheduler` | Runs scheduled scan and notification processing |

The CLI uses exit codes to distinguish clean results, findings that meet a configured threshold, and incomplete or operationally failed executions.

Refer to the CLI help output for the current supported arguments. Use authorized targets when performing development scans.

## 7. Database development

The project uses SQLAlchemy for persistence and SQLite as its default lightweight database option.

The storage implementation is organized under:

```text
src/website_security_posture_scanner/storage/
```

Important areas include:

- Database initialization and connection management.
- Database models.
- Scan and finding persistence.
- Batch repositories.
- Schedule repositories.
- Data sanitization.

### Database safety

- Use a separate development database.
- Do not use production or personal data for routine tests.
- Do not commit database files.
- Preserve historical scan records when modifying persistence behavior.
- Review schema compatibility before changing database models.
- Test database initialization and existing-data compatibility after schema changes.

Example local database configuration:

```bash
export WSPS_DATABASE_URL="sqlite:///./development.db"
```

PowerShell:

```powershell
$env:WSPS_DATABASE_URL = "sqlite:///./development.db"
```

Use the application's existing database initialization and migration mechanisms. Do not manually change schema versions or delete database records to make a test pass.

## 8. Adding or modifying security checks

Security checks are maintained under:

```text
src/website_security_posture_scanner/checks/
```

The current checks cover:

1. HTTP security headers.
2. Cookie security attributes.
3. TLS protocol and negotiated cipher information.
4. HTTPS certificate validation.
5. HTTPS redirect behavior.
6. Mixed content on the registered landing page.
7. Predefined exposed paths.

Before introducing a new check:

1. Review existing check modules.
2. Understand the shared check models and result format.
3. Follow the established check registration and execution flow.
4. Keep network requests within the approved transport and target-safety mechanisms.
5. Ensure findings contain appropriate severity and evidence.
6. Avoid storing sensitive response content.
7. Add focused tests for expected and unexpected responses.
8. Add regression tests for incomplete or failed check execution.
9. Update the security-check documentation and requirements traceability where applicable.

Do not create an independent HTTP client that bypasses the project's network-safety controls.

## 9. Network safety requirements

Network safety is a core part of the scanner.

Changes involving target selection or HTTP requests must preserve the existing safeguards.

Important requirements include:

- Validate URLs before assessment.
- Resolve and validate destination IP addresses.
- Prevent access to prohibited private, loopback or restricted destinations unless explicitly authorized by the local demonstration policy.
- Revalidate redirect destinations.
- Preserve intended Host and TLS SNI behavior when using pinned destinations.
- Block HTTPS-to-HTTP downgrade redirects.
- Apply bounded connection and response timeouts.
- Enforce response-size limits.
- Avoid unrestricted request methods.
- Avoid inheriting unsafe proxy or credential configuration.
- Require ownership verification for external targets.

Never weaken a security restriction merely to make a demonstration or test succeed.

## 10. Ownership verification

External targets must satisfy the application's ownership-verification requirements before assessment.

The project supports verification mechanisms including:

- DNS TXT challenges.
- HTTPS file-token challenges.

When modifying ownership verification:

- Preserve challenge expiration behavior.
- Preserve attempt limits.
- Validate verification responses safely.
- Prevent one site's challenge from being used to authorize another site.
- Test unsuccessful, expired and repeated verification attempts.
- Ensure verification state is stored and retrieved correctly.
- Keep previously issued challenges verifiable: they persist their original DNS/file location and token prefix, and the stored token-hash domain string must never change (see the compatibility layer in section 4).

Local demonstration authorization is separate from external ownership verification.

## 11. Dashboard development

The dashboard source is located in:

```text
src/website_security_posture_scanner/dashboard/
```

The dashboard is implemented using HTML, CSS and JavaScript.

Main files:

| File | Responsibility |
|---|---|
| `index.html` | Dashboard document structure |
| `styles.css` | Layout, styling and responsive presentation |
| `api.js` | Backend API communication |
| `app.js` | Application initialization and coordination |
| `charts.js` | Dashboard chart visualizations |
| `dom.js` | DOM-related helpers |
| `views.js` | Dashboard views and rendering |

When modifying the dashboard:

- Preserve existing API contracts.
- Handle empty and incomplete datasets.
- Avoid inserting untrusted data as executable HTML.
- Keep visualizations consistent with the underlying scan records.
- Test dashboard behavior at different screen sizes.
- Ensure errors are communicated clearly.

## 12. Batch scanning and scheduling

The application supports batch scanning and scheduled monitoring.

Batch scanning supports:

- Multiple registered targets.
- Failure isolation between individual targets.
- Bounded worker concurrency.
- Persistent batch and item state.

Scheduled processing includes scan scheduling and notification dispatch.

When changing these components, test:

- Successful execution.
- Individual target failure.
- Partial batch completion.
- Worker limits.
- Interrupted processing.
- Retry and lease behavior.
- Duplicate notification prevention.
- Historical scan integrity.

Do not remove operational safeguards to improve apparent performance.

## 13. Reporting and sensitive-data handling

Reporting functionality is maintained in:

```text
src/website_security_posture_scanner/reports.py
```

Report-related changes must preserve:

- Sensitive evidence redaction.
- Safe handling of credentials and tokens.
- Historical report consistency.
- Correct handling of missing and incomplete scans.
- Appropriate authorization checks.
- Stable report output.

Avoid including raw response bodies, private keys, access credentials, or other sensitive information in generated reports.

Add tests whenever redaction rules change. Check both genuine sensitive values and ordinary values that should not be incorrectly redacted.

## 14. Development workflow

Use a small and reviewable change process.

1. Start from the latest intended branch.
2. Inspect the files affected by the change.
3. Identify relevant tests.
4. Make a focused modification.
5. Run focused tests.
6. Run the complete regression suite.
7. Review the diff.
8. Check for secrets and unrelated files.
9. Commit the approved changes.
10. Push the intended branch.

Useful Git commands:

```bash
git status --short
git diff --check
git diff
git diff --stat
```

Stage only the files intended for the change:

```bash
git add path/to/file
```

Avoid staging the entire repository when unrelated local experiments or files may be present.

Use descriptive commit messages, for example:

```text
fix: validate redirect destinations
test: cover report redaction cases
docs: clarify development setup
```

### Building a release archive

Build release archives from tracked files only, so bytecode, caches, databases, `.env` files and local artefacts can never be included. Commit first, then from the repository root:

```bash
git archive --format=zip --prefix=website-security-posture-scanner-0.1.0/ \
  -o releases/website-security-posture-scanner-0.1.0.zip HEAD \
  -- . ':!releases' ':!evidence'
```

Before publishing an archive, list it (`unzip -l`), confirm that it contains no `__pycache__`, `.pyc`, `.db`, `.env`, `.venv` or private records, extract it into an empty directory, install it in a fresh virtual environment and run the test suite there.

## 15. Configuration and secrets

Configuration is supplied through environment variables.

The `.env.example` file provides a configuration reference. Creating an `.env` file alone does not guarantee that the application will load it automatically.

Never commit:

- API keys.
- Database credentials.
- SMTP passwords.
- Access tokens.
- Private keys.
- Personal assessment records.
- Local databases.
- Environment-specific secrets.

Use `.gitignore` and review the staged diff before every commit.

If a secret has been committed, removing it from the latest file is not sufficient. Treat it as exposed and rotate or revoke it.

## 16. Troubleshooting

### Python version error

Confirm that Python 3.12 or later is installed and that the virtual environment uses the intended interpreter.

### Import or package errors

Activate the virtual environment and reinstall the project in editable mode:

```bash
python -m pip install -e ".[dev]"
```

### CLI command not found

Confirm that the virtual environment is active and that the editable installation completed successfully.

### Database errors

Check the database URL, file permissions and database initialization. Use a separate development database rather than deleting an existing database containing useful records.

### Windows blocks executables in the virtual environment

If Windows Application Control blocks launcher executables such as `pip.exe`, `pytest.exe` or `uvicorn.exe`, run the same tools through the interpreter: `python -m pip ...`, `python -m pytest ...`, `python -m uvicorn ...` and `python -m website_security_posture_scanner ...`.

### TLS and certificate tests fail while generating certificates

Several tests create throw-away certificates with `openssl x509 -req ... -not_before ... -not_after ...`. On an OpenSSL that does not support those options (for example 3.0.x) they fail with a `CalledProcessError` during fixture generation. Use a newer OpenSSL, or treat these as environment failures and compare against a baseline run on the same machine.

### Test failures

Run the failing test module independently, inspect the failure and identify whether the issue is caused by application logic, test configuration or environment differences.

Do not suppress a failing regression test without understanding the reason.

## 17. Documentation maintenance

When changing application behavior, update the corresponding documentation.

Relevant documentation includes:

- [README.md](README.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Application workflow](docs/APPLICATION_WORKFLOW.md)
- [Requirements traceability](docs/REQUIREMENTS_TRACEABILITY.md)
- [Security checks](docs/SECURITY_CHECKS.md)
- [Changelog](CHANGELOG.md)

Documentation must describe the actual implemented behavior. Do not document planned functionality as if it were already available.

---

## Development principle

Prioritize security, correctness, maintainability and test coverage over adding features quickly.

Every change to target validation, network transport, ownership verification, storage, scoring or reporting should be reviewed for its impact on the security and integrity of the complete application.
