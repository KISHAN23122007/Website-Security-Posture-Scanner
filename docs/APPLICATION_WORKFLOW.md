# Application Workflow

## 1. Overview

The Website Security Posture Scanner provides a browser dashboard and command-line interface for assessing authorized websites.

The normal workflow is:

1. Install the application.
2. Start the local application server.
3. Open the dashboard.
4. Register a website.
5. Complete ownership verification when required.
6. Start a security scan.
7. Review the posture score, findings, and check results.
8. Apply remediation and scan again.
9. Review historical results and export a report.

## 2. Installation

Requirements:

- Python 3.12 or newer.
- A Linux, macOS, or Windows environment with Python support.
- Network access for installing the declared Python dependencies.

From the project directory:

1. Create a Python virtual environment.
2. Activate the environment.
3. Install the project and its dependencies using the installation instructions in the root README.
4. Confirm that the installation completes without errors.

Keep application configuration and database files in the intended local environment. Do not commit secrets or personal credentials.

## 3. Start the application

Start the FastAPI application using the configured ASGI server entry point.

For the included demonstration environment, start the local demonstration application with its factory configuration. This configuration enables the explicitly approved local demonstration origins.

The dashboard is available at:

`http://127.0.0.1:8000`

Keep the server terminal open while using the dashboard. Stop the server with `Ctrl+C` when the demonstration is complete.

## 4. Register demonstration websites

The local demonstration environment provides four targets:

| Website | Address |
|---|---|
| Nginx vulnerable | `http://127.0.0.1:8081` |
| Nginx hardened | `http://127.0.0.1:8082` |
| Apache vulnerable | `http://127.0.0.1:8083` |
| Apache hardened | `http://127.0.0.1:8084` |

Open the dashboard and register each target individually.

Use clear names that distinguish the server type and configuration. Confirm that each target is registered with the intended local-lab authorization.

External websites must complete the configured ownership-verification process before scanning.

## 5. Run a scan

1. Open the registered website in the dashboard.
2. Start a scan.
3. Wait for the scan to reach a terminal state.
4. Review the overall scan status and check coverage.
5. Open the findings and inspect their severity and remediation guidance.
6. Review individual check results, including checks that failed or were incomplete.

An incomplete scan must not be interpreted as a clean security result. An unscored result means the application could not establish complete check coverage.

## 6. Compare vulnerable and hardened targets

Run scans against the vulnerable and hardened Nginx and Apache targets.

Compare:

- Overall posture score.
- Number and severity of open findings.
- Security-header configuration.
- Cookie attributes.
- Available check results.
- Remediation guidance.

The demonstration targets are controlled examples. Their results should not be treated as a prediction of the security of unrelated production websites.

## 7. Review scan history and finding lifecycle

Open a website's scan history to compare successive assessments.

Finding states describe how observations change over time:

- **New:** observed for the first time.
- **Persistent:** remains present in a later completed assessment.
- **Resolved:** no longer observed after the relevant check completes successfully.
- **Reappeared:** an earlier resolved finding is detected again.

A failed or incomplete check must not resolve a previous finding.

## 8. Review reports

Open the relevant scan report and review:

- Website and scan information.
- Overall posture result.
- Check coverage and outcomes.
- Findings and severity.
- Remediation guidance.
- Limitations and incomplete checks.

Export the report using the available report action. Review the generated artifact before sharing it.

## 9. Batch scans and scheduled monitoring

Use batch scanning when multiple registered websites need to be assessed together.

Batch execution isolates individual site failures and uses bounded concurrency. Review the parent batch and each site's result rather than assuming that a completed batch means every site passed.

Scheduled monitoring can be configured for eligible registered websites. Review scan history, failures, and notification delivery states regularly.

## 10. Safe operation

- Scan only websites that are explicitly authorized.
- Do not attempt to bypass ownership verification.
- Do not expand the configured local-lab allowlist to arbitrary private or loopback addresses.
- Avoid running multiple unnecessary scans against the same target.
- Treat incomplete, failed, and unscored results as requiring review.
- Do not publish reports containing sensitive target information without authorization.
- Keep local database, configuration, and evidence files protected.

## 11. Shutdown

1. Allow active scans to finish where practical.
2. Stop the application server with `Ctrl+C`.
3. Stop the local demonstration services when they are no longer needed.
4. Preserve reports and evidence required for review.
5. Do not delete the database or evidence directories as part of routine shutdown.
