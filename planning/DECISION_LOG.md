# Decision Log

| Date | Decision | Reason / constraint | Status |
|---|---|---|---|
| 2026-12-02 | Google Drive is the primary milestone and final-submission repository; GitHub is secondary source control. | Cehpoint requests a final Drive link; preserve milestone evidence. | Agreed; connection/upload not yet verified |
| 2026-12-02 | Keep official milestone folders in Cehpoint's five-day order. | Daily reports and deliverables are due on the corresponding working day. | Agreed |
| 2026-12-02 | Keep project budget at ₹0. | User constraint. | Agreed |
| 2026-12-02 | Use CVSS only where a finding genuinely qualifies for CVSS; keep website posture score separate. | CVSS severity and aggregate posture score are different measures. | Superseded by 2026-12-03 CVSS v4.0 entry |
| 2026-12-02 | Proposed Python, SQLite, FastAPI, Nginx/Apache, Docker Compose, Pytest and Mailpit stack is provisional. | Select simplest free/licence-compatible tools that satisfy the brief. | Pending validation |
| 2026-12-03 | Build a cross-platform browser-based web application with a Python backend and Python CLI; no npm CLI, Electron/Tauri desktop wrapper, or native Android app. | Works across Windows/macOS/Linux browsers with shared history and background scheduling without separate desktop builds. | Confirmed |
| 2026-12-03 | Exclude `ANTIGRAVITY_PROJECT_HANDOFF.md` via `.gitignore` and keep internal assessment dates, budget, and logistics out of public `README.md`. | Public GitHub docs should stay product-focused while preserving internal planning under `planning/`. | Confirmed |
| 2026-12-03 | Adopt canonical `FR-01`–`FR-23` numbering and keep `NFR-01`–`NFR-08` unchanged. | Aligns traceability with handoff baseline and adds batch scanning, SSRF protection, CVSS v4.0, and daily monitoring/coverage rules. | Confirmed |
| 2026-12-03 | Use CVSS v4.0 (vector and score) only for genuine vulnerabilities; keep configuration posture scoring separate. | Prevents inventing CVSS scores for ordinary configuration observations. | Confirmed; posture weights remain provisional |
| 2026-12-03 | Posture weights (`-25/-15/-8/-3/0`), posture labels, certificate expiry thresholds (`>30d`, `8–30d`, `1–7d`, expired), and light corporate UI palette (`#172B4D`, `#2563EB`, `#0D9488`, `#F5F7FA`) are design proposals. | Must be calibrated against local good/bad labs and client brief before locking. | Provisional — pending validation |
| 2026-12-03 | Client access and role model (report-only sharing vs multi-role/client logins). | Avoid overbuilding multi-tenant auth unless explicitly required by the Cehpoint brief; report-only sharing recommended for v1. | Open — awaiting brief confirmation |
