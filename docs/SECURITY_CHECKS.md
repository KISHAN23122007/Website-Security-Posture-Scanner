# Security Checks Reference

## 1. Overview

The scanner performs seven bounded security-configuration checks against an authorized website.

Each check produces a result and, where appropriate, findings with severity and remediation guidance. A check that cannot complete must remain distinguishable from a successful check.

## 2. Security headers

**Purpose:** Evaluate important HTTP response security headers.

The check evaluates:

- Content-Security-Policy (CSP), including enforced policy directives and script policy.
- Strict-Transport-Security (HSTS), only when the response uses HTTPS.
- Frame protection through CSP `frame-ancestors` or `X-Frame-Options`.
- Referrer-Policy.
- Permissions-Policy.

**Important behavior:**

- Frame protection mechanisms are evaluated together to avoid duplicate findings for the same protection gap.
- HSTS has a project-defined minimum age policy.
- Permissions-Policy evaluation uses a conservative supported subset rather than claiming complete standards parsing.

**Remediation:** Configure appropriate policies at the web server or application layer. Review CSP compatibility before enforcing a restrictive policy.

## 3. Cookie security

**Purpose:** Identify missing cookie security attributes.

The check evaluates:

- `Secure`
- `HttpOnly`
- `SameSite`
- Applicable cookie-prefix requirements.

Cookie sensitivity is estimated using cookie names and categories. Attribute expectations can differ between standard, high-sensitivity, and CSRF-related cookies.

**Privacy behavior:**

- Cookie values are not retained as finding evidence.
- Evidence is bounded to prevent excessive cookie collection.
- Cookie evaluation is separated from network fetching.

**Remediation:** Set `Secure` for cookies that should only travel over HTTPS, `HttpOnly` when browser scripts do not need access, and an appropriate `SameSite` policy. Cookies using `SameSite=None` must also use `Secure`.

## 4. TLS configuration

**Purpose:** Assess the TLS protocol and negotiated cipher configuration.

The check evaluates:

- Supported TLS protocol versions.
- Deprecated TLS protocol support.
- Strength of the negotiated cipher suite.
- Forward-secrecy properties where they can be assessed.

TLS 1.0 and TLS 1.1 are treated as deprecated. TLS 1.2 and TLS 1.3 are treated as modern protocol versions.

**Limitations:**

- Cipher evaluation covers the negotiated cipher, not every cipher the server might support.
- TLS 1.3 forward secrecy is reported as unassessed because the available Python standard-library interface does not reliably expose the required key-exchange property.

**Remediation:** Disable deprecated protocols and configure modern TLS versions and strong cipher suites using the web server's supported TLS configuration.

## 5. Certificate validation

**Purpose:** Evaluate the validity and identity of the server's TLS certificate.

The check assesses:

- Certificate trust and verification.
- Hostname identity.
- Not-before and not-after validity.
- Subject Alternative Name (SAN) presence.
- Remaining certificate validity period.

The project uses these expiry windows:

| Remaining validity | Assessment |
|---|---|
| More than 30 days | Pass |
| 8–30 days | Low |
| 1–7 days | Medium |
| Expired | High |

Certificates that are not yet valid, have hostname mismatches, or fail trust verification are also reported.

**Limitations:**

- If strict verification fails, some leaf certificate attributes may not be available. The scanner does not invent unavailable values.
- Key size, signature-hash policy, and OCSP/CRL revocation status are not assessed.
- HTTP-only endpoints do not have an applicable TLS certificate check.

**Remediation:** Install a trusted certificate for the correct hostname, maintain a complete certificate chain, and renew certificates before expiry.

## 6. HTTPS redirection

**Purpose:** Check whether HTTP requests are upgraded to HTTPS safely.

The check detects:

- Missing HTTP-to-HTTPS redirection.
- HTTPS-to-HTTP downgrade behavior.
- Redirect loops.
- Excessive redirect chains.
- Malformed redirect destinations.
- Unapproved redirect targets.

Redirect destinations are validated at each hop. External HTTPS-target probes are restricted to the same verified hostname on HTTP port 80. Local demonstration HTTP probes require explicit local-lab authorization.

**Evidence handling:** Redirect traces are sanitized to avoid retaining raw query strings, tokens, and private IP information.

**Remediation:** Configure a direct HTTP-to-HTTPS redirect and ensure that HTTPS destinations remain HTTPS throughout the redirect chain.

## 7. Mixed content

**Purpose:** Identify insecure HTTP resources referenced by an HTTPS landing page.

The check examines the registered landing page, including supported:

- HTML resource attributes.
- Inline style attributes.
- Style blocks.
- CSS `@import` references.
- CSS `url(...)` references.

**Limitations:**

- It does not crawl the full website.
- It does not fetch and inspect external linked CSS files.
- It does not execute JavaScript.
- It cannot identify runtime-injected DOM resources.
- Analysis is bounded by configured content and occurrence limits.

**Remediation:** Replace insecure resource URLs with HTTPS equivalents or serve the resources from the same secure origin.

## 8. Exposed paths

**Purpose:** Identify potentially exposed sensitive files at a fixed set of paths.

The scanner checks exactly these five paths:

- `/.env`
- `/.git/HEAD`
- `/backup.zip`
- `/backup.sql`
- `/config.php.bak`

A successful HTTP status alone is not sufficient to report exposure. The scanner requires a non-HTML content type and path-specific structural or file-signature indicators to reduce false positives from generic error pages and single-page application responses.

**Safety behavior:**

- Requests do not follow redirects.
- Only a bounded response prefix is inspected.
- Inspected bytes are immediately discarded.
- File contents are never retained as finding evidence.
- No directory brute forcing or crawling is performed.

**Remediation:** Deny public access to configuration files, version-control metadata, database backups, and application backup files. Store backups outside the public web root and review server access rules.

## 9. Finding severity and posture score

The scanner uses project-defined severity deductions:

| Severity | Deduction |
|---|---:|
| Critical | 25 |
| High | 15 |
| Medium | 8 |
| Low | 3 |
| Informational | 0 |

The score is calculated as:

`max(0, 100 - total applicable deductions)`

Findings are deduplicated using stable fingerprints.

The score is only published when all expected checks complete successfully. Missing, failed, skipped, or incomplete checks result in an unscored result.

Score labels:

| Score | Label |
|---|---|
| 90–100 | Strong |
| 75–89 | Good |
| 60–74 | Needs improvement |
| 40–59 | Poor |
| 0–39 | Critical posture |

These weights and labels are project-specific. They are not CVSS scores, an industry certification, or a guarantee of security.

## 10. General limitations

The scanner performs bounded configuration checks. It is not a full penetration-testing platform, source-code analyzer, vulnerability database, browser crawler, or security certification system.

A clean result means that the implemented checks did not identify applicable issues within their documented scope. It does not establish that a website is free of vulnerabilities.

Always review check coverage, operational errors, and documented limitations alongside the posture score.




