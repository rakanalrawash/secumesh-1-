# SecuMesh

A web application that scans any website against the **OWASP Top 10:2025**, with two roles:
- **Security Admin** (the team): can scan any site **and SecuMesh itself**, sees all scans, users, the audit log and security alerts.
- **User** (anyone who registers): can scan any site **except SecuMesh itself**, sees only their own scans.

Stack: Node.js 22 + Express 4, SQLite (better-sqlite3), plain HTML/CSS/JavaScript (no framework, no third-party scripts).

## Put it online (Render)
1. Upload this folder to a private GitHub repository (every file, including the `public` folder).
2. On render.com choose **New > Blueprint**, pick the repository, and enter `ADMIN_SEED` when asked:
   `email1:Password1,email2:Password2,...` (comma separated, no spaces). Each password needs 12+ characters with upper case, lower case, a number and a symbol, and no comma.
   Never write real passwords in GitHub, only in the Render dashboard.
3. `APP_KEY` is generated automatically by `render.yaml`. If your Render service does not show it under **Environment**, add it yourself with any long random text. It encrypts the two-factor secrets, so do not change it later.
4. Open the link Render gives you. Admins sign in with the `ADMIN_SEED` accounts; everyone else clicks **Create an account**.

### Settings (Environment tab)
| Name | Purpose |
|---|---|
| `ADMIN_SEED` | The team admin accounts, created at start-up |
| `APP_KEY` | Encrypts 2FA secrets. 2FA is switched off without it |
| `SELF_HOSTS` | Optional extra hostnames that count as "SecuMesh itself" |
| `DB_PATH` | Database file location (use a persistent disk path in production) |
| `MAX_USERS` | Account limit, default 2000 |

### Data persistence
SQLite is a file. On Render's free plan the disk is wiped on every restart or redeploy. Admins are re-created from `ADMIN_SEED`, but other users, 2FA enrolments and scan history are lost. For real use add a Persistent Disk (paid), mount it at `/data` and set `DB_PATH=/data/secumesh.db`. Security events are also written to the service logs as JSON, which survive.

## Run and test locally
```
npm install
npm test            # unit tests + 50 server tests (no network needed)
node --env-file=.env server.js
```

## OWASP Top 10:2025 coverage
| Category | What is implemented | Where |
|---|---|---|
| A01 Broken Access Control | Role checks on every route on the server; scan results readable only by their owner or an admin; "no self-scan for users" enforced by hostname and by a response header (catches CNAMEs and redirects); SSRF guard (private and cloud-metadata ranges, DNS pinned at connect time, redirects re-checked, port allow-list); Origin, Sec-Fetch-Site and custom-header CSRF checks; SameSite=Strict cookies | `server.js`, `scanner.js` |
| A02 Security Misconfiguration | Strict CSP (`default-src 'none'`, no inline code, no wildcards), HSTS, `no-store`, Permissions-Policy, `frame-ancestors 'none'`, no `X-Powered-By`, secrets only in environment variables, generic error pages | `server.js` |
| A03 Software Supply Chain Failures | 5 direct dependencies pinned to exact versions, `.npmrc` save-exact, Dependabot, no CDN or third-party scripts. Do once: run `npm install` and commit the generated `package-lock.json`, and run `npm audit` before each release | `package.json`, `.github/dependabot.yml` |
| A04 Cryptographic Failures | HTTPS only (HSTS); bcrypt cost 12, asynchronous; 256-bit random session tokens stored only as SHA-256; 2FA secrets encrypted with AES-256-GCM; `__Host-` Secure HttpOnly cookies; passwords limited to 72 bytes so nothing is silently truncated | `server.js`, `totp.js` |
| A05 Injection | Parameterised SQL only; JSON API with type checks; the page is built with DOM text nodes, never `innerHTML`; CSP blocks injected scripts; control characters removed from log fields | `server.js`, `public/app.js` |
| A06 Insecure Design | Abuse limits designed in: per-IP sign-up and login limits, 15 scans per hour and 60 per day per user, 6 scans per hour per target site, 5 scans at once, account cap, consent checkbox, scan data kept 30 days and audit log 90 days | `server.js`, `guard.js` |
| A07 Authentication Failures | Strong password policy (12+ characters, upper, lower, number, symbol, common-password and sequence blocklist, no email name or site name) with a live strength meter; lock per IP+account with escalating delays plus an account-wide throttle; attempts counted before the slow check (race-proof); timing-safe generic errors; optional TOTP two-factor with replay protection and 5-try tickets; max 5 sessions per user; other sessions revoked on password change; 8-hour sessions | `guard.js`, `totp.js`, `server.js` |
| A08 Software or Data Integrity Failures | No third-party code is loaded; strict CSP; no deserialisation of untrusted data; deployment only from your own repository (turn on 2FA and branch protection in GitHub) | `public/`, CSP |
| A09 Security Logging and Alerting Failures | Audit table plus JSON events on stdout (kept in Render Logs); client IP recorded; admin "Security alerts" panel for the last 24 hours (failed logins, lockouts, blocked self-scans, wrong 2FA codes) | `server.js`, `public/app.js` |
| A10 Mishandling of Exceptional Conditions | Errors in async routes are forwarded to one global handler; fail closed (for example 2FA unavailable means no login); generic 500 with no stack trace; request timeouts, body and response size limits, scan deadlines; graceful shutdown | `server.js`, `scanner.js` |

## Tests
- `test-guard.js`: brute-force lockout (including 100 parallel attempts) and the password policy.
- `test-totp.js`: two-factor codes against the RFC 6238 test vectors, replay protection, encryption.
- `tests/server.test.js`: runs the real `server.js` against small stand-in libraries (`tests/fakes`) and checks registration, roles, CSRF, brute force, SSRF, object-level access, 2FA, audit hygiene and error handling.

## Honest limits
No application is "100% secure". Known gaps: no email verification (so "email already registered" reveals that an email exists), no CAPTCHA, no breach-database check for passwords (a compact blocklist is used), brute-force counters live in memory and reset when the server restarts, the free hosting plan resets the database, and the scanner only performs passive checks and a few safe probes, so injection findings are limited. Use it only on sites you own or have written permission to test.
