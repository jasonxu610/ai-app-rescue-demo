# Security audit: invoice app (sample project)

Scope: `vulnerable/server.mjs`, a small invoice app with user accounts, per-user invoices, an HTML invoice page and an admin user list.
Method: code review of every route, then an attack test for each finding (`test/run.mjs`), then a fix and the same test again.
The app is a sample written for this demo in the style AI coding tools often produce. It is not a client codebase.

## Summary

| ID | Finding | Severity | Status |
|---|---|---|---|
| V3 | Hard-coded token secret lets anyone forge an admin login | Critical | Fixed |
| V4 | Any user can make themselves admin (mass assignment) | Critical | Fixed |
| V9 | Default admin account `admin@example.com` / `admin123` | Critical | Fixed |
| V1 | Any logged-in user can read any invoice | High | Fixed |
| V2 | Any logged-in user can delete any invoice | High | Fixed |
| V5 | Passwords stored in plain text, and returned by the admin API | High | Fixed |
| V6 | Stored XSS in the invoice page | Medium (High together with V1) | Fixed |
| V8 | No limit on failed logins | Medium | Fixed |
| V7 | Error responses include stack traces | Low | Fixed |

Severity reflects impact on this app: Critical means full account or admin takeover without special access.

## Findings

### V3 Hard-coded token secret (Critical)
- Where: `SECRET = 'dev-secret-change-me'` at the top of `vulnerable/server.mjs`; `sign()` and `verify()`.
- Impact: the secret is in the source code, so anyone who sees the code can sign a token for any user with `role: "admin"`. Tokens also never expire.
- Proof: test V3 signs `{ sub, role: "admin" }` with the known secret and gets `200` from `GET /api/admin/users`.
- Fix: the secret comes from `TOKEN_SECRET` (at least 32 characters). In production the app exits if it is missing. Tokens expire after 1 hour, signatures are compared with `timingSafeEqual`, and the token no longer carries the role.

### V4 Privilege escalation through `PATCH /api/me` (Critical)
- Where: `Object.assign(user, body)` in the `PATCH /api/me` route.
- Impact: a user sends `{ "role": "admin" }`, logs in again and gets an admin token.
- Proof: test V4.
- Fix: only `name` is accepted, and its length is capped. The role is read from the database on every request.

### V9 Default admin account (Critical)
- Where: the seed data in `vulnerable/server.mjs`.
- Impact: anyone who tries the default credentials is admin.
- Proof: test V9 logs in with `admin@example.com` / `admin123`.
- Fix: no default account. An admin is created only from `ADMIN_EMAIL` and `ADMIN_PASSWORD` (12+ characters) at startup.

### V1 Read any invoice / V2 Delete any invoice (High)
- Where: `GET /api/invoices/:id`, `DELETE /api/invoices/:id` and `GET /invoices/:id/view` look up the invoice by id only.
- Impact: one customer can read or delete another customer's invoices. Ids are sequential, so they are easy to guess.
- Proof: tests V1 and V2 use a second account against the first account's invoice.
- Fix: every lookup goes through `ownInvoice(user, id)`. Another user's invoice returns `404`, so it is not even confirmed to exist. Ids are random UUIDs.

### V5 Plain-text passwords (High)
- Where: `POST /api/register` stores `password`; `POST /api/login` compares it directly; `GET /api/admin/users` returns full user records.
- Impact: anyone with the database file, a backup or admin access sees every password.
- Proof: test V5 finds the password in `db.json`.
- Fix: salted `scrypt` hashes, constant-time comparison, a dummy hash check when the email does not exist (so response time does not reveal valid emails), and the admin API returns only id, email, name and role.

### V6 Stored XSS in the invoice page (Medium, High with V1)
- Where: `GET /invoices/:id/view` inserts `client` and `note` into HTML as is.
- Impact: a note containing `<script>` runs in the viewer's browser. Combined with V1, an attacker can make another user, including an admin, open a malicious invoice.
- Proof: test V6 finds the raw `<script>` tag in the page.
- Fix: all values are HTML-escaped, and the page sends `Content-Security-Policy: default-src 'none'`, which blocks scripts even if escaping were missed.

### V8 Unlimited password guessing (Medium)
- Where: `POST /api/login`.
- Proof: test V8 makes 10 wrong attempts and none is refused.
- Fix: after 5 failures for the same email and IP within 15 minutes, login returns `429` with `Retry-After`.

### V7 Stack traces in error responses (Low)
- Where: the catch block of the HTTP server.
- Impact: invalid input returns internal file paths and code details, which helps an attacker.
- Proof: test V7 sends broken JSON and gets a stack trace.
- Fix: known errors return a short message with the right status (`400`, `401`, `404`, `413`). Unexpected errors return `internal error` and a request id; details are logged on the server only. Request bodies are capped at 100 KB.

## Also changed
- Input validation: email format, password length, string length limits, and `amount` must be a number between 0 and 10,000,000.
- Response headers: `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`.

## Not covered, and what a production app would still need
- The login limiter is in memory, so it resets on restart and does not work across several servers. Use Redis or the database for that.
- The JSON file store is for the demo only. A real app needs a database with transactions and backups.
- Tokens cannot be revoked before they expire. If that matters, keep a session table or a token version per user.
- This review covers the application code. It does not cover hosting, TLS, dependency scanning or a full penetration test.
