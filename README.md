# AI-built app rescue: security audit and fix

Many apps built quickly with AI coding tools work in a demo and then fail a basic security review. This project shows how I handle that kind of job: audit first, prove each problem with a test, fix it, and prove the fix without breaking features.

- `vulnerable/server.mjs`: a small invoice app with the bugs I most often see in AI-generated code. **Intentionally insecure. Do not deploy.**
- `fixed/server.mjs`: the same app and the same routes, with every finding fixed.
- `AUDIT.md`: the report a client would get: each finding with location, impact, proof and fix.
- `test/run.mjs`: runs the same attacks and the same feature checks against both versions.

The app is a sample I wrote for this demo. It is not client code.

## Result

```
ID  Attack                                          vulnerable/   fixed/
V1  Read another user's invoice                     EXPLOITED     blocked
V2  Delete another user's invoice                   EXPLOITED     blocked
V3  Forge an admin token with the known secret      EXPLOITED     blocked
V4  Make yourself admin via PATCH /api/me           EXPLOITED     blocked
V5  Passwords readable in the database file         EXPLOITED     blocked
V6  Stored XSS in the invoice page                  EXPLOITED     blocked
V7  Stack trace returned to the client              EXPLOITED     blocked
V8  Unlimited password guessing                     EXPLOITED     blocked
V9  Log in with the default admin account           EXPLOITED     blocked
    Starts in production with no secret set         yes           no (exits)

Feature                                             vulnerable/   fixed/
Register and log in                                 pass          pass
Create and list own invoices                        pass          pass
Open own invoice page                               pass          pass
Delete own invoice                                  pass          pass
Update own name                                     pass          pass
Real admin can list users                           pass          pass

fixed/ blocks 9 of 9 attacks; all 6 features still work.
```

The tests check both directions: an attack must succeed on `vulnerable/` (so the test really detects the bug) and fail on `fixed/`.

## Run it

Node 20 or newer. No dependencies to install.

```
npm test
```

Each run starts both apps on local ports 4101 to 4104 with throwaway data folders, then removes them.

To try the fixed app by hand:

```
TOKEN_SECRET=<32+ random characters> ADMIN_EMAIL=you@example.com ADMIN_PASSWORD=<12+ characters> npm run start:fixed
```

## How I work on a real rescue job

1. Read-only audit of the client's code: authentication, access control, input handling, secrets, payment and delete paths.
2. A short report like `AUDIT.md`, with each fix estimated, before I change anything.
3. Fixes in small commits, each with a test that reproduces the problem first.
4. A recorded walkthrough of the results and a list of what is still out of scope.

## Limits

See the last section of `AUDIT.md`. In short: the login limiter is in memory, the JSON file store is for the demo, and the review covers application code, not hosting or a full penetration test.
