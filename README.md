# ANISH ENTERPRISES SCANNER

**Enterprise security assessment platform with authenticated engagements, a private Vercel Sandbox worker and a low-impact legacy HTTP posture endpoint.**

- Application: https://scanner-rose-rho.vercel.app
- Sign in: https://scanner-rose-rho.vercel.app/login.html
- Repository: https://github.com/Anish-Kushwaha/Scanner

## Product architecture

Scanner has two distinct assessment paths. Do not confuse their authorization models.

### Enterprise assessment platform

The enterprise application is the default dashboard and uses:

- Supabase email/password authentication and TOTP MFA.
- A one-time, verified-owner Supreme Admin bootstrap.
- Organizations, projects, verified assets, written authorization evidence and approved engagements.
- Role- and membership-aware server-side access checks.
- A Vercel Node gateway at `/api/worker`.
- A private, persistent Vercel Sandbox running the Linux worker.
- HMAC-signed, short-lived engagement scope grants verified by the worker.

The browser does not decide its own permissions. The server checks the authenticated user, MFA assurance level, account status, active organization membership, approved engagement, verified target, authorization evidence, allowed modules and scan profile before issuing a worker grant.

### Legacy low-impact HTTP posture endpoint

The legacy Python endpoint at `/api/scan` performs a bounded HTTP(S) posture check of one public page. It uses an authorization-attestation checkbox and origin controls; these are not strong identity authentication. It is retained for compatibility and is not the enterprise worker API.

The legacy endpoint does not perform port scans, exploit tests, directory brute forcing, SQL injection, XSS or authentication bypass attempts.

## Enterprise routes

| Method | Route | Purpose |
|---|---|---|
| GET | `/` | Application entry point |
| GET | `/login.html` | Sign-in, TOTP enrollment and owner bootstrap |
| GET | `/workspace.html` | Organization, project, asset and engagement workspace |
| GET | `/admin.html` | Supreme Admin console |
| GET | `/vulnerabilities.html` | Engagement-scoped assessment dashboard |
| GET / POST / OPTIONS | `/api/worker` | Authenticated enterprise worker gateway |
| GET | `/health` | Legacy Python API health |
| POST / OPTIONS | `/api/scan` | Legacy low-impact HTTP posture assessment |

A GET request to `/api/scan` intentionally returns `405 Method Not Allowed`; that route accepts POST only. Enterprise scans must use `/api/worker` with an authenticated AAL2 session and an approved engagement.

## Authentication and Supreme Admin

The first platform administrator is provisioned only for the designated, email-verified owner account. The preferred bootstrap is automatic:

1. Sign in at `/login.html`.
2. Enroll and verify a TOTP authenticator if one is not already verified.
3. The Edge Function validates the Supabase user and AAL2 assurance.
4. A service-role-only database RPC checks the owner email, ensures no platform administrator already exists, approves the owner profile and records an audit event.
5. The application redirects the owner to `/admin.html`.

No password, TOTP secret, recovery code or service-role key belongs in the repository or browser. See [First Admin Bootstrap](docs/FIRST_ADMIN_BOOTSTRAP.md).

## Worker operations

The enterprise gateway uses the Vercel Sandbox SDK. A separate public worker URL or VPS is not required by the current `api/worker.js` integration.

See [Worker Deployment and Operations](WORKER_DEPLOYMENT.md) for environment variables, Sandbox lifecycle, authorization flow, limitations and future work.

The Sandbox currently has broad network egress (`allow-all`); approved target restrictions are enforced at the application layer through verified assets, approved engagements and signed grants. This is not a network-layer egress allowlist.

## Implemented assessment capabilities

- HTTP and TLS posture checks.
- Nmap TCP port and service detection within the approved engagement scope.
- Optional OS detection and UDP checks when enabled by engagement policy and supported by the Sandbox.
- Optional ZAP baseline and Trivy checks when installed and available.
- JSON assessment output and bounded worker job files.

The availability of an optional tool is checked at runtime. An unavailable tool must be reported as unavailable, not as a completed scan.

## Current limitations

- Durable cross-device report history and database status synchronization are not complete.
- Report JSON is not yet stored as a durable database-backed artifact.
- Source ZIP upload is not yet fully wired through the authenticated gateway.
- The worker is a single Sandbox rather than a distributed queue.
- Custom port ranges, arbitrary Nmap timing and browser-controlled scan overrides are intentionally not accepted; engagement policy controls the run.
- Team SSO, richer delegated RBAC, passive subdomain intelligence, specialist protocol enumeration, CVE-feed enrichment, cloud/Kubernetes API assessment, authenticated IDOR/BOLA and WebSocket/API fuzzing, scheduled monitoring and PDF/SARIF/XML exports remain future phases.

## Configuration

### Vercel

Configure server-side environment variables:

- `SUPABASE_URL`
- `SUPABASE_PUBLISHABLE_KEY`
- `SCANNER_WORKER_TOKEN` (at least 32 characters)
- `SCANNER_SCOPE_SIGNING_SECRET` (at least 48 characters)
- Optional `SCANNER_SANDBOX_NAME`
- Optional `SCANNER_ALLOWED_ORIGINS` for additional exact origins

Enable Vercel OIDC token generation for the Sandbox SDK.

### Supabase

Deploy the Edge Functions and migrations in `supabase/`. Configure the server-side Supabase credentials and the same `SCANNER_SCOPE_SIGNING_SECRET` used by Vercel. The shared Edge Function CORS helper permits the production Scanner origin and the project's Vercel preview hostname pattern; additional exact origins can be configured with the Supabase `SCANNER_ALLOWED_ORIGINS` secret.

Never expose a Supabase secret/service-role key or worker signing secret to a browser or Android client.

## Development and verification

Requirements: Python 3.12+, Node.js 22+, Deno 2+.

```bash
python -m py_compile api/index.py scanner_engine.py worker_server.py scripts/bootstrap_worker.py
python -m unittest discover -s tests -v
node --test tests/*.test.mjs
python tests/check_frontend.py
deno check --no-lock supabase/functions/_shared/cors.ts
deno check --no-lock supabase/functions/enterprise-admin/index.ts
deno check --no-lock supabase/functions/authorize-assessment/index.ts
deno check --no-lock supabase/functions/workspace-data/index.ts
deno check --no-lock supabase/functions/engagement-management/index.ts
deno check --no-lock supabase/functions/asset-verification/index.ts
```

GitHub Actions runs Python regression tests, browser authentication tests, JavaScript syntax checks, frontend/credential-boundary checks and Supabase Edge Function type checks.

## Android

The Android application is a hardened WebView wrapper around the same-origin enterprise Scanner application. Build a debug APK with JDK 17 and Android SDK:

```bash
cd android
gradle --no-daemon assembleDebug
```

A signed release requires a keystore stored outside Git and configured through protected CI secrets.

## Responsible use

Only assess systems covered by verified ownership or explicit written authorization. Respect the approved engagement scope, rate limits and target-owner requirements. No exploit execution, credential attacks, persistence, evasion, destructive testing or denial-of-service testing is included.

## License

MIT. See [LICENSE.md](LICENSE.md).
