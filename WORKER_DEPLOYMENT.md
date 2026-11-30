# Scanner enterprise worker operations

## Active architecture

The enterprise scanner uses the Vercel Node gateway at `/api/worker` and a named, persistent Vercel Sandbox. A separate VPS or public worker URL is not required for the current integration.

The gateway uses `@vercel/sandbox` to create or resume the sandbox, synchronize its source to the exact Vercel deployment commit, start the worker process and proxy authenticated requests. The browser and Android app never receive worker credentials.

### Vercel environment

Configure these variables as sensitive server-side project environment variables:

- `SUPABASE_URL` — Supabase project URL.
- `SUPABASE_PUBLISHABLE_KEY` — Supabase publishable key used by the gateway to invoke authenticated Edge Functions.
- `SCANNER_WORKER_TOKEN` — random worker-to-gateway bearer secret, at least 32 characters.
- `SCANNER_SCOPE_SIGNING_SECRET` — random HMAC secret, at least 48 characters; must match the Supabase Edge Function secret.
- `SCANNER_SANDBOX_NAME` — optional; defaults to `scanner-worker`.
- `SCANNER_ALLOWED_ORIGINS` — optional comma-separated exact additional browser origins.

Enable Vercel project OIDC token generation for the Sandbox SDK. Do not put any worker token, HMAC secret, Supabase secret/service-role key, or Vercel token in HTML, browser JavaScript, Android assets, or public environment variables.

The old `SCANNER_WORKER_URL` setting belongs to an earlier external-worker design and is not read by the current `api/worker.js` gateway. `SCANNER_ALLOWED_TARGETS` is also not the current scope authority: approved assets, engagement policy and the signed scope grant are authoritative.

### Supabase Edge Function secrets

The enterprise Edge Functions require the Supabase project URL and server-side Supabase credentials. Configure `SCANNER_SCOPE_SIGNING_SECRET` to the same value as the Vercel gateway. The optional `SCANNER_ALLOWED_ORIGINS` secret can add exact browser origins; the shared CORS helper already permits the production Scanner origin and the project's Vercel preview hostname pattern.

Never expose the secret/service-role key to clients.

## Sandbox lifecycle

The current gateway requests the following Sandbox settings:

| Setting | Value |
|---|---|
| Name | `scanner-worker` |
| Runtime | Node 22 |
| Region | `bom1` (Mumbai) |
| Compute | 1 vCPU |
| Worker port | 8080 |
| Session timeout | 45 minutes |
| Persistence | Enabled |
| Snapshot retention | 7 days |
| Retained snapshots | Latest 1 |
| Network policy | `allow-all` |

On creation, the gateway clones the repository, installs Nmap and prepares the job directory. On each deployment it synchronizes the Sandbox checkout to `VERCEL_GIT_COMMIT_SHA`, starts the worker through `scripts/bootstrap_worker.py`, then checks the worker's health, Nmap privileges, source SHA and scope-signing-secret fingerprint.

A stopped Sandbox is resumed on demand. The worker process is restarted and interrupted queued/running jobs are marked failed rather than left stuck. The first request after a stop can take longer. Compute, snapshots and network usage may be billable; this is not an always-on SLA or a distributed queue.

## Authorization and scope

The browser submits an authenticated assessment request to `/api/worker`. Before starting a job, the gateway and Supabase Edge Function validate:

- A valid Supabase user session and MFA assurance level AAL2.
- Approved account status and active membership in a verified organization.
- The selected project and approved, in-date engagement.
- A verified target asset and current written/independently verified authorization evidence.
- The requested modules and profile against the target and engagement policy.

The Edge Function signs a short-lived HMAC scope grant. The worker verifies that grant before running a job. A browser checkbox is an additional attestation, not the authorization boundary.

**Network isolation limitation:** the Sandbox is currently configured with `networkPolicy: allow-all`. Target restrictions are enforced by the authenticated, database-backed engagement and signed-grant checks in the application. This is not equivalent to a network-layer egress allowlist; do not describe it as one.

## API routes

| Route | Methods | Purpose |
|---|---|---|
| `/api/worker` | GET, POST, OPTIONS | Authenticated enterprise health, job submission and job status |
| `/api/scan` | POST, OPTIONS | Legacy low-impact HTTP posture scanner; not the enterprise worker gateway |
| `/health` | GET | Legacy Python API health check |

A GET to the legacy `/api/scan` route is intentionally not a scan request and returns 405. Enterprise scans must use the authenticated `/api/worker` route.

## Current worker capabilities

- HTTP/TLS posture and bounded web checks.
- Nmap TCP port and service detection within the approved target scope.
- Optional OS detection and UDP checks when permitted by engagement policy and supported by Sandbox privileges.
- Optional ZAP baseline and Trivy checks when those tools are available in the worker image.

Unsupported or unavailable modules must be reported as unavailable; they must not be represented as completed checks.

## Known limitations / next development phases

- The Sandbox job files are bounded local worker history. Durable cross-device report history and database status synchronization are not complete.
- The database currently records assessment metadata and a result reference; report JSON is not yet a durable database-backed artifact.
- The worker is a single Sandbox, not a distributed queue.
- Source ZIP upload is not yet fully wired through the authenticated gateway to the worker.
- Custom port ranges, arbitrary Nmap timing and other browser-controlled scan overrides are not accepted; engagement policy controls the scan.
- Team SSO, richer delegated RBAC, passive subdomain intelligence, specialist protocol enumeration, CVE-feed enrichment, cloud/Kubernetes API assessments, authenticated IDOR/BOLA and WebSocket/API fuzzing, scheduled monitoring, and PDF/SARIF/XML exports remain future integrations.

The service remains restricted to systems covered by verified ownership or explicit written authorization. Do not enable exploit execution, credential attacks, persistence, evasion, destructive testing or denial-of-service testing.
