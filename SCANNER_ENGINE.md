# Scanner Platform Engine (v5)

The Python engine has two execution modes:

1. **Hosted enterprise worker:** `worker_server.py` runs inside a private Vercel Sandbox and receives short-lived HMAC-signed scope grants from the Supabase control plane through the authenticated `/api/worker` gateway. A separate public worker URL or VPS is not required.
2. **Local CLI:** `scanner_engine.py` can be run manually for a local assessment. The CLI requires an explicit `SCANNER_ALLOWED_TARGETS` allowlist and the `--authorized` attestation.

Do not run Nmap, ZAP, Trivy or long-running scans inside a Vercel Function. The hosted scanner runs them in the isolated Sandbox. Do not expose `worker_server.py` directly to the public internet; only the authenticated gateway should reach it.

See [Worker Deployment and Operations](WORKER_DEPLOYMENT.md) for the hosted worker architecture and server-side authorization model.

## Local CLI scope gate — required

The following allowlist applies to direct CLI use. The hosted worker instead validates a short-lived signed engagement grant and the target's public-address scope.

```bash
export SCANNER_ALLOWED_TARGETS="app.example.com,203.0.113.10,192.0.2.0/24"
```

CIDR scans are limited to 256 addresses and must be contained within an explicitly allowlisted network. A hostname must be explicitly allowlisted. The CLI also requires an explicit `--authorized` attestation. Do not put third-party or public targets in the allowlist unless you have written authorization and a defined scope.

## Install

Python 3.10+ is sufficient for the standard-library engine. Install optional tools on the Linux worker:

- Nmap: host discovery, bounded TCP port scan, service/version detection; optional OS detection and top-20 UDP scan require root.
- Docker: optional OWASP ZAP baseline integration. This runs the baseline/passive workflow, not the active attack scan.
- Trivy: optional local source/configuration, dependency, misconfiguration and secret scan.

Example on Debian/Ubuntu:

```bash
sudo apt-get update
sudo apt-get install -y nmap
# Install Docker and Trivy from their official vendor instructions if required.
```

## Usage

Single host/web application:

```bash
python scanner_engine.py https://app.example.com --authorized --profile standard --zap-baseline
```

Bounded, explicitly authorized network:

```bash
python scanner_engine.py 192.0.2.0/28 --authorized --profile standard
```

Optional OS fingerprinting/UDP checks (requires root and explicit authorization):

```bash
sudo -E python scanner_engine.py 192.0.2.0/28 --authorized --os-detect --udp
```

Local repository/infrastructure assessment:

```bash
python scanner_engine.py https://app.example.com --authorized --local-path ./source
```

Outputs: JSON report and a companion CSV findings register. The report includes capability flags, timestamps, scan scope, evidence, confidence, remediation and limitations.

## Implemented in this worker

- Exact hostname/IP/CIDR allowlist enforcement and bounded CIDR expansion.
- DNS resolution and target validation.
- Nmap TCP top-port discovery, service/version fingerprints, optional OS fingerprinting and optional top-20 UDP scan.
- HTTP same-origin crawling with bounded depth/pages; GET-only requests; skips obvious logout/delete links.
- Security header, cookie-attribute, TLS certificate/protocol and basic server-banner checks.
- Safe well-known resource/API-documentation discovery (robots, sitemap, security.txt, OpenAPI/Swagger paths).
- Optional OWASP ZAP baseline/passive scan through Docker.
- Local Docker/Kubernetes configuration heuristics and redacted potential-secret detection.
- Optional Trivy filesystem scan for vulnerabilities, misconfiguration and secrets.
- Evidence-backed findings, confidence labels, heuristic prioritization score, JSON and CSV export.

## Not yet implemented / requires additional integrations

The hosted platform already provides Supabase identity, TOTP MFA, organization memberships, verified assets, engagement approvals, audit events and server-side scan authorization. The remaining product integrations are:

- Durable cross-device report history and database status synchronization.
- Distributed worker fleet, durable queue, pause/resume/cancel, quotas, notifications and scheduled scans.
- Passive subdomain intelligence and certificate-transparency ingestion.
- Comprehensive UDP fingerprinting, traceroute/topology visualization and specialist protocol enumeration (SMB, SNMP, SMTP, RDP and database-specific checks).
- CVE enrichment against a maintained vulnerability database; an Nmap service version alone is not a CVE confirmation.
- Authenticated web testing, IDOR/BOLA tests with multiple authorized test accounts, API schema fuzzing and WebSocket testing.
- Cloud-provider APIs, live Kubernetes cluster assessment, container registry/image workflows and CI/CD integrations.
- SARIF/XML/PDF exports, historical diffing, finding lifecycle workflow and dashboard analytics.
- Team SSO and more granular delegated enterprise roles.

These are not represented as completed capabilities in reports. No scan result should be labelled "all vulnerabilities tested".

## Safety boundaries

The worker does not run exploit payloads, credential brute force, persistence, evasion, destructive tests, denial-of-service checks, or arbitrary Nmap NSE scripts. ZAP is invoked in baseline/passive mode only. Nmap version detection and OS fingerprinting can generate network traffic; use conservative rates and the owner's maintenance window. Local secret findings redact matched values.

The local CLI is not a multi-user web service. The hosted worker server is reachable only through the authenticated gateway and validates signed engagement grants before running jobs. The Sandbox currently has broad network egress; target scope is enforced at the application layer rather than by a network-layer egress allowlist. Durable report storage and a distributed queue remain unfinished.
