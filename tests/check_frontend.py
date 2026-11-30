#!/usr/bin/env python3
"""Check every enterprise Scanner page, local asset and browser script."""
from html.parser import HTMLParser
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
PAGES = (
    ROOT / "index.html",
    ROOT / "login.html",
    ROOT / "admin.html",
    ROOT / "workspace.html",
    ROOT / "vulnerabilities.html",
    ROOT / "nmap.html",
)
STATIC_JS = (ROOT / "auth.js", ROOT / "supabase-config.js")
ROUTES = {"/", "/health", "/api/worker"}


class PageParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.in_script = False
        self.attrs = {}
        self.buffer = []
        self.scripts = []
        self.references = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        for key in ("href", "src"):
            if attrs.get(key):
                self.references.append(attrs[key])
        if tag.lower() == "script":
            self.in_script = True
            self.attrs = attrs
            self.buffer = []

    def handle_data(self, data):
        if self.in_script:
            self.buffer.append(data)

    def handle_endtag(self, tag):
        if tag.lower() == "script" and self.in_script:
            if not self.attrs.get("src"):
                kind = (self.attrs.get("type") or "").lower()
                if kind in {"", "text/javascript", "application/javascript", "module"}:
                    self.scripts.append(("".join(self.buffer), kind == "module"))
            self.in_script = False
            self.attrs = {}
            self.buffer = []


def check_javascript(node, source, filename, module, temp):
    path = Path(temp) / (filename + (".mjs" if module else ".js"))
    path.write_text(source, encoding="utf-8")
    result = subprocess.run([node, "--check", str(path)], capture_output=True, text=True)
    if result.returncode:
        return f"{filename}:\n{result.stdout}{result.stderr}"
    return None


def main():
    node = shutil.which("node")
    if not node:
        print("Node.js is required for frontend syntax checks.", file=sys.stderr)
        return 2

    failures = []
    checked = 0
    with tempfile.TemporaryDirectory(prefix="scanner-js-") as temp:
        for page in PAGES:
            if not page.is_file():
                failures.append(f"Missing page: {page.relative_to(ROOT)}")
                continue

            parser = PageParser()
            parser.feed(page.read_text(encoding="utf-8"))

            for reference in parser.references:
                parsed = urlsplit(reference)
                if parsed.scheme or parsed.netloc or reference.startswith("#"):
                    continue
                path = unquote(parsed.path)
                if not path or path in ROUTES:
                    continue
                candidate = (ROOT / path.lstrip("/")) if path.startswith("/") else page.parent / path
                if not candidate.resolve().is_file():
                    failures.append(f"{page.name}: missing local reference {reference}")

            for index, (source, module) in enumerate(parser.scripts, 1):
                if not source.strip():
                    continue
                error = check_javascript(node, source, f"{page.stem}-{index}", module, temp)
                if error:
                    failures.append(error)
                else:
                    checked += 1

        for script in STATIC_JS:
            if not script.is_file():
                failures.append(f"Missing browser script: {script.relative_to(ROOT)}")
                continue
            error = check_javascript(
                node,
                script.read_text(encoding="utf-8"),
                script.stem,
                False,
                temp,
            )
            if error:
                failures.append(error)
            else:
                checked += 1

    nmap_source = (ROOT / "nmap.html").read_text(encoding="utf-8")
    if "ScannerAuth.getSession()" not in nmap_source or 'claims.aal!=="aal2"' not in nmap_source:
        failures.append("nmap.html: network workspace must require an authenticated AAL2 session")
    if 'fetch("/api/worker"' in nmap_source or "fetch('/api/worker'" in nmap_source:
        failures.append("nmap.html: direct unauthenticated worker calls are not allowed")

    dashboard_source = (ROOT / "vulnerabilities.html").read_text(encoding="utf-8")
    for key in ("organization_id", "project_id", "engagement_id", "target_id"):
        if key not in dashboard_source:
            failures.append(f"vulnerabilities.html: missing enterprise authorization context field {key}")
    if "window.scannerAssessmentContext={...context,target:asset.canonical_target}" not in dashboard_source:
        failures.append("vulnerabilities.html: verified target context is not retained for the assessment")
    if "const payload={...context,target,modules,profile:" not in dashboard_source:
        failures.append("vulnerabilities.html: scan submission does not include the enterprise authorization context")
    if "SCANNER_WORKER_URL" in dashboard_source or "SCANNER_WORKER_TOKEN" in dashboard_source:
        failures.append("vulnerabilities.html: obsolete worker configuration must not be exposed in browser copy")

    admin_ui = (ROOT / "admin.html").read_text(encoding="utf-8")
    admin_api = (ROOT / "supabase/functions/enterprise-admin/index.ts").read_text(encoding="utf-8")
    if "u.user_id===currentUserId" not in admin_ui:
        failures.append("admin.html: current Supreme Administrator must not receive a self-suspension action")
    if "self_account_change_blocked" not in admin_api:
        failures.append("enterprise-admin: self-suspension must be rejected server-side")

    cors_helper = (ROOT / "supabase/functions/_shared/cors.ts").read_text(encoding="utf-8")
    if "scanner-rose-rho.vercel.app" not in cors_helper or "VERCEL_PREVIEW_HOST" not in cors_helper:
        failures.append("Edge Function CORS: production and project preview origins must be explicitly supported")

    edge_functions = (
        "enterprise-admin",
        "authorize-assessment",
        "workspace-data",
        "engagement-management",
        "asset-verification",
    )
    for name in edge_functions:
        source = (ROOT / "supabase/functions" / name / "index.ts").read_text(encoding="utf-8")
        if '../_shared/cors.ts' not in source:
            failures.append(f"{name}: shared origin validation is missing")
        if '"Access-Control-Allow-Origin": "https://scanner-rose-rho.vercel.app"' in source:
            failures.append(f"{name}: hardcoded production-only CORS prevents preview testing")

    assessment_api = (ROOT / "supabase/functions/authorize-assessment/index.ts").read_text(encoding="utf-8")
    if 'claims.aal !== "aal2"' not in assessment_api[assessment_api.find('action === "authorize_job_status"'):]:
        failures.append("authorize-assessment: report retrieval must require MFA server-side")

    asset_api = (ROOT / "supabase/functions/asset-verification/index.ts").read_text(encoding="utf-8")
    if 'claims.aal!=="aal2"' not in asset_api:
        failures.append("asset-verification: domain ownership actions must require MFA server-side")

    public_assets = [*PAGES, *STATIC_JS]
    forbidden = (
        "SUPABASE_SERVICE_ROLE_KEY",
        "SCANNER_WORKER_TOKEN",
        "SCANNER_SCOPE_SIGNING_SECRET",
        "sb_secret_",
    )
    for asset in public_assets:
        if not asset.is_file():
            continue
        source = asset.read_text(encoding="utf-8")
        for marker in forbidden:
            if marker in source:
                failures.append(f"{asset.name}: server-only credential marker {marker} is exposed")

    if failures:
        print("\n".join(failures), file=sys.stderr)
        return 1

    print(
        f"Frontend checks passed: {checked} JavaScript blocks/files across "
        f"{len(PAGES)} enterprise pages."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
