const DEFAULT_ORIGINS = new Set([
  "https://scanner-rose-rho.vercel.app",
  "https://anish-kushwaha.github.io",
]);

const VERCEL_PREVIEW_HOST = /^scanner-[a-z0-9-]+-anish-kushwahas-projects-bc957f54\.vercel\.app$/i;

export function isAllowedOrigin(origin: string): boolean {
  // Non-browser service-to-service calls still require a valid Supabase JWT.
  if (!origin) return true;

  let parsed: URL;
  try {
    parsed = new URL(origin);
  } catch {
    return false;
  }

  if (parsed.protocol !== "https:" || parsed.origin !== origin) return false;

  const configured = new Set(
    (Deno.env.get("SCANNER_ALLOWED_ORIGINS") || "")
      .split(",")
      .map((value) => value.trim())
      .filter(Boolean),
  );

  return DEFAULT_ORIGINS.has(origin)
    || configured.has(origin)
    || VERCEL_PREVIEW_HOST.test(parsed.hostname);
}

export function corsHeaders(origin: string, methods = "GET, POST, OPTIONS") {
  return {
    ...(origin ? { "Access-Control-Allow-Origin": origin } : {}),
    "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
    "Access-Control-Allow-Methods": methods,
    "Access-Control-Max-Age": "600",
    "Vary": "Origin",
  };
}
