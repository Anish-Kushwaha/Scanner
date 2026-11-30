import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { runInNewContext } from "node:vm";

const source = readFileSync(new URL("../auth.js", import.meta.url), "utf8");

function response(payload, status = 200) {
  return {
    ok: status >= 200 && status < 300,
    status,
    text: async () => JSON.stringify(payload),
  };
}

function createAuth(fetchImpl) {
  let stored = null;
  const sessionStorage = {
    getItem: () => stored,
    setItem: (_key, value) => { stored = value; },
    removeItem: () => { stored = null; },
  };
  const window = {
    SCANNER_SUPABASE: {
      url: "https://scanner-test.supabase.co",
      publishableKey: "sb_publishable_test_key",
    },
  };
  runInNewContext(source, {
    window,
    sessionStorage,
    fetch: fetchImpl,
    Date,
    Math,
    JSON,
    encodeURIComponent,
    Error,
    Number,
    String,
    Array,
    Object,
    Promise,
    RegExp,
  });
  return window.ScannerAuth;
}

test("MFA factor discovery reads the authenticated user endpoint", async () => {
  const requests = [];
  const auth = createAuth(async (url, options = {}) => {
    requests.push({ url: String(url), method: options.method || "GET", headers: options.headers || {} });

    if (String(url).includes("/auth/v1/token?grant_type=password")) {
      return response({
        access_token: "access-token",
        refresh_token: "refresh-token",
        expires_in: 3600,
        user: { id: "owner-user-id", email: "owner@example.com" },
      });
    }

    if (String(url).endsWith("/auth/v1/user")) {
      return response({
        id: "owner-user-id",
        email: "owner@example.com",
        factors: [
          { id: "totp-factor-id", factor_type: "totp", status: "verified" },
        ],
      });
    }

    throw new Error("Unexpected authentication request: " + url);
  });

  await auth.signIn("owner@example.com", "test-password");
  const factors = await auth.factors();

  assert.equal(factors.length, 1);
  assert.equal(factors[0].id, "totp-factor-id");

  const factorReads = requests.filter((request) => request.url.includes("/auth/v1/factors"));
  assert.equal(factorReads.length, 0, "factor discovery must not GET the /factors route");

  const userRead = requests.find((request) => request.url.endsWith("/auth/v1/user"));
  assert.ok(userRead, "authenticated user endpoint must be called");
  assert.equal(userRead.method, "GET");
  assert.equal(userRead.headers.Authorization, "Bearer access-token");
});
