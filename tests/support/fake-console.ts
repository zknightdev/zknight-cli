import { randomBytes, randomUUID } from "node:crypto";

/**
 * A stand-in for the console's CLI endpoints (app.zknight.run/api/cli), with the answers the real ones give. The real
 * endpoints are tested in the console's repository against a database.
 */

export const CONSOLE = "https://console.test";
export const USER_CODE = "BCDF-GHJK";

type Key = { id: string; name: string; status: "active" | "revoked"; secret: string; createdByYou: boolean };

const reply = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
const masked = (secret: string) => `${secret.slice(0, 8)}…${secret.slice(-4)}`;
const newKey = () => `zkn_${randomBytes(40).toString("base64url").replace(/[-_]/g, "x").slice(0, 49)}`;

export function fakeConsole() {
  const state = {
    /** What the person decides in the console, as the next poll sees it. */
    decision: "pending" as "pending" | "approve" | "deny",
    /** Polls that answer slow_down before the decision is read. */
    slowDowns: 0,
    /** Polls that fail at the edge with a 502 HTML page, as a proxy in front of the console would. */
    edgeErrors: 0,
    /** The poll interval the console asks for: 5 s, plus 5 s for every slow_down, as the real one keeps it. */
    interval: 5,
    polls: 0,
    deviceCode: "",
    session: null as string | null,
    sessionEnded: false,
    keys: [] as Key[],
    org: { handle: "acme", name: "Acme", kind: "team", role: "developer" },
    calls: [] as string[],
  };

  const keyJson = (key: Key) => ({
    id: key.id, name: key.name, status: key.status, scopes: ["inference", "models:read"], allowed_models: null,
    monthly_limit_nanos: null, month_spent_nanos: "0", month_held_nanos: "0", expires_at: null, created_at: "2026-12-21T00:00:00.000Z",
    last_used_at: null, revoked_at: key.status === "revoked" ? "2026-12-21T01:00:00.000Z" : null, created_by_you: key.createdByYou,
    can_manage: key.status !== "revoked" && key.createdByYou,
    secrets: [{ id: randomUUID(), key: masked(key.secret), status: key.status, created_at: null, expires_at: null, last_used_at: null }],
  });

  const fetcher: typeof fetch = async (input, init) => {
    const request = new Request(input, init);
    const url = new URL(request.url);
    if (url.origin !== CONSOLE) throw new Error(`Unexpected fetch to ${request.url}`);
    const path = url.pathname;
    state.calls.push(`${request.method} ${path}`);
    const body = request.method === "POST" ? ((await request.json()) as Record<string, unknown>) : {};

    if (path === "/api/cli/device") {
      state.deviceCode = randomBytes(32).toString("base64url");
      return reply(200, { device_code: state.deviceCode, user_code: USER_CODE, verification_uri: "https://elsewhere.test/cli", expires_in: 600, interval: 5 });
    }
    if (path === "/api/cli/token") {
      state.polls++;
      if (state.edgeErrors > 0) {
        state.edgeErrors--;
        return new Response("<html><body>502 Bad Gateway</body></html>", { status: 502, headers: { "content-type": "text/html" } });
      }
      if (body.grant_type !== "urn:ietf:params:oauth:grant-type:device_code" || body.device_code !== state.deviceCode) return reply(400, { error: "invalid_grant" });
      if (state.slowDowns > 0) {
        state.slowDowns--;
        state.interval = Math.min(state.interval + 5, 60);
        return reply(400, { error: "slow_down", interval: state.interval });
      }
      if (state.decision === "deny") return reply(400, { error: "access_denied", interval: state.interval });
      if (state.decision === "pending") return reply(400, { error: "authorization_pending", interval: state.interval });
      const key: Key = { id: randomUUID(), name: "CLI 2026-12-21", status: "active", secret: newKey(), createdByYou: true };
      state.keys.push(key);
      state.session = `zks_${randomBytes(32).toString("base64url")}`;
      state.deviceCode = "";
      return reply(200, {
        token_type: "Bearer",
        session_token: state.session,
        session_expires_at: "2027-03-21T00:00:00.000Z",
        api_key: key.secret,
        key: { id: key.id, name: key.name, scopes: ["inference", "models:read"] },
        org: { handle: "acme", name: "Acme", role: "developer" },
      });
    }

    if (!state.session || state.sessionEnded || request.headers.get("authorization") !== `Bearer ${state.session}`) {
      return reply(401, { error: { code: "invalid_session", message: "Sign in again." } });
    }
    if (path === "/api/cli/me") return reply(200, { session: { expires_at: "2027-03-21T00:00:00.000Z", label: "CLI 2026-12-21" }, org: state.org });
    if (path === "/api/cli/logout") {
      state.sessionEnded = true;
      return reply(200, { signed_out: true });
    }
    const match = /^\/api\/cli\/orgs\/([^/]+)\/keys(?:\/([^/]+)\/(rotate|revoke))?$/.exec(path);
    // A session reaches only the organization its sign-in was approved for.
    if (!match || match[1] !== state.org.handle) return reply(404, { error: { code: "not_found", message: "No such organization." } });
    if (!match[2]) return reply(200, { org: { handle: "acme", name: "Acme", role: "developer" }, keys: state.keys.map(keyJson) });
    const key = state.keys.find(item => item.id === match[2]);
    if (!key) return reply(404, { error: { code: "not_found", message: "No such key." } });
    if (key.status === "revoked") return reply(409, { error: { code: "key_revoked", message: "This key was revoked." } });
    if (!key.createdByYou) return reply(403, { error: { code: "forbidden", message: "Developers manage only keys they created." } });
    if (match[3] === "revoke") {
      key.status = "revoked";
      return reply(200, { revoked: true, id: key.id });
    }
    key.secret = newKey();
    return reply(200, { api_key: key.secret, overlap_seconds: body.overlap_seconds ?? 86400, key: keyJson(key) });
  };

  /** A key in the organization, by default one someone else created. */
  const addKey = (name: string, createdByYou = false) => {
    const key: Key = { id: randomUUID(), name, status: "active", secret: newKey(), createdByYou };
    state.keys.push(key);
    return key;
  };

  return { fetcher, state, addKey };
}
