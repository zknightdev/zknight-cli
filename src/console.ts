/**
 * The console's CLI endpoints (app.zknight.run/api/cli): device sign-in (RFC 8628), and key management and site
 * checks for Visor through the CLI's own session. The session token manages keys with the signed-in person's role, in
 * the one organization the sign-in was approved for; API keys never manage keys.
 */

export const DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code";
const USER_CODE = /^[A-Z]{4}-[A-Z]{4}$/;
/** How long one call to the console may take, so a stuck connection cannot outlast the sign-in code. */
const TIMEOUT_MS = 30_000;

export class ConsoleError extends Error {
  constructor(readonly status: number, readonly code: string, message: string) {
    super(message);
  }
}

export type DeviceStart = {
  deviceCode: string;
  userCode: string;
  /** Built here from the console URL and the code, never taken from the answer: only the console's own page is opened. */
  verificationUri: string;
  verificationUriComplete: string;
  expiresIn: number;
  interval: number;
};

export type Grant = {
  sessionToken: string;
  sessionExpiresAt: string;
  apiKey: string;
  key: { id: string; name: string; scopes: string[] };
  org: { handle: string; name: string; role: string };
};

export type Poll = { status: "approved"; grant: Grant } | { status: "authorization_pending" | "slow_down"; interval: number };

export type Me = {
  session: { expires_at: string | null; label: string | null };
  /** The one organization this session acts in, and the person's role there. */
  org: { handle: string; name: string; kind: string; role: string };
};

export type KeySecret = { id: string; key: string; status: string; created_at: string | null; expires_at: string | null; last_used_at: string | null };

export type ApiKey = {
  id: string;
  name: string;
  status: string;
  scopes: string[];
  allowed_models: string[] | null;
  monthly_limit_nanos: string | null;
  month_spent_nanos: string;
  month_held_nanos: string;
  expires_at: string | null;
  created_at: string | null;
  last_used_at: string | null;
  revoked_at: string | null;
  created_by_you: boolean;
  can_manage: boolean;
  secrets: KeySecret[];
};

export type KeyList = { org: { handle: string; name: string; role: string }; keys: ApiKey[] };

export type Rotated = { apiKey: string; overlapSeconds: number; key: ApiKey | null };

/** The console's answer to `zknight site`: whether DNS proves the site is yours, and the Visor chat waiting for it. */
export type SiteAnswer = {
  site: string;
  org: { handle: string; name: string };
  /** The TXT record that proves the site is yours. */
  proof: { name: string; value: string };
  owned: boolean;
  /** The waiting Visor chat, now leased to this run. Null when the site is not proved yours or no chat waits for it. */
  job: string | null;
};

export type FolderState = "listing" | "open" | "password" | "refused" | "moved" | "missing" | "no_answer";

/** All that `zknight site` sends Visor: port numbers, file names and folder names. Never what is in a file, never the address. */
export type OwnResult = {
  /** Whether the site answered over https at all. */
  reached: boolean;
  ports: { checked: number[]; open: number[] };
  files: { checked: number; found: { path: string; label: string; keys: number }[] };
  folders: { listed: number; rows: { path: string; state: FolderState }[] };
};

const deviceMessages: Record<string, string> = {
  access_denied: "The sign-in was denied in the console. Nothing was created.",
  expired_token: "The code expired before it was approved. Run `zknight login` again.",
  invalid_grant: "The console no longer knows this sign-in. Run `zknight login` again.",
};

async function bodyOf(response: Response): Promise<Record<string, unknown>> {
  const raw = await response.text();
  try {
    const value: unknown = JSON.parse(raw);
    if (value && typeof value === "object" && !Array.isArray(value)) return value as Record<string, unknown>;
  } catch {
    // Fall through.
  }
  throw new ConsoleError(response.status, "bad_response", `The console answered HTTP ${response.status} with a body that is not JSON.`);
}

function text(value: unknown, what: string): string {
  if (typeof value !== "string" || !value) throw new ConsoleError(502, "bad_response", `The console's answer has no ${what}.`);
  return value;
}

/** Text that is printed on the terminal: visible ASCII only, so an answer cannot move the cursor or change colours. */
function printable(value: unknown, what: string): string {
  const checked = text(value, what);
  if (!/^[\x21-\x7e]{1,300}$/.test(checked)) throw new ConsoleError(502, "bad_response", `The console's ${what} is not in the expected form.`);
  return checked;
}

const json = { "content-type": "application/json", accept: "application/json" };

/** POST /api/cli/device: a new sign-in request. */
export async function startDevice(base: string, fetcher: typeof fetch = fetch): Promise<DeviceStart> {
  const response = await fetcher(`${base}/api/cli/device`, { method: "POST", headers: json, body: "{}", signal: AbortSignal.timeout(TIMEOUT_MS) });
  const body = await bodyOf(response);
  if (!response.ok) {
    throw new ConsoleError(response.status, String(body.error ?? "error"), String(body.error_description ?? `The console answered HTTP ${response.status}.`));
  }
  const userCode = text(body.user_code, "user code");
  if (!USER_CODE.test(userCode)) throw new ConsoleError(502, "bad_response", "The console's user code is not in the expected form.");
  return {
    deviceCode: text(body.device_code, "device code"),
    userCode,
    verificationUri: `${base}/cli`,
    verificationUriComplete: `${base}/cli?code=${userCode}`,
    expiresIn: Number(body.expires_in) || 600,
    interval: Math.max(1, Number(body.interval) || 5),
  };
}

/** POST /api/cli/token: one poll. Throws for denied, expired and unknown requests. */
export async function pollDevice(base: string, deviceCode: string, fetcher: typeof fetch = fetch): Promise<Poll> {
  const response = await fetcher(`${base}/api/cli/token`, {
    method: "POST",
    headers: json,
    body: JSON.stringify({ grant_type: DEVICE_GRANT, device_code: deviceCode }),
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  const body = await bodyOf(response);
  if (response.ok) {
    const key = body.key as Grant["key"] | undefined;
    const org = body.org as Grant["org"] | undefined;
    if (!key?.id || !org?.handle) throw new ConsoleError(502, "bad_response", "The console's answer has no key or organization.");
    return {
      status: "approved",
      grant: {
        sessionToken: text(body.session_token, "session token"),
        sessionExpiresAt: text(body.session_expires_at, "session expiry"),
        apiKey: text(body.api_key, "API key"),
        key,
        org,
      },
    };
  }
  const error = String(body.error ?? "error");
  if (error === "authorization_pending" || error === "slow_down") return { status: error, interval: Number(body.interval) || 5 };
  // Rate limited: wait longer, as slow_down asks.
  if (response.status === 429) return { status: "slow_down", interval: Math.max(10, Number(response.headers.get("retry-after")) || 10) };
  throw new ConsoleError(response.status, error, deviceMessages[error] ?? String(body.error_description ?? `The console answered HTTP ${response.status}.`));
}

/** The management endpoints, called with the CLI session's token. */
export class ConsoleClient {
  constructor(private readonly base: string, private readonly token: string, private readonly fetcher: typeof fetch = fetch) {}

  private async call<T>(method: "GET" | "POST", path: string, payload?: unknown): Promise<T> {
    const response = await this.fetcher(`${this.base}/api/cli${path}`, {
      method,
      headers: { authorization: `Bearer ${this.token}`, ...(payload === undefined ? { accept: "application/json" } : json) },
      body: payload === undefined ? undefined : JSON.stringify(payload),
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    const body = await bodyOf(response);
    if (!response.ok) {
      const error = (body.error ?? {}) as { code?: string; message?: string };
      const code = error.code ?? "error";
      const message = code === "invalid_session"
        ? "The CLI's session ended or expired. Run `zknight login` again."
        : error.message ?? `The console answered HTTP ${response.status}.`;
      throw new ConsoleError(response.status, code, message);
    }
    return body as T;
  }

  me(): Promise<Me> {
    return this.call("GET", "/me");
  }

  keys(org: string): Promise<KeyList> {
    return this.call("GET", `/orgs/${encodeURIComponent(org)}/keys`);
  }

  async rotate(org: string, keyId: string, overlapSeconds: number): Promise<Rotated> {
    const body = await this.call<{ api_key: string; overlap_seconds: number; key: ApiKey | null }>(
      "POST",
      `/orgs/${encodeURIComponent(org)}/keys/${encodeURIComponent(keyId)}/rotate`,
      { overlap_seconds: overlapSeconds },
    );
    return { apiKey: text(body.api_key, "API key"), overlapSeconds: body.overlap_seconds, key: body.key };
  }

  async revoke(org: string, keyId: string): Promise<void> {
    await this.call("POST", `/orgs/${encodeURIComponent(org)}/keys/${encodeURIComponent(keyId)}/revoke`, {});
  }

  async logout(): Promise<void> {
    await this.call("POST", "/logout", {});
  }

  /** POST /api/cli/site: the console checks the site's TXT record and, when it proves the site yours, leases the waiting Visor chat. */
  async site(site: string): Promise<SiteAnswer> {
    const body = await this.call<Record<string, unknown>>("POST", "/site", { site });
    const proof = (body.proof ?? {}) as Record<string, unknown>;
    const org = (body.org ?? {}) as Record<string, unknown>;
    if (typeof body.owned !== "boolean") throw new ConsoleError(502, "bad_response", "The console's answer does not say whether the site is yours.");
    const job = body.job ?? null;
    if (job !== null && (typeof job !== "string" || !job)) throw new ConsoleError(502, "bad_response", "The console's job is not in the expected form.");
    return {
      site: printable(body.site, "site"),
      org: { handle: String(org.handle ?? ""), name: String(org.name ?? "") },
      proof: { name: printable(proof.name, "record name"), value: printable(proof.value, "record value") },
      owned: body.owned,
      job: body.owned ? job : null,
    };
  }

  /** POST /api/cli/site/result: what the check found, or why it stopped, for the Visor chat that waits. */
  async siteResult(job: string, body: { result: OwnResult } | { error: string }): Promise<void> {
    await this.call("POST", "/site/result", { job, ...body });
  }
}
