import { parseKey } from "@zknight/sdk";
import { consoleUrl, loadConfig, saveConfig, type Config } from "./config.js";
import { ConsoleClient, ConsoleError, pollDevice, startDevice, type ApiKey, type Grant } from "./console.js";
import { home } from "./store.js";

/**
 * Signing in from the terminal and managing keys. `zknight login` uses the device flow: it shows a code, the person
 * approves it in the console, and the CLI receives an API key for inference and a session of its own for managing
 * keys. Both are kept in config.json (mode 600). Pasting a key stays available with `--key` or on stdin.
 */

export type Io = {
  out(line?: string): void;
  note(line: string): void;
  fetch: typeof fetch;
  sleep(ms: number): Promise<void>;
  /** Opens a URL in the browser. False when it could not. */
  openBrowser(url: string): Promise<boolean>;
  /** Asks a yes or no question on the terminal. */
  confirm(question: string): Promise<boolean>;
  readSecret(prompt: string): Promise<string>;
  /** Whether a person is at the terminal, to ask and to open a browser. */
  interactive: boolean;
};

const OVERLAPS: Record<string, number> = { "0": 0, "1h": 3600, "24h": 86400, "1d": 86400, "7d": 604800 };

export function overlapSeconds(text: string | undefined): number {
  const seconds = OVERLAPS[text ?? "24h"];
  if (seconds === undefined) throw new Error("--overlap takes 0, 1h, 24h or 7d.");
  return seconds;
}

const date = (iso: string | null | undefined) => (iso ? iso.slice(0, 10) : "never");

function session(config: Config): { token: string; config: Config } {
  if (!config.session) throw new Error("This needs a terminal sign-in: run `zknight login`. A pasted API key cannot manage keys.");
  if (Date.parse(config.session.expiresAt) <= Date.now()) throw new Error("The CLI's session expired. Run `zknight logout`, then `zknight login`.");
  return { token: config.session.token, config };
}

async function client(io: Io) {
  const { token, config } = session(await loadConfig());
  return { config, api: new ConsoleClient(consoleUrl(), token, io.fetch) };
}

/** The organization the session was approved for: it reaches no other. */
async function orgOf(api: ConsoleClient, config: Config): Promise<string> {
  return config.org ?? (await api.me()).org.handle;
}

/** A key by its full ID, its exact name, or a unique ID prefix of at least 6 characters. */
export function findKey(keys: ApiKey[], ref: string): ApiKey {
  const byId = keys.find(key => key.id === ref);
  if (byId) return byId;
  const live = (list: ApiKey[]) => (list.length > 1 ? list.filter(key => key.status !== "revoked") : list);
  const named = live(keys.filter(key => key.name === ref));
  if (named.length === 1) return named[0]!;
  if (named.length > 1) throw new Error(`${named.length} keys are named ${JSON.stringify(ref)}. Use the ID from \`zknight keys list\`.`);
  const prefixed = ref.length >= 6 ? keys.filter(key => key.id.startsWith(ref)) : [];
  if (prefixed.length === 1) return prefixed[0]!;
  throw new Error(`No key ${JSON.stringify(ref)} here. \`zknight keys list\` shows the keys and their IDs.`);
}

/** The secret in use: the active one with no end date (an older one may still be active during a rotation's overlap). */
const masked = (key: ApiKey) =>
  (key.secrets.find(secret => secret.status === "active" && !secret.expires_at) ?? key.secrets.find(secret => secret.status === "active") ?? key.secrets[0])?.key ?? "";

// ── Sign in and out ─────────────────────────────────────────────

export async function loginWithDevice(io: Io, options: { browser: boolean }): Promise<Grant> {
  const config = await loadConfig();
  if (config.session) throw new Error(`Already signed in${config.org ? ` to ${config.org}` : ""}. Run \`zknight logout\` first.`);
  const base = consoleUrl();
  const start = await startDevice(base, io.fetch);

  io.out(`Your code: ${start.userCode}`);
  const opened = options.browser && io.interactive ? await io.openBrowser(start.verificationUriComplete) : false;
  io.out(opened
    ? `Opened ${start.verificationUriComplete} in your browser. Check that it shows the same code, then approve.`
    : `Open ${start.verificationUri} in a browser, sign in, and enter the code. Or open ${start.verificationUriComplete}`);
  io.out("Approve only a code you see here. Waiting...");

  const deadline = Date.now() + start.expiresIn * 1000;
  let interval = start.interval;
  let warned = false;
  for (;;) {
    await io.sleep(interval * 1000);
    if (Date.now() > deadline) throw new Error("The code expired before it was approved. Run `zknight login` again.");
    let poll;
    try {
      poll = await pollDevice(base, start.deviceCode, io.fetch);
    } catch (error) {
      // A refusal from the console ends the sign-in. The network, a timeout or a 5xx from the edge does not: keep
      // waiting until the code expires, since the person may be approving right now.
      if (error instanceof ConsoleError && error.status < 500) throw error;
      if (!warned) io.note(`Could not reach the console (${error instanceof Error ? error.message : "error"}); still trying.`);
      warned = true;
      continue;
    }
    if (poll.status === "approved") {
      const { grant } = poll;
      const latest = await loadConfig();
      if (latest.apiKey && !latest.loginKeyId) io.note("Replaced the API key saved earlier. It still works until you revoke it.");
      await saveConfig({
        ...latest,
        apiKey: grant.apiKey,
        loginKeyId: grant.key.id,
        org: grant.org.handle,
        session: { token: grant.sessionToken, expiresAt: grant.sessionExpiresAt, label: grant.key.name },
      });
      io.out(`Signed in to ${grant.org.name} (${grant.org.handle}) as ${grant.org.role}.`);
      io.out(`Created the key ${grant.key.name} (${grant.key.scopes.join(", ")}) and saved it with the session in ${home()}/config.json (mode 600).`);
      io.out("Next: `zknight tokens buy --usd 5`, then `zknight proxy`. `zknight keys list` shows your keys.");
      return grant;
    }
    // RFC 8628: slow_down adds 5 seconds for every later poll. Never poll faster than already asked, whatever a later
    // answer says.
    interval = poll.status === "slow_down" ? Math.max(poll.interval, interval + 5) : Math.max(interval, poll.interval);
  }
}

export async function loginWithKey(io: Io): Promise<void> {
  const parsed = parseKey(await io.readSecret("API key (zkn_...): "));
  if (!parsed.ok) {
    throw new Error(parsed.reason === "checksum"
      ? "That key's checksum does not match: it was probably cut short or mistyped. Copy it again from app.zknight.run."
      : "That does not look like a ZKnight API key (zkn_ and 49 letters and digits).");
  }
  const config = await loadConfig();
  // A pasted key is not the login key: logout forgets it and leaves it working.
  await saveConfig({ ...config, apiKey: parsed.key, loginKeyId: undefined });
  io.out(`Saved in ${home()}/config.json (mode 600). Buy tokens with \`zknight tokens buy --usd 5\`.`);
  if (config.loginKeyId) io.note("The key `zknight login` created still works; revoke it with `zknight keys revoke` if you no longer need it.");
}

export async function logout(io: Io, options: { keepKey: boolean }): Promise<void> {
  const config = await loadConfig();
  if (!config.session && !config.apiKey) return io.out("Not signed in.");
  const problems: string[] = [];
  let revoked = false;
  if (config.session) {
    const api = new ConsoleClient(consoleUrl(), config.session.token, io.fetch);
    if (config.loginKeyId && config.org && !options.keepKey) {
      try {
        await api.revoke(config.org, config.loginKeyId);
        revoked = true;
      } catch (error) {
        if (error instanceof ConsoleError && error.code === "key_revoked") revoked = true;
        else problems.push(`the key from \`zknight login\` was not revoked (${error instanceof Error ? error.message : "error"}); revoke it under Keys`);
      }
    }
    try {
      await api.logout();
    } catch (error) {
      if (!(error instanceof ConsoleError && error.code === "invalid_session")) {
        problems.push(`the session was not ended (${error instanceof Error ? error.message : "error"}); end it under Settings, Your sessions`);
      }
    }
  }
  const keep = options.keepKey && config.apiKey ? { apiKey: config.apiKey } : {};
  await saveConfig({ relayUrl: config.relayUrl, proxySecret: config.proxySecret, ...keep });
  if (config.session) io.out(`Signed out${revoked ? " and revoked the key `zknight login` created" : ""}.`);
  if (config.apiKey) io.out(keep.apiKey ? "Kept the API key on this machine." : "Forgot the API key on this machine.");
  io.out("Credit tokens stay in the wallet: they belong to no account.");
  for (const problem of problems) io.note(`Warning: ${problem} at app.zknight.run.`);
}

export async function whoami(io: Io, options: { json: boolean }): Promise<void> {
  const config = await loadConfig();
  if (!config.session) {
    if (options.json) return io.out(JSON.stringify({ signed_in: false, api_key: Boolean(config.apiKey || process.env.ZKNIGHT_API_KEY) }));
    return io.out(config.apiKey ? "Not signed in from the terminal; using a pasted API key." : "Not signed in. Run `zknight login`.");
  }
  const { api } = await client(io);
  const me = await api.me();
  if (options.json) return io.out(JSON.stringify({ signed_in: true, login_key_id: config.loginKeyId ?? null, ...me }));
  io.out(`Signed in from this terminal (${me.session.label ?? "CLI"}), session until ${date(me.session.expires_at)}.`);
  io.out(`Organization: ${me.org.name} (${me.org.handle}), as ${me.org.role}. The session manages keys there only.`);
  io.out(config.apiKey ? `API key: ${config.loginKeyId ? "created by `zknight login`" : "pasted"}.` : "No API key on this machine.");
}

// ── Keys ────────────────────────────────────────────────────────

export async function listKeys(io: Io, options: { json: boolean }): Promise<void> {
  const { api, config } = await client(io);
  const org = await orgOf(api, config);
  const { keys } = await api.keys(org);
  if (options.json) return io.out(JSON.stringify(keys));
  if (!keys.length) return io.out(`No keys in ${org}.`);
  io.out(`${"NAME".padEnd(24)} ${"ID".padEnd(10)} ${"STATUS".padEnd(8)} ${"KEY".padEnd(18)} LAST USED`);
  for (const key of keys) {
    const mine = key.id === config.loginKeyId ? "  (this CLI)" : "";
    io.out(`${key.name.slice(0, 24).padEnd(24)} ${key.id.slice(0, 8).padEnd(10)} ${key.status.padEnd(8)} ${masked(key).padEnd(18)} ${date(key.last_used_at)}${mine}`);
  }
}

export async function rotateKey(io: Io, ref: string | undefined, options: { overlap?: string; json: boolean }): Promise<void> {
  if (!ref) throw new Error("Say which key: `zknight keys rotate <id or name>`.");
  const overlap = overlapSeconds(options.overlap);
  const { api, config } = await client(io);
  const org = await orgOf(api, config);
  const key = findKey((await api.keys(org)).keys, ref);
  const rotated = await api.rotate(org, key.id, overlap);
  const own = key.id === config.loginKeyId;
  const until = overlap ? `keeps working for ${options.overlap ?? "24h"}` : "stopped working now";
  if (own) {
    try {
      await saveConfig({ ...(await loadConfig()), apiKey: rotated.apiKey });
    } catch (error) {
      // The console has already made the new secret, and it is shown nowhere else: print it rather than lose it.
      io.out(`Rotated ${key.name}, the key this CLI uses, but could not save the new secret. Here it is, shown once:`);
      io.out(rotated.apiKey);
      io.out(`Save it with \`zknight login --key\`. The old one ${until}.`);
      throw new Error(`Could not save config.json: ${error instanceof Error ? error.message : "error"}`);
    }
  }
  if (options.json) {
    return io.out(JSON.stringify({ id: key.id, name: key.name, overlap_seconds: rotated.overlapSeconds, saved: own, api_key: own ? undefined : rotated.apiKey }));
  }
  if (own) return io.out(`Rotated ${key.name}, the key this CLI uses, and saved the new secret. The old one ${until}.`);
  io.out(`Rotated ${key.name}. The new key, shown once:`);
  io.out(rotated.apiKey);
  io.out(`Put it where the old one was. The old one ${until}.`);
}

export async function revokeKey(io: Io, ref: string | undefined, options: { yes: boolean }): Promise<void> {
  if (!ref) throw new Error("Say which key: `zknight keys revoke <id or name>`.");
  const { api, config } = await client(io);
  const org = await orgOf(api, config);
  const key = findKey((await api.keys(org)).keys, ref);
  if (key.status === "revoked") return io.out(`${key.name} is already revoked.`);
  const own = key.id === config.loginKeyId;
  if (!options.yes) {
    if (!io.interactive) throw new Error("Revoking cannot be undone. Add --yes to revoke without a question.");
    const warning = own ? " This is the key this CLI uses: buying tokens and `--pay key` stop working until you sign in again." : "";
    if (!(await io.confirm(`Revoke ${key.name} (${masked(key)}) in ${org}? Requests with it fail at once and it cannot be undone.${warning} [y/N] `))) {
      return io.out("Nothing revoked.");
    }
  }
  await api.revoke(org, key.id);
  if (own) {
    const latest = await loadConfig();
    await saveConfig({ ...latest, apiKey: undefined, loginKeyId: undefined });
  }
  io.out(`Revoked ${key.name}.${own ? " This CLI no longer has an API key; the session still manages keys." : ""}`);
}
