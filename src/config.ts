import { randomBytes } from "node:crypto";
import { API_ORIGIN, DEFAULT_RELAY_URL } from "@zknight/sdk/relay";
import { files } from "./store.js";

export { API_ORIGIN };
/** The console, which approves terminal sign-ins and manages keys for the CLI's session. */
export const CONSOLE_URL = "https://app.zknight.run";

export type Session = {
  /** The zks_ token that manages keys with the signed-in person's roles. Never an API key. */
  token: string;
  expiresAt: string;
  label?: string;
};

export type Config = {
  /** A zkn_ API key: buys credit tokens, or pays directly with `--pay key`. */
  apiKey?: string;
  /** Set when `zknight login` created the key: its ID, so `logout` can revoke it and `keys rotate` can replace it. */
  loginKeyId?: string;
  /** The handle of the organization the login key belongs to, and the default for `zknight keys`. */
  org?: string;
  /** The CLI session from `zknight login`. */
  session?: Session;
  relayUrl?: string;
  /** The secret local tools present to `zknight proxy`. Not a ZKnight credential. */
  proxySecret?: string;
};

const FILE = "config.json";

export const loadConfig = () => files().read<Config>(FILE, {});
export const saveConfig = (config: Config) => files().write(FILE, config);

/** An https URL (or a local one, for development), without a trailing slash. */
function serviceUrl(url: string, what: string): string {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new Error(`The ${what} URL ${JSON.stringify(url)} is not a URL.`);
  }
  const local = ["localhost", "127.0.0.1", "[::1]"].includes(parsed.hostname);
  if (parsed.protocol !== "https:" && !local) throw new Error(`The ${what} URL must use https.`);
  return parsed.origin + parsed.pathname.replace(/\/+$/, "");
}

export function relayUrl(config: Config, flag?: string): string {
  return serviceUrl(flag ?? process.env.ZKNIGHT_RELAY_URL ?? config.relayUrl ?? DEFAULT_RELAY_URL, "relay");
}

export function consoleUrl(): string {
  return serviceUrl(process.env.ZKNIGHT_CONSOLE_URL ?? CONSOLE_URL, "console");
}

export function apiKey(config: Config): string {
  const key = process.env.ZKNIGHT_API_KEY ?? config.apiKey;
  if (!key) throw new Error("No API key. Run `zknight login` or set ZKNIGHT_API_KEY.");
  return key;
}

/** The proxy's local secret, created on first use. */
export async function proxySecret(): Promise<string> {
  const config = await loadConfig();
  if (config.proxySecret) return config.proxySecret;
  config.proxySecret = `zkp_${randomBytes(24).toString("base64url")}`;
  await saveConfig(config);
  return config.proxySecret;
}
