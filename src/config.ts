import { randomBytes } from "node:crypto";
import { readJson, writeJson } from "./store.js";

/** Where the gateway lives. The relay forwards to it; `zknight verify` also reads its public keys directly. */
export const API_ORIGIN = "https://api.zknight.run";
/** The public Oblivious HTTP relay, run on a different provider from the gateway. */
export const DEFAULT_RELAY_URL: string | null = "https://zknight-relay.zknight.workers.dev";

export type Config = {
  /** A zkn_ API key: buys credit tokens, or pays directly with `--pay key`. */
  apiKey?: string;
  relayUrl?: string;
  /** The secret local tools present to `zknight proxy`. Not a ZKnight credential. */
  proxySecret?: string;
};

const FILE = "config.json";

export const loadConfig = () => readJson<Config>(FILE, {});
export const saveConfig = (config: Config) => writeJson(FILE, config);

export function relayUrl(config: Config, flag?: string): string {
  const url = flag ?? process.env.ZKNIGHT_RELAY_URL ?? config.relayUrl ?? DEFAULT_RELAY_URL;
  if (!url) throw new Error("No relay is configured. Pass --relay <url> or set ZKNIGHT_RELAY_URL.");
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new Error(`The relay URL ${JSON.stringify(url)} is not a URL.`);
  }
  const local = ["localhost", "127.0.0.1", "[::1]"].includes(parsed.hostname);
  if (parsed.protocol !== "https:" && !local) throw new Error("The relay URL must use https.");
  return parsed.origin + parsed.pathname.replace(/\/+$/, "");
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
