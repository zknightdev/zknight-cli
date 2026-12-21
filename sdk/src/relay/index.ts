import { InvalidKeyFormatError } from "../errors.js";
import { parseKey } from "../key.js";
import type { Fields } from "../protocol/bhttp.js";
import { nanosFromUsd, unitsFromUsd } from "./amounts.js";
import { NoTokensError, Payments, pendingValue, walletValue, type Settlement } from "./payments.js";
import { Pricing } from "./pricing.js";
import { Sender, type Pay } from "./sender.js";
import type { Store } from "./store.js";
import { DEFAULT_RELAY_URL, Transport } from "./transport.js";

/**
 * @zknight/sdk/relay: send API requests sealed with Oblivious HTTP through a relay run apart from the gateway, paid
 * with blind-signature credit tokens in place of an API key. Node.js 20.11 or later.
 *
 * ```ts
 * import { ZKnight } from "@zknight/sdk";
 * import { relay } from "@zknight/sdk/relay";
 *
 * const sealed = relay();
 * await sealed.wallet.buy({ usd: "5", apiKey: process.env.ZKNIGHT_API_KEY });
 * const client = new ZKnight({ relay: sealed });
 * ```
 */

export type RelayOptions = {
  /** The relay to send through. Defaults to ZKnight's public relay. */
  relayUrl?: string;
  /** `tokens` (default): pay with credit tokens, no key. `key`: send `apiKey` inside each sealed request. */
  pay?: Pay;
  /** A zkn_ key: required for `pay: "key"`, and the default for `wallet.buy`. Defaults to ZKNIGHT_API_KEY. */
  apiKey?: string;
  /** The most one request may bring in tokens, in USD. Default "5". The change comes back. */
  maxUsd?: string;
  /** Where the wallet and pinned keys live. Defaults to a `FileStore` in the folder the zknight CLI uses. */
  store?: Store;
  /** Pin the gateway's keys on first use and refuse different ones later. Default true. */
  pin?: boolean;
  /** A fetch to reach the relay with. Defaults to the global fetch. */
  fetch?: typeof fetch;
  /** Receives a line for each payment retry and settlement. */
  log?: (line: string) => void;
};

export type WalletBalance = {
  /** What the wallet's tokens are worth, in nanodollars (1 USD = 1e9). */
  availableNanos: bigint;
  /** Tokens out on requests whose change is not collected yet. */
  pendingNanos: bigint;
  tokens: number;
};

export type RelayWallet = {
  balance(): Promise<WalletBalance>;
  /**
   * Buys tokens worth `usd` with an API key, through the relay, after finishing any purchase an earlier run left
   * unfinished. Spends the key's organization credit. Returns the value added, in nanodollars.
   */
  buy(options: { usd: string; apiKey?: string }): Promise<bigint>;
  /** Collects the change of requests an earlier run left open. */
  settle(): Promise<Settlement[]>;
};

export type Relay = {
  /**
   * A fetch for https://api.zknight.run/v1 URLs that seals each request for the gateway and sends it through the
   * relay. Pass the whole object to `new ZKnight({ relay })`, or use this with any HTTP client that takes a fetch.
   */
  fetch: (input: string | URL | Request, init?: RequestInit) => Promise<Response>;
  wallet: RelayWallet;
  /** Resolves once change collection for every request so far has finished. Call before the process exits. */
  idle(): Promise<void>;
  readonly transport: Transport;
  readonly payments: Payments;
  readonly pricing: Pricing;
  readonly sender: Sender;
};

/** Request headers passed on to the gateway. Others are left out: fewer headers, fewer ways to tell clients apart. */
const FORWARDED = ["content-type", "accept", "anthropic-version", "anthropic-beta", "idempotency-key"];
const RETURNED = ["content-type", "cache-control", "retry-after", "x-request-id", "x-zknight-output-cap"];

const env = (name: string): string | undefined => process.env[name];

function checkedKey(key: string): string {
  const parsed = parseKey(key);
  if (!parsed.ok) throw new InvalidKeyFormatError(parsed.reason);
  return parsed.key;
}

export function relay(options: RelayOptions = {}): Relay {
  const pay = options.pay ?? "tokens";
  if (pay !== "tokens" && pay !== "key") throw new Error('pay must be "tokens" or "key".');
  const apiKey = options.apiKey ?? env("ZKNIGHT_API_KEY");
  if (pay === "key" && !apiKey) throw new Error('pay: "key" needs an API key: pass apiKey or set ZKNIGHT_API_KEY.');
  const transport = new Transport(options.relayUrl ?? env("ZKNIGHT_RELAY_URL") ?? DEFAULT_RELAY_URL, { fetch: options.fetch, store: options.store, pin: options.pin });
  const payments = new Payments(transport);
  const pricing = new Pricing(transport);
  const sender = new Sender({
    transport,
    payments,
    pricing,
    pay,
    apiKey: pay === "key" ? checkedKey(apiKey!) : undefined,
    maxNanos: nanosFromUsd(options.maxUsd ?? "5"),
    log: options.log,
  });
  let leftovers = false;

  const sealedFetch = async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    const request = new Request(input, init);
    const url = new URL(request.url);
    if (!url.pathname.startsWith("/v1/")) throw new TypeError(`The relay carries ZKnight API v1 requests only, not ${url.pathname}.`);
    if (!leftovers && pay === "tokens") {
      leftovers = true;
      sender.settleLeftovers();
    }
    const headers: Fields = [];
    for (const name of FORWARDED) {
      const value = request.headers.get(name);
      if (value !== null) headers.push([name, value]);
    }
    const body = request.method === "GET" || request.method === "HEAD" ? undefined : new Uint8Array(await request.arrayBuffer());
    let inner;
    try {
      inner = await sender.send({ method: request.method, path: url.pathname + url.search, headers, body }, request.signal);
    } catch (error) {
      if (!(error instanceof NoTokensError)) throw error;
      // As a 402, so clients handle it like any other payment refusal.
      const refusal = { error: { message: error.message, type: "insufficient_quota", param: null, code: "no_tokens" } };
      return new Response(JSON.stringify(refusal), { status: 402, headers: { "content-type": "application/json" } });
    }
    const out = new Headers();
    for (const [name, value] of inner.headers) if (RETURNED.includes(name)) out.append(name, value);
    const empty = inner.status === 204 || inner.status === 205 || inner.status === 304;
    if (empty) await inner.body.cancel();
    return new Response(empty ? null : inner.body, { status: inner.status, headers: out });
  };

  const wallet: RelayWallet = {
    async balance() {
      const state = await payments.wallet();
      return { availableNanos: walletValue(state), pendingNanos: pendingValue(state), tokens: state.tokens.length };
    },
    async buy({ usd, apiKey: key = apiKey }) {
      if (!key) throw new Error("Buying tokens needs an API key: pass apiKey or set ZKNIGHT_API_KEY.");
      const checked = checkedKey(key);
      const units = unitsFromUsd(usd);
      const resumed = await payments.resumePurchases(checked);
      return resumed + (await payments.buy(checked, units));
    },
    settle: () => payments.settleAll(),
  };

  return { fetch: sealedFetch, wallet, idle: () => sender.idle(), transport, payments, pricing, sender };
}

export { nanosFromUsd, unitsFromUsd } from "./amounts.js";
export {
  GatewayRefusal, NoTokensError, Payments, pendingValue, pickTokens, refusalOf, walletValue, type Payment, type Settlement, type Wallet,
} from "./payments.js";
export { Pricing, neededFrom, type Price } from "./pricing.js";
export { Sender, isPaid, usd, type Pay, type SenderOptions } from "./sender.js";
export { FileStore, MemoryStore, defaultHome, type Store } from "./store.js";
export {
  API_ORIGIN, AUTHORITY, DEFAULT_RELAY_URL, KeyChangedError, RelayError, Transport, jsonRequest, readJsonBody, readPins, readText, sha256Hex, writePins,
  type InnerRequest, type InnerResponse, type Pins, type TransportOptions,
} from "./transport.js";
