import { createHash } from "node:crypto";
import { ResponseParser, encodeRequest, type Fields, type ResponseEvent } from "../protocol/bhttp.js";
import { ObliviousClient, decodeKeyConfigs, mediaTypes, type ChunkedResponseOpener } from "../protocol/ohttp.js";
import { ZKnightError } from "../errors.js";
import { FileStore, type Store } from "./store.js";

/** The gateway's name inside sealed requests. The relay never sees it. */
export const AUTHORITY = "api.zknight.run";
/** Where the gateway lives. The relay forwards to it; key checks also read its public keys directly. */
export const API_ORIGIN = "https://api.zknight.run";
/** The public Oblivious HTTP relay, run on a different provider from the gateway. */
export const DEFAULT_RELAY_URL = "https://zknight-relay.zknight.workers.dev";

export type InnerRequest = { method: string; path: string; headers: Fields; body?: Uint8Array };
export type InnerResponse = { status: number; headers: Fields; header(name: string): string | null; body: ReadableStream<Uint8Array> };

/** Statuses from the relay that another attempt can fix: overload, rate limits and gateway hiccups. */
const RETRYABLE_RELAY_STATUSES = new Set([429, 500, 502, 503, 504]);

/**
 * The relay, or the sealed answer behind it, failed. `retryable` is true only for a relay HTTP status that another
 * attempt can fix; a malformed answer or a refusal such as 413 is final. Each retry on the token path reserves tokens
 * again, so final failures must not be retried.
 */
export class RelayError extends ZKnightError {
  override name = "RelayError";
  constructor(readonly status: number, message: string, readonly retryable = false) {
    super(message);
  }

  /** A failure answered by the relay itself, retryable when its status says so. */
  static fromStatus(status: number, message: string): RelayError {
    return new RelayError(status, message, RETRYABLE_RELAY_STATUSES.has(status));
  }
}

/** The gateway's keys differ from the ones pinned on first use. See `TransportOptions.pin`. Not retried. */
export class KeyChangedError extends ZKnightError {
  override name = "KeyChangedError";
}

export type Pins = { ohttpConfigSha256?: string; issuerKeyIds?: string[] };
const PIN_FILE = "keys.json";
export const readPins = (store: Store) => store.read<Pins>(PIN_FILE, {});
export const writePins = (store: Store, pins: Pins) => store.write(PIN_FILE, pins);
export const sha256Hex = (bytes: Uint8Array) => createHash("sha256").update(bytes).digest("hex");

export type TransportOptions = {
  /** The fetch to reach the relay with. Defaults to the global fetch. */
  fetch?: typeof fetch;
  /** Where pinned keys (and, for `Payments`, the wallet) are kept. Defaults to a `FileStore` in the CLI's folder. */
  store?: Store;
  /**
   * Pin the gateway's keys on first use and refuse different ones later (default true). A gateway that gave each
   * client its own key could tell clients apart; pinning turns that into an error instead of a silent link.
   */
  pin?: boolean;
};

/**
 * Sends requests to the gateway through the relay with Oblivious HTTP: each request is sealed to the gateway's
 * published key, so the relay sees the client's address but not the request, and the gateway sees the request but
 * only the relay's address. Answers are chunked, so event streams arrive as they are produced.
 *
 * The key configuration is fetched through the relay, which serves every client the same cached copy, and pinned on
 * first use: a different key later is refused until `zknight verify --accept-keys`, because a gateway that gave each
 * client its own key could tell clients apart.
 */
export class Transport {
  private client: Promise<ObliviousClient> | null = null;
  readonly fetcher: typeof fetch;
  readonly store: Store;
  readonly pin: boolean;

  constructor(readonly relayUrl: string = DEFAULT_RELAY_URL, options: TransportOptions = {}) {
    this.fetcher = options.fetch ?? ((input, init) => fetch(input, init));
    this.store = options.store ?? new FileStore();
    this.pin = options.pin ?? true;
  }

  async keyConfig(): Promise<Uint8Array> {
    const response = await this.fetcher(`${this.relayUrl}/ohttp-keys`, { headers: { accept: mediaTypes.keys } });
    const type = response.headers.get("content-type") ?? "";
    if (!response.ok || !type.startsWith(mediaTypes.keys)) {
      throw RelayError.fromStatus(response.status, `The relay did not return the gateway's key configuration (HTTP ${response.status}).`);
    }
    return new Uint8Array(await response.arrayBuffer());
  }

  private keys(): Promise<ObliviousClient> {
    if (!this.client) {
      this.client = (async () => {
        const bytes = await this.keyConfig();
        if (this.pin) {
          const digest = sha256Hex(bytes);
          const pins = await readPins(this.store);
          if (!pins.ohttpConfigSha256) await writePins(this.store, { ...pins, ohttpConfigSha256: digest });
          else if (pins.ohttpConfigSha256 !== digest) {
            throw new KeyChangedError("The gateway's Oblivious HTTP key changed since this machine first saw it. Run `zknight verify` and, if the relay and the gateway report the same key, `zknight verify --accept-keys`.");
          }
        }
        for (const config of decodeKeyConfigs(bytes)) {
          try {
            return new ObliviousClient(config);
          } catch {
            // An unsupported suite: try the next configuration.
          }
        }
        throw new Error("The gateway publishes no key this client supports. Update zknight.");
      })();
      this.client.catch(() => {
        this.client = null;
      });
    }
    return this.client;
  }

  async send(request: InnerRequest, signal?: AbortSignal): Promise<InnerResponse> {
    const encoded = encodeRequest({
      method: request.method,
      scheme: "https",
      authority: AUTHORITY,
      path: request.path,
      headers: request.headers,
      body: request.body ?? new Uint8Array(0),
    });
    for (let attempt = 0; ; attempt++) {
      const client = await this.keys();
      const sealed = await client.seal(encoded, true);
      const outer = await this.fetcher(`${this.relayUrl}/`, {
        method: "POST",
        headers: { "content-type": sealed.contentType },
        body: Buffer.from(sealed.body),
        signal,
      });
      if (outer.status === 422 && attempt === 0) {
        // The gateway no longer has this key: fetch the configuration again (the pin decides whether to accept it).
        await outer.body?.cancel();
        this.client = null;
        continue;
      }
      if (outer.status !== 200 || !outer.body) {
        const text = await outer.text().catch(() => "");
        throw RelayError.fromStatus(outer.status, `The relay answered HTTP ${outer.status}${text ? `: ${text.slice(0, 300)}` : ""}`);
      }
      if (!(outer.headers.get("content-type") ?? "").startsWith(mediaTypes.chunkedResponse)) {
        await outer.body.cancel();
        throw new RelayError(502, "The relay's answer is not a chunked Oblivious HTTP response.");
      }
      return openResponse(sealed.opener(), outer.body);
    }
  }
}

/** Opens a chunked encapsulated response as it streams: resolves at the status line, then streams the body. */
async function openResponse(opener: ChunkedResponseOpener, outer: ReadableStream<Uint8Array>): Promise<InnerResponse> {
  const reader = outer.getReader();
  const parser = new ResponseParser();
  const data: Uint8Array[] = [];
  let head: { status: number; headers: Fields } | undefined;
  let ended = false;

  const absorb = (events: ResponseEvent[]) => {
    for (const event of events) {
      if (event.type === "head") head = { status: event.status, headers: event.headers };
      else if (event.type === "data" && event.bytes.byteLength) data.push(event.bytes);
    }
  };
  /** Reads the next piece of the outer stream. False once the response is complete. */
  const step = async (): Promise<boolean> => {
    if (ended) return false;
    const { done, value } = await reader.read();
    if (done) {
      ended = true;
      absorb(parser.push(opener.end()));
      absorb(parser.finish());
      return false;
    }
    for (const plaintext of opener.push(value)) absorb(parser.push(plaintext));
    return true;
  };

  try {
    while (!head) {
      if (!(await step()) && !head) throw new RelayError(502, "The gateway's answer ended before its status line.");
    }
  } catch (error) {
    await reader.cancel().catch(() => {});
    throw error;
  }
  const { status, headers } = head;
  const body = new ReadableStream<Uint8Array>({
    async pull(controller) {
      while (!data.length && (await step()));
      const next = data.shift();
      if (next) controller.enqueue(next);
      else controller.close();
    },
    cancel(reason) {
      return reader.cancel(reason);
    },
  });
  return { status, headers, header: name => headers.find(([key]) => key === name.toLowerCase())?.[1] ?? null, body };
}

export async function readText(response: InnerResponse): Promise<string> {
  return new Response(response.body).text();
}

export async function readJsonBody(response: InnerResponse): Promise<Record<string, unknown>> {
  const text = await readText(response);
  try {
    const value: unknown = JSON.parse(text);
    if (value && typeof value === "object" && !Array.isArray(value)) return value as Record<string, unknown>;
  } catch {
    // Fall through.
  }
  throw new RelayError(502, `The gateway answered HTTP ${response.status} with a body that is not a JSON object.`);
}

export const jsonRequest = (method: string, path: string, body: unknown, headers: Fields = []): InnerRequest => ({
  method,
  path,
  headers: [["content-type", "application/json"], ...headers],
  body: new TextEncoder().encode(JSON.stringify(body)),
});
