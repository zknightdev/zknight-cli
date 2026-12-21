import { UNIT_NANOS } from "../protocol/tokens.js";
import { readJsonBody, type Transport } from "./transport.js";

/**
 * How much a request may cost, from the gateway's public price list, so the proxy can bring tokens worth enough. The
 * estimate errs high (the change comes back); when it is too low the gateway says what it needs and nothing is spent.
 */

export type Price = { input: number; output: number; cacheWrite: number; maxOutput: number | null };

const REFRESH_MS = 10 * 60_000;
/** Request bytes per input token, counted low so the estimate stays above the real input. */
const BYTES_PER_TOKEN = 2;
const MARGIN = 1.1;

export class Pricing {
  private cache: { at: number; prices: Map<string, Price> } | null = null;

  constructor(private readonly transport: Transport) {}

  async prices(): Promise<Map<string, Price>> {
    if (this.cache && Date.now() - this.cache.at < REFRESH_MS) return this.cache.prices;
    const response = await this.transport.send({ method: "GET", path: "/v1/models", headers: [["accept", "application/json"]] });
    if (response.status !== 200) {
      await response.body.cancel();
      return this.cache?.prices ?? new Map();
    }
    const body = await readJsonBody(response);
    const prices = new Map<string, Price>();
    for (const model of Array.isArray(body.data) ? body.data : []) {
      const entry = model as { id?: unknown; max_output_tokens?: unknown; pricing?: Record<string, unknown> };
      if (typeof entry.id !== "string" || !entry.pricing) continue;
      const number = (value: unknown) => (typeof value === "number" && Number.isFinite(value) && value >= 0 ? value : 0);
      prices.set(entry.id, {
        input: number(entry.pricing.input),
        output: number(entry.pricing.output),
        cacheWrite: number(entry.pricing.cache_write),
        maxOutput: typeof entry.max_output_tokens === "number" ? entry.max_output_tokens : null,
      });
    }
    this.cache = { at: Date.now(), prices };
    return prices;
  }

  /** What to bring for a request, in nanodollars: at least one unit, at most `cap`. */
  async estimate(path: string, body: Uint8Array, cap: bigint): Promise<bigint> {
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(new TextDecoder().decode(body)) as Record<string, unknown>;
    } catch {
      return UNIT_NANOS;
    }
    const price = typeof parsed.model === "string" ? (await this.prices()).get(parsed.model) : undefined;
    if (!price) return cap;
    const requested = [parsed.max_tokens, parsed.max_completion_tokens, parsed.max_output_tokens].find(value => typeof value === "number") as number | undefined;
    const output = path === "/v1/embeddings" ? 0 : requested ?? price.maxOutput ?? 8_192;
    const input = Math.ceil(body.byteLength / BYTES_PER_TOKEN);
    // Prices are USD per million tokens: one token costs price * 1000 nanodollars.
    const nanos = (input * Math.max(price.input, price.cacheWrite) + output * price.output) * 1000 * MARGIN;
    const units = BigInt(Math.max(1, Math.ceil(nanos / Number(UNIT_NANOS))));
    const amount = units * UNIT_NANOS;
    return amount > cap ? cap : amount;
  }
}

/** The amounts in an insufficient_token_value message: the minimum, and what the full output needs. */
export function neededFrom(message: string): { minimum: bigint; full: bigint } | null {
  const match = /\((\d+) nanodollars\)[^(]*\((\d+) nanodollars\)/.exec(message);
  return match ? { minimum: BigInt(match[1]!), full: BigInt(match[2]!) } : null;
}
