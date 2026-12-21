import type { Fields } from "../protocol/bhttp.js";
import type { Payment, Payments, Settlement } from "./payments.js";
import { neededFrom, type Pricing } from "./pricing.js";
import { readText, type InnerRequest, type InnerResponse, type Transport } from "./transport.js";

/**
 * Sends API requests through the relay and pays for them: with credit tokens and no key (`tokens`), or with the API key
 * inside the sealed request (`key`). Shared by the SDK's `relay()` and the CLI's local proxy.
 *
 * In token mode a paid request brings tokens worth the price estimate. When the gateway refuses one token as spent
 * or invalid, that token is dropped and the request sent again; when it asks for more, the request is sent again
 * with enough. A payment's change is collected once the answer's body has been read to the end or cancelled.
 */

export type Pay = "tokens" | "key";

export type SenderOptions = {
  transport: Transport;
  payments: Payments;
  pricing: Pricing;
  pay: Pay;
  /** Key mode only: the zkn_ key sent inside each sealed request. */
  apiKey?: string;
  /** The most one request may bring in tokens, in nanodollars. The change comes back. */
  maxNanos: bigint;
  log?: (line: string) => void;
};

const PAID = new Set(["/v1/messages", "/v1/chat/completions", "/v1/responses", "/v1/embeddings"]);
/** Headers a caller may not set: the sender decides how a request is paid. */
const OWN = new Set(["authorization", "x-api-key", "zknight-tokens", "zknight-change-requests", "zknight-claim"]);

/** Whether a request costs money. Everything else (model lists, token counts) is free and sent without payment. */
export const isPaid = (method: string, pathname: string) => method === "POST" && PAID.has(pathname);

export const usd = (nanos: bigint) => `$${(Number(nanos) / 1e9).toFixed(4)}`;

type GatewayError = { code?: string; param?: string; message?: string };

function errorOf(text: string): GatewayError {
  try {
    const parsed = JSON.parse(text) as { error?: GatewayError };
    return parsed.error ?? {};
  } catch {
    return {};
  }
}

/** Calls `done` once, when `body` is read to its end, fails, or is cancelled. */
function onFinish(body: ReadableStream<Uint8Array>, done: () => void): ReadableStream<Uint8Array> {
  const reader = body.getReader();
  let finished = false;
  const finish = () => {
    if (finished) return;
    finished = true;
    done();
  };
  return new ReadableStream<Uint8Array>({
    async pull(controller) {
      try {
        const { done: end, value } = await reader.read();
        if (end) {
          controller.close();
          finish();
        } else {
          controller.enqueue(value);
        }
      } catch (error) {
        controller.error(error);
        finish();
      }
    },
    async cancel(reason) {
      try {
        await reader.cancel(reason);
      } finally {
        finish();
      }
    },
  });
}

/** An answer whose body was already read, handed back with that body. */
function textAnswer(status: number, headers: Fields, text: string): InnerResponse {
  const bytes = new TextEncoder().encode(text);
  return {
    status,
    headers,
    header: name => headers.find(([key]) => key === name.toLowerCase())?.[1] ?? null,
    body: new ReadableStream<Uint8Array>({
      start(controller) {
        if (bytes.byteLength) controller.enqueue(bytes);
        controller.close();
      },
    }),
  };
}

export class Sender {
  private readonly background = new Set<Promise<unknown>>();

  constructor(readonly options: SenderOptions) {}

  private log(line: string) {
    this.options.log?.(line);
  }

  private track(work: Promise<unknown>) {
    this.background.add(work);
    void work.finally(() => this.background.delete(work));
  }

  private settleLater(payment: Payment, answered: boolean, label: string) {
    this.track(
      this.options.payments.settle(payment, answered).then(
        (result: Settlement) => this.log(`${label}: ${result.status}, spent ${usd(result.spentNanos)}, change ${usd(result.changeNanos)}`),
        (error: unknown) => this.log(`${label}: change not collected yet (${error instanceof Error ? error.message : "error"}); \`zknight tokens balance\` retries`),
      ),
    );
  }

  /** Collects the change of payments a previous run left open, in the background. */
  settleLeftovers(): void {
    this.track(
      this.options.payments.settleAll().then(
        results => results.length && this.log(`collected change from ${results.length} earlier request(s)`),
        () => {},
      ),
    );
  }

  /** Resolves once every change collection started so far has finished. */
  async idle(): Promise<void> {
    while (this.background.size) await Promise.allSettled([...this.background]);
  }

  /**
   * Sends one request and resolves at the answer's status line. Throws `NoTokensError` when a paid request finds the
   * wallet empty, and the transport's errors when the relay cannot be reached.
   */
  async send(request: InnerRequest, signal?: AbortSignal): Promise<InnerResponse> {
    const { transport, payments, pricing, pay, apiKey, maxNanos } = this.options;
    const pathname = request.path.split("?")[0] ?? request.path;
    const label = `${request.method} ${pathname}`;
    const headers: Fields = request.headers.filter(([name]) => !OWN.has(name.toLowerCase()));
    if (pay === "key") {
      if (!apiKey) throw new Error("Key mode needs an API key.");
      headers.push(["authorization", `Bearer ${apiKey}`]);
    }
    const tokens = pay === "tokens" && isPaid(request.method, pathname);
    const body = request.body ?? new Uint8Array(0);
    let target = tokens ? await pricing.estimate(pathname, body, maxNanos).catch(() => maxNanos) : 0n;

    for (let attempt = 0; ; attempt++) {
      let payment: Payment | null = tokens ? await payments.reserve(target) : null;
      let answered = false;
      try {
        const inner = await transport.send({ ...request, headers: payment ? [...headers, ...payments.headers(payment)] : headers }, signal);
        answered = true;
        if (!payment) return inner;

        if ((inner.status === 401 || inner.status === 402) && attempt < 3) {
          const text = await readText(inner);
          const error = errorOf(text);
          const index = /^zknight-tokens\[(\d+)\]$/.exec(error.param ?? "")?.[1];
          if ((error.code === "token_already_spent" || error.code === "invalid_token") && index !== undefined) {
            // That token is worthless; nothing else was spent. Try again without it.
            await payments.forget(payment, Number(index));
            payment = null;
            this.log(`${label}: dropped a token the gateway refused (${error.code}); retrying`);
            continue;
          }
          const needed = error.code === "insufficient_token_value" ? neededFrom(error.message ?? "") : null;
          if (needed) {
            await payments.release(payment);
            payment = null;
            target = needed.full <= maxNanos ? needed.full : needed.minimum;
            this.log(`${label}: the gateway asked for ${usd(target)}; retrying`);
            continue;
          }
          const settled = payment;
          payment = null;
          this.settleLater(settled, true, label);
          return textAnswer(inner.status, inner.headers, text);
        }
        const paid = payment;
        payment = null;
        return { ...inner, body: onFinish(inner.body, () => this.settleLater(paid, true, label)) };
      } finally {
        // Reached with a payment only when the request failed before an answer could be handed back.
        if (payment) this.settleLater(payment, answered, label);
      }
    }
  }
}
