import { timingSafeEqual } from "node:crypto";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import type { Fields } from "./protocol/bhttp.js";
import { UNIT_NANOS } from "./protocol/tokens.js";
import { NoTokensError, type Payment, type Payments, type Settlement } from "./payments.js";
import { neededFrom, type Pricing } from "./pricing.js";
import { describeCounts } from "./redact.js";
import type { Answers, Scrubber } from "./scrub.js";
import { readText, type InnerResponse, type Transport } from "./transport.js";

/**
 * A local server that speaks the OpenAI and Anthropic HTTP APIs, so tools like Claude Code and OpenCode work
 * unchanged. Each request is sealed with Oblivious HTTP and sent through the relay; in token mode it pays with
 * credit tokens and carries no API key, so the gateway cannot tell which account it belongs to.
 *
 * Only this machine may use it: it listens on 127.0.0.1, asks for its own secret, and refuses a Host header other
 * than its own address (a web page cannot reach it by rebinding a domain name to 127.0.0.1).
 */

export type ProxyOptions = {
  port: number;
  secret: string;
  transport: Transport;
  payments: Payments;
  pricing: Pricing;
  /** tokens: pay with credit tokens, no key. key: send the API key inside the sealed request (hides the address only). */
  pay: "tokens" | "key";
  apiKey?: string;
  /** The most one request may bring in tokens, in nanodollars. The change comes back. */
  maxNanos: bigint;
  /** Takes this machine's details out of requests and puts them back in answers. None: requests go as they are. */
  scrub?: Scrubber;
  log?: (line: string) => void;
};

export type RunningProxy = { url: string; port: number; close(): Promise<void>; idle(): Promise<void> };

const MAX_BODY = 4_500_000;
const PAID = new Set(["/v1/messages", "/v1/chat/completions", "/v1/responses", "/v1/embeddings"]);
const FORWARDED = ["content-type", "accept", "anthropic-version", "anthropic-beta", "idempotency-key"];
const RETURNED = ["content-type", "cache-control", "retry-after", "x-request-id", "x-zknight-output-cap"];

type Kind = "paid" | "free";
type Dialect = "openai" | "anthropic";

function kindOf(method: string, pathname: string): Kind | null {
  if (method === "POST" && PAID.has(pathname)) return "paid";
  if (method === "POST" && pathname === "/v1/messages/count_tokens") return "free";
  if (method === "GET" && (pathname === "/v1/models" || /^\/v1\/models\/.+/.test(pathname))) return "free";
  return null;
}

const usd = (nanos: bigint) => `$${(Number(nanos) / 1e9).toFixed(4)}`;

function fail(res: ServerResponse, dialect: Dialect, status: number, message: string) {
  if (res.headersSent) {
    res.destroy();
    return;
  }
  const anthropicType = status === 401 ? "authentication_error" : status === 404 ? "not_found_error" : status === 429 ? "rate_limit_error" : status >= 500 ? "api_error" : "invalid_request_error";
  const body = dialect === "anthropic"
    ? { type: "error", error: { type: anthropicType, message } }
    : { error: { message, type: status === 401 ? "authentication_error" : status >= 500 ? "api_error" : "invalid_request_error", param: null, code: "proxy_error" } };
  res.writeHead(status, { "content-type": "application/json" });
  res.end(JSON.stringify(body));
}

function sameSecret(presented: string | undefined, secret: string): boolean {
  if (!presented) return false;
  const a = Buffer.from(presented);
  const b = Buffer.from(secret);
  return a.length === b.length && timingSafeEqual(a, b);
}

function presentedSecret(req: IncomingMessage): string | undefined {
  const authorization = req.headers.authorization;
  if (authorization?.startsWith("Bearer ")) return authorization.slice(7).trim();
  const key = req.headers["x-api-key"];
  return typeof key === "string" ? key.trim() : undefined;
}

async function readBody(req: IncomingMessage): Promise<Uint8Array | null> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    size += (chunk as Buffer).byteLength;
    if (size > MAX_BODY) return null;
    chunks.push(chunk as Buffer);
  }
  return new Uint8Array(Buffer.concat(chunks));
}

const drained = (res: ServerResponse) =>
  new Promise<void>(resolve => {
    const done = () => {
      res.off("drain", done);
      res.off("close", done);
      resolve();
    };
    res.once("drain", done);
    res.once("close", done);
  });

async function relayAnswer(res: ServerResponse, inner: InnerResponse, scrub?: Answers) {
  const headers: Record<string, string> = {};
  for (const [name, value] of inner.headers) if (RETURNED.includes(name)) headers[name] = value;
  const type = inner.header("content-type") ?? "";
  if (scrub && type.startsWith("application/json")) {
    const text = scrub.answer(await readText(inner));
    res.writeHead(inner.status, headers);
    res.end(text);
    return;
  }
  res.writeHead(inner.status, headers);
  const reader = (scrub && type.startsWith("text/event-stream") ? scrub.stream(inner.body) : inner.body).getReader();
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (res.destroyed) {
        await reader.cancel();
        return;
      }
      if (!res.write(value)) await drained(res);
    }
    res.end();
  } catch {
    res.destroy();
  }
}

type GatewayError = { code?: string; param?: string; message?: string };

function errorOf(text: string): GatewayError {
  try {
    const parsed = JSON.parse(text) as { error?: GatewayError };
    return parsed.error ?? {};
  } catch {
    return {};
  }
}

export async function startProxy(options: ProxyOptions): Promise<RunningProxy> {
  const log = options.log ?? (() => {});
  const background = new Set<Promise<unknown>>();
  let port = options.port;

  const settleLater = (payment: Payment, answered: boolean, label: string) => {
    const work = options.payments.settle(payment, answered).then(
      (result: Settlement) => log(`${label}: ${result.status}, spent ${usd(result.spentNanos)}, change ${usd(result.changeNanos)}`),
      (error: unknown) => log(`${label}: change not collected yet (${error instanceof Error ? error.message : "error"}); \`zknight tokens balance\` retries`),
    );
    background.add(work);
    void work.finally(() => background.delete(work));
  };

  async function handle(req: IncomingMessage, res: ServerResponse) {
    const url = new URL(req.url ?? "/", "http://127.0.0.1");
    const method = req.method ?? "GET";
    const dialect: Dialect = url.pathname.startsWith("/v1/messages") || req.headers["anthropic-version"] ? "anthropic" : "openai";

    const host = req.headers.host ?? "";
    if (host !== `127.0.0.1:${port}` && host !== `localhost:${port}`) return fail(res, dialect, 403, "This proxy only answers requests addressed to 127.0.0.1 or localhost.");
    if (!sameSecret(presentedSecret(req), options.secret)) return fail(res, dialect, 401, "Send the proxy's secret as the API key (see `zknight env`).");
    const kind = kindOf(method, url.pathname);
    if (!kind) return fail(res, dialect, 404, `${method} ${url.pathname} is not available through the ZKnight proxy.`);
    const read = method === "GET" ? new Uint8Array(0) : await readBody(req);
    if (read === null) return fail(res, dialect, 413, "The request body is larger than 4.5 MB.");
    const prepared = options.scrub && method === "POST" ? options.scrub.prepare(read, url.pathname) : null;
    const body = prepared ? prepared.body : read;
    const answers = prepared ? prepared.answers : undefined;
    const redacted = prepared?.redacted.length ? ` (redacted ${describeCounts(prepared.redacted)})` : "";

    const headers: Fields = [];
    for (const name of FORWARDED) {
      const value = req.headers[name];
      if (typeof value === "string") headers.push([name, value]);
    }
    if (options.pay === "key") {
      if (!options.apiKey) return fail(res, dialect, 401, "Key mode needs an API key: run `zknight login`.");
      headers.push(["authorization", `Bearer ${options.apiKey}`]);
    }

    const controller = new AbortController();
    res.on("close", () => {
      if (!res.writableFinished) controller.abort();
    });
    const label = `${method} ${url.pathname}`;
    const tokens = kind === "paid" && options.pay === "tokens";
    let target = tokens ? await options.pricing.estimate(url.pathname, body, options.maxNanos).catch(() => options.maxNanos) : 0n;

    for (let attempt = 0; ; attempt++) {
      let payment: Payment | null = null;
      let answered = false;
      try {
        if (tokens) payment = await options.payments.reserve(target);
        const inner = await options.transport.send({
          method,
          path: url.pathname + url.search,
          headers: payment ? [...headers, ...options.payments.headers(payment)] : headers,
          body: method === "GET" ? undefined : body,
        }, controller.signal);
        answered = true;

        if (payment && (inner.status === 401 || inner.status === 402) && attempt < 3) {
          const text = await readText(inner);
          const error = errorOf(text);
          const index = /^zknight-tokens\[(\d+)\]$/.exec(error.param ?? "")?.[1];
          if ((error.code === "token_already_spent" || error.code === "invalid_token") && index !== undefined) {
            // That token is worthless; nothing else was spent. Try again without it.
            await options.payments.forget(payment, Number(index));
            payment = null;
            log(`${label}: dropped a token the gateway refused (${error.code}); retrying`);
            continue;
          }
          const needed = error.code === "insufficient_token_value" ? neededFrom(error.message ?? "") : null;
          if (needed) {
            await options.payments.release(payment);
            payment = null;
            target = needed.full <= options.maxNanos ? needed.full : needed.minimum;
            log(`${label}: the gateway asked for ${usd(target)}; retrying`);
            continue;
          }
          res.writeHead(inner.status, { "content-type": inner.header("content-type") ?? "application/json" });
          res.end(text);
          return;
        }
        log(`${label} -> ${inner.status}${redacted}`);
        await relayAnswer(res, inner, answers);
        return;
      } catch (error) {
        if (controller.signal.aborted) return;
        if (error instanceof NoTokensError) return fail(res, dialect, 402, error.message);
        log(`${label}: ${error instanceof Error ? error.message : "failed"}`);
        return fail(res, dialect, 502, error instanceof Error ? error.message : "The proxy could not reach the gateway.");
      } finally {
        if (payment) settleLater(payment, answered, label);
      }
    }
  }

  const server = createServer((req, res) => {
    handle(req, res).catch(error => fail(res, "openai", 500, error instanceof Error ? error.message : "Internal error."));
  });
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(options.port, "127.0.0.1", () => resolve());
  });
  port = (server.address() as AddressInfo).port;

  // Change a previous run did not collect.
  const leftover = options.payments.settleAll().then(
    results => results.length && log(`collected change from ${results.length} earlier request(s)`),
    () => {},
  );
  background.add(leftover);
  void leftover.finally(() => background.delete(leftover));

  return {
    url: `http://127.0.0.1:${port}`,
    port,
    idle: async () => {
      while (background.size) await Promise.allSettled([...background]);
    },
    close: () =>
      new Promise<void>(resolve => {
        server.close(() => resolve());
        server.closeAllConnections();
      }),
  };
}

export const unitsFromUsd = (usdText: string): bigint => {
  if (!/^\d+(\.\d{1,4})?$/.test(usdText)) throw new Error("Give an amount in USD with at most 4 decimals, like 5 or 2.50.");
  const [whole, fraction = ""] = usdText.split(".");
  return BigInt(whole!) * 10_000n + BigInt(fraction.padEnd(4, "0"));
};

export const nanosFromUsd = (usdText: string): bigint => unitsFromUsd(usdText) * UNIT_NANOS;
