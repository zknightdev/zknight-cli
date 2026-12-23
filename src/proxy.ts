import { timingSafeEqual } from "node:crypto";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import {
  EXPOSURE_HEADER, ExposureCheck, ExposureUnavailableError, SERVED_EXPOSURE_HEADER, confirmExposure, modelPath, parseExposure, servedExposure, type Exposure,
} from "zknight-sdk";
import {
  FORWARDED_HEADERS, NoTokensError, RETURNED_HEADERS, Sender, readText, type InnerResponse, type Payments, type Pricing, type Transport,
} from "zknight-sdk/relay";
import type { Fields } from "zknight-sdk/protocol/bhttp";
import { describeCounts, type Answers } from "zknight-sdk/redact";
import type { Scrubber } from "./scrub.js";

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
  /** The exposure every request states. A tool can ask for more with `ZKnight-Exposure`, never for less. */
  exposure?: Exposure;
  log?: (line: string) => void;
};

export type RunningProxy = { url: string; port: number; close(): Promise<void>; idle(): Promise<void> };

const MAX_BODY = 4_500_000;
const PAID = new Set(["/v1/messages", "/v1/chat/completions", "/v1/responses", "/v1/embeddings"]);

type Kind = "paid" | "free";
type Dialect = "openai" | "anthropic";

function kindOf(method: string, pathname: string): Kind | null {
  if (method === "POST" && PAID.has(pathname)) return "paid";
  if (method === "POST" && pathname === "/v1/messages/count_tokens") return "free";
  if (method === "GET" && (pathname === "/v1/models" || /^\/v1\/models\/.+/.test(pathname))) return "free";
  return null;
}

/** The gateway refused to describe a model, such as one that does not exist. */
class LookupRefused extends Error {
  constructor(readonly status: number, message: string, readonly code: string | undefined) {
    super(message);
  }
}

function modelOf(body: Uint8Array): unknown {
  try {
    return (JSON.parse(new TextDecoder().decode(body)) as { model?: unknown } | null)?.model;
  } catch {
    return undefined;
  }
}

function fail(res: ServerResponse, dialect: Dialect, status: number, message: string, code?: string) {
  if (res.headersSent) {
    res.destroy();
    return;
  }
  const anthropicType = status === 401 ? "authentication_error" : status === 404 ? "not_found_error" : status === 429 ? "rate_limit_error" : status >= 500 ? "api_error" : "invalid_request_error";
  const body = dialect === "anthropic"
    ? { type: "error", error: { type: anthropicType, message, ...(code ? { code } : {}) } }
    : { error: { message, type: status === 401 ? "authentication_error" : status >= 500 ? "api_error" : "invalid_request_error", param: null, code: code ?? "proxy_error" } };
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
  for (const [name, value] of inner.headers) if (RETURNED_HEADERS.includes(name)) headers[name] = value;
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

export async function startProxy(options: ProxyOptions): Promise<RunningProxy> {
  const log = options.log ?? (() => {});
  let port = options.port;
  // Payment, retries on refused tokens and change collection live in the SDK, shared with its relay() client.
  const sender = new Sender({
    transport: options.transport,
    payments: options.payments,
    pricing: options.pricing,
    pay: options.pay,
    apiKey: options.apiKey,
    maxNanos: options.maxNanos,
    log,
  });

  const exposures = new ExposureCheck();

  /** One model from the public list, sealed like any request and with no key or tokens in it. */
  async function lookup(id: string, signal: AbortSignal): Promise<unknown> {
    const answer = await options.transport.send({ method: "GET", path: `/v1${modelPath(id)}`, headers: [["accept", "application/json"]] }, signal);
    const text = await readText(answer);
    let body: { error?: { message?: string; code?: string } } | null = null;
    try {
      body = JSON.parse(text);
    } catch {
      // Handled below: an answer that is not JSON describes no model.
    }
    if (answer.status !== 200 || !body) throw new LookupRefused(answer.status === 200 ? 502 : answer.status, body?.error?.message ?? `The gateway answered HTTP ${answer.status}.`, body?.error?.code);
    return body;
  }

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

    const label = `${method} ${url.pathname}`;
    let exposure: Exposure = "standard";
    if (method === "POST") {
      const stated = req.headers[EXPOSURE_HEADER];
      const asked = stated === undefined ? "standard" : parseExposure(stated);
      // Refused here and not passed on: the prompt should not travel under a level nobody can apply.
      if (!asked) return fail(res, dialect, 400, "ZKnight-Exposure must be one of: standard, zero-retention.", "invalid_request");
      exposure = asked === "standard" ? options.exposure ?? "standard" : asked;
    }

    const headers: Fields = [];
    for (const name of FORWARDED_HEADERS) {
      const value = name === EXPOSURE_HEADER ? (exposure === "standard" ? undefined : exposure) : req.headers[name];
      if (typeof value === "string") headers.push([name, value]);
    }
    if (options.pay === "key" && !options.apiKey) return fail(res, dialect, 401, "Key mode needs an API key: run `zknight login`.");

    const controller = new AbortController();
    res.on("close", () => {
      if (!res.writableFinished) controller.abort();
    });
    try {
      await exposures.require(exposure, exposure === "standard" ? undefined : modelOf(body), id => lookup(id, controller.signal));
      const inner = await sender.send({ method, path: url.pathname + url.search, headers, body: method === "GET" ? undefined : body }, controller.signal);
      const stated = inner.header(SERVED_EXPOSURE_HEADER);
      if (inner.status < 300) {
        try {
          confirmExposure(exposure, stated);
        } catch (error) {
          await inner.body.cancel();
          throw error;
        }
      }
      const served = servedExposure(stated);
      log(`${label} -> ${inner.status}${served ? `, ${served.level}${served.basis ? ` (${served.basis})` : ""}` : ""}${redacted}`);
      await relayAnswer(res, inner, answers);
    } catch (error) {
      if (controller.signal.aborted) return;
      if (error instanceof NoTokensError) return fail(res, dialect, 402, error.message);
      log(`${label}: ${error instanceof Error ? error.message : "failed"}`);
      // 400 also when the answer was withheld: tools retry a 5xx, which would send and pay for the prompt again.
      if (error instanceof ExposureUnavailableError) return fail(res, dialect, 400, error.message, error.code);
      if (error instanceof LookupRefused) return fail(res, dialect, error.status, error.message, error.code);
      return fail(res, dialect, 502, error instanceof Error ? error.message : "The proxy could not reach the gateway.");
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
  sender.settleLeftovers();

  return {
    url: `http://127.0.0.1:${port}`,
    port,
    idle: () => sender.idle(),
    close: () =>
      new Promise<void>(resolve => {
        server.close(() => resolve());
        server.closeAllConnections();
      }),
  };
}
