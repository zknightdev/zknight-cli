/**
 * The ZKnight Oblivious HTTP relay (RFC 9458 section 6), a Cloudflare Worker. It runs on a different provider from
 * the gateway, so no single operator account sees both who sends a request and what it says:
 *
 *   - The relay sees the client's address and the size and timing of sealed messages. It cannot open them: they are
 *     encrypted to the gateway's key.
 *   - The gateway sees the request, but it arrives from the relay. The relay forwards the media type and the sealed
 *     bytes, nothing else: no address, no cookies, no user agent, no other client header.
 *
 * It also serves the gateway's public keys from Cloudflare's cache, so every client gets the same copy.
 * This Worker writes nothing to a log and has observability turned off (see wrangler.toml).
 */

export interface Env {
  /** The gateway's origin. Defaults to the production gateway. */
  GATEWAY_ORIGIN?: string;
  /** Cloudflare's rate limiting binding, keyed by client address in memory only. */
  LIMITER?: { limit(options: { key: string }): Promise<{ success: boolean }> };
}

const DEFAULT_GATEWAY = "https://api.zknight.run";
const MAX_BODY = 4_500_000;
const REQUEST_TYPES = new Set(["message/ohttp-req", "message/ohttp-chunked-req"]);
const RESPONSE_TYPES = new Set(["message/ohttp-res", "message/ohttp-chunked-res", "application/problem+json"]);
const PUBLISHED: Record<string, { path: string; type: string }> = {
  "/ohttp-keys": { path: "/v1/ohttp/keys", type: "application/ohttp-keys" },
  "/token-keys": { path: "/v1/tokens/keys", type: "application/private-token-issuer-directory" },
};

const ABOUT = `ZKnight Oblivious HTTP relay (RFC 9458).

POST /             a sealed request (message/ohttp-req or message/ohttp-chunked-req), forwarded to the gateway
GET  /ohttp-keys   the gateway's key configuration (application/ohttp-keys), cached
GET  /token-keys   the credit token issuer's public keys, cached

Forwarded to the gateway: the content type and the sealed bytes. Nothing else.
Source: https://github.com/zknightdev/zknight-cli/tree/main/relay
`;

const text = (status: number, body: string, extra: Record<string, string> = {}) =>
  new Response(body, { status, headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store", ...extra } });

const mediaType = (value: string | null) => (value ?? "").split(";")[0]!.trim().toLowerCase();

export async function handle(request: Request, env: Env, upstream: typeof fetch = fetch): Promise<Response> {
  const url = new URL(request.url);
  const gateway = (env.GATEWAY_ORIGIN ?? DEFAULT_GATEWAY).replace(/\/+$/, "");

  const published = PUBLISHED[url.pathname];
  if (published) {
    if (request.method !== "GET" && request.method !== "HEAD") return text(405, "Use GET.", { allow: "GET" });
    let answer: Response;
    try {
      answer = await upstream(gateway + published.path, {
        headers: { accept: published.type },
        // Cloudflare's cache: one copy for every client in a location, refreshed hourly.
        cf: { cacheTtl: 3600, cacheEverything: true },
      } as RequestInit);
    } catch {
      return text(502, "The gateway could not be reached.");
    }
    if (!answer.ok || mediaType(answer.headers.get("content-type")) !== published.type) {
      await answer.body?.cancel();
      return text(502, "The gateway did not return its public keys.");
    }
    return new Response(answer.body, {
      status: 200,
      headers: { "content-type": published.type, "cache-control": "public, max-age=3600", "access-control-allow-origin": "*" },
    });
  }

  if (url.pathname !== "/") return text(404, "Not found.");
  if (request.method === "GET" || request.method === "HEAD") return text(200, ABOUT);
  if (request.method !== "POST") return text(405, "POST a sealed request.", { allow: "GET, POST" });

  const type = mediaType(request.headers.get("content-type"));
  if (!REQUEST_TYPES.has(type)) return text(415, "Send message/ohttp-req or message/ohttp-chunked-req.");
  if (Number(request.headers.get("content-length") ?? 0) > MAX_BODY) return text(413, "The sealed request is too large.");

  if (env.LIMITER) {
    const { success } = await env.LIMITER.limit({ key: request.headers.get("cf-connecting-ip") ?? "unknown" });
    if (!success) return text(429, "Too many requests from this address. Try again in a minute.", { "retry-after": "60" });
  }

  const body = await request.arrayBuffer();
  if (body.byteLength > MAX_BODY) return text(413, "The sealed request is too large.");
  const chunked = type === "message/ohttp-chunked-req";

  let answer: Response;
  try {
    answer = await upstream(`${gateway}/v1/ohttp`, {
      method: "POST",
      // A fresh header set: the client's own headers never reach the gateway.
      headers: { "content-type": type, ...(chunked ? { incremental: "?1" } : {}) },
      body,
    });
  } catch {
    return text(502, "The gateway could not be reached.");
  }
  const answerType = mediaType(answer.headers.get("content-type"));
  if (!RESPONSE_TYPES.has(answerType)) {
    await answer.body?.cancel();
    return text(502, "The gateway's answer was not an Oblivious HTTP response.");
  }
  // Likewise only the media type comes back; the sealed answer streams through as the gateway produces it.
  const headers: Record<string, string> = { "content-type": answerType, "cache-control": "no-store" };
  if (answerType === "message/ohttp-chunked-res") headers.incremental = "?1";
  return new Response(answer.body, { status: answer.status, headers });
}

export default {
  fetch(request: Request, env: Env): Promise<Response> {
    return handle(request, env);
  },
};
