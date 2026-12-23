import { createHash, generateKeyPairSync, randomBytes, type KeyObject } from "node:crypto";
import { handle as relay } from "../../relay/src/index.js";
import { ResponseEncoder, decodeRequest, type BinaryRequest, type Fields } from "../../sdk/src/protocol/bhttp.js";
import { blindSign, rsaPublicKey, verifySignature } from "../../sdk/src/protocol/blind-rsa.js";
import { GatewayKey, encodeKeyConfigs, mediaTypes } from "../../sdk/src/protocol/ohttp.js";
import {
  CHALLENGE_DIGEST, DENOMINATIONS, TOKEN_BYTES, TOKEN_REQUEST_BYTES, UNIT_NANOS, assignChange, decodeList, decodeToken, decodeTokenRequest,
  directoryOf, fromBase64Url, toBase64Url, tokenInput, truncatedKeyId, valueNanos, type IssuerKey,
} from "../../sdk/src/protocol/tokens.js";
import { concat } from "../../sdk/src/protocol/wire.js";

/**
 * A stand-in for the ZKnight gateway with the real relay in front of it: enough of the token and Oblivious HTTP
 * protocol to drive the CLI end to end without a network. The gateway's real implementation is tested in its own
 * repository against a database.
 */

export const RELAY = "https://relay.test";
export const GATEWAY = "https://gateway.test";
/** A key in the real format, checksum included, so the SDK and `zknight login --key` accept it. */
export const API_KEY = "zkn_TestKeyForTheFakeGateway0123456789abcdefghi2qLXts";

type SigningKey = IssuerKey & { privateKey: KeyObject };
type Answer = { status: number; headers: Fields; body: Uint8Array };

const utf8 = (text: string) => new TextEncoder().encode(text);
const json = (status: number, body: unknown, headers: Fields = []): Answer => ({ status, headers: [["content-type", "application/json"], ...headers], body: utf8(JSON.stringify(body)) });
const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString("hex");

const messagesSse = [
  'event: message_start\ndata: {"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant","model":"anthropic/claude-test","content":[],"usage":{"input_tokens":12,"output_tokens":0}}}',
  'event: content_block_delta\ndata: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Hello"}}',
  'event: message_stop\ndata: {"type":"message_stop"}',
  "",
].join("\n\n");
const chatSse = ['data: {"choices":[{"index":0,"delta":{"content":"Hi"}}]}', "data: [DONE]", ""].join("\n\n");

export async function fakeGateway() {
  const keys: SigningKey[] = [];
  const ids = new Set<number>();
  while (keys.length < DENOMINATIONS) {
    const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048, publicExponent: 65537 });
    const key = { denomination: keys.length, privateKey, publicKey: rsaPublicKey(publicKey) };
    if (ids.has(truncatedKeyId(key))) continue;
    ids.add(truncatedKeyId(key));
    keys.push(key);
  }
  const byTruncated = new Map(keys.map(key => [truncatedKeyId(key), key]));
  const byId = new Map(keys.map(key => [hex(key.publicKey.id), key]));
  const ohttp = await GatewayKey.fromSeed(5, new Uint8Array(randomBytes(32)));

  const state = {
    /** What one paid request costs, in nanodollars. */
    charge: 10_760n,
    /** Requests paid with less than this are refused as insufficient_token_value. */
    minimum: 0n,
    credit: 10n * 1_000_000_000n,
    spent: new Set<string>(),
    redemptions: new Map<string, { redeemed: bigint; change: { denomination: number; blinded: Uint8Array }[] }>(),
    purchases: new Map<string, string[]>(),
    /** Headers of every request that reached the gateway from the relay. */
    outerHeaders: [] as Headers[],
    /** Every opened inner request. */
    inner: [] as BinaryRequest[],
    /** Replaces the streamed answer to paid requests when set. */
    sse: null as string | null,
    /** false: a gateway without exposure levels, which ignores the request header and lists nothing. */
    exposure: true,
  };

  const zeroRetention = [{ level: "zero-retention", basis: "declared" }];
  const models = () => [
    { id: "anthropic/claude-test", type: "chat", max_output_tokens: 64000, pricing: { input: 3, output: 15, cache_write: 3.75 }, ...(state.exposure ? { exposure: [] } : {}) },
    { id: "openai/gpt-oss-120b", type: "chat", max_output_tokens: 32768, pricing: { input: 0.04, output: 0.2 }, ...(state.exposure ? { exposure: zeroRetention } : {}) },
  ];

  /** The exposure header of an answer, as the gateway sends it when a request states a level. */
  const served = (header: (name: string) => string | null, basis = "declared"): Fields =>
    state.exposure && header("zknight-exposure") === "zero-retention" ? [["x-zknight-exposure", `zero-retention; basis=${basis}`]] : [];

  function paidRequest(inner: BinaryRequest, header: (name: string) => string | null): Answer {
    const sse = state.sse ?? (inner.path.startsWith("/v1/messages") ? messagesSse : chatSse);
    const streamed: Answer = { status: 200, headers: [["content-type", "text/event-stream"], ...served(header)], body: utf8(sse) };
    if (header("authorization") === `Bearer ${API_KEY}`) return streamed;
    const raw = header("zknight-tokens");
    if (!raw) return json(401, { error: { code: "invalid_api_key", message: "No key." } });
    const tokens = decodeList(raw, TOKEN_BYTES, 64).map(bytes => decodeToken(bytes));
    for (const [index, token] of tokens.entries()) {
      const key = byId.get(hex(token.keyId));
      const valid = key && Buffer.from(token.challengeDigest).equals(Buffer.from(CHALLENGE_DIGEST)) && verifySignature(key.publicKey, tokenInput(token.nonce, token.keyId), token.authenticator);
      if (!valid) return json(401, { error: { code: "invalid_token", param: `zknight-tokens[${index}]`, message: "Bad token." } });
    }
    for (const [index, token] of tokens.entries()) {
      if (state.spent.has(hex(token.nonce))) return json(401, { error: { code: "token_already_spent", param: `zknight-tokens[${index}]`, message: "Spent." } });
    }
    const redeemed = tokens.reduce((total, token) => total + valueNanos(byId.get(hex(token.keyId))!.denomination), 0n);
    if (redeemed < state.minimum) {
      const message = `This request needs credit tokens worth at least 0 USD (${state.minimum} nanodollars), and 0 USD (${state.minimum * 2n} nanodollars) for its full output. The tokens sent are worth 0 USD. Nothing was spent.`;
      return json(402, { error: { code: "insufficient_token_value", param: "zknight-tokens", message } });
    }
    for (const token of tokens) state.spent.add(hex(token.nonce));
    const change = decodeList(header("zknight-change-requests") ?? "", TOKEN_REQUEST_BYTES, 64).map(bytes => {
      const request = decodeTokenRequest(bytes);
      return { denomination: byTruncated.get(request.truncatedKeyId)!.denomination, blinded: request.blindedMessage };
    });
    const claim = fromBase64Url(header("zknight-claim") ?? "", 32);
    state.redemptions.set(hex(createHash("sha256").update(claim).digest()), { redeemed, change });
    return streamed;
  }

  function dispatch(inner: BinaryRequest): Answer {
    state.inner.push(inner);
    const header = (name: string) => inner.headers.find(([key]) => key === name)?.[1] ?? null;
    const path = inner.path.split("?")[0];
    const body = () => JSON.parse(new TextDecoder().decode(inner.body)) as Record<string, unknown>;
    if (inner.method === "GET" && path === "/v1/models") {
      return json(200, { object: "list", data: models() });
    }
    if (inner.method === "GET" && path?.startsWith("/v1/models/")) {
      const model = models().find(entry => entry.id === path.slice("/v1/models/".length));
      return model ? json(200, model) : json(404, { error: { code: "model_not_found", message: "No such model." } });
    }
    if (inner.method === "POST" && path === "/v1/messages/count_tokens") return json(200, { input_tokens: 12 }, served(header, "local"));
    if (inner.method === "POST" && path === "/v1/tokens") {
      if (header("authorization") !== `Bearer ${API_KEY}`) return json(401, { error: { code: "invalid_api_key", message: "No key." } });
      const idempotency = header("idempotency-key") ?? "";
      const replay = state.purchases.get(idempotency);
      if (replay) return json(200, { object: "token_batch", replayed: true, token_responses: replay });
      const requests = (body().token_requests as string[]).map(item => decodeTokenRequest(fromBase64Url(item, TOKEN_REQUEST_BYTES)));
      const signing = requests.map(request => byTruncated.get(request.truncatedKeyId)!);
      const amount = signing.reduce((total, key) => total + valueNanos(key.denomination), 0n);
      if (amount > state.credit) return json(402, { error: { code: "insufficient_credits", message: "Not enough credit." } });
      state.credit -= amount;
      const signatures = requests.map((request, index) => toBase64Url(blindSign(signing[index]!.privateKey, signing[index]!.publicKey, request.blindedMessage)));
      state.purchases.set(idempotency, signatures);
      return json(200, { object: "token_batch", replayed: false, token_responses: signatures });
    }
    if (inner.method === "POST" && path === "/v1/tokens/change") {
      const claim = fromBase64Url(String(body().claim), 32);
      const redemption = state.redemptions.get(hex(createHash("sha256").update(claim).digest()));
      if (!redemption) return json(404, { error: { code: "not_found", message: "No such claim." } });
      const owed = (redemption.redeemed - state.charge) / UNIT_NANOS;
      const chosen = assignChange(owed, redemption.change.map(item => item.denomination));
      const token_responses = chosen.map(index => {
        const item = redemption.change[index]!;
        const key = keys[item.denomination]!;
        return { index, token_response: toBase64Url(blindSign(key.privateKey, key.publicKey, item.blinded)) };
      });
      return json(200, { object: "token_change", status: "settled", token_responses });
    }
    if (inner.method === "POST" && ["/v1/messages", "/v1/chat/completions", "/v1/responses", "/v1/embeddings"].includes(path!)) return paidRequest(inner, header);
    return json(404, { error: { code: "not_found", message: "Not here." } });
  }

  async function gateway(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname === "/v1/ohttp/keys") return new Response(Buffer.from(encodeKeyConfigs([ohttp.config()])), { headers: { "content-type": mediaTypes.keys } });
    if (url.pathname === "/v1/tokens/keys") {
      return new Response(JSON.stringify(directoryOf(keys, `${GATEWAY}/v1/tokens`)), { headers: { "content-type": "application/private-token-issuer-directory" } });
    }
    if (url.pathname !== "/v1/ohttp" || request.method !== "POST") return new Response("not found", { status: 404 });
    state.outerHeaders.push(new Headers(request.headers));
    const chunked = request.headers.get("content-type") === mediaTypes.chunkedRequest;
    const body = new Uint8Array(await request.arrayBuffer());
    if (body[0] !== ohttp.keyId) return new Response(JSON.stringify({ type: "https://iana.org/assignments/http-problem-types#ohttp-key" }), { status: 422, headers: { "content-type": "application/problem+json" } });
    const opened = await ohttp.open(body, chunked);
    const answer = dispatch(decodeRequest(opened.request));
    const encoder = new ResponseEncoder();
    const half = Math.ceil(answer.body.byteLength / 2);
    const parts = [opened.response.start(), opened.response.chunk(encoder.head(answer.status, answer.headers))];
    for (const piece of [answer.body.subarray(0, half), answer.body.subarray(half)]) if (piece.byteLength) parts.push(opened.response.chunk(encoder.chunk(piece)));
    parts.push(opened.response.final(encoder.end()));
    return new Response(Buffer.from(concat(parts)), { headers: { "content-type": opened.response.contentType } });
  }

  const fetcher: typeof fetch = async (input, init) => {
    const request = new Request(input, init);
    if (request.url.startsWith(RELAY)) return relay(request, { GATEWAY_ORIGIN: GATEWAY }, (to, options) => gateway(new Request(to, options)));
    if (request.url.startsWith(GATEWAY)) return gateway(request);
    throw new Error(`Unexpected fetch to ${request.url}`);
  };

  return { fetcher, state, keys };
}
