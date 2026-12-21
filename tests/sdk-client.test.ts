import {
  APIConnectionError, AuthenticationError, ConflictError, InvalidKeyFormatError, NotFoundError, PaymentRequiredError, RateLimitError, ZKnight, parseKey,
} from "@zknight/sdk";
import { RelayError } from "@zknight/sdk/relay";
import { describe, expect, it } from "vitest";
import { API_KEY } from "./support/fake-gateway.js";

type Seen = { url: string; method: string; headers: Headers; body: string };

/** A fetch that records requests and answers from a script, one entry per call. */
function scripted(...answers: (Response | Error | (() => Response))[]) {
  const seen: Seen[] = [];
  const fetcher = async (input: string | URL | Request, init?: RequestInit) => {
    const request = new Request(input, init);
    seen.push({ url: request.url, method: request.method, headers: request.headers, body: await request.text() });
    const next = answers.shift();
    if (!next) throw new Error("No more answers scripted.");
    if (next instanceof Error) throw next;
    return typeof next === "function" ? next() : next;
  };
  return { seen, fetcher };
}

const json = (status: number, body: unknown, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", "x-request-id": "req_test", ...headers } });
const sse = (events: string[]) => new Response(events.map(event => `${event}\n\n`).join(""), { headers: { "content-type": "text/event-stream" } });
const chat = { model: "openai/gpt-oss-120b", messages: [{ role: "user" as const, content: "Hi" }] };
const completion = { id: "chatcmpl_1", object: "chat.completion", created: 1, model: chat.model, choices: [{ index: 0, message: { role: "assistant", content: "Hello" }, finish_reason: "stop" }], usage: { prompt_tokens: 1, completion_tokens: 1, total_tokens: 2 } };

describe("the API key", () => {
  it("is checked locally, checksum included, before any request", () => {
    expect(parseKey(API_KEY)).toEqual({ ok: true, key: API_KEY });
    expect(parseKey(` ${API_KEY}\n`)).toEqual({ ok: true, key: API_KEY });
    const typo = `${API_KEY.slice(0, 10)}${API_KEY[10] === "a" ? "b" : "a"}${API_KEY.slice(11)}`;
    expect(parseKey(typo)).toEqual({ ok: false, reason: "checksum" });
    expect(parseKey("sk-something")).toEqual({ ok: false, reason: "format" });

    const { seen, fetcher } = scripted();
    expect(() => new ZKnight({ apiKey: typo, fetch: fetcher })).toThrow(InvalidKeyFormatError);
    expect(() => new ZKnight({ apiKey: API_KEY.slice(0, -1), fetch: fetcher })).toThrow(/zkn_ and have 49/);
    expect(seen).toEqual([]);
  });

  it("is required unless requests go through the relay, and never sent with it", async () => {
    const saved = process.env.ZKNIGHT_API_KEY;
    delete process.env.ZKNIGHT_API_KEY;
    try {
      expect(() => new ZKnight()).toThrow(/No API key/);
      const { seen, fetcher } = scripted(json(200, { object: "list", data: [] }));
      await new ZKnight({ relay: { fetch: fetcher } }).models.list();
      expect(seen[0]!.headers.has("authorization")).toBe(false);
    } finally {
      if (saved !== undefined) process.env.ZKNIGHT_API_KEY = saved;
    }
  });
});

describe("requests", () => {
  it("send the key and JSON to the v1 base URL, with an idempotency key on POST", async () => {
    const { seen, fetcher } = scripted(json(200, completion));
    const client = new ZKnight({ apiKey: API_KEY, fetch: fetcher });
    const reply = await client.chat.completions.create(chat);
    expect(reply.choices[0]!.message.content).toBe("Hello");
    expect(seen[0]!.url).toBe("https://api.zknight.run/v1/chat/completions");
    expect(seen[0]!.method).toBe("POST");
    expect(seen[0]!.headers.get("authorization")).toBe(`Bearer ${API_KEY}`);
    expect(seen[0]!.headers.get("content-type")).toBe("application/json");
    expect(seen[0]!.headers.get("idempotency-key")).toMatch(/^sdk_[0-9a-f-]{36}$/);
    expect(JSON.parse(seen[0]!.body)).toEqual(chat);
  });

  it("list models as a whole or one by one, and retrieve one by an ID with a slash", async () => {
    const model = { id: "anthropic/claude-fable-5.2", object: "model", created: 1, owned_by: "anthropic" };
    const { seen, fetcher } = scripted(json(200, { object: "list", data: [model] }), json(200, { object: "list", data: [model] }), json(200, model));
    const client = new ZKnight({ apiKey: API_KEY, fetch: fetcher, baseURL: "http://localhost:3000/v1/" });
    expect((await client.models.list()).data).toEqual([model]);
    const ids: string[] = [];
    for await (const item of client.models.list()) ids.push(item.id);
    expect(ids).toEqual([model.id]);
    expect((await client.models.retrieve(model.id)).owned_by).toBe("anthropic");
    expect(seen.map(item => `${item.method} ${item.url}`)).toEqual([
      "GET http://localhost:3000/v1/models",
      "GET http://localhost:3000/v1/models",
      "GET http://localhost:3000/v1/models/anthropic/claude-fable-5.2",
    ]);
    expect(seen[0]!.headers.has("idempotency-key")).toBe(false);
    expect(() => new ZKnight({ apiKey: API_KEY, baseURL: "http://api.example.com/v1" })).toThrow(/https/);
  });

  it("send the Anthropic version header to /v1/messages and count tokens", async () => {
    const { seen, fetcher } = scripted(json(200, { input_tokens: 12 }));
    const client = new ZKnight({ apiKey: API_KEY, fetch: fetcher });
    expect(await client.messages.countTokens({ model: "anthropic/claude-fable-5.2", messages: [{ role: "user", content: "Hi" }] })).toEqual({ input_tokens: 12 });
    expect(seen[0]!.url).toBe("https://api.zknight.run/v1/messages/count_tokens");
    expect(seen[0]!.headers.get("anthropic-version")).toBe("2023-06-01");
  });
});

describe("errors", () => {
  it("are typed by status and carry the gateway's code and request ID, in both formats", async () => {
    const { fetcher } = scripted(
      json(402, { error: { message: "The organization does not have enough credits for this request.", type: "insufficient_quota", param: null, code: "insufficient_credits" } }),
      json(401, { type: "error", error: { type: "authentication_error", message: "This API key was revoked.", code: "api_key_revoked" } }),
      json(404, { error: { message: "No such model.", type: "invalid_request_error", param: "model", code: "model_not_found" } }),
    );
    const client = new ZKnight({ apiKey: API_KEY, fetch: fetcher });
    const payment = await client.chat.completions.create(chat).catch((error: unknown) => error);
    expect(payment).toBeInstanceOf(PaymentRequiredError);
    expect(payment).toMatchObject({ status: 402, code: "insufficient_credits", type: "insufficient_quota", requestId: "req_test" });
    const revoked = await client.messages.create({ model: "anthropic/claude-fable-5.2", max_tokens: 10, messages: [{ role: "user", content: "Hi" }] }).catch((error: unknown) => error);
    expect(revoked).toBeInstanceOf(AuthenticationError);
    expect(revoked).toMatchObject({ code: "api_key_revoked", message: "This API key was revoked." });
    const missing = await client.models.retrieve("nope/nope").catch((error: unknown) => error);
    expect(missing).toBeInstanceOf(NotFoundError);
    expect(missing).toMatchObject({ code: "model_not_found", param: "model" });
  });

  it("that a retry can fix are retried with the same idempotency key, after Retry-After", async () => {
    const { seen, fetcher } = scripted(
      json(429, { error: { message: "Too many requests.", type: "rate_limit_error", code: "rate_limited" } }, { "retry-after": "0" }),
      json(409, { error: { message: "Still running.", type: "invalid_request_error", code: "request_in_progress" } }, { "retry-after": "0" }),
      json(200, completion),
    );
    const client = new ZKnight({ apiKey: API_KEY, fetch: fetcher });
    const reply = await client.chat.completions.create(chat, { idempotencyKey: "order-42-summary" });
    expect(reply.id).toBe("chatcmpl_1");
    expect(seen.map(item => item.headers.get("idempotency-key"))).toEqual(["order-42-summary", "order-42-summary", "order-42-summary"]);
  });

  it("that need credit, or a finished duplicate, are not retried", async () => {
    const duplicate = json(409, { error: { message: "Already processed.", type: "invalid_request_error", code: "duplicate_request" } });
    const { seen, fetcher } = scripted(json(402, { error: { message: "Limit reached.", code: "key_monthly_limit_reached" } }), duplicate);
    const client = new ZKnight({ apiKey: API_KEY, fetch: fetcher });
    await expect(client.chat.completions.create(chat)).rejects.toBeInstanceOf(PaymentRequiredError);
    await expect(client.chat.completions.create(chat)).rejects.toBeInstanceOf(ConflictError);
    expect(seen).toHaveLength(2);
  });

  it("stop after maxRetries, and network failures become connection errors", async () => {
    const limited = () => json(429, { error: { message: "Too many requests.", code: "rate_limited" } }, { "retry-after": "0" });
    const { seen, fetcher } = scripted(limited, limited);
    await expect(new ZKnight({ apiKey: API_KEY, fetch: fetcher, maxRetries: 1 }).chat.completions.create(chat)).rejects.toBeInstanceOf(RateLimitError);
    expect(seen).toHaveLength(2);

    const down = scripted(new TypeError("fetch failed"));
    const error = await new ZKnight({ apiKey: API_KEY, fetch: down.fetcher, maxRetries: 0 }).models.list().then(() => null, (failure: unknown) => failure);
    expect(error).toBeInstanceOf(APIConnectionError);
    expect((error as APIConnectionError).cause).toBeInstanceOf(TypeError);
  });

  it("hand a Retry-After longer than a minute back to the caller instead of retrying early", async () => {
    const { seen, fetcher } = scripted(json(429, { error: { message: "Slow down.", code: "rate_limited" } }, { "retry-after": "120" }));
    const error = await new ZKnight({ apiKey: API_KEY, fetch: fetcher }).chat.completions.create(chat).then(() => null, (failure: unknown) => failure);
    expect(error).toBeInstanceOf(RateLimitError);
    expect((error as RateLimitError).headers?.get("retry-after")).toBe("120");
    expect(seen).toHaveLength(1);
  });

  it("retry a relay failure only when the relay's status says another attempt can help", async () => {
    const final = scripted(RelayError.fromStatus(413, "The relay answered HTTP 413"));
    await expect(new ZKnight({ apiKey: API_KEY, fetch: final.fetcher }).chat.completions.create(chat)).rejects.toMatchObject({ name: "RelayError", status: 413 });
    expect(final.seen).toHaveLength(1);

    const malformed = scripted(new RelayError(502, "The relay's answer is not a chunked Oblivious HTTP response."));
    await expect(new ZKnight({ apiKey: API_KEY, fetch: malformed.fetcher }).models.list()).rejects.toBeInstanceOf(RelayError);
    expect(malformed.seen).toHaveLength(1);

    const busy = scripted(RelayError.fromStatus(503, "The relay answered HTTP 503"), json(200, completion));
    expect((await new ZKnight({ apiKey: API_KEY, fetch: busy.fetcher }).chat.completions.create(chat)).id).toBe("chatcmpl_1");
    expect(busy.seen).toHaveLength(2);
    expect(busy.seen[0]!.headers.get("idempotency-key")).toBe(busy.seen[1]!.headers.get("idempotency-key"));
  });
});

describe("streams", () => {
  it("yield parsed Chat Completions chunks and end at [DONE]", async () => {
    const chunk = (content: string) => `data: ${JSON.stringify({ id: "c", object: "chat.completion.chunk", created: 1, model: chat.model, choices: [{ index: 0, delta: { content }, finish_reason: null }] })}`;
    const { seen, fetcher } = scripted(sse([": keep-alive", chunk("Hel"), chunk("lo"), "data: [DONE]"]));
    const stream = await new ZKnight({ apiKey: API_KEY, fetch: fetcher }).chat.completions.create({ ...chat, stream: true });
    let text = "";
    for await (const part of stream) text += part.choices[0]?.delta.content ?? "";
    expect(text).toBe("Hello");
    expect(JSON.parse(seen[0]!.body).stream).toBe(true);
  });

  it("yield Anthropic events with their types and throw an error event", async () => {
    const events = [
      'event: message_start\ndata: {"type":"message_start","message":{"id":"msg_1"}}',
      'event: content_block_delta\ndata: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Hi"}}',
      'event: error\ndata: {"type":"error","error":{"type":"overloaded_error","message":"Busy.","code":"upstream_unavailable"}}',
    ];
    const { fetcher } = scripted(sse(events));
    const stream = await new ZKnight({ apiKey: API_KEY, fetch: fetcher }).messages.create({ model: "anthropic/claude-fable-5.2", max_tokens: 10, messages: [{ role: "user", content: "Hi" }], stream: true });
    const types: string[] = [];
    const failure = await (async () => {
      for await (const event of stream) types.push(event.type);
    })().then(() => null, (error: unknown) => error);
    expect(types).toEqual(["message_start", "content_block_delta"]);
    expect(failure).toMatchObject({ code: "upstream_unavailable", message: "Busy.", status: undefined });
  });

  it("parse events split across network reads", async () => {
    const body = 'data: {"type":"response.output_text.delta","delta":"a"}\r\n\r\ndata: {"type":"response.completed"}\n\n';
    const bytes = new TextEncoder().encode(body);
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        for (let at = 0; at < bytes.length; at += 7) controller.enqueue(bytes.slice(at, at + 7));
        controller.close();
      },
    });
    const { fetcher } = scripted(new Response(stream, { headers: { "content-type": "text/event-stream" } }));
    const events = await (await new ZKnight({ apiKey: API_KEY, fetch: fetcher }).responses.create({ model: chat.model, input: "Hi", stream: true })).toArray();
    expect(events.map(event => event.type)).toEqual(["response.output_text.delta", "response.completed"]);
  });

  it("report a connection cut mid-stream as a connection error", async () => {
    const first = new TextEncoder().encode('data: {"id":"c1","choices":[{"index":0,"delta":{"content":"Hi"}}]}\n\n');
    let sent = false;
    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        if (!sent) {
          sent = true;
          controller.enqueue(first);
        } else controller.error(new TypeError("terminated"));
      },
    });
    const { fetcher } = scripted(new Response(stream, { headers: { "content-type": "text/event-stream" } }));
    const chunks: unknown[] = [];
    const error = await (async () => {
      for await (const chunk of await new ZKnight({ apiKey: API_KEY, fetch: fetcher }).chat.completions.create({ ...chat, stream: true })) chunks.push(chunk);
    })().then(() => null, (failure: unknown) => failure);
    expect(chunks).toHaveLength(1);
    expect(error).toBeInstanceOf(APIConnectionError);
    expect((error as APIConnectionError).cause).toBeInstanceOf(TypeError);
  });
});
