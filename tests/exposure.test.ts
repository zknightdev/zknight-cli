import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { BadRequestError, ExposureUnavailableError, NotFoundError, ZKnight, parseExposure, servedExposure, type ServedExposure } from "zknight-sdk";
import { MemoryStore, Payments, Pricing, Transport, relay, walletValue } from "zknight-sdk/relay";
import { afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { envLines, exampleFrom } from "../src/env.js";
import { startProxy, type ProxyOptions, type RunningProxy } from "../src/proxy.js";
import { API_KEY, RELAY, fakeGateway } from "./support/fake-gateway.js";

/** The exposure level in the SDK client, the SDK's relay and the CLI's proxy. */

const OFFERS = "openai/gpt-oss-120b";
const LACKS = "anthropic/claude-test";
const messages = [{ role: "user" as const, content: "Hi" }];

let fake: Awaited<ReturnType<typeof fakeGateway>>;
beforeAll(async () => {
  fake = await fakeGateway();
});
beforeEach(() => {
  fake.state.inner.length = 0;
  fake.state.exposure = true;
});

/** Requests that carried a prompt, and the exposure header each one arrived with. */
const prompts = () => fake.state.inner.filter(inner => inner.method === "POST" && !inner.path.startsWith("/v1/tokens"));
const stated = () => prompts().map(inner => inner.headers.find(([name]) => name === "zknight-exposure")?.[1] ?? null);
const lookups = () => fake.state.inner.filter(inner => inner.path.startsWith("/v1/models/")).length;
const caught = (work: Promise<unknown>) => work.then(() => null, (error: unknown) => error);

describe("reading levels", () => {
  it("accepts the known levels only, and reads the level and basis of an answer", () => {
    expect(parseExposure(" Zero-Retention ")).toBe("zero-retention");
    for (const value of ["zero_retention", "confidential", "zero-retention, zero-retention", "", undefined, true]) expect(parseExposure(value)).toBeNull();
    expect(servedExposure("zero-retention; basis=declared")).toEqual({ level: "zero-retention", basis: "declared" });
    expect(servedExposure("zero-retention")).toEqual({ level: "zero-retention", basis: null });
    expect(servedExposure(null)).toBeNull();
  });
});

describe("the SDK client", () => {
  type Seen = { method: string; path: string; exposure: string | null };

  /** A gateway reached directly: lists one model with the level and one without, and applies what it is asked. */
  function direct({ confirms = true, levels = true } = {}) {
    const seen: Seen[] = [];
    const fetcher = async (input: string | URL | Request, init?: RequestInit) => {
      const request = new Request(input, init);
      const path = new URL(request.url).pathname;
      const exposure = request.headers.get("zknight-exposure");
      seen.push({ method: request.method, path, exposure });
      const reply = (status: number, body: unknown, headers: Record<string, string> = {}) =>
        new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", ...headers } });
      if (request.method === "GET") {
        const id = path.slice("/v1/models/".length);
        if (id !== OFFERS && id !== LACKS) return reply(404, { error: { code: "model_not_found", message: "No such model." } });
        return reply(200, { id, object: "model", ...(levels ? { exposure: id === OFFERS ? [{ level: "zero-retention", basis: "declared" }] : [] } : {}) });
      }
      const headers: Record<string, string> = exposure === "zero-retention" && confirms ? { "x-zknight-exposure": "zero-retention; basis=declared" } : {};
      return reply(200, { id: "chatcmpl_1", choices: [] }, headers);
    };
    return { seen, posts: () => seen.filter(item => item.method === "POST"), fetcher };
  }

  it("asks for the level after checking the model once, and reports what the answer says", async () => {
    const { seen, posts, fetcher } = direct();
    const reports: [ServedExposure, string][] = [];
    const client = new ZKnight({ apiKey: API_KEY, fetch: fetcher, exposure: "zero-retention", onExposure: (served, { path }) => reports.push([served, path]) });
    await client.chat.completions.create({ model: OFFERS, messages });
    await client.chat.completions.create({ model: OFFERS, messages });
    expect(seen.map(item => item.method)).toEqual(["GET", "POST", "POST"]);
    expect(posts().every(item => item.exposure === "zero-retention")).toBe(true);
    expect(reports).toEqual(Array(2).fill([{ level: "zero-retention", basis: "declared" }, "/chat/completions"]));
  });

  it("refuses before sending when the model lacks the level, does not exist, is not named, or the gateway lists no levels", async () => {
    const { posts, fetcher } = direct();
    const client = new ZKnight({ apiKey: API_KEY, fetch: fetcher, exposure: "zero-retention" });
    const lacking = await caught(client.messages.create({ model: LACKS, max_tokens: 10, messages }));
    expect(lacking).toBeInstanceOf(ExposureUnavailableError);
    expect(lacking).toMatchObject({ code: "exposure_unavailable", model: LACKS, sent: false });
    expect(await caught(client.chat.completions.create({ model: LACKS, messages, stream: true }))).toBeInstanceOf(ExposureUnavailableError);
    expect(await caught(client.messages.countTokens({ model: LACKS, messages }))).toBeInstanceOf(ExposureUnavailableError);
    expect(await caught(client.chat.completions.create({ model: "no/such-model", messages }))).toBeInstanceOf(NotFoundError);
    expect(await caught(client.chat.completions.create({ messages } as never))).toMatchObject({ sent: false });
    expect(posts()).toEqual([]);

    const older = direct({ levels: false });
    const error = await caught(new ZKnight({ apiKey: API_KEY, fetch: older.fetcher, exposure: "zero-retention" }).chat.completions.create({ model: OFFERS, messages }));
    expect(error).toMatchObject({ code: "exposure_unavailable", sent: false });
    expect(older.posts()).toEqual([]);
  });

  it("does not hand over an answer that does not confirm the level", async () => {
    const { fetcher } = direct({ confirms: false });
    const client = new ZKnight({ apiKey: API_KEY, fetch: fetcher, exposure: "zero-retention" });
    expect(await caught(client.chat.completions.create({ model: OFFERS, messages }))).toMatchObject({ code: "exposure_unavailable", sent: true });
    expect(await caught(client.chat.completions.create({ model: OFFERS, messages, stream: true }))).toMatchObject({ sent: true });
  });

  it("can be set for one request, and wins over a header set by hand", async () => {
    const { posts, fetcher } = direct();
    const client = new ZKnight({ apiKey: API_KEY, fetch: fetcher, defaultHeaders: { "ZKnight-Exposure": "standard" } });
    await client.chat.completions.create({ model: OFFERS, messages }, { exposure: "zero-retention" });
    const strict = new ZKnight({ apiKey: API_KEY, fetch: fetcher, exposure: "zero-retention" });
    await strict.chat.completions.create({ model: OFFERS, messages }, { headers: { "ZKnight-Exposure": "standard" } });
    await strict.chat.completions.create({ model: LACKS, messages }, { exposure: "standard" });
    expect(posts().map(item => item.exposure)).toEqual(["zero-retention", "zero-retention", null]);
  });

  it("does not undo a header that asks for the level when the client is set to standard", async () => {
    const { posts, fetcher } = direct();
    const client = new ZKnight({ apiKey: API_KEY, fetch: fetcher, exposure: "standard" });
    await client.chat.completions.create({ model: OFFERS, messages }, { headers: { "ZKnight-Exposure": "zero-retention" } });
    expect(posts().map(item => item.exposure)).toEqual(["zero-retention"]);
  });

  it("closes the answer when onExposure throws", async () => {
    let cancelled = false;
    const fetcher = async (_: unknown, init?: RequestInit) =>
      init?.method === "GET"
        ? Response.json({ id: OFFERS, exposure: [{ level: "zero-retention", basis: "declared" }] })
        : new Response(new ReadableStream({ cancel: () => { cancelled = true; } }), { headers: { "x-zknight-exposure": "zero-retention; basis=declared" } });
    const client = new ZKnight({ apiKey: API_KEY, fetch: fetcher, exposure: "zero-retention", onExposure: () => { throw new Error("from the callback"); } });
    await expect(client.chat.completions.create({ model: OFFERS, messages, stream: true })).rejects.toThrow("from the callback");
    expect(cancelled).toBe(true);
  });

  it("refuses a level it does not know, from code without types too", async () => {
    const { seen, fetcher } = direct();
    expect(() => new ZKnight({ apiKey: API_KEY, fetch: fetcher, exposure: "zero_retention" as never })).toThrow(/zero-retention/);
    const client = new ZKnight({ apiKey: API_KEY, fetch: fetcher });
    await expect(client.chat.completions.create({ model: OFFERS, messages }, { exposure: "none" as never })).rejects.toThrow(/zero-retention/);
    expect(seen).toEqual([]);
  });

  it("changes nothing for ordinary requests: no lookup, no header, and a header set by hand goes as it is", async () => {
    const { seen, fetcher } = direct();
    const client = new ZKnight({ apiKey: API_KEY, fetch: fetcher });
    await client.chat.completions.create({ model: LACKS, messages });
    await client.chat.completions.create({ model: OFFERS, messages }, { headers: { "ZKnight-Exposure": "zero-retention" } });
    expect(seen).toEqual([
      { method: "POST", path: "/v1/chat/completions", exposure: null },
      { method: "POST", path: "/v1/chat/completions", exposure: "zero-retention" },
    ]);
  });

  it("says which scope the key lacks when the model cannot be checked", async () => {
    const methods: (string | undefined)[] = [];
    const fetcher = async (_: unknown, init?: RequestInit) => {
      methods.push(init?.method);
      return Response.json({ error: { code: "insufficient_scope", message: "This API key does not have the scope this request needs." } }, { status: 403 });
    };
    const error = await caught(new ZKnight({ apiKey: API_KEY, fetch: fetcher, exposure: "zero-retention" }).chat.completions.create({ model: OFFERS, messages }));
    expect(error).toMatchObject({ code: "exposure_unavailable", sent: false, message: expect.stringContaining("models:read") });
    expect(methods).toEqual(["GET"]);
  });

  it("leaves the gateway's own refusal as it is", async () => {
    const refusal = { error: { code: "exposure_unavailable", param: "ZKnight-Exposure", message: "Not now." } };
    const fetcher = async (_: unknown, init?: RequestInit) =>
      init?.method === "GET" ? Response.json({ id: OFFERS, exposure: [{ level: "zero-retention", basis: "declared" }] }) : Response.json(refusal, { status: 400 });
    const error = await caught(new ZKnight({ apiKey: API_KEY, fetch: fetcher, exposure: "zero-retention" }).chat.completions.create({ model: OFFERS, messages }));
    expect(error).toBeInstanceOf(BadRequestError);
    expect(error).toMatchObject({ code: "exposure_unavailable" });
  });
});

describe("the SDK's relay", () => {
  const sealed = () => relay({ relayUrl: RELAY, fetch: fake.fetcher, store: new MemoryStore(), pay: "key", apiKey: API_KEY });

  it("carries the header to the gateway and the level back", async () => {
    const reports: ServedExposure[] = [];
    const client = new ZKnight({ relay: sealed(), exposure: "zero-retention", onExposure: served => reports.push(served) });
    await (await client.chat.completions.create({ model: OFFERS, messages, stream: true })).toArray();
    expect(await client.messages.countTokens({ model: OFFERS, messages })).toEqual({ input_tokens: 12 });
    expect(stated()).toEqual(["zero-retention", "zero-retention"]);
    expect(reports).toEqual([{ level: "zero-retention", basis: "declared" }, { level: "zero-retention", basis: "local" }]);
  });

  it("carries a header set by hand for any client that uses its fetch", async () => {
    const body = JSON.stringify({ model: OFFERS, stream: true, messages });
    const send = (headers: Record<string, string>) => sealed().fetch("https://api.zknight.run/v1/chat/completions", { method: "POST", headers: { "content-type": "application/json", ...headers }, body });
    const answer = await send({ "ZKnight-Exposure": "zero-retention" });
    expect(answer.headers.get("x-zknight-exposure")).toBe("zero-retention; basis=declared");
    await answer.text();
    const ordinary = await send({});
    expect(ordinary.headers.has("x-zknight-exposure")).toBe(false);
    await ordinary.text();
    expect(stated()).toEqual(["zero-retention", null]);
  });

  it("refuses before the prompt is sealed, and spends no tokens", async () => {
    const wallet = relay({ relayUrl: RELAY, fetch: fake.fetcher, store: new MemoryStore(), apiKey: API_KEY });
    await wallet.wallet.buy({ usd: "1" });
    const client = new ZKnight({ relay: wallet, exposure: "zero-retention" });
    expect(await caught(client.chat.completions.create({ model: LACKS, messages, stream: true }))).toMatchObject({ code: "exposure_unavailable", sent: false });
    await wallet.idle();
    expect(prompts()).toEqual([]);
    expect(await wallet.wallet.balance()).toMatchObject({ availableNanos: 1_000_000_000n, pendingNanos: 0n });
  });
});

describe("the CLI's proxy", () => {
  const SECRET = "zkp_test_secret";
  let proxy: RunningProxy | null = null;
  let lines: string[];

  beforeEach(async () => {
    process.env.ZKNIGHT_HOME = await mkdtemp(join(tmpdir(), "zknight-test-"));
    lines = [];
  });
  afterEach(async () => {
    await proxy?.close();
    proxy = null;
    await rm(process.env.ZKNIGHT_HOME!, { recursive: true, force: true });
  });

  async function start(options: Partial<ProxyOptions> = {}) {
    const transport = new Transport(RELAY, { fetch: fake.fetcher });
    const payments = new Payments(transport);
    proxy = await startProxy({
      port: 0, secret: SECRET, transport, payments, pricing: new Pricing(transport), pay: "key", apiKey: API_KEY, maxNanos: 5_000_000_000n,
      log: line => lines.push(line), ...options,
    });
    return payments;
  }

  const post = (path: string, model: unknown, headers: Record<string, string> = {}) =>
    fetch(`${proxy!.url}${path}`, {
      method: "POST",
      headers: { authorization: `Bearer ${SECRET}`, "content-type": "application/json", ...headers },
      body: JSON.stringify({ model, stream: true, max_tokens: 100, messages }),
    });

  it("passes a tool's own header on, and the level back", async () => {
    await start();
    const response = await post("/v1/chat/completions", OFFERS, { "ZKnight-Exposure": "zero-retention" });
    expect(response.status).toBe(200);
    expect(response.headers.get("x-zknight-exposure")).toBe("zero-retention; basis=declared");
    expect(await response.text()).toContain("[DONE]");
    expect(stated()).toEqual(["zero-retention"]);
    expect(lines).toContain("POST /v1/chat/completions -> 200, zero-retention (declared)");
  });

  it("states the level for every request when it is set, and a tool cannot lower it", async () => {
    await start({ exposure: "zero-retention" });
    for (const [path, headers] of [["/v1/chat/completions", {}], ["/v1/responses", { "zknight-exposure": "standard" }], ["/v1/messages", { "anthropic-version": "2023-06-01" }], ["/v1/messages/count_tokens", {}]] as const) {
      const response = await post(path, OFFERS, headers);
      expect(response.status).toBe(200);
      expect(response.headers.get("x-zknight-exposure")).toMatch(/^zero-retention; basis=/);
      await response.text();
    }
    expect(stated()).toEqual(Array(4).fill("zero-retention"));
    expect(lookups()).toBe(1);
  });

  it("refuses a model without the level in the tool's own error format, sending and spending nothing", async () => {
    const payments = await start({ exposure: "zero-retention", pay: "tokens", apiKey: undefined });
    await payments.buy(API_KEY, 10_000n);
    const before = walletValue(await payments.wallet());
    const openai = await post("/v1/chat/completions", LACKS);
    expect(openai.status).toBe(400);
    expect((await openai.json()).error).toMatchObject({ code: "exposure_unavailable", type: "invalid_request_error", message: expect.stringContaining(LACKS) });
    const anthropic = await post("/v1/messages", LACKS, { "anthropic-version": "2023-06-01" });
    expect(anthropic.status).toBe(400);
    expect(await anthropic.json()).toMatchObject({ type: "error", error: { type: "invalid_request_error", code: "exposure_unavailable" } });
    expect((await post("/v1/chat/completions", undefined)).status).toBe(400);
    const missing = await post("/v1/chat/completions", "no/such-model");
    expect(missing.status).toBe(404);
    expect((await missing.json()).error.code).toBe("model_not_found");
    await proxy!.idle();
    expect(prompts()).toEqual([]);
    expect(walletValue(await payments.wallet())).toBe(before);
    // The lookup itself says nothing about who asks.
    expect(fake.state.inner.filter(inner => inner.path.startsWith("/v1/models/")).every(inner => inner.headers.every(([name]) => name === "accept"))).toBe(true);
  });

  it("refuses a level nobody can apply, and a gateway that lists none", async () => {
    await start({ exposure: "zero-retention" });
    const unknown = await post("/v1/chat/completions", OFFERS, { "ZKnight-Exposure": "confidential" });
    expect(unknown.status).toBe(400);
    expect((await unknown.json()).error.message).toContain("zero-retention");
    fake.state.exposure = false;
    expect((await post("/v1/chat/completions", OFFERS)).status).toBe(400);
    expect(prompts()).toEqual([]);
  });

  it("withholds an answer that does not confirm the level, with a status tools do not retry, and collects the change", async () => {
    const payments = await start({ exposure: "zero-retention", pay: "tokens", apiKey: undefined });
    await payments.buy(API_KEY, 10_000n);
    const before = walletValue(await payments.wallet());
    await (await post("/v1/chat/completions", OFFERS)).text();
    await proxy!.idle();
    const spent = before - walletValue(await payments.wallet());
    fake.state.exposure = false;
    const response = await post("/v1/chat/completions", OFFERS);
    expect(response.status).toBe(400);
    expect((await response.json()).error).toMatchObject({ code: "exposure_unavailable", message: expect.stringContaining("already been sent") });
    await proxy!.idle();
    const wallet = await payments.wallet();
    expect(wallet.payments).toEqual([]);
    expect(walletValue(wallet)).toBe(before - 2n * spent);
  });

  it("changes nothing for ordinary requests", async () => {
    await start();
    const response = await post("/v1/messages", LACKS, { "anthropic-version": "2023-06-01" });
    expect(response.status).toBe(200);
    expect(response.headers.has("x-zknight-exposure")).toBe(false);
    await response.text();
    expect(stated()).toEqual([null]);
    expect(lookups()).toBe(0);
    expect(lines).toEqual(["POST /v1/messages -> 200"]);
  });
});

describe("the settings `zknight env` prints", () => {
  const listed = [
    { id: "google/embed", type: "embedding" },
    { id: "odd/model$(id)", type: "chat" },
    { id: "z-ai/glm-4.7", name: "GLM 4.7", type: "chat", context_length: 200_000 },
    { id: "a/other", type: "chat" },
  ];
  const level = { example: exampleFrom(listed), exposure: "zero-retention" as const };

  it("make the tool ask for the level itself, whatever the proxy was started with", () => {
    const claude = envLines("claude", 8787, "zkp_secret", level);
    expect(claude).toContain('export ANTHROPIC_CUSTOM_HEADERS="ZKnight-Exposure: zero-retention"');
    expect(claude).toContain("export ANTHROPIC_MODEL=z-ai/glm-4.7");
    expect(claude).toContain("export CLAUDE_CODE_MAX_CONTEXT_TOKENS=200000");
    const config = JSON.parse(envLines("opencode", 8787, "zkp_secret", level).at(-1)!);
    expect(config.providers["zknight-relay"].headers).toEqual({ "ZKnight-Exposure": "zero-retention" });
    expect(config.model).toBe("zknight-relay/glm-4.7");
  });

  it("suggest only chat models with an ID a shell can take", () => {
    expect(exampleFrom(listed.filter(model => model.id !== "z-ai/glm-4.7")).id).toBe("a/other");
    expect(() => exampleFrom(listed.slice(0, 2))).toThrow(/no model/);
    expect(exampleFrom([{ id: "a/other", context_length: "1; id" as never }]).context).toBe(128_000);
  });

  it("are unchanged without a level", () => {
    expect(envLines("claude", 8787, "zkp_secret").join("\n")).not.toMatch(/exposure|CUSTOM_HEADERS/i);
    expect(envLines("claude", 8787, "zkp_secret")).toContain("export ANTHROPIC_MODEL=anthropic/claude-fable-5.2");
    expect(JSON.parse(envLines("opencode", 8787, "zkp_secret").at(-1)!).providers["zknight-relay"]).not.toHaveProperty("headers");
  });
});
