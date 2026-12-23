import { PathUnavailableError, ZKnight, ZKnightError, type ClientOptions } from "zknight-sdk";
import { MemoryStore, relay } from "zknight-sdk/relay";
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { API_KEY, RELAY, fakeGateway } from "./support/fake-gateway.js";

/** `path: "relay"`: a request goes through the relay or nowhere. */

const OFFERS = "openai/gpt-oss-120b";
const LACKS = "anthropic/claude-test";
const messages = [{ role: "user" as const, content: "Hi" }];

let fake: Awaited<ReturnType<typeof fakeGateway>>;
beforeAll(async () => {
  fake = await fakeGateway();
});
beforeEach(() => {
  fake.state.inner.length = 0;
  fake.state.outerHeaders.length = 0;
  fake.state.exposure = true;
  // What a client that quietly went direct would use.
  vi.stubEnv("ZKNIGHT_API_KEY", API_KEY);
});
afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

const sealed = (options: Parameters<typeof relay>[0] = {}) => relay({ relayUrl: RELAY, fetch: fake.fetcher, store: new MemoryStore(), pay: "key", apiKey: API_KEY, ...options });
const caught = (work: () => unknown) => Promise.resolve().then(work).then(() => null, (error: unknown) => error);

/** A direct fetch that records what it was asked to send. */
function direct() {
  const sent: string[] = [];
  return {
    sent,
    fetcher: async (input: string | URL | Request, init?: RequestInit) => {
      const request = new Request(input, init);
      sent.push(`${request.method} ${new URL(request.url).pathname}`);
      return Response.json({ id: "x", object: "list", data: [], choices: [], exposure: [{ level: "zero-retention", basis: "declared" }] });
    },
  };
}

describe("path on the client", () => {
  it("sends everything through the relay: the model check, JSON answers and streams", async () => {
    const outside = direct();
    vi.stubGlobal("fetch", outside.fetcher);
    const client = new ZKnight({ relay: sealed(), path: "relay", exposure: "zero-retention" });
    await (await client.chat.completions.create({ model: OFFERS, messages, stream: true })).toArray();
    await client.messages.countTokens({ model: OFFERS, messages });
    await client.models.list();
    expect(fake.state.inner.map(inner => `${inner.method} ${inner.path}`)).toEqual([
      `GET /v1/models/${OFFERS}`, "POST /v1/chat/completions", "POST /v1/messages/count_tokens", "GET /v1/models",
    ]);
    expect(outside.sent).toEqual([]);
  });

  it("is not created when the relay turns out to be missing, even with a key at hand", async () => {
    const missing: ClientOptions["relay"] = undefined;
    // Without the rule this client is created, and sends directly with ZKNIGHT_API_KEY.
    expect(() => new ZKnight({ relay: missing })).not.toThrow();
    const error = await caught(() => new ZKnight({ relay: missing, path: "relay" }));
    expect(error).toBeInstanceOf(PathUnavailableError);
    expect(error).toMatchObject({ code: "path_unavailable", path: "relay", sent: false });
    expect((error as Error).message).toMatch(/needs a relay, and this client has none/);
  });

  it("names the missing relay, not the missing key", async () => {
    vi.stubEnv("ZKNIGHT_API_KEY", "");
    expect(await caught(() => new ZKnight({ path: "relay" }))).toBeInstanceOf(PathUnavailableError);
  });

  it("refuses a relay it cannot vouch for: a plain fetch, or a wrapper around the real one", async () => {
    const outside = direct();
    const real = sealed();
    const wrapper = { ...real, fetch: (input: string | URL | Request, init?: RequestInit) => real.fetch(input, init) };
    for (const candidate of [{ fetch: outside.fetcher }, wrapper, { fetch: real.fetch.bind(real) }, {} as { fetch: typeof outside.fetcher }]) {
      const error = await caught(() => new ZKnight({ relay: candidate, path: "relay" }));
      expect(error).toBeInstanceOf(PathUnavailableError);
      expect((error as Error).message).toMatch(/could not be checked/);
    }
    expect(outside.sent).toEqual([]);
  });

  it("accepts the relay's own fetch however it is passed", async () => {
    const real = sealed();
    for (const options of [{ relay: { ...real } }, { relay: { fetch: real.fetch } }, { fetch: real.fetch }]) {
      const client = new ZKnight({ ...options, path: "relay" });
      expect((await client.models.list({ path: "relay" })).data.length).toBeGreaterThan(0);
    }
    expect(fake.state.inner).toHaveLength(3);
  });
});

describe("path on one request", () => {
  it("refuses a client that sends directly, before anything leaves, the model check included", async () => {
    const outside = direct();
    const client = new ZKnight({ apiKey: API_KEY, fetch: outside.fetcher });
    const calls: (() => PromiseLike<unknown>)[] = [
      () => client.chat.completions.create({ model: OFFERS, messages }, { path: "relay" }),
      () => client.chat.completions.create({ model: OFFERS, messages, stream: true }, { path: "relay", exposure: "zero-retention" }),
      () => client.messages.create({ model: OFFERS, max_tokens: 5, messages }, { path: "relay" }),
      () => client.messages.countTokens({ model: OFFERS, messages }, { path: "relay" }),
      () => client.responses.create({ model: OFFERS, input: "Hi" }, { path: "relay" }),
      () => client.embeddings.create({ model: OFFERS, input: "Hi" }, { path: "relay" }),
      () => client.models.list({ path: "relay" }),
      () => client.models.retrieve(OFFERS, { path: "relay" }),
    ];
    for (const call of calls) expect(await caught(call)).toMatchObject({ name: "PathUnavailableError", sent: false });
    expect(outside.sent).toEqual([]);
    await client.chat.completions.create({ model: OFFERS, messages });
    expect(outside.sent).toEqual(["POST /v1/chat/completions"]);
  });

  it("passes on a client that uses the relay", async () => {
    const client = new ZKnight({ relay: sealed() });
    await (await client.chat.completions.create({ model: OFFERS, messages, stream: true }, { path: "relay" })).toArray();
    expect(fake.state.inner.map(inner => inner.path)).toEqual(["/v1/chat/completions"]);
  });
});

describe("path with the rest", () => {
  it("never falls back to the direct path when the relay fails", async () => {
    const outside = direct();
    vi.stubGlobal("fetch", outside.fetcher);
    const down = sealed({ fetch: async () => new Response("down", { status: 503 }) });
    const client = new ZKnight({ relay: down, path: "relay", maxRetries: 1 });
    expect(await caught(() => client.chat.completions.create({ model: OFFERS, messages }))).toMatchObject({ name: "RelayError", status: 503 });
    expect(outside.sent).toEqual([]);
  });

  it("holds together with zero retention: a model without it is refused through the relay, with no tokens spent", async () => {
    const wallet = sealed({ pay: "tokens" });
    await wallet.wallet.buy({ usd: "1" });
    const client = new ZKnight({ relay: wallet, path: "relay", exposure: "zero-retention" });
    expect(await caught(() => client.chat.completions.create({ model: LACKS, messages }))).toMatchObject({ code: "exposure_unavailable", sent: false });
    await (await client.chat.completions.create({ model: OFFERS, messages, stream: true })).toArray();
    await wallet.idle();
    const paid = fake.state.inner.filter(inner => inner.path === "/v1/chat/completions");
    expect(paid).toHaveLength(1);
    const names = paid[0]!.headers.map(([name]) => name);
    expect(names).toContain("zknight-tokens");
    expect(names).toContain("zknight-exposure");
    expect(names).not.toContain("authorization");
  });

  it("refuses a value it does not know, from code without types too, rather than ignore it", async () => {
    const outside = direct();
    for (const value of ["direct", "Relay", "", null, true]) {
      const path = value as unknown as "relay";
      expect(() => new ZKnight({ relay: sealed(), path })).toThrow(/path must be "relay"/);
      const error = await caught(() => new ZKnight({ apiKey: API_KEY, fetch: outside.fetcher }).models.list({ path }));
      expect(error).toBeInstanceOf(ZKnightError);
      expect((error as Error).message).toBe('path must be "relay".');
    }
    expect(outside.sent).toEqual([]);
  });
});
