import { mkdtemp, rm, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PaymentRequiredError, ZKnight } from "@zknight/sdk";
import { FileStore, KeyChangedError, MemoryStore, relay } from "@zknight/sdk/relay";
import { afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { API_KEY, RELAY, fakeGateway } from "./support/fake-gateway.js";

let fake: Awaited<ReturnType<typeof fakeGateway>>;
let dir: string;

beforeAll(async () => {
  fake = await fakeGateway();
});

beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), "zknight-sdk-"));
  fake.state.inner.length = 0;
  fake.state.outerHeaders.length = 0;
  fake.state.minimum = 0n;
});

afterEach(async () => {
  await rm(dir, { recursive: true, force: true });
});

const hello = { model: "openai/gpt-oss-120b", messages: [{ role: "user" as const, content: "Hi" }], stream: true as const };

describe("relay()", () => {
  it("buys tokens with a key, then pays for requests with tokens and no key", async () => {
    const sealed = relay({ relayUrl: RELAY, fetch: fake.fetcher, store: new MemoryStore(), apiKey: API_KEY });
    const added = await sealed.wallet.buy({ usd: "1" });
    expect(added).toBe(1_000_000_000n);
    expect((await sealed.wallet.balance()).availableNanos).toBe(1_000_000_000n);

    const client = new ZKnight({ relay: sealed });
    let text = "";
    for await (const chunk of await client.chat.completions.create(hello)) text += chunk.choices[0]?.delta.content ?? "";
    expect(text).toBe("Hi");
    await sealed.idle();

    const paid = fake.state.inner.find(inner => inner.path === "/v1/chat/completions")!;
    const names = paid.headers.map(([name]) => name);
    expect(names).toContain("zknight-tokens");
    expect(names).not.toContain("authorization");
    expect(names).toContain("idempotency-key");
    // The relay saw sealed bytes only: no key, no path, no tokens.
    expect(fake.state.outerHeaders.every(headers => !headers.has("authorization") && !headers.has("zknight-tokens"))).toBe(true);
    // The change came back: only the charge was spent, rounded up to whole $0.0001 units.
    const balance = await sealed.wallet.balance();
    const unit = 100_000n;
    expect(balance.pendingNanos).toBe(0n);
    expect(balance.availableNanos).toBe(1_000_000_000n - ((fake.state.charge + unit - 1n) / unit) * unit);
  });

  it("answers 402 no_tokens when the wallet is empty, without sending anything paid", async () => {
    const client = new ZKnight({ relay: relay({ relayUrl: RELAY, fetch: fake.fetcher, store: new MemoryStore() }), maxRetries: 0 });
    const error = await client.chat.completions.create({ ...hello, stream: false }).then(() => null, (failure: unknown) => failure);
    expect(error).toBeInstanceOf(PaymentRequiredError);
    expect(error).toMatchObject({ code: "no_tokens" });
    expect(fake.state.inner.some(inner => inner.path === "/v1/chat/completions")).toBe(false);
  });

  it("sends free requests without payment and, in key mode, the key inside the sealed request", async () => {
    const tokens = new ZKnight({ relay: relay({ relayUrl: RELAY, fetch: fake.fetcher, store: new MemoryStore() }) });
    expect((await tokens.models.list()).data.map(model => model.id)).toContain("openai/gpt-oss-120b");
    const listed = fake.state.inner.find(inner => inner.path === "/v1/models")!;
    expect(listed.headers.map(([name]) => name)).not.toContain("authorization");

    const keyed = new ZKnight({ relay: relay({ relayUrl: RELAY, fetch: fake.fetcher, store: new MemoryStore(), pay: "key", apiKey: API_KEY }) });
    for await (const event of await keyed.messages.create({ model: "anthropic/claude-test", max_tokens: 100, messages: [{ role: "user", content: "Hi" }], stream: true })) void event;
    const sent = fake.state.inner.find(inner => inner.path === "/v1/messages")!;
    expect(sent.headers).toContainEqual(["authorization", `Bearer ${API_KEY}`]);
    expect(sent.headers.map(([name]) => name)).not.toContain("zknight-tokens");
    expect(fake.state.outerHeaders.every(headers => !headers.has("authorization"))).toBe(true);
  });

  it("refuses a mistyped key before sending it", async () => {
    const typo = `${API_KEY.slice(0, -1)}${API_KEY.endsWith("a") ? "b" : "a"}`;
    expect(() => relay({ relayUrl: RELAY, fetch: fake.fetcher, store: new MemoryStore(), pay: "key", apiKey: typo })).toThrow(/checksum/);
    const sealed = relay({ relayUrl: RELAY, fetch: fake.fetcher, store: new MemoryStore() });
    await expect(sealed.wallet.buy({ usd: "1", apiKey: typo })).rejects.toThrow(/checksum/);
    expect(fake.state.inner).toEqual([]);
  });

  it("keeps the wallet in the CLI's folder by default, mode 600, so the CLI and the SDK share tokens", async () => {
    const saved = process.env.ZKNIGHT_HOME;
    process.env.ZKNIGHT_HOME = dir;
    try {
      const sealed = relay({ relayUrl: RELAY, fetch: fake.fetcher });
      await sealed.wallet.buy({ usd: "0.5", apiKey: API_KEY });
      expect((await stat(join(dir, "wallet.json"))).mode & 0o777).toBe(0o600);
      expect((await stat(join(dir, "keys.json"))).mode & 0o777).toBe(0o600);
      const other = relay({ relayUrl: RELAY, fetch: fake.fetcher, store: new FileStore(dir) });
      expect((await other.wallet.balance()).availableNanos).toBe(500_000_000n);
    } finally {
      if (saved === undefined) delete process.env.ZKNIGHT_HOME;
      else process.env.ZKNIGHT_HOME = saved;
    }
  });

  it("refuses a gateway key that changed since it was pinned", async () => {
    const store = new MemoryStore();
    await store.write("keys.json", { ohttpConfigSha256: "0".repeat(64) });
    const client = new ZKnight({ relay: relay({ relayUrl: RELAY, fetch: fake.fetcher, store }), maxRetries: 2 });
    await expect(client.models.list()).rejects.toBeInstanceOf(KeyChangedError);
  });
});
