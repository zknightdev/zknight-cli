import { request as httpRequest } from "node:http";
import { mkdtemp, rm, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { Payments, pickTokens, walletValue } from "../src/payments.js";
import { Pricing } from "../src/pricing.js";
import { startProxy, unitsFromUsd, type RunningProxy } from "../src/proxy.js";
import { REDACTION_NOTE } from "../src/redact.js";
import { Scrubber } from "../src/scrub.js";
import { UNIT_NANOS, decodeToken, fromBase64Url, valueNanos } from "../src/protocol/tokens.js";
import { Transport } from "../src/transport.js";
import { API_KEY, RELAY, fakeGateway } from "./support/fake-gateway.js";

const SECRET = "zkp_test_secret";
const DOLLAR = 1_000_000_000n;

let fake: Awaited<ReturnType<typeof fakeGateway>>;
let proxy: RunningProxy | null = null;

beforeAll(async () => {
  fake = await fakeGateway();
});

beforeEach(async () => {
  process.env.ZKNIGHT_HOME = await mkdtemp(join(tmpdir(), "zknight-test-"));
  fake.state.minimum = 0n;
  fake.state.inner.length = 0;
  fake.state.outerHeaders.length = 0;
});

afterEach(async () => {
  await proxy?.close();
  proxy = null;
  await rm(process.env.ZKNIGHT_HOME!, { recursive: true, force: true });
});

function services(fetcher: typeof fetch = fake.fetcher) {
  const transport = new Transport(RELAY, fetcher);
  return { transport, payments: new Payments(transport, fetcher), pricing: new Pricing(transport) };
}

async function running(pay: "tokens" | "key" = "tokens") {
  const { transport, payments, pricing } = services();
  proxy = await startProxy({ port: 0, secret: SECRET, transport, payments, pricing, pay, apiKey: pay === "key" ? API_KEY : undefined, maxNanos: 5n * DOLLAR });
  return { proxy, payments };
}

const anthropic = (body: unknown, headers: Record<string, string> = {}) => ({
  method: "POST",
  headers: { "x-api-key": SECRET, "content-type": "application/json", "anthropic-version": "2023-06-01", ...headers },
  body: JSON.stringify(body),
});
const hello = { model: "anthropic/claude-test", max_tokens: 1000, stream: true, messages: [{ role: "user", content: "Hi" }] };

/** A raw request, for headers fetch will not let a caller set. */
function raw(port: number, headers: Record<string, string>): Promise<number> {
  return new Promise((resolve, reject) => {
    const request = httpRequest({ host: "127.0.0.1", port, path: "/v1/models", method: "GET", headers }, response => {
      response.resume();
      resolve(response.statusCode ?? 0);
    });
    request.on("error", reject);
    request.end();
  });
}

describe("the wallet", () => {
  it("buys tokens through the relay and keeps them in a file only its owner can read", async () => {
    const { payments } = services();
    expect(await payments.buy(API_KEY, unitsFromUsd("1.5"))).toBe(15_000n * UNIT_NANOS);
    const wallet = await payments.wallet();
    expect(walletValue(wallet)).toBe(15_000n * UNIT_NANOS);
    expect(wallet.purchases).toEqual([]);
    expect((await stat(join(process.env.ZKNIGHT_HOME!, "wallet.json"))).mode & 0o777).toBe(0o600);
    expect(await payments.invalidTokens()).toEqual([]);
    // The API key travelled inside the sealed request only.
    expect(fake.state.outerHeaders.every(headers => !headers.has("authorization"))).toBe(true);
    expect(fake.state.inner.find(inner => inner.path === "/v1/tokens")?.headers).toContainEqual(["authorization", `Bearer ${API_KEY}`]);
  });

  it("finishes a purchase whose answer was lost, without paying twice", async () => {
    let drop = true;
    const flaky: typeof fetch = async (input, init) => {
      const response = await fake.fetcher(input, init);
      if (drop && init?.method === "POST") {
        drop = false;
        await response.arrayBuffer();
        throw new TypeError("fetch failed");
      }
      return response;
    };
    const credit = fake.state.credit;
    await expect(services(flaky).payments.buy(API_KEY, 300n)).rejects.toThrow("fetch failed");
    expect(fake.state.credit).toBe(credit - 300n * UNIT_NANOS);
    const { payments } = services();
    expect((await payments.wallet()).purchases).toHaveLength(1);
    expect(await payments.resumePurchases(API_KEY)).toBe(300n * UNIT_NANOS);
    expect(fake.state.credit).toBe(credit - 300n * UNIT_NANOS);
    const wallet = await payments.wallet();
    expect(wallet.purchases).toEqual([]);
    expect(walletValue(wallet)).toBe(300n * UNIT_NANOS);
  });

  it("picks the fewest tokens that cover a request", () => {
    const tokens = [0, 3, 5, 5, 9].map(denomination => ({ denomination }));
    expect(pickTokens(tokens, valueNanos(5)).map(token => token.denomination)).toEqual([5]);
    // 32 units and a nanodollar: 32 + 1 units is closer than 512.
    expect(pickTokens(tokens, valueNanos(5) + 1n).map(token => token.denomination)).toEqual([5, 0]);
    expect(pickTokens([{ denomination: 9 }, { denomination: 2 }], valueNanos(5)).map(token => token.denomination)).toEqual([9]);
    expect(pickTokens(tokens, 10n * DOLLAR)).toHaveLength(5);
  });
});

describe("the proxy", () => {
  it("serves a streamed Anthropic request paid with tokens, with no key in it, and collects the change", async () => {
    const { proxy, payments } = await running();
    await payments.buy(API_KEY, 10_000n);
    const response = await fetch(`${proxy.url}/v1/messages?beta=true`, anthropic(hello));
    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toBe("text/event-stream");
    expect(await response.text()).toContain("message_stop");
    await proxy.idle();

    // One unit is the smallest coin: the change covers everything but the cost rounded up to a unit.
    const wallet = await payments.wallet();
    expect(wallet.payments).toEqual([]);
    expect(walletValue(wallet)).toBe(DOLLAR - UNIT_NANOS);

    const paid = fake.state.inner.find(inner => inner.path === "/v1/messages?beta=true")!;
    const names = paid.headers.map(([name]) => name);
    expect(names).not.toContain("authorization");
    expect(names).not.toContain("x-api-key");
    expect(names).toEqual(expect.arrayContaining(["zknight-tokens", "zknight-change-requests", "zknight-claim", "anthropic-version"]));
    for (const headers of fake.state.outerHeaders) expect([...headers.keys()].sort()).toEqual(["content-type", "incremental"]);
  });

  it("speaks the OpenAI API too, and lists models without paying", async () => {
    const { proxy, payments } = await running();
    await payments.buy(API_KEY, 1_000n);
    const chat = await fetch(`${proxy.url}/v1/chat/completions`, {
      method: "POST",
      headers: { authorization: `Bearer ${SECRET}`, "content-type": "application/json" },
      body: JSON.stringify({ model: "openai/gpt-oss-120b", stream: true, messages: [{ role: "user", content: "Hi" }] }),
    });
    expect(await chat.text()).toContain("[DONE]");
    const models = await fetch(`${proxy.url}/v1/models`, { headers: { authorization: `Bearer ${SECRET}` } });
    expect((await models.json()).data).toHaveLength(2);
    expect(fake.state.inner.find(inner => inner.path === "/v1/models")!.headers.map(([name]) => name)).not.toContain("zknight-tokens");
    await proxy.idle();
  });

  it("drops a token the gateway saw spent and pays with the others", async () => {
    const { proxy, payments } = await running();
    await payments.buy(API_KEY, 3n);
    const [first] = (await payments.wallet()).tokens;
    fake.state.spent.add(Buffer.from(decodeToken(fromBase64Url(first!.token)).nonce).toString("hex"));
    const response = await fetch(`${proxy.url}/v1/messages`, anthropic({ ...hello, max_tokens: 1 }));
    expect(response.status).toBe(200);
    await response.text();
    await proxy.idle();
    expect((await payments.wallet()).tokens.map(token => token.token)).not.toContain(first!.token);
  });

  it("brings more when the gateway asks for it, and nothing is lost on the way", async () => {
    const { proxy, payments } = await running();
    await payments.buy(API_KEY, 10_000n);
    fake.state.minimum = DOLLAR / 2n;
    const response = await fetch(`${proxy.url}/v1/messages`, anthropic({ ...hello, max_tokens: 10 }));
    expect(response.status).toBe(200);
    await response.text();
    await proxy.idle();
    expect(fake.state.inner.filter(inner => inner.path === "/v1/messages")).toHaveLength(2);
    expect(walletValue(await payments.wallet())).toBe(DOLLAR - UNIT_NANOS);
  });

  it("answers an empty wallet with a clear 402", async () => {
    const { proxy } = await running();
    const response = await fetch(`${proxy.url}/v1/messages`, anthropic(hello));
    expect(response.status).toBe(402);
    expect((await response.json()).error.message).toContain("zknight tokens buy");
  });

  it("sends the API key inside the sealed request in key mode", async () => {
    const { proxy } = await running("key");
    const response = await fetch(`${proxy.url}/v1/messages`, anthropic(hello));
    expect(response.status).toBe(200);
    await response.text();
    const paid = fake.state.inner.find(inner => inner.path === "/v1/messages")!;
    expect(paid.headers).toContainEqual(["authorization", `Bearer ${API_KEY}`]);
    expect(paid.headers.map(([name]) => name)).not.toContain("zknight-tokens");
  });

  it("takes this machine's details out of requests and puts them back in streamed answers", async () => {
    const { transport, payments, pricing } = services();
    const scrub = Scrubber.forMachine({ home: "/Users/alice", host: "alice-laptop", platform: "darwin" });
    proxy = await startProxy({ port: 0, secret: SECRET, transport, payments, pricing, pay: "key", apiKey: API_KEY, maxNanos: 5n * DOLLAR, scrub });
    const delta = (text: string) => `event: content_block_delta\ndata: ${JSON.stringify({ type: "content_block_delta", index: 0, delta: { type: "text_delta", text } })}`;
    fake.state.sse = [delta("Opening /Users/us"), delta("er/proj on zknight-host"), 'event: content_block_stop\ndata: {"type":"content_block_stop","index":0}', ""].join("\n\n");
    try {
      const body = { ...hello, metadata: { user_id: "user_1_account_2_session_3" }, system: "Working directory: /Users/alice/proj on alice-laptop" };
      const response = await fetch(`${proxy.url}/v1/messages`, anthropic(body));
      const text = (await response.text()).split("\n").filter(line => line.startsWith("data: ") && line.includes("text_delta")).map(line => JSON.parse(line.slice(6)).delta.text).join("");
      expect(text).toBe("Opening /Users/alice/proj on alice-laptop");
      const sent = JSON.parse(new TextDecoder().decode(fake.state.inner.find(inner => inner.path === "/v1/messages")!.body));
      expect(sent.system).toBe("Working directory: /Users/user/proj on zknight-host");
      expect(sent.metadata).toBeUndefined();
    } finally {
      fake.state.sse = null;
    }
  });

  it("redacts secrets per request and puts them back in that request's answer", async () => {
    const { transport, payments, pricing } = services();
    const lines: string[] = [];
    const scrub = Scrubber.forMachine({ home: "/Users/alice", host: "alice-laptop", platform: "darwin" });
    proxy = await startProxy({ port: 0, secret: SECRET, transport, payments, pricing, pay: "key", apiKey: API_KEY, maxNanos: 5n * DOLLAR, scrub, log: line => lines.push(line) });
    const value = ["gh", "p_", "A1b2C3d4E5f6".repeat(3)].join("");
    const delta = (text: string) => `event: content_block_delta\ndata: ${JSON.stringify({ type: "content_block_delta", index: 0, delta: { type: "text_delta", text } })}`;
    fake.state.sse = [delta("Set GITHUB_TOKEN=[REDACTED_SEC"), delta("RET_1] for [REDACTED_EMAIL_1]"), 'event: content_block_stop\ndata: {"type":"content_block_stop","index":0}', ""].join("\n\n");
    try {
      const body = { ...hello, messages: [{ role: "user", content: `My token is ${value}, I am jane@gmail.com` }] };
      const response = await fetch(`${proxy.url}/v1/messages`, anthropic(body));
      const text = (await response.text()).split("\n").filter(line => line.startsWith("data: ") && line.includes("text_delta")).map(line => JSON.parse(line.slice(6)).delta.text).join("");
      expect(text).toBe(`Set GITHUB_TOKEN=${value} for jane@gmail.com`);
      const sent = new TextDecoder().decode(fake.state.inner.find(inner => inner.path === "/v1/messages")!.body);
      expect(sent).not.toContain(value);
      expect(sent).not.toContain("jane@gmail.com");
      expect(JSON.parse(sent).messages[0].content).toBe("My token is [REDACTED_SECRET_1], I am [REDACTED_EMAIL_1]");
      expect(JSON.parse(sent).system).toBe(REDACTION_NOTE);
      expect(lines).toContain("POST /v1/messages -> 200 (redacted 1 secret, 1 email)");
      expect(lines.join("\n")).not.toContain(value);
    } finally {
      fake.state.sse = null;
    }
  });

  it("answers only this machine, with its secret, on the paths it serves", async () => {
    const { proxy } = await running();
    expect(await raw(proxy.port, { host: "attacker.example", authorization: `Bearer ${SECRET}` })).toBe(403);
    expect(await raw(proxy.port, { host: `127.0.0.1:${proxy.port}` })).toBe(401);
    expect(await raw(proxy.port, { host: `localhost:${proxy.port}`, authorization: "Bearer wrong" })).toBe(401);
    expect(await raw(proxy.port, { host: `localhost:${proxy.port}`, authorization: `Bearer ${SECRET}` })).toBe(200);
    const other = await fetch(`${proxy.url}/v1/files`, { method: "POST", headers: { authorization: `Bearer ${SECRET}` } });
    expect(other.status).toBe(404);
    expect(fake.state.inner.some(inner => inner.path === "/v1/files")).toBe(false);
  });

  it("collects change a previous run left behind", async () => {
    const { transport, payments } = services();
    await payments.buy(API_KEY, 1_000n);
    const payment = await payments.reserve(500n * UNIT_NANOS);
    const answer = await transport.send({ method: "POST", path: "/v1/messages", headers: [["content-type", "application/json"], ...payments.headers(payment)], body: new TextEncoder().encode(JSON.stringify(hello)) });
    await answer.body.cancel();
    expect((await payments.wallet()).payments).toHaveLength(1);
    // A fresh start settles it.
    const restarted = services().payments;
    const results = await restarted.settleAll();
    expect(results.map(result => result.status)).toEqual(["settled"]);
    const wallet = await restarted.wallet();
    expect(wallet.payments).toEqual([]);
    expect(walletValue(wallet)).toBe(1_000n * UNIT_NANOS - UNIT_NANOS);
  });
});
