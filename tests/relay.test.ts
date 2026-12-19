import { describe, expect, it } from "vitest";
import { handle } from "../relay/src/index.js";

const RELAY = "https://relay.test";
const GATEWAY = "https://gateway.test";

type Seen = { url: string; method: string; headers: Headers; body: Uint8Array };

function upstream(answer: () => Response) {
  const seen: Seen[] = [];
  const fetcher: typeof fetch = async (input, init) => {
    const request = new Request(input, init);
    seen.push({ url: request.url, method: request.method, headers: new Headers(request.headers), body: new Uint8Array(await request.arrayBuffer()) });
    return answer();
  };
  return { seen, fetcher };
}

const sealed = (type: string, headers: Record<string, string> = {}) =>
  new Request(`${RELAY}/`, { method: "POST", headers: { "content-type": type, ...headers }, body: new Uint8Array([1, 2, 3, 4]) });

describe("the relay", () => {
  it("forwards the sealed bytes with their media type and nothing else of the client's", async () => {
    const { seen, fetcher } = upstream(() => new Response(new Uint8Array([9, 9]), { headers: { "content-type": "message/ohttp-chunked-res", "set-cookie": "a=b", "x-vercel-id": "fra1::abc" } }));
    const request = sealed("message/ohttp-chunked-req", {
      cookie: "session=1",
      "user-agent": "curl/8",
      "x-forwarded-for": "203.0.113.7",
      "cf-connecting-ip": "203.0.113.7",
      authorization: "Bearer zkn_secret",
    });
    const response = await handle(request, { GATEWAY_ORIGIN: GATEWAY }, fetcher);
    expect(response.status).toBe(200);
    expect([...response.headers.keys()].sort()).toEqual(["cache-control", "content-type", "incremental"]);
    expect(new Uint8Array(await response.arrayBuffer())).toEqual(new Uint8Array([9, 9]));

    expect(seen).toHaveLength(1);
    expect(seen[0]!.url).toBe(`${GATEWAY}/v1/ohttp`);
    expect(seen[0]!.body).toEqual(new Uint8Array([1, 2, 3, 4]));
    expect(Object.fromEntries(seen[0]!.headers)).toEqual({ "content-type": "message/ohttp-chunked-req", incremental: "?1" });
  });

  it("refuses anything that is not an Oblivious HTTP request", async () => {
    const { seen, fetcher } = upstream(() => new Response(""));
    expect((await handle(sealed("application/json"), {}, fetcher)).status).toBe(415);
    expect((await handle(new Request(`${RELAY}/`, { method: "PUT" }), {}, fetcher)).status).toBe(405);
    expect((await handle(new Request(`${RELAY}/v1/chat/completions`, { method: "POST" }), {}, fetcher)).status).toBe(404);
    expect(seen).toHaveLength(0);
    const about = await handle(new Request(`${RELAY}/`), {}, fetcher);
    expect(await about.text()).toContain("Forwarded to the gateway: the content type and the sealed bytes.");
  });

  it("limits each address, and does not pass on answers that are not sealed", async () => {
    const limited = upstream(() => new Response(""));
    const keys: string[] = [];
    const limiter = { limit: async ({ key }: { key: string }) => (keys.push(key), { success: false }) };
    const refused = await handle(sealed("message/ohttp-req", { "cf-connecting-ip": "198.51.100.2" }), { LIMITER: limiter }, limited.fetcher);
    expect(refused.status).toBe(429);
    expect(keys).toEqual(["198.51.100.2"]);
    expect(limited.seen).toHaveLength(0);

    const html = upstream(() => new Response("<html>", { headers: { "content-type": "text/html" } }));
    expect((await handle(sealed("message/ohttp-req"), {}, html.fetcher)).status).toBe(502);
  });

  it("serves the gateway's public keys with only their media type", async () => {
    const { seen, fetcher } = upstream(() => new Response(new Uint8Array([0, 1]), { headers: { "content-type": "application/ohttp-keys", "x-vercel-id": "x" } }));
    const response = await handle(new Request(`${RELAY}/ohttp-keys`), { GATEWAY_ORIGIN: GATEWAY }, fetcher);
    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toBe("application/ohttp-keys");
    expect(response.headers.get("x-vercel-id")).toBeNull();
    expect(seen[0]!.url).toBe(`${GATEWAY}/v1/ohttp/keys`);

    const wrong = upstream(() => new Response("{}", { headers: { "content-type": "application/json" } }));
    expect((await handle(new Request(`${RELAY}/token-keys`), {}, wrong.fetcher)).status).toBe(502);
  });
});
