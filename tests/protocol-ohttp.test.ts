import { describe, expect, it } from "vitest";
import { ResponseEncoder, ResponseParser, decodeRequest, decodeResponse, encodeRequest, encodeResponse, type ResponseEvent } from "../sdk/src/protocol/bhttp.js";
import { GatewayKey, ObliviousClient, decodeKeyConfigs, encodeKeyConfig, encodeKeyConfigs } from "../sdk/src/protocol/ohttp.js";
import { ByteQueue, concat, encodeVarint } from "../sdk/src/protocol/wire.js";

const hex = (value: string) => Uint8Array.from(Buffer.from(value.replace(/\s+/g, ""), "hex"));
const toHex = (value: Uint8Array) => Buffer.from(value).toString("hex");
const text = (value: string) => new TextEncoder().encode(value);

/** RFC 9458 Appendix A. */
const vector = {
  serverSecret: "3c168975674b2fa8e465970b79c8dcf09f1c741626480bd4c6162fc5b6a98e1a",
  keyConfig: "01002031e1f05a740102115220e9af918f738674aec95f54db6e04eb705aae8e79815500080001000100010003",
  request: "00034745540568747470730b6578616d706c652e636f6d012f",
  ephemeralSecret: "bc51d5e930bda26589890ac7032f70ad12e4ecb37abb1b65b1256c9c48999c73",
  ephemeralPublic: "4b28f881333e7c164ffc499ad9796f877f4e1051ee6d31bad19dec96c208b472",
  encapsulatedRequest:
    "010020000100014b28f881333e7c164ffc499ad9796f877f4e1051ee6d31bad19dec96c208b4726374e469135906992e1268c594d2a10c695d858c40a026e7965e7d86b83dd440b2c0185204b4d63525",
  response: "0140c8",
  responseNonce: "c789e7151fcba46158ca84b04464910d",
  encapsulatedResponse: "c789e7151fcba46158ca84b04464910d86f9013e404feea014e7be4a441f234f857fbd",
};

describe("QUIC varints", () => {
  it("round-trip every length class", () => {
    for (const value of [0, 63, 64, 16_383, 16_384, 1_073_741_823, 1_073_741_824, Number.MAX_SAFE_INTEGER]) {
      const queue = new ByteQueue();
      queue.push(encodeVarint(value));
      expect(queue.varint()).toBe(BigInt(value));
      expect(queue.length).toBe(0);
    }
    expect(toHex(encodeVarint(200))).toBe("40c8");
  });

  it("wait for bytes that have not arrived", () => {
    const queue = new ByteQueue();
    queue.push(Uint8Array.of(0x80, 0x00));
    expect(queue.varint()).toBeNull();
    queue.push(Uint8Array.of(0x01, 0x00));
    expect(queue.varint()).toBe(256n);
  });
});

describe("Binary HTTP (RFC 9292)", () => {
  it("decodes the RFC 9458 example request, whose trailing sections are cut off", () => {
    const request = decodeRequest(hex(vector.request));
    expect(request).toMatchObject({ method: "GET", scheme: "https", authority: "example.com", path: "/", headers: [], trailers: [] });
    expect(request.body.byteLength).toBe(0);
  });

  it("round-trips a request with headers, a body and padding", () => {
    const json = JSON.stringify({ model: "m", messages: [] });
    const encoded = encodeRequest({
      method: "POST",
      scheme: "https",
      authority: "api.zknight.run",
      path: "/v1/messages",
      headers: [["Content-Type", "application/json"], ["zknight-tokens", "abc"]],
      body: text(json),
    });
    const decoded = decodeRequest(concat([encoded, new Uint8Array(5)]));
    expect(decoded.headers).toEqual([["content-type", "application/json"], ["zknight-tokens", "abc"]]);
    expect(Buffer.from(decoded.body).toString()).toBe(json);
  });

  it("refuses data after a complete message other than padding", () => {
    const encoded = encodeRequest({ method: "GET", scheme: "https", authority: "a", path: "/", headers: [], body: new Uint8Array(0) });
    expect(() => decodeRequest(concat([encoded, Uint8Array.of(1)]))).toThrow();
  });

  it("streams an indeterminate-length response with trailers, byte by byte", () => {
    const encoder = new ResponseEncoder();
    const wire = concat([
      encoder.head(200, [["content-type", "text/event-stream"]]),
      encoder.chunk(text("data: one\n\n")),
      encoder.chunk(new Uint8Array(0)),
      encoder.chunk(text("data: two\n\n")),
      encoder.end([["zknight-change", "c2lnbmF0dXJlcw"]]),
    ]);
    const parser = new ResponseParser();
    const events: ResponseEvent[] = [];
    for (const byte of wire) events.push(...parser.push(Uint8Array.of(byte)));
    events.push(...parser.finish());
    expect(events.map(event => event.type)).toEqual(["head", "data", "data", "end"]);
    expect(events.at(-1)).toEqual({ type: "end", trailers: [["zknight-change", "c2lnbmF0dXJlcw"]] });
  });

  it("decodes known-length responses, including the RFC example", () => {
    expect(decodeResponse(hex(vector.response))).toMatchObject({ status: 200, headers: [], trailers: [] });
    const whole = decodeResponse(encodeResponse(404, [["content-type", "application/json"]], text("{}")));
    expect(whole.status).toBe(404);
    expect(Buffer.from(whole.body).toString()).toBe("{}");
  });
});

describe("Oblivious HTTP (RFC 9458)", () => {
  it("reproduces the RFC 9458 key configuration, request and response byte for byte", async () => {
    const raw = hex(vector.keyConfig);
    const [config] = decodeKeyConfigs(concat([Uint8Array.of(0, raw.byteLength), raw]));
    expect(config).toBeDefined();
    expect(toHex(encodeKeyConfig(config!))).toBe(vector.keyConfig);

    const client = new ObliviousClient(config!);
    const ephemeral = await ObliviousClient.ephemeral(hex(vector.ephemeralSecret), hex(vector.ephemeralPublic));
    const sealed = await client.seal(hex(vector.request), false, ephemeral);
    expect(toHex(sealed.body)).toBe(vector.encapsulatedRequest);

    const gateway = await GatewayKey.fromRawKeys(1, hex(vector.serverSecret), config!.publicKey);
    const opened = await gateway.open(sealed.body, false, hex(vector.responseNonce));
    expect(toHex(opened.request)).toBe(vector.request);
    const response = opened.response.whole(hex(vector.response));
    expect(toHex(response)).toBe(vector.encapsulatedResponse);
    expect(toHex(sealed.openWhole(response))).toBe(vector.response);
  });

  it("serves its own key configuration list", async () => {
    const key = await GatewayKey.fromSeed(7, new Uint8Array(32).fill(9));
    const [config] = decodeKeyConfigs(encodeKeyConfigs([key.config()]));
    expect(config?.keyId).toBe(7);
    expect(toHex(config!.publicKey)).toBe(toHex(key.publicKey));
  });

  it("round-trips a chunked request and a streamed chunked response", async () => {
    const key = await GatewayKey.fromSeed(1, new Uint8Array(32).fill(3));
    const client = new ObliviousClient(key.config());
    const request = encodeRequest({ method: "POST", scheme: "https", authority: "api.zknight.run", path: "/v1/chat/completions", headers: [], body: new Uint8Array(40_000).fill(65) });
    const sealed = await client.seal(request, true);
    const opened = await key.open(sealed.body, true);
    expect(toHex(opened.request)).toBe(toHex(request));

    const sealer = opened.response;
    const wire = concat([sealer.start(), sealer.chunk(text("first")), sealer.chunk(new Uint8Array(50_000).fill(66)), sealer.final(text("last"))]);
    const opener = sealed.opener();
    const plain: Uint8Array[] = [];
    for (let offset = 0; offset < wire.byteLength; offset += 997) plain.push(...opener.push(wire.subarray(offset, offset + 997)));
    plain.push(opener.end());
    expect(Buffer.from(concat(plain)).toString()).toBe(`first${"B".repeat(50_000)}last`);
  });

  it("rejects a tampered request, a wrong key ID and a response cut before its final chunk", async () => {
    const key = await GatewayKey.fromSeed(1, new Uint8Array(32).fill(4));
    const sealed = await new ObliviousClient(key.config()).seal(Uint8Array.of(0, 1, 2), true);
    const tampered = sealed.body.slice();
    tampered[tampered.byteLength - 1]! ^= 1;
    await expect(key.open(tampered, true)).rejects.toThrow(/authentication/);
    const other = sealed.body.slice();
    other[0] = 2;
    await expect(key.open(other, true)).rejects.toThrow(/key ID/);

    const opened = await key.open(sealed.body, true);
    const opener = sealed.opener();
    opener.push(concat([opened.response.start(), opened.response.chunk(Uint8Array.of(1, 2, 3))]));
    expect(() => opener.end()).toThrow(/final chunk/);
  });

  it("refuses to open a chunked request as a whole one, so the two formats cannot be confused", async () => {
    const key = await GatewayKey.fromSeed(1, new Uint8Array(32).fill(5));
    const sealed = await new ObliviousClient(key.config()).seal(Uint8Array.of(1), true);
    await expect(key.open(sealed.body, false)).rejects.toThrow();
  });
});
