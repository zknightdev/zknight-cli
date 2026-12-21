import { generateKeyPairSync, type KeyObject } from "node:crypto";
import { TOKEN_TYPES, Token as LibToken, TokenChallenge, publicVerif } from "@cloudflare/privacypass-ts";
import { beforeAll, describe, expect, it } from "vitest";
import { BlindRsaError, blindSign, rsaPublicKey, verifySignature, type RsaPublicKey } from "../sdk/src/protocol/blind-rsa.js";
import {
  CHALLENGE_DIGEST, DENOMINATIONS, TOKEN_BYTES, TOKEN_REQUEST_BYTES, assignChange, changePlan, decodeList, decodeToken, decodeTokenRequest,
  denominationsFor, directoryOf, encodeChallenge, encodeList, encodeTokenRequest, finishToken, parseDirectory, prepareToken, tokenInput,
  truncatedKeyId, type IssuerKey,
} from "../sdk/src/protocol/tokens.js";

const { BlindRSAMode, Client, Origin, TokenRequest: LibTokenRequest, TokenResponse, getPublicKeyBytes } = publicVerif;

type Pair = { privateKey: KeyObject; publicKey: RsaPublicKey };
const pair = (): Pair => {
  const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048, publicExponent: 65537 });
  return { privateKey, publicKey: rsaPublicKey(privateKey) };
};
const webKey = (key: RsaPublicKey) =>
  crypto.subtle.importKey("spki", key.key.export({ type: "spki", format: "der" }), { name: "RSA-PSS", hash: "SHA-384" }, true, ["verify"]);

let a: Pair;
let b: Pair;
beforeAll(() => {
  a = pair();
  b = pair();
});

describe("token challenge and key IDs (RFC 9578)", () => {
  it("encodes the challenge as the reference library does", () => {
    const reference = new TokenChallenge(2, "api.zknight.run", new Uint8Array(0), ["api.zknight.run"]).serialize();
    expect(Buffer.from(encodeChallenge()).toString("hex")).toBe(Buffer.from(reference).toString("hex"));
    expect(CHALLENGE_DIGEST.byteLength).toBe(32);
  });

  it("publishes the RSASSA-PSS SubjectPublicKeyInfo the reference library computes, and reads it back", async () => {
    const reference = new Uint8Array(await getPublicKeyBytes(await webKey(a.publicKey)));
    expect(Buffer.from(a.publicKey.spki).equals(Buffer.from(reference))).toBe(true);
    const parsed = rsaPublicKey(a.publicKey.spki);
    expect(parsed.n).toBe(a.publicKey.n);
    expect(Buffer.from(parsed.id).equals(Buffer.from(a.publicKey.id))).toBe(true);
    expect(() => rsaPublicKey(a.publicKey.key.export({ type: "spki", format: "der" }))).toThrow(BlindRsaError);
  });
});

describe("blind RSA issuance (RFC 9474, PSS deterministic)", () => {
  const key = (): IssuerKey => ({ denomination: 3, publicKey: a.publicKey });

  it("issues a token the reference library verifies", async () => {
    const pending = prepareToken(key());
    expect(pending.request.byteLength).toBe(TOKEN_REQUEST_BYTES);
    const request = decodeTokenRequest(pending.request);
    expect(request.truncatedKeyId).toBe(truncatedKeyId(key()));
    const token = finishToken(key(), pending, blindSign(a.privateKey, a.publicKey, request.blindedMessage));
    expect(token.byteLength).toBe(TOKEN_BYTES);

    const libToken = LibToken.deserialize(TOKEN_TYPES.BLIND_RSA, token);
    expect(await new Origin(BlindRSAMode.PSS, ["api.zknight.run"]).verify(libToken, await webKey(a.publicKey))).toBe(true);
  });

  it("signs the reference library's requests, and accepts the tokens it finishes", async () => {
    const challenge = new TokenChallenge(2, "api.zknight.run", new Uint8Array(0), ["api.zknight.run"]);
    const client = new Client(BlindRSAMode.PSS);
    const request = await client.createTokenRequest(challenge, a.publicKey.spki);
    const ours = decodeTokenRequest(request.serialize());
    const libToken = await client.finalize(new TokenResponse(blindSign(a.privateKey, a.publicKey, ours.blindedMessage)));

    const token = decodeToken(libToken.serialize());
    expect(Buffer.from(token.challengeDigest).equals(Buffer.from(CHALLENGE_DIGEST))).toBe(true);
    expect(verifySignature(a.publicKey, tokenInput(token.nonce, token.keyId), token.authenticator)).toBe(true);
    expect(LibTokenRequest.deserialize(TOKEN_TYPES.BLIND_RSA, encodeTokenRequest(ours)).blindedMsg.byteLength).toBe(256);
  });

  it("rejects a tampered token, another key's token and a forged blind signature", () => {
    const pending = prepareToken(key());
    const blindSignature = blindSign(a.privateKey, a.publicKey, decodeTokenRequest(pending.request).blindedMessage);
    const token = decodeToken(finishToken(key(), pending, blindSignature));
    const input = tokenInput(token.nonce, token.keyId);
    expect(verifySignature(b.publicKey, input, token.authenticator)).toBe(false);
    const flipped = token.authenticator.slice();
    flipped[100]! ^= 1;
    expect(verifySignature(a.publicKey, input, flipped)).toBe(false);
    expect(verifySignature(a.publicKey, tokenInput(new Uint8Array(32), token.keyId), token.authenticator)).toBe(false);

    const forged = blindSignature.slice();
    forged[200]! ^= 1;
    expect(() => finishToken(key(), pending, forged)).toThrow(BlindRsaError);
    expect(() => finishToken({ denomination: 3, publicKey: b.publicKey }, pending, blindSignature)).toThrow(BlindRsaError);
  });

  it("refuses to sign a value outside the modulus", () => {
    expect(() => blindSign(a.privateKey, a.publicKey, new Uint8Array(256).fill(0xff))).toThrow(BlindRsaError);
    expect(() => blindSign(a.privateKey, a.publicKey, new Uint8Array(255))).toThrow(BlindRsaError);
  });

  it("blinds the same message differently each time", () => {
    const message = tokenInput(new Uint8Array(32), a.publicKey.id);
    const first = prepareToken(key()), second = prepareToken(key());
    expect(Buffer.from(first.request).equals(Buffer.from(second.request))).toBe(false);
    expect(message.byteLength).toBe(98);
  });
});

describe("denominations and change", () => {
  const sum = (denominations: number[]) => denominations.reduce((total, k) => total + (1n << BigInt(k)), 0n);

  it("splits any amount exactly", () => {
    for (const units of [0n, 1n, 2n, 3n, 50_000n, 65_535n, 65_536n, 65_537n, 200_001n]) expect(sum(denominationsFor(units))).toBe(units);
    expect(denominationsFor(65_536n * 3n + 5n)).toEqual([16, 16, 16, 2, 0]);
  });

  it("pays out any change up to the redeemed value from the change plan", () => {
    for (const redeemed of [1n, 7n, 1_000n, 50_000n, 65_535n, 65_536n, 131_072n, 300_000n]) {
      const plan = changePlan(redeemed);
      for (const change of [0n, 1n, redeemed / 3n, redeemed - 1n, redeemed]) {
        const chosen = assignChange(change, plan);
        expect(sum(chosen.map(index => plan[index]!))).toBe(change);
        expect(new Set(chosen).size).toBe(chosen.length);
      }
    }
  });

  it("pays out only what the client asked to receive", () => {
    expect(assignChange(5n, [2])).toEqual([0]);
    expect(assignChange(5n, [])).toEqual([]);
  });
});

describe("header lists and the issuer directory", () => {
  it("round-trips base64url lists and refuses wrong sizes or too many items", () => {
    const items = [new Uint8Array(4).fill(1), new Uint8Array(4).fill(2)];
    expect(decodeList(encodeList(items), 4, 2).map(item => item[0])).toEqual([1, 2]);
    expect(() => decodeList(encodeList(items), 5, 2)).toThrow();
    expect(() => decodeList(encodeList(items), 4, 1)).toThrow();
    expect(() => decodeList("not base64!", 4, 2)).toThrow();
  });

  it("parses its own directory and refuses an incomplete one", () => {
    const keys: IssuerKey[] = [];
    const seen = new Set<number>();
    while (keys.length < DENOMINATIONS) {
      const { publicKey } = pair();
      const candidate = { denomination: keys.length, publicKey };
      if (seen.has(truncatedKeyId(candidate))) continue;
      seen.add(truncatedKeyId(candidate));
      keys.push(candidate);
    }
    const directory = directoryOf(keys, "https://api.zknight.run/v1/tokens");
    expect(directory["token-keys"][0]!["token-key"].length % 4).toBe(0);
    const parsed = parseDirectory(JSON.parse(JSON.stringify(directory)));
    expect(parsed.map(key => key.denomination)).toEqual([...Array(DENOMINATIONS).keys()]);
    expect(() => parseDirectory({ ...directory, "token-keys": directory["token-keys"].slice(1) })).toThrow();
    const wrongValue = structuredClone(directory);
    wrongValue["token-keys"][2]!["zknight-value-nanos"] = "1";
    expect(() => parseDirectory(wrongValue)).toThrow();
  }, 30_000);
});
