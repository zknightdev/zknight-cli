// Copied from zknight-app src/gateway/privacy/tokens.ts: the gateway runs the same code. Keep the two in step.
/**
 * ZKnight credit tokens: Privacy Pass publicly verifiable tokens (RFC 9578, token type 0x0002, blind RSA from
 * RFC 9474). An organization buys tokens with its credits; the issuer signs blinded token requests, so it cannot tell
 * later which purchase a token came from. The gateway accepts a token as payment for one request and records its
 * nonce so it is spent once. Change comes back as new tokens, signed from blinded requests the client sends along.
 *
 * Token values are powers of two of one unit (0.0001 USD), one issuer key per denomination. Pure code apart from
 * node:crypto, shared with the open-source ZKnight CLI.
 */
import { createHash, randomBytes } from "node:crypto";
import { MODULUS_BYTES, blind, finalize, rsaPublicKey, type RsaPublicKey } from "./blind-rsa.js";

export const TOKEN_TYPE = 0x0002;
export const ISSUER_NAME = "api.zknight.run";
export const ORIGIN_NAME = "api.zknight.run";
/** One unit: 0.0001 USD in nanodollars. The smallest token is worth one unit. */
export const UNIT_NANOS = 100_000n;
/** Denominations 0 to 16: 2^k units each, from 0.0001 USD to 6.5536 USD. */
export const DENOMINATIONS = 17;
export const TOP_DENOMINATION = DENOMINATIONS - 1;
const NONCE_BYTES = 32;
const DIGEST_BYTES = 32;
/** token_type, nonce, challenge_digest, token_key_id, authenticator. */
export const TOKEN_BYTES = 2 + NONCE_BYTES + DIGEST_BYTES + DIGEST_BYTES + MODULUS_BYTES;
/** token_type, truncated_token_key_id, blinded_msg. */
export const TOKEN_REQUEST_BYTES = 2 + 1 + MODULUS_BYTES;

export const tokenLimits = {
  /** Tokens one request may spend. */
  perRequest: 64,
  /** Blinded change requests one request may send. */
  changeRequests: 64,
  /** Token requests one purchase may carry. */
  perPurchase: 64,
} as const;

/** Headers inside an Oblivious HTTP request that carry tokens. Never accepted outside one. */
export const tokenHeaders = {
  /** Comma-separated base64url tokens to spend. */
  tokens: "zknight-tokens",
  /** Comma-separated base64url TokenRequests for the change. */
  change: "zknight-change-requests",
  /** A base64url 32-byte secret; its SHA-256 names the redemption when the client collects its change. */
  claim: "zknight-claim",
} as const;

export const valueNanos = (denomination: number): bigint => UNIT_NANOS << BigInt(denomination);

export class TokenFormatError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "TokenFormatError";
  }
}

const sha256 = (...parts: Uint8Array[]) => {
  const hash = createHash("sha256");
  for (const part of parts) hash.update(part);
  return new Uint8Array(hash.digest());
};
const u16 = (value: number) => Uint8Array.of((value >> 8) & 0xff, value & 0xff);
const bytesEqual = (a: Uint8Array, b: Uint8Array) => a.byteLength === b.byteLength && Buffer.from(a).equals(Buffer.from(b));

/**
 * The TokenChallenge every ZKnight token answers (RFC 9577 section 2.1): type 2, issuer api.zknight.run, an empty
 * redemption context and the origin api.zknight.run. Every token carries the same challenge, so the challenge says
 * nothing about who spends it.
 */
export function encodeChallenge(): Uint8Array {
  const issuer = new TextEncoder().encode(ISSUER_NAME);
  const origin = new TextEncoder().encode(ORIGIN_NAME);
  return new Uint8Array(Buffer.concat([u16(TOKEN_TYPE), u16(issuer.byteLength), issuer, Uint8Array.of(0), u16(origin.byteLength), origin]));
}

export const CHALLENGE_DIGEST = sha256(encodeChallenge());

/** The message the issuer's key signs: token_type, nonce, challenge_digest, token_key_id (RFC 9578 section 5.1). */
export function tokenInput(nonce: Uint8Array, keyId: Uint8Array): Uint8Array {
  return new Uint8Array(Buffer.concat([u16(TOKEN_TYPE), nonce, CHALLENGE_DIGEST, keyId]));
}

export type Token = { nonce: Uint8Array; challengeDigest: Uint8Array; keyId: Uint8Array; authenticator: Uint8Array };

export function encodeToken(token: Token): Uint8Array {
  return new Uint8Array(Buffer.concat([u16(TOKEN_TYPE), token.nonce, token.challengeDigest, token.keyId, token.authenticator]));
}

export function decodeToken(bytes: Uint8Array): Token {
  if (bytes.byteLength !== TOKEN_BYTES) throw new TokenFormatError("a token is 354 bytes");
  if (bytes[0] !== 0 || bytes[1] !== TOKEN_TYPE) throw new TokenFormatError("not a type 2 token");
  let offset = 2;
  const take = (length: number) => bytes.slice(offset, (offset += length));
  return { nonce: take(NONCE_BYTES), challengeDigest: take(DIGEST_BYTES), keyId: take(DIGEST_BYTES), authenticator: take(MODULUS_BYTES) };
}

export type TokenRequest = { truncatedKeyId: number; blindedMessage: Uint8Array };

export function encodeTokenRequest(request: TokenRequest): Uint8Array {
  return new Uint8Array(Buffer.concat([u16(TOKEN_TYPE), Uint8Array.of(request.truncatedKeyId), request.blindedMessage]));
}

export function decodeTokenRequest(bytes: Uint8Array): TokenRequest {
  if (bytes.byteLength !== TOKEN_REQUEST_BYTES) throw new TokenFormatError("a token request is 259 bytes");
  if (bytes[0] !== 0 || bytes[1] !== TOKEN_TYPE) throw new TokenFormatError("not a type 2 token request");
  return { truncatedKeyId: bytes[2]!, blindedMessage: bytes.slice(3) };
}

/** One issuer key: the denomination it signs and its public key. */
export type IssuerKey = { denomination: number; publicKey: RsaPublicKey };

export const truncatedKeyId = (key: IssuerKey) => key.publicKey.id[key.publicKey.id.byteLength - 1]!;

/** The client's half of a token in issuance: the request to send and the secret state to finish it. */
export type PendingToken = { denomination: number; nonce: Uint8Array; inverse: Uint8Array; request: Uint8Array };

export function prepareToken(key: IssuerKey): PendingToken {
  const nonce = new Uint8Array(randomBytes(NONCE_BYTES));
  const { blindedMessage, inverse } = blind(key.publicKey, tokenInput(nonce, key.publicKey.id));
  return { denomination: key.denomination, nonce, inverse, request: encodeTokenRequest({ truncatedKeyId: truncatedKeyId(key), blindedMessage }) };
}

/** Unblinds the issuer's answer into a spendable token, checking its signature. */
export function finishToken(key: IssuerKey, pending: PendingToken, blindSignature: Uint8Array): Uint8Array {
  const input = tokenInput(pending.nonce, key.publicKey.id);
  const authenticator = finalize(key.publicKey, input, blindSignature, pending.inverse);
  return encodeToken({ nonce: pending.nonce, challengeDigest: CHALLENGE_DIGEST, keyId: key.publicKey.id, authenticator });
}

export const sameBytes = bytesEqual;

/** Units as tokens: as many top-denomination tokens as fit, then the binary digits of the rest. */
export function denominationsFor(units: bigint): number[] {
  if (units < 0n) throw new TokenFormatError("negative amount");
  const out: number[] = [];
  const top = 1n << BigInt(TOP_DENOMINATION);
  for (let i = 0n; i < units / top; i++) out.push(TOP_DENOMINATION);
  const rest = units % top;
  for (let k = TOP_DENOMINATION - 1; k >= 0; k--) if (rest & (1n << BigInt(k))) out.push(k);
  return out;
}

/**
 * The change requests a client sends with tokens worth `redeemedUnits`: one per denomination up to the largest that
 * fits, plus extra top-denomination ones, so any change up to the redeemed value can be paid out exactly.
 */
export function changePlan(redeemedUnits: bigint): number[] {
  const out: number[] = [];
  const top = 1n << BigInt(TOP_DENOMINATION);
  for (let k = 0; k < TOP_DENOMINATION && 1n << BigInt(k) <= redeemedUnits; k++) out.push(k);
  for (let i = 0n; i < redeemedUnits / top; i++) out.push(TOP_DENOMINATION);
  return out;
}

/**
 * Which of the client's change requests the issuer signs for `changeUnits`: largest denominations first, each request
 * used once. Change the requests cannot express is not paid out.
 */
export function assignChange(changeUnits: bigint, requested: readonly number[]): number[] {
  const free = requested.map((denomination, index) => ({ denomination, index })).sort((a, b) => b.denomination - a.denomination);
  const chosen: number[] = [];
  let left = changeUnits;
  for (const request of free) {
    const value = 1n << BigInt(request.denomination);
    if (value <= left) {
      chosen.push(request.index);
      left -= value;
    }
  }
  return chosen.sort((a, b) => a - b);
}

const BASE64URL = /^[A-Za-z0-9_-]+={0,2}$/;

export const toBase64Url = (bytes: Uint8Array) => Buffer.from(bytes).toString("base64url");

/** Strict base64url (padding allowed) of exactly `size` bytes. */
export function fromBase64Url(value: string, size?: number): Uint8Array {
  if (!BASE64URL.test(value)) throw new TokenFormatError("not base64url");
  const bytes = new Uint8Array(Buffer.from(value, "base64url"));
  if (size !== undefined && bytes.byteLength !== size) throw new TokenFormatError(`expected ${size} bytes`);
  return bytes;
}

/** A comma-separated list of base64url items, each of `size` bytes, at most `max` of them. */
export function decodeList(value: string, size: number, max: number): Uint8Array[] {
  const items = value.split(",").map(item => item.trim()).filter(Boolean);
  if (items.length > max) throw new TokenFormatError(`at most ${max} items`);
  return items.map(item => fromBase64Url(item, size));
}

export const encodeList = (items: readonly Uint8Array[]) => items.map(toBase64Url).join(",");

/** The issuer directory (RFC 9578 section 4), with each key's denomination as an extension field. */
export type IssuerDirectory = {
  "issuer-request-uri": string;
  "token-keys": { "token-type": number; "token-key": string; "not-before"?: number; "zknight-denomination": number; "zknight-value-nanos": string }[];
};

/** The base64url encoding with padding the directory uses for keys. */
export function paddedBase64Url(bytes: Uint8Array): string {
  const plain = toBase64Url(bytes);
  return plain + "=".repeat((4 - (plain.length % 4)) % 4);
}

export function directoryOf(keys: readonly IssuerKey[], requestUri: string, notBefore?: number): IssuerDirectory {
  return {
    "issuer-request-uri": requestUri,
    "token-keys": keys.map(key => ({
      "token-type": TOKEN_TYPE,
      "token-key": paddedBase64Url(key.publicKey.spki),
      ...(notBefore !== undefined ? { "not-before": notBefore } : {}),
      "zknight-denomination": key.denomination,
      "zknight-value-nanos": valueNanos(key.denomination).toString(),
    })),
  };
}

/** Reads and checks a directory: every denomination once, values as published, distinct truncated key IDs. */
export function parseDirectory(input: unknown): IssuerKey[] {
  const directory = input as Partial<IssuerDirectory> | null;
  if (!directory || !Array.isArray(directory["token-keys"])) throw new TokenFormatError("not an issuer directory");
  const keys: IssuerKey[] = [];
  for (const entry of directory["token-keys"]) {
    if (entry?.["token-type"] !== TOKEN_TYPE || typeof entry["token-key"] !== "string") continue;
    const denomination = entry["zknight-denomination"];
    if (!Number.isInteger(denomination) || denomination < 0 || denomination >= DENOMINATIONS) throw new TokenFormatError("bad denomination");
    if (entry["zknight-value-nanos"] !== valueNanos(denomination).toString()) throw new TokenFormatError("value does not match the denomination");
    keys.push({ denomination, publicKey: rsaPublicKey(fromBase64Url(entry["token-key"])) });
  }
  const denominations = new Set(keys.map(key => key.denomination));
  const truncated = new Set(keys.map(truncatedKeyId));
  if (keys.length !== DENOMINATIONS || denominations.size !== DENOMINATIONS || truncated.size !== DENOMINATIONS) {
    throw new TokenFormatError("the directory must list one key per denomination with distinct key IDs");
  }
  return keys.sort((a, b) => a.denomination - b.denomination);
}
