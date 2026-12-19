// Copied from zknight-app src/gateway/privacy/ohttp.ts: the gateway runs the same code. Keep the two in step.
/**
 * Oblivious HTTP (RFC 9458) and its chunked variant (draft-ietf-ohai-chunked-ohttp-08), with one HPKE suite:
 * DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and AES-128-GCM. The gateway opens requests and seals responses; the client
 * does the reverse. A relay in between sees only these sealed bytes. Pure code apart from node:crypto, shared with the
 * open-source ZKnight CLI.
 */
import { createCipheriv, createDecipheriv, createHmac, randomBytes } from "node:crypto";
import { Aes128Gcm, CipherSuite, HkdfSha256 } from "@hpke/core";
import { DhkemX25519HkdfSha256 } from "@hpke/dhkem-x25519";
import { ByteQueue, WireError, concat, encodeVarint, utf8 } from "./wire.js";

export const KEM_X25519_SHA256 = 0x0020;
export const KDF_HKDF_SHA256 = 0x0001;
export const AEAD_AES_128_GCM = 0x0001;
const Nn = 12, Nk = 16, Nt = 16, Nenc = 32;
const ENTROPY = Math.max(Nn, Nk);
/** Plaintext per chunk this implementation sends. Receivers must accept at least this much (draft section 3). */
export const CHUNK_SIZE = 16_384;

export const mediaTypes = {
  keys: "application/ohttp-keys",
  request: "message/ohttp-req",
  response: "message/ohttp-res",
  chunkedRequest: "message/ohttp-chunked-req",
  chunkedResponse: "message/ohttp-chunked-res",
} as const;

const labels = {
  request: "message/bhttp request",
  response: "message/bhttp response",
  chunkedRequest: "message/bhttp chunked request",
  chunkedResponse: "message/bhttp chunked response",
};
const FINAL = utf8.encode("final");
const EMPTY = new Uint8Array(0);

export type KeyConfig = { keyId: number; kemId: number; publicKey: Uint8Array; suites: { kdfId: number; aeadId: number }[] };

type Exporter = { export(exporterContext: ArrayBuffer, length: number): Promise<ArrayBuffer> };

let cachedSuite: CipherSuite | undefined;
function hpke(): CipherSuite {
  cachedSuite ??= new CipherSuite({ kem: new DhkemX25519HkdfSha256(), kdf: new HkdfSha256(), aead: new Aes128Gcm() });
  return cachedSuite;
}

const u16 = (value: number) => Uint8Array.of((value >> 8) & 0xff, value & 0xff);
const bytes = (buffer: ArrayBuffer | Uint8Array) => (buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer));
const arrayBuffer = (data: Uint8Array) => data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength) as ArrayBuffer;

/** One key configuration (RFC 9458 section 3.1). */
export function encodeKeyConfig(config: KeyConfig): Uint8Array {
  const algorithms = concat(config.suites.map(suite => concat([u16(suite.kdfId), u16(suite.aeadId)])));
  return concat([Uint8Array.of(config.keyId), u16(config.kemId), config.publicKey, u16(algorithms.byteLength), algorithms]);
}

/** The application/ohttp-keys format: each configuration prefixed with its two-byte length (section 3.2). */
export function encodeKeyConfigs(configs: readonly KeyConfig[]): Uint8Array {
  return concat(configs.map(config => {
    const encoded = encodeKeyConfig(config);
    return concat([u16(encoded.byteLength), encoded]);
  }));
}

/** Parses application/ohttp-keys, keeping the configurations this implementation can use. */
export function decodeKeyConfigs(data: Uint8Array): KeyConfig[] {
  const configs: KeyConfig[] = [];
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  let offset = 0;
  while (offset < data.byteLength) {
    if (offset + 2 > data.byteLength) throw new WireError("truncated key configuration list");
    const end = offset + 2 + view.getUint16(offset);
    if (end > data.byteLength || end - offset < 7) throw new WireError("truncated key configuration");
    const keyId = data[offset + 2]!;
    const kemId = view.getUint16(offset + 3);
    offset += 5;
    if (kemId !== KEM_X25519_SHA256) {
      offset = end;
      continue;
    }
    const publicKey = data.slice(offset, offset + 32);
    offset += 32;
    const algorithmsLength = view.getUint16(offset);
    offset += 2;
    if (offset + algorithmsLength !== end || algorithmsLength % 4) throw new WireError("malformed key configuration");
    const suites: KeyConfig["suites"] = [];
    for (; offset < end; offset += 4) suites.push({ kdfId: view.getUint16(offset), aeadId: view.getUint16(offset + 2) });
    configs.push({ keyId, kemId, publicKey, suites });
  }
  return configs;
}

const header = (keyId: number) => concat([Uint8Array.of(keyId), u16(KEM_X25519_SHA256), u16(KDF_HKDF_SHA256), u16(AEAD_AES_128_GCM)]);
const infoFor = (label: string, hdr: Uint8Array) => concat([utf8.encode(label), Uint8Array.of(0), hdr]);

const hmac = (key: Uint8Array, data: Uint8Array) => new Uint8Array(createHmac("sha256", key).update(data).digest());
/** HKDF-Expand for lengths up to one SHA-256 block, which is all this suite needs. */
const expand = (prk: Uint8Array, info: string, length: number) => hmac(prk, concat([utf8.encode(info), Uint8Array.of(1)])).slice(0, length);

function seal(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, plaintext: Uint8Array): Uint8Array {
  const cipher = createCipheriv("aes-128-gcm", key, nonce);
  cipher.setAAD(aad);
  return concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
}

function open(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, sealed: Uint8Array): Uint8Array {
  if (sealed.byteLength < Nt) throw new WireError("sealed chunk too short");
  const decipher = createDecipheriv("aes-128-gcm", key, nonce);
  decipher.setAAD(aad);
  decipher.setAuthTag(sealed.subarray(sealed.byteLength - Nt));
  try {
    return concat([decipher.update(sealed.subarray(0, sealed.byteLength - Nt)), decipher.final()]);
  } catch {
    throw new WireError("response failed authentication");
  }
}

/** The AEAD nonce XORed with the chunk counter, encoded big-endian in Nn bytes. */
function chunkNonce(base: Uint8Array, counter: number): Uint8Array {
  const nonce = base.slice();
  let value = counter;
  for (let i = Nn - 1; i >= 0 && value > 0; i--) {
    nonce[i]! ^= value & 0xff;
    value = Math.floor(value / 256);
  }
  return nonce;
}

/** The response key and nonce both sides derive from the request's HPKE context (RFC 9458 section 4.4). */
function responseKeys(secret: Uint8Array, enc: Uint8Array, responseNonce: Uint8Array) {
  const prk = hmac(concat([enc, responseNonce]), secret);
  return { key: expand(prk, "key", Nk), nonce: expand(prk, "nonce", Nn) };
}

async function exportSecret(context: Exporter, chunked: boolean): Promise<Uint8Array> {
  return bytes(await context.export(arrayBuffer(utf8.encode(chunked ? labels.chunkedResponse : labels.response)), ENTROPY));
}

/** Seals a response, whole or as a stream of chunks, for the client that sent one request. */
export class ResponseSealer {
  private counter = 0;
  private finished = false;

  private constructor(readonly chunked: boolean, private readonly responseNonce: Uint8Array, private readonly key: Uint8Array, private readonly nonce: Uint8Array) {}

  static async create(context: Exporter, enc: Uint8Array, chunked: boolean, responseNonce: Uint8Array = new Uint8Array(randomBytes(ENTROPY))) {
    const { key, nonce } = responseKeys(await exportSecret(context, chunked), enc, responseNonce);
    return new ResponseSealer(chunked, responseNonce, key, nonce);
  }

  get contentType(): string {
    return this.chunked ? mediaTypes.chunkedResponse : mediaTypes.response;
  }

  /** A whole response in the non-chunked format. */
  whole(response: Uint8Array): Uint8Array {
    if (this.chunked || this.finished) throw new WireError("not a whole response");
    this.finished = true;
    return concat([this.responseNonce, seal(this.key, this.nonce, EMPTY, response)]);
  }

  /** The bytes that open a chunked response: the response nonce. */
  start(): Uint8Array {
    return this.responseNonce;
  }

  /** Non-final chunks for some plaintext, split at CHUNK_SIZE. Empty plaintext yields nothing. */
  chunk(plaintext: Uint8Array): Uint8Array {
    if (!this.chunked || this.finished) throw new WireError("response already finished");
    const parts: Uint8Array[] = [];
    for (let offset = 0; offset < plaintext.byteLength; offset += CHUNK_SIZE) {
      const sealed = seal(this.key, chunkNonce(this.nonce, this.counter++), EMPTY, plaintext.subarray(offset, offset + CHUNK_SIZE));
      parts.push(encodeVarint(sealed.byteLength), sealed);
    }
    return concat(parts);
  }

  /** The final chunk, which may be empty. Nothing can follow it. */
  final(plaintext: Uint8Array = EMPTY): Uint8Array {
    if (!this.chunked || this.finished) throw new WireError("response already finished");
    this.finished = true;
    return concat([encodeVarint(0), seal(this.key, chunkNonce(this.nonce, this.counter++), FINAL, plaintext)]);
  }
}

/** The gateway's side: one X25519 key pair and the configuration clients fetch. */
export class GatewayKey {
  private constructor(readonly keyId: number, private readonly privateKey: CryptoKey, readonly publicKey: Uint8Array) {}

  /** Derives the key pair from a secret seed of at least 32 bytes (HPKE DeriveKeyPair, RFC 9180). */
  static async fromSeed(keyId: number, seed: Uint8Array): Promise<GatewayKey> {
    if (!Number.isInteger(keyId) || keyId < 0 || keyId > 255) throw new WireError("key ID must be one byte");
    if (seed.byteLength < 32) throw new WireError("key seed must be at least 32 bytes");
    const pair = await hpke().kem.deriveKeyPair(seed);
    return new GatewayKey(keyId, pair.privateKey, bytes(await hpke().kem.serializePublicKey(pair.publicKey)));
  }

  /** From raw X25519 keys, as in the RFC 9458 test vector. */
  static async fromRawKeys(keyId: number, privateKey: Uint8Array, publicKey: Uint8Array): Promise<GatewayKey> {
    return new GatewayKey(keyId, await hpke().kem.deserializePrivateKey(privateKey), publicKey.slice());
  }

  config(): KeyConfig {
    return { keyId: this.keyId, kemId: KEM_X25519_SHA256, publicKey: this.publicKey, suites: [{ kdfId: KDF_HKDF_SHA256, aeadId: AEAD_AES_128_GCM }] };
  }

  /** Opens an encapsulated request (chunked or not) and returns its plaintext with the sealer for its response. */
  async open(body: Uint8Array, chunked: boolean, responseNonce?: Uint8Array): Promise<{ request: Uint8Array; response: ResponseSealer }> {
    if (body.byteLength < 7 + Nenc) throw new WireError("encapsulated request too short");
    const hdr = body.slice(0, 7);
    const view = new DataView(hdr.buffer, hdr.byteOffset, 7);
    if (hdr[0] !== this.keyId) throw new WireError("unknown key ID");
    if (view.getUint16(1) !== KEM_X25519_SHA256 || view.getUint16(3) !== KDF_HKDF_SHA256 || view.getUint16(5) !== AEAD_AES_128_GCM) {
      throw new WireError("unsupported HPKE suite");
    }
    const enc = body.slice(7, 7 + Nenc);
    const info = infoFor(chunked ? labels.chunkedRequest : labels.request, hdr);
    const sealed = body.subarray(7 + Nenc);
    let context;
    try {
      context = await hpke().createRecipientContext({ recipientKey: this.privateKey, enc, info });
    } catch {
      throw new WireError("request failed authentication");
    }
    const parts: Uint8Array[] = [];
    try {
      if (!chunked) parts.push(bytes(await context.open(sealed)));
      else {
        const queue = new ByteQueue();
        queue.push(sealed);
        for (;;) {
          const length = queue.smallVarint(sealed.byteLength);
          if (length === null) throw new WireError("chunked request ended without a final chunk");
          if (length === 0) {
            parts.push(bytes(await context.open(queue.rest(), FINAL)));
            break;
          }
          const chunk = queue.bytes(length);
          if (chunk === null) throw new WireError("truncated request chunk");
          const plaintext = bytes(await context.open(chunk, EMPTY));
          if (!plaintext.byteLength) throw new WireError("empty non-final chunk");
          parts.push(plaintext);
        }
      }
    } catch (error) {
      if (error instanceof WireError) throw error;
      throw new WireError("request failed authentication");
    }
    return { request: concat(parts), response: await ResponseSealer.create(context, enc, chunked, responseNonce) };
  }
}

/** Opens a chunked response as its bytes arrive. Call `end()` when the stream ends to open the final chunk. */
export class ChunkedResponseOpener {
  private queue = new ByteQueue();
  private keys: { key: Uint8Array; nonce: Uint8Array } | null = null;
  private counter = 0;
  private finalSeen = false;
  private closed = false;

  constructor(private readonly secret: Uint8Array, private readonly enc: Uint8Array) {}

  push(data: Uint8Array): Uint8Array[] {
    if (this.closed) throw new WireError("response already finished");
    this.queue.push(data);
    const out: Uint8Array[] = [];
    if (!this.keys) {
      const responseNonce = this.queue.bytes(ENTROPY);
      if (!responseNonce) return out;
      this.keys = responseKeys(this.secret, this.enc, responseNonce);
    }
    while (!this.finalSeen) {
      const mark = this.queue.mark();
      const length = this.queue.smallVarint(64 * 1024 * 1024);
      if (length === null) break;
      if (length === 0) {
        this.finalSeen = true;
        break;
      }
      const sealed = this.queue.bytes(length);
      if (!sealed) {
        this.queue.reset(mark);
        break;
      }
      const plaintext = open(this.keys.key, chunkNonce(this.keys.nonce, this.counter++), EMPTY, sealed);
      if (!plaintext.byteLength) throw new WireError("empty non-final chunk");
      out.push(plaintext);
    }
    return out;
  }

  /** The final chunk's plaintext. Throws if the response was cut off before its final chunk. */
  end(): Uint8Array {
    if (this.closed) throw new WireError("response already finished");
    this.closed = true;
    if (!this.keys || !this.finalSeen) throw new WireError("response ended without a final chunk");
    return open(this.keys.key, chunkNonce(this.keys.nonce, this.counter++), FINAL, this.queue.rest());
  }
}

export type SealedRequest = {
  body: Uint8Array;
  contentType: string;
  /** Opens a whole non-chunked response. */
  openWhole(response: Uint8Array): Uint8Array;
  /** Opens a chunked response incrementally. */
  opener(): ChunkedResponseOpener;
};

/** The client's side: seals requests to a gateway key configuration and opens the responses. */
export class ObliviousClient {
  constructor(private readonly config: KeyConfig) {
    if (config.kemId !== KEM_X25519_SHA256 || !config.suites.some(suite => suite.kdfId === KDF_HKDF_SHA256 && suite.aeadId === AEAD_AES_128_GCM)) {
      throw new WireError("the gateway key configuration has no supported HPKE suite");
    }
  }

  /** Seals one request. A chunked request carries the whole message in its final chunk. `ephemeral` is for test vectors only. */
  async seal(request: Uint8Array, chunked: boolean, ephemeral?: CryptoKeyPair): Promise<SealedRequest> {
    const hdr = header(this.config.keyId);
    const info = infoFor(chunked ? labels.chunkedRequest : labels.request, hdr);
    const recipientPublicKey = await hpke().kem.deserializePublicKey(this.config.publicKey);
    const context = await hpke().createSenderContext({ recipientPublicKey, info, ...(ephemeral ? { ekm: ephemeral } : {}) });
    const enc = bytes(context.enc);
    const body = chunked
      ? concat([hdr, enc, encodeVarint(0), bytes(await context.seal(request, FINAL))])
      : concat([hdr, enc, bytes(await context.seal(request))]);
    const secret = await exportSecret(context, chunked);
    return {
      body,
      contentType: chunked ? mediaTypes.chunkedRequest : mediaTypes.request,
      openWhole(response) {
        if (response.byteLength < ENTROPY + Nt) throw new WireError("encapsulated response too short");
        const keys = responseKeys(secret, enc, response.subarray(0, ENTROPY));
        return open(keys.key, keys.nonce, EMPTY, response.subarray(ENTROPY));
      },
      opener: () => new ChunkedResponseOpener(secret, enc),
    };
  }

  /** Builds an ephemeral key pair from raw bytes, for the RFC test vector. */
  static async ephemeral(privateKey: Uint8Array, publicKey: Uint8Array): Promise<CryptoKeyPair> {
    return { privateKey: await hpke().kem.deserializePrivateKey(privateKey), publicKey: await hpke().kem.deserializePublicKey(publicKey) };
  }
}
