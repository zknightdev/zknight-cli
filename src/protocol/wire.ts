// Copied from zknight-app src/gateway/privacy/wire.ts: the gateway runs the same code. Keep the two in step.
/**
 * Byte-level helpers shared by Binary HTTP (RFC 9292) and Oblivious HTTP (RFC 9458): QUIC variable-length integers
 * (RFC 9000, section 16) and a queue that parses a message as its bytes arrive. Pure code with no server imports, so
 * the open-source ZKnight CLI carries an identical copy.
 */

export class WireError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "WireError";
  }
}

const MAX_VARINT = 2n ** 62n - 1n;

/** Encodes a non-negative integer in the shortest QUIC variable-length form. */
export function encodeVarint(value: number | bigint): Uint8Array {
  const n = BigInt(value);
  if (n < 0n || n > MAX_VARINT) throw new WireError("varint out of range");
  if (n < 64n) return Uint8Array.of(Number(n));
  if (n < 16_384n) return Uint8Array.of(0x40 | Number(n >> 8n), Number(n & 0xffn));
  if (n < 1_073_741_824n) {
    const out = new Uint8Array(4);
    new DataView(out.buffer).setUint32(0, Number(n));
    out[0]! |= 0x80;
    return out;
  }
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, n);
  out[0]! |= 0xc0;
  return out;
}

export function concat(parts: readonly Uint8Array[]): Uint8Array {
  let size = 0;
  for (const part of parts) size += part.byteLength;
  const out = new Uint8Array(size);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.byteLength;
  }
  return out;
}

/** A length-prefixed byte string: varint length, then the bytes. */
export const withLength = (bytes: Uint8Array) => concat([encodeVarint(bytes.byteLength), bytes]);

export const utf8 = new TextEncoder();
export const fromUtf8 = (bytes: Uint8Array) => new TextDecoder("utf-8", { fatal: true }).decode(bytes);

/**
 * Bytes received so far, read from the front. Every read either returns a value and consumes its bytes, or returns
 * null and consumes nothing, so a parser can stop when it runs out and resume when more arrives.
 */
export class ByteQueue {
  private buffer: Uint8Array = new Uint8Array(0);
  private offset = 0;

  push(bytes: Uint8Array) {
    if (!bytes.byteLength) return;
    const rest = this.buffer.subarray(this.offset);
    this.buffer = rest.byteLength ? concat([rest, bytes]) : bytes;
    this.offset = 0;
  }

  get length(): number {
    return this.buffer.byteLength - this.offset;
  }

  /** The varint at the front, or null when its bytes have not all arrived. */
  varint(): bigint | null {
    if (this.length < 1) return null;
    const first = this.buffer[this.offset]!;
    const size = 1 << (first >> 6);
    if (this.length < size) return null;
    let value = BigInt(first & 0x3f);
    for (let i = 1; i < size; i++) value = (value << 8n) | BigInt(this.buffer[this.offset + i]!);
    this.offset += size;
    return value;
  }

  /** A varint that must fit a JavaScript number no larger than `max`. */
  smallVarint(max = Number.MAX_SAFE_INTEGER): number | null {
    const value = this.varint();
    if (value === null) return null;
    if (value > BigInt(max)) throw new WireError("length out of range");
    return Number(value);
  }

  bytes(size: number): Uint8Array | null {
    if (this.length < size) return null;
    const out = this.buffer.slice(this.offset, this.offset + size);
    this.offset += size;
    return out;
  }

  /** A varint length then that many bytes, or null (consuming nothing) until all of it has arrived. */
  prefixed(max: number): Uint8Array | null {
    const mark = this.offset;
    const size = this.smallVarint(max);
    if (size === null) return null;
    const value = this.bytes(size);
    if (value === null) this.offset = mark;
    return value;
  }

  rest(): Uint8Array {
    const out = this.buffer.slice(this.offset);
    this.offset = this.buffer.byteLength;
    return out;
  }

  /** The read position, for a parser that has to back out of a partly arrived structure. */
  mark(): number {
    return this.offset;
  }

  reset(mark: number) {
    this.offset = mark;
  }
}
