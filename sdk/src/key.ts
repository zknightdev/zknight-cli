/**
 * The API key format, a public contract shared with the gateway and the console: `zkn_` + 43 base62 characters
 * carrying 256 random bits + a 6-character base62 CRC-32 of those 43. Checking the checksum locally catches a
 * mistyped or truncated key before it is sent anywhere.
 */
export const KEY_PREFIX = "zkn_";
export const KEY_PATTERN = /^zkn_[0-9A-Za-z]{49}$/;
const BODY_LENGTH = 43;
const CHECKSUM_LENGTH = 6;
const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

const crcTable = Array.from({ length: 256 }, (_, n) => {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c >>> 0;
});

function crc32(text: string): number {
  let crc = 0xffffffff;
  for (const byte of new TextEncoder().encode(text)) crc = crcTable[(crc ^ byte) & 0xff]! ^ (crc >>> 8);
  return (crc ^ 0xffffffff) >>> 0;
}

function base62(value: number, length: number): string {
  let out = "";
  for (let rest = value; rest > 0; rest = Math.floor(rest / 62)) out = alphabet[rest % 62] + out;
  return out.padStart(length, "0");
}

export type ParsedKey = { ok: true; key: string } | { ok: false; reason: "format" | "checksum" };

/** Checks a key's shape and checksum without a network call. Surrounding whitespace is forgiven, nothing else. */
export function parseKey(input: string): ParsedKey {
  const key = input.trim();
  if (!KEY_PATTERN.test(key)) return { ok: false, reason: "format" };
  const body = key.slice(KEY_PREFIX.length, KEY_PREFIX.length + BODY_LENGTH);
  if (base62(crc32(body), CHECKSUM_LENGTH) !== key.slice(-CHECKSUM_LENGTH)) return { ok: false, reason: "checksum" };
  return { ok: true, key };
}
