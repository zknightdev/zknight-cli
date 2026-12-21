// Copied from zknight-app src/gateway/privacy/blind-rsa.ts: the gateway runs the same code. Keep the two in step.
/**
 * RSA blind signatures (RFC 9474), variant RSABSSA-SHA384-PSS-Deterministic: the scheme of Privacy Pass token type 2
 * (RFC 9578). The client blinds a message, the issuer signs the blinded value without learning the message, and the
 * client unblinds a signature that anyone can check with the issuer's public key. The issuer cannot link the finished
 * signature to the blinded value it signed.
 *
 * Only node:crypto and BigInt, so the open-source ZKnight CLI carries an identical copy. The client's blinding state is
 * a plain byte string (the inverse of the blinding factor), so a pending signature survives a restart.
 */
import { constants, createHash, createPublicKey, privateDecrypt, publicEncrypt, randomBytes, verify, type KeyObject } from "node:crypto";

/** Bytes in a 2048-bit modulus, a blinded message and a signature (Nk in RFC 9578). */
export const MODULUS_BYTES = 256;
const HASH = "sha384";
const H_LEN = 48;
const S_LEN = 48;
const EM_LEN = MODULUS_BYTES; // emBits = 2047 for a 2048-bit modulus, so emLen = 256.

/**
 * The DER prefix of a 2048-bit public key as RFC 9578 publishes it: SubjectPublicKeyInfo with the id-RSASSA-PSS
 * algorithm (SHA-384, MGF1 with SHA-384, 48-byte salt), up to the BIT STRING that holds the PKCS #1 RSAPublicKey.
 */
const PSS_SPKI_PREFIX = Buffer.from(
  "30820152303d06092a864886f70d01010a3030a00d300b0609608648016503040202a11a301806092a864886f70d010108300b0609608648016503040202a2030201300382010f00",
  "hex",
);
const PKCS1_LENGTH = 270;

export class BlindRsaError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "BlindRsaError";
  }
}

export type RsaPublicKey = {
  key: KeyObject;
  n: bigint;
  /** SubjectPublicKeyInfo with the RSASSA-PSS algorithm identifier, as published in the issuer directory. */
  spki: Uint8Array;
  /** token_key_id: SHA-256 of `spki`. */
  id: Uint8Array;
};

const sha = (algorithm: string, ...parts: Uint8Array[]) => {
  const hash = createHash(algorithm);
  for (const part of parts) hash.update(part);
  return new Uint8Array(hash.digest());
};

export const os2ip = (bytes: Uint8Array): bigint => (bytes.byteLength ? BigInt(`0x${Buffer.from(bytes).toString("hex")}`) : 0n);

export function i2osp(value: bigint, length: number): Uint8Array {
  if (value < 0n) throw new BlindRsaError("negative integer");
  const hex = value.toString(16);
  if (hex.length > length * 2) throw new BlindRsaError("integer too large");
  return new Uint8Array(Buffer.from(hex.padStart(length * 2, "0"), "hex"));
}

/** a^-1 mod n by the extended Euclidean algorithm, or null when gcd(a, n) is not 1. */
function inverse(a: bigint, n: bigint): bigint | null {
  let [oldR, r] = [a % n, n];
  let [oldS, s] = [1n, 0n];
  while (r !== 0n) {
    const q = oldR / r;
    [oldR, r] = [r, oldR - q * r];
    [oldS, s] = [s, oldS - q * s];
  }
  if (oldR !== 1n) return null;
  return ((oldS % n) + n) % n;
}

/** Reads a public key from its RSASSA-PSS SubjectPublicKeyInfo (the directory form) or from a KeyObject. */
export function rsaPublicKey(input: Uint8Array | KeyObject): RsaPublicKey {
  let key: KeyObject;
  if (input instanceof Uint8Array) {
    if (input.byteLength !== PSS_SPKI_PREFIX.byteLength + PKCS1_LENGTH || !Buffer.from(input.subarray(0, PSS_SPKI_PREFIX.byteLength)).equals(PSS_SPKI_PREFIX)) {
      throw new BlindRsaError("not a 2048-bit RSASSA-PSS public key with SHA-384");
    }
    key = createPublicKey({ key: Buffer.from(input.subarray(PSS_SPKI_PREFIX.byteLength)), format: "der", type: "pkcs1" });
  } else {
    key = input.type === "private" ? createPublicKey(input) : input;
  }
  if (key.asymmetricKeyType !== "rsa" || key.asymmetricKeyDetails?.modulusLength !== 2048 || key.asymmetricKeyDetails.publicExponent !== 65537n) {
    throw new BlindRsaError("issuer keys are 2048-bit RSA with exponent 65537");
  }
  const pkcs1 = new Uint8Array(key.export({ type: "pkcs1", format: "der" }));
  if (pkcs1.byteLength !== PKCS1_LENGTH) throw new BlindRsaError("unexpected public key encoding");
  const spki = new Uint8Array(Buffer.concat([PSS_SPKI_PREFIX, pkcs1]));
  const jwk = key.export({ format: "jwk" });
  const n = os2ip(new Uint8Array(Buffer.from(String(jwk.n), "base64url")));
  return { key, n, spki, id: sha("sha256", spki) };
}

function mgf1(seed: Uint8Array, length: number): Uint8Array {
  const out = new Uint8Array(length);
  for (let counter = 0, offset = 0; offset < length; counter++) {
    const block = sha(HASH, seed, Uint8Array.of(counter >>> 24, (counter >>> 16) & 0xff, (counter >>> 8) & 0xff, counter & 0xff));
    out.set(block.subarray(0, Math.min(block.byteLength, length - offset)), offset);
    offset += block.byteLength;
  }
  return out;
}

/** EMSA-PSS-ENCODE (RFC 8017 section 9.1.1) with SHA-384, MGF1-SHA-384 and a 48-byte salt, for emBits = 2047. */
export function pssEncode(message: Uint8Array, salt: Uint8Array = new Uint8Array(randomBytes(S_LEN))): Uint8Array {
  if (salt.byteLength !== S_LEN) throw new BlindRsaError("salt must be 48 bytes");
  const mHash = sha(HASH, message);
  const h = sha(HASH, new Uint8Array(8), mHash, salt);
  const db = new Uint8Array(EM_LEN - H_LEN - 1);
  db[db.byteLength - S_LEN - 1] = 0x01;
  db.set(salt, db.byteLength - S_LEN);
  const mask = mgf1(h, db.byteLength);
  for (let i = 0; i < db.byteLength; i++) db[i]! ^= mask[i]!;
  db[0]! &= 0x7f; // 8 * emLen - emBits = 1 leftmost bit cleared.
  const em = new Uint8Array(EM_LEN);
  em.set(db);
  em.set(h, db.byteLength);
  em[EM_LEN - 1] = 0xbc;
  return em;
}

/** RSAVP1: x^e mod n, computed natively. */
function rsavp1(publicKey: RsaPublicKey, x: bigint): bigint {
  return os2ip(new Uint8Array(publicEncrypt({ key: publicKey.key, padding: constants.RSA_NO_PADDING }, i2osp(x, MODULUS_BYTES))));
}

export type Blinded = {
  /** Sent to the issuer. */
  blindedMessage: Uint8Array;
  /** The inverse of the blinding factor, kept by the client until it finalizes. Secret: it unblinds the signature. */
  inverse: Uint8Array;
};

/** Blind (RFC 9474 section 4.2), deterministic variant: the message is signed as is, with no random prefix. */
export function blind(publicKey: RsaPublicKey, message: Uint8Array): Blinded {
  const m = os2ip(pssEncode(message));
  if (m >= publicKey.n) throw new BlindRsaError("message representative out of range");
  for (let attempt = 0; attempt < 64; attempt++) {
    const r = os2ip(new Uint8Array(randomBytes(MODULUS_BYTES)));
    if (r === 0n || r >= publicKey.n) continue;
    const rInverse = inverse(r, publicKey.n);
    if (rInverse === null) continue;
    const z = (m * rsavp1(publicKey, r)) % publicKey.n;
    return { blindedMessage: i2osp(z, MODULUS_BYTES), inverse: i2osp(rInverse, MODULUS_BYTES) };
  }
  throw new BlindRsaError("could not pick a blinding factor");
}

/** Verifies an RSASSA-PSS signature (SHA-384, 48-byte salt) over the message. */
export function verifySignature(publicKey: RsaPublicKey, message: Uint8Array, signature: Uint8Array): boolean {
  if (signature.byteLength !== MODULUS_BYTES) return false;
  try {
    return verify(HASH, message, { key: publicKey.key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: S_LEN }, signature);
  } catch {
    return false;
  }
}

/** Finalize (RFC 9474 section 4.4): unblinds the issuer's answer and checks the result is a valid signature. */
export function finalize(publicKey: RsaPublicKey, message: Uint8Array, blindSignature: Uint8Array, inverseBytes: Uint8Array): Uint8Array {
  if (blindSignature.byteLength !== MODULUS_BYTES || inverseBytes.byteLength !== MODULUS_BYTES) throw new BlindRsaError("wrong length");
  const z = os2ip(blindSignature);
  if (z >= publicKey.n) throw new BlindRsaError("blind signature out of range");
  const signature = i2osp((z * os2ip(inverseBytes)) % publicKey.n, MODULUS_BYTES);
  if (!verifySignature(publicKey, message, signature)) throw new BlindRsaError("the issuer's signature does not verify");
  return signature;
}

/**
 * BlindSign (RFC 9474 section 4.3), the issuer's side: RSASP1 on the blinded message, then RSAVP1 on the result to
 * check it before it leaves (a faulty signature could leak the private key).
 */
export function blindSign(privateKey: KeyObject, publicKey: RsaPublicKey, blindedMessage: Uint8Array): Uint8Array {
  if (blindedMessage.byteLength !== MODULUS_BYTES) throw new BlindRsaError("blinded message must be 256 bytes");
  if (os2ip(blindedMessage) >= publicKey.n) throw new BlindRsaError("blinded message out of range");
  const signature = new Uint8Array(privateDecrypt({ key: privateKey, padding: constants.RSA_NO_PADDING }, blindedMessage));
  if (rsavp1(publicKey, os2ip(signature)) !== os2ip(blindedMessage)) throw new BlindRsaError("signing check failed");
  return signature;
}
