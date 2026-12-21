import { randomBytes } from "node:crypto";
import type { Fields } from "../protocol/bhttp.js";
import { verifySignature } from "../protocol/blind-rsa.js";
import {
  UNIT_NANOS, changePlan, decodeToken, denominationsFor, encodeList, finishToken, fromBase64Url, parseDirectory, prepareToken, toBase64Url,
  tokenHeaders, tokenInput, tokenLimits, valueNanos, type IssuerKey, type PendingToken,
} from "../protocol/tokens.js";
import type { Store } from "./store.js";
import { KeyChangedError, RelayError, jsonRequest, readJsonBody, readPins, readText, writePins, type Transport } from "./transport.js";

/**
 * The token wallet. Tokens are bought with an API key and spent without one: the issuer signed them blinded, so it
 * cannot tell which purchase a spent token came from. A request spends whole tokens and gets its change back as new
 * tokens, blinded the same way.
 *
 * Every step is written to the wallet file before the network call it guards, so a crash at any point loses nothing:
 * an unfinished purchase is sent again with the same idempotency key, and an unsettled payment is claimed again.
 */

type Stored = { denomination: number; token: string };
type StoredPending = { denomination: number; nonce: string; inverse: string; request: string };
export type Payment = { claim: string; spent: Stored[]; change: StoredPending[]; createdAt: string };
type Purchase = { idempotencyKey: string; prepared: StoredPending[]; createdAt: string };
export type Wallet = { version: 1; tokens: Stored[]; payments: Payment[]; purchases: Purchase[] };

export class NoTokensError extends Error {
  constructor() {
    super("The wallet has no credit tokens. Buy some with `zknight tokens buy --usd 5`, or `wallet.buy()` in the SDK.");
  }
}

export class GatewayRefusal extends Error {
  constructor(readonly status: number, readonly code: string | null, message: string) {
    super(message);
  }
}

const FILE = "wallet.json";
const empty = (): Wallet => ({ version: 1, tokens: [], payments: [], purchases: [] });
const readWallet = (store: Store) => store.read<Wallet>(FILE, empty());

/** Reads, changes and writes the wallet as one step, alone. */
function updateWallet<T>(store: Store, change: (wallet: Wallet) => T): Promise<T> {
  return store.exclusive(async () => {
    const wallet = await readWallet(store);
    const result = change(wallet);
    await store.write(FILE, wallet);
    return result;
  });
}

const storePending = (token: PendingToken): StoredPending => ({
  denomination: token.denomination,
  nonce: toBase64Url(token.nonce),
  inverse: toBase64Url(token.inverse),
  request: toBase64Url(token.request),
});
const loadPending = (token: StoredPending): PendingToken => ({
  denomination: token.denomination,
  nonce: fromBase64Url(token.nonce),
  inverse: fromBase64Url(token.inverse),
  request: fromBase64Url(token.request),
});
const valueOf = (tokens: readonly { denomination: number }[]) => tokens.reduce((total, token) => total + valueNanos(token.denomination), 0n);
const sleep = (ms: number) => new Promise(resolve => setTimeout(resolve, ms));

/** The fewest large tokens worth at least `target`, or every token when the wallet holds less. */
export function pickTokens<T extends { denomination: number }>(tokens: readonly T[], target: bigint): T[] {
  const picked: T[] = [];
  const rest: T[] = [];
  let need = target;
  for (const token of [...tokens].sort((a, b) => b.denomination - a.denomination)) {
    const value = valueNanos(token.denomination);
    if (need > 0n && value <= need) {
      picked.push(token);
      need -= value;
    } else {
      rest.push(token);
    }
  }
  // Every token left is worth more than what is still missing: the smallest of them covers it, and may make some of
  // the smaller ones already picked unnecessary.
  if (need > 0n && rest.length) {
    picked.push(rest[rest.length - 1]!);
    let total = target - need + valueNanos(rest[rest.length - 1]!.denomination);
    for (const token of [...picked].sort((a, b) => a.denomination - b.denomination)) {
      const value = valueNanos(token.denomination);
      if (total - value >= target) {
        picked.splice(picked.indexOf(token), 1);
        total -= value;
      }
    }
  }
  return picked.sort((a, b) => b.denomination - a.denomination).slice(0, tokenLimits.perRequest);
}

export type Settlement = { status: "settled" | "released" | "expired" | "unspent" | "pending"; spentNanos: bigint; changeNanos: bigint };

/**
 * Buys, spends and settles credit tokens through a `Transport`, keeping the wallet and the pinned issuer keys in the
 * transport's store.
 */
export class Payments {
  private issuer: Promise<IssuerKey[]> | null = null;
  private readonly store: Store;

  constructor(private readonly transport: Transport) {
    this.store = transport.store;
  }

  /** The issuer's public keys, fetched through the relay's shared copy and pinned like the Oblivious HTTP key. */
  keys(): Promise<IssuerKey[]> {
    if (!this.issuer) {
      this.issuer = (async () => {
        const response = await this.transport.fetcher(`${this.transport.relayUrl}/token-keys`, { headers: { accept: "application/private-token-issuer-directory" } });
        if (!response.ok) throw RelayError.fromStatus(response.status, `The relay did not return the token issuer's keys (HTTP ${response.status}).`);
        const keys = parseDirectory(await response.json());
        if (this.transport.pin) {
          const ids = keys.map(key => Buffer.from(key.publicKey.id).toString("hex"));
          const pins = await readPins(this.store);
          if (!pins.issuerKeyIds) await writePins(this.store, { ...pins, issuerKeyIds: ids });
          else if (pins.issuerKeyIds.join() !== ids.join()) {
            throw new KeyChangedError("The token issuer's keys changed since this machine first saw them. Run `zknight verify` and, if the relay and the gateway report the same keys, `zknight verify --accept-keys`.");
          }
        }
        return keys;
      })();
      this.issuer.catch(() => {
        this.issuer = null;
      });
    }
    return this.issuer;
  }

  async wallet(): Promise<Wallet> {
    return readWallet(this.store);
  }

  /** Checks every stored token's signature against the issuer's keys. Returns the indexes of tokens that fail. */
  async invalidTokens(): Promise<number[]> {
    const keys = await this.keys();
    const wallet = await readWallet(this.store);
    return wallet.tokens.flatMap((stored, index) => {
      try {
        const token = decodeToken(fromBase64Url(stored.token));
        const key = keys[stored.denomination]!;
        const ok = Buffer.from(token.keyId).equals(Buffer.from(key.publicKey.id)) && verifySignature(key.publicKey, tokenInput(token.nonce, token.keyId), token.authenticator);
        return ok ? [] : [index];
      } catch {
        return [index];
      }
    });
  }

  /** Buys tokens worth `units` (1 unit = 0.0001 USD) with an API key. Returns the value added, in nanodollars. */
  async buy(apiKey: string, units: bigint): Promise<bigint> {
    const keys = await this.keys();
    const denominations = denominationsFor(units);
    let added = 0n;
    for (let start = 0; start < denominations.length; start += tokenLimits.perPurchase) {
      const batch = denominations.slice(start, start + tokenLimits.perPurchase);
      const purchase: Purchase = {
        idempotencyKey: `buy_${randomBytes(16).toString("hex")}`,
        prepared: batch.map(denomination => storePending(prepareToken(keys[denomination]!))),
        createdAt: new Date().toISOString(),
      };
      await updateWallet(this.store, wallet => void wallet.purchases.push(purchase));
      added += await this.completePurchase(apiKey, purchase);
    }
    return added;
  }

  /** Sends purchases a crash or a network failure left unfinished. Same key, same requests: charged once. */
  async resumePurchases(apiKey: string): Promise<bigint> {
    let added = 0n;
    for (const purchase of (await readWallet(this.store)).purchases) added += await this.completePurchase(apiKey, purchase);
    return added;
  }

  private async completePurchase(apiKey: string, purchase: Purchase): Promise<bigint> {
    const keys = await this.keys();
    const prepared = purchase.prepared.map(loadPending);
    const response = await this.transport.send(jsonRequest("POST", "/v1/tokens", { token_requests: prepared.map(token => toBase64Url(token.request)) }, [
      ["authorization", `Bearer ${apiKey}`],
      ["idempotency-key", purchase.idempotencyKey],
    ]));
    if (response.status !== 200) {
      const refusal = await refusalOf(response);
      // A refusal is final (no credit, a bad key): drop the purchase. Anything else may succeed when sent again.
      if (response.status >= 400 && response.status < 500 && response.status !== 429) {
        await updateWallet(this.store, wallet => {
          wallet.purchases = wallet.purchases.filter(item => item.idempotencyKey !== purchase.idempotencyKey);
        });
      }
      throw refusal;
    }
    const body = await readJsonBody(response);
    const signatures = body.token_responses;
    if (!Array.isArray(signatures) || signatures.length !== prepared.length) throw new RelayError(502, "The gateway's answer has the wrong number of signatures.");
    const tokens = prepared.map((token, index) => ({
      denomination: token.denomination,
      token: toBase64Url(finishToken(keys[token.denomination]!, token, fromBase64Url(String(signatures[index])))),
    }));
    await updateWallet(this.store, wallet => {
      wallet.tokens.push(...tokens);
      wallet.purchases = wallet.purchases.filter(item => item.idempotencyKey !== purchase.idempotencyKey);
    });
    return valueOf(tokens);
  }

  /** Takes tokens worth at least `target` out of the wallet for one request, with change requests and a claim. */
  async reserve(target: bigint): Promise<Payment> {
    const keys = await this.keys();
    return updateWallet(this.store, wallet => {
      const spent = pickTokens(wallet.tokens, target);
      if (!spent.length) throw new NoTokensError();
      const taken = new Set(spent);
      wallet.tokens = wallet.tokens.filter(token => !taken.has(token));
      const units = valueOf(spent) / UNIT_NANOS;
      const payment: Payment = {
        claim: toBase64Url(randomBytes(32)),
        spent,
        change: changePlan(units).slice(0, tokenLimits.changeRequests).map(denomination => storePending(prepareToken(keys[denomination]!))),
        createdAt: new Date().toISOString(),
      };
      wallet.payments.push(payment);
      return payment;
    });
  }

  headers(payment: Payment): Fields {
    return [
      [tokenHeaders.tokens, payment.spent.map(token => token.token).join(",")],
      [tokenHeaders.change, encodeList(payment.change.map(token => fromBase64Url(token.request)))],
      [tokenHeaders.claim, payment.claim],
    ];
  }

  /** Puts a payment's tokens back: the gateway spent none of them. */
  release(payment: Payment): Promise<void> {
    return this.drop(payment, null);
  }

  /** Drops the token the gateway reports as spent or invalid and puts the others back. */
  forget(payment: Payment, index: number): Promise<void> {
    return this.drop(payment, index);
  }

  private drop(payment: Payment, index: number | null): Promise<void> {
    return updateWallet(this.store, wallet => {
      if (!wallet.payments.some(item => item.claim === payment.claim)) return;
      wallet.payments = wallet.payments.filter(item => item.claim !== payment.claim);
      wallet.tokens.push(...payment.spent.filter((_, position) => position !== index));
    });
  }

  /**
   * Collects a payment's change. `answered` says the gateway's answer to the request arrived: tokens are spent before
   * that answer starts, so a claim the gateway does not know then means nothing was spent. Without an answer the
   * request may still be on its way, so an unknown claim is asked about again for a while.
   */
  async settle(payment: Payment, answered: boolean, patienceMs = 400_000): Promise<Settlement> {
    const keys = await this.keys();
    const started = Date.now();
    const unknownFor = answered ? 0 : 30_000;
    for (;;) {
      const response = await this.transport.send(jsonRequest("POST", "/v1/tokens/change", { claim: payment.claim }));
      if (response.status === 202 || response.status === 404) {
        await response.body.cancel();
        const elapsed = Date.now() - started;
        if (response.status === 404 && elapsed >= unknownFor) {
          await this.release(payment);
          return { status: "unspent", spentNanos: 0n, changeNanos: 0n };
        }
        if (elapsed > patienceMs) return { status: "pending", spentNanos: 0n, changeNanos: 0n };
        await sleep(1000 * Math.min(10, Math.max(1, Number(response.header("retry-after")) || 1)));
        continue;
      }
      if (response.status !== 200) throw await refusalOf(response);
      const body = await readJsonBody(response);
      const items = Array.isArray(body.token_responses) ? (body.token_responses as { index: number; token_response: string }[]) : [];
      const tokens = items.map(item => {
        const stored = payment.change[item.index];
        if (!stored) throw new RelayError(502, "The gateway signed a change request this client did not send.");
        const pending = loadPending(stored);
        return { denomination: pending.denomination, token: toBase64Url(finishToken(keys[pending.denomination]!, pending, fromBase64Url(item.token_response))) };
      });
      await updateWallet(this.store, wallet => {
        if (!wallet.payments.some(item => item.claim === payment.claim)) return;
        wallet.tokens.push(...tokens);
        wallet.payments = wallet.payments.filter(item => item.claim !== payment.claim);
      });
      const changeNanos = valueOf(tokens);
      const status = body.status === "released" || body.status === "expired" ? body.status : "settled";
      return { status, spentNanos: valueOf(payment.spent) - changeNanos, changeNanos };
    }
  }

  /** Collects the change of payments a previous run left open. */
  async settleAll(): Promise<Settlement[]> {
    const results: Settlement[] = [];
    for (const payment of (await readWallet(this.store)).payments) {
      const old = Date.now() - Date.parse(payment.createdAt) > 60_000;
      results.push(await this.settle(payment, old, 15_000));
    }
    return results;
  }
}

export const walletValue = (wallet: Wallet) => valueOf(wallet.tokens);
export const pendingValue = (wallet: Wallet) => wallet.payments.reduce((total, payment) => total + valueOf(payment.spent), 0n);

/** The gateway's error as an exception, with its code. */
export async function refusalOf(response: { status: number; body: ReadableStream<Uint8Array> }): Promise<GatewayRefusal> {
  const text = await readText(response as Parameters<typeof readText>[0]).catch(() => "");
  try {
    const parsed = JSON.parse(text) as { error?: { message?: string; code?: string } };
    if (parsed.error?.message) return new GatewayRefusal(response.status, parsed.error.code ?? null, parsed.error.message);
  } catch {
    // Not JSON.
  }
  return new GatewayRefusal(response.status, null, `The gateway answered HTTP ${response.status}.`);
}
