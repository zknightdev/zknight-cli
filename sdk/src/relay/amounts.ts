import { UNIT_NANOS } from "../protocol/tokens.js";

/** A USD amount with at most 4 decimals ("5", "2.50") in token units of $0.0001. */
export function unitsFromUsd(usdText: string): bigint {
  if (!/^\d+(\.\d{1,4})?$/.test(usdText)) throw new Error("Give an amount in USD with at most 4 decimals, like 5 or 2.50.");
  const [whole, fraction = ""] = usdText.split(".");
  return BigInt(whole!) * 10_000n + BigInt(fraction.padEnd(4, "0"));
}

/** A USD amount with at most 4 decimals in nanodollars. */
export const nanosFromUsd = (usdText: string): bigint => unitsFromUsd(usdText) * UNIT_NANOS;
