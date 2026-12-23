import { EXPOSURE_HEADER, SERVED_EXPOSURE_HEADER } from "../exposure.js";

/**
 * The headers that cross the relay, for `relay()` and the CLI's proxy alike. A header missing here is dropped without
 * an error, so one that changes how a request is handled has to be on the list. The gateway keeps lists of its own.
 */

/** Request headers passed on to the gateway. Others are left out: fewer headers, fewer ways to tell clients apart. */
export const FORWARDED_HEADERS: readonly string[] = ["content-type", "accept", "anthropic-version", "anthropic-beta", "idempotency-key", EXPOSURE_HEADER];

/** Answer headers passed back to the caller. */
export const RETURNED_HEADERS: readonly string[] = ["content-type", "cache-control", "retry-after", "x-request-id", "x-zknight-output-cap", SERVED_EXPOSURE_HEADER];
