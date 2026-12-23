import { PathUnavailableError, ZKnightError } from "./errors.js";

/**
 * Privacy routing: the path a request has to take. Only this machine can enforce it. By the time the gateway could
 * refuse a request that came directly, it has already seen the caller's address and API key.
 *
 * The check is on the function that sends, not on how the client was set up: `relay()` marks its own fetch, and
 * anything else is refused, including a wrapper around it, since what a wrapper does cannot be known. The mark guards
 * against mistakes in configuration. It is not a defense against code that sets out to forge it.
 */

/** `relay`: sealed with Oblivious HTTP and sent through the relay, or not sent at all. */
export type RequiredPath = "relay";

/** Shared by every copy of this package in a program, so a client accepts a relay made by another copy. */
const SEALED = Symbol.for("zknight-sdk.sealed-fetch");

/** Marks a fetch that sends every request sealed through the relay, and only that way. */
export function markSealed<F extends (...args: never[]) => unknown>(fetcher: F): F {
  return Object.defineProperty(fetcher, SEALED, { value: true });
}

/** A `path` option as given, or undefined when it was left out. Throws for anything that is not a path to require. */
export function pathOption(value: unknown): RequiredPath | undefined {
  if (value === undefined) return undefined;
  if (value !== "relay") throw new ZKnightError('path must be "relay".');
  return value;
}

/** Throws unless `fetcher` sends through the relay. `given` says whether the caller passed something as the relay. */
export function requirePath(path: RequiredPath | undefined, fetcher: unknown, given: boolean): void {
  if (path === undefined) return;
  if (typeof fetcher === "function" && (fetcher as { [SEALED]?: unknown })[SEALED] === true) return;
  throw new PathUnavailableError(
    given
      ? 'path: "relay" could not be checked: this client\'s relay is not the one relay() returns in zknight-sdk/relay, version 0.4.0 or later. Nothing was sent.'
      : 'path: "relay" needs a relay, and this client has none. Pass relay() from zknight-sdk/relay as `relay`. Nothing was sent.',
    path,
  );
}
