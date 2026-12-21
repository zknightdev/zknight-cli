import { homedir, hostname } from "node:os";
import { posix, win32 } from "node:path";
import { Redactor, direction, type Answers, type Direction, type Redaction, type Replacement } from "zknight-sdk/redact";

/**
 * Takes details that point at this machine out of requests before they are sealed, and puts them back in the
 * answers, so tools that work with absolute paths keep working.
 *
 * Replaced both ways: the home folder (`/Users/alice` is sent as `/Users/user`), the same folder in the form Claude
 * Code uses for its project folders (`-Users-alice-proj`), and the host name (sent as `zknight-host`). Removed: the
 * client identifiers some tools put in the body (Anthropic `metadata.user_id`, OpenAI `user` and
 * `safety_identifier`). The replacement is fixed text, so the same request always scrubs to the same bytes and
 * prompt caching keeps working.
 *
 * Secrets, email addresses, public IP addresses, card numbers, IBANs and the words listed with `--redact-terms` are
 * swapped for numbered placeholders per request by the SDK's redaction (`zknight-sdk/redact`) and put back in that
 * request's answer.
 *
 * Not touched: the username outside paths, project names nobody listed, file contents other than what the redaction
 * finds, and writing style. Those still reach the model provider.
 */

export const HOST_PLACEHOLDER = "zknight-host";
const PLACEHOLDER_USER = "user";

/** Characters that continue a path segment, an encoded project folder or a host name. */
const PATH_NEXT = "[A-Za-z0-9_\\-]";
const ENCODED_NEXT = "[A-Za-z0-9]";
const HOST_EDGE = "[A-Za-z0-9\\-]";

const encodeFolder = (path: string) => path.replace(/[^a-zA-Z0-9]/g, "-");

export type MachineDetails = { home?: string; host?: string; platform?: NodeJS.Platform };
export type ScrubOptions = {
  /** Whether secrets and personal details are swapped for placeholders. Default true. */
  redact?: boolean;
  /** Words to swap for placeholders as written, such as client or project names. */
  terms?: readonly string[];
};

/** A request as it will be sent, with what puts its details back in its answer. */
export type Prepared = { body: Uint8Array; answers: Answers; redacted: Redaction[] };

export class Scrubber {
  /** From this machine's details to what is sent. */
  readonly out: Direction;
  /** From what comes back to this machine's details. */
  readonly in: Direction;
  /** What is replaced, for the proxy's startup message and `zknight scrub`. */
  readonly replaced: { from: string; to: string }[];
  /** Whether secrets, personal details and account numbers are swapped for placeholders. */
  readonly redact: boolean;
  /** The listed words, cleaned. */
  readonly terms: readonly string[];
  private readonly redactor: Redactor;

  constructor(rules: Replacement[], options: ScrubOptions = {}) {
    this.redactor = new Redactor({ redact: options.redact ?? true, terms: options.terms, replace: rules });
    this.redact = this.redactor.redact;
    this.terms = this.redactor.terms;
    this.out = direction(rules);
    this.in = direction(rules.map(rule => ({ ...rule, from: rule.to, to: rule.from })));
    const seen = new Set<string>();
    this.replaced = [];
    for (const { from, to } of rules) {
      if (from === to || seen.has(from)) continue;
      seen.add(from);
      this.replaced.push({ from, to });
    }
  }

  /** The rules for this machine: its home folder and its host name. */
  static forMachine(details: MachineDetails = {}, options: ScrubOptions = {}): Scrubber {
    const platform = details.platform ?? process.platform;
    const home = details.home ?? homedir();
    const host = details.host ?? hostname();
    const paths = platform === "win32" ? win32 : posix;
    const rules: Replacement[] = [];

    const user = paths.basename(home);
    if (home.length > 3 && user && user !== PLACEHOLDER_USER) {
      const placeholder = paths.join(paths.dirname(home), PLACEHOLDER_USER);
      rules.push({ from: home, to: placeholder, after: PATH_NEXT });
      if (platform === "win32") rules.push({ from: home.replace(/\\/g, "/"), to: placeholder.replace(/\\/g, "/"), after: PATH_NEXT });
      rules.push({ from: encodeFolder(home), to: encodeFolder(placeholder), after: ENCODED_NEXT });
    }

    for (const name of [host, host.replace(/\.local$/i, "")]) {
      if (name.length >= 4 && name.toLowerCase() !== "localhost" && name !== HOST_PLACEHOLDER) {
        rules.push({ from: name, to: HOST_PLACEHOLDER, before: HOST_EDGE, after: HOST_EDGE });
      }
    }
    return new Scrubber(rules, options);
  }

  /**
   * The request body as it should be sent, and what puts its details back in its answer: this machine's details
   * replaced, secrets and personal details swapped for placeholders (with a note on them in the system prompt), client
   * identifiers removed. `path` is the API path the body goes to; without it the API is guessed from the body. Not a
   * JSON object: unchanged.
   */
  prepare(body: Uint8Array, path?: string): Prepared {
    const unchanged: Prepared = { body, answers: this.redactor.answers, redacted: [] };
    if (!body.byteLength) return unchanged;
    let parsed: unknown;
    try {
      parsed = JSON.parse(new TextDecoder().decode(body));
    } catch {
      return unchanged;
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return unchanged;

    // Identifiers go first, so a value in them that is never sent is not reported or given a placeholder.
    const stripped = { ...(parsed as Record<string, unknown>) };
    removeIdentifiers(stripped);
    const prepared = this.redactor.prepare(stripped, path);
    const after = JSON.stringify(prepared.body);
    return { body: after === JSON.stringify(parsed) ? body : new TextEncoder().encode(after), answers: prepared.answers, redacted: prepared.redacted };
  }

  /** The request body as it should be sent. */
  request(body: Uint8Array): Uint8Array {
    return this.prepare(body).body;
  }

  /** A whole JSON answer with this machine's details put back. Not JSON: unchanged. */
  answer(text: string): string {
    return this.redactor.answers.answer(text);
  }

  /** A streamed answer (server-sent events) with this machine's details put back as the text arrives. */
  answerStream(body: ReadableStream<Uint8Array>): ReadableStream<Uint8Array> {
    return this.redactor.answers.stream(body);
  }
}

/**
 * The words in a terms file for `--redact-terms`: one word or phrase per line; blank lines and lines starting with `#`
 * are skipped.
 */
export function parseTerms(text: string): string[] {
  return text.split(/\r?\n/).map(line => line.trim()).filter(line => line && !line.startsWith("#"));
}

function removeIdentifiers(body: Record<string, unknown>) {
  const metadata = body.metadata;
  if (metadata && typeof metadata === "object" && !Array.isArray(metadata) && "user_id" in metadata) {
    const rest = { ...(metadata as Record<string, unknown>) };
    delete rest.user_id;
    if (Object.keys(rest).length) body.metadata = rest;
    else delete body.metadata;
  }
  delete body.user;
  delete body.safety_identifier;
}
