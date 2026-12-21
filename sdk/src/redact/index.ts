import { PATTERN_KINDS, Terms, type PatternKind, type RedactionKind } from "./detectors.js";
import { addNote, Answers, apiOf, collectDeep, direction, mapDeep, outward, type Direction, type Replacement } from "./transform.js";
import { LITERAL_PLACEHOLDER, Vault, type Redaction } from "./vault.js";

/**
 * zknight-sdk/redact: replaces secrets, personal details, account numbers and words you list with numbered
 * placeholders before a request leaves your machine, and puts the real values back in the answer. Runs on your
 * machine only, finds values by pattern, and has no Node.js imports.
 *
 * The `ZKnight` client uses it when you pass `redact: true`. Use it directly with another HTTP client:
 *
 * ```ts
 * import { Redactor } from "zknight-sdk/redact";
 *
 * const redactor = new Redactor({ terms: ["Acme Corp"] });
 * const prepared = redactor.prepare(body, "/v1/messages");
 * // send prepared.body; then prepared.answers.restore(json) or prepared.answers.stream(response.body)
 * ```
 */

export type RedactOptions = {
  /** The kinds to find by pattern. Default: all of them: "secret", "email", "ip", "card" and "iban". */
  kinds?: readonly PatternKind[];
  /** Words and phrases to hide as written, such as client or project names. Whole words, any case. */
  terms?: readonly string[];
  /** Called by the `ZKnight` client after a request had values replaced: the placeholders and labels, never the values. */
  onRedact?: (redacted: readonly Redaction[], request: { path: string }) => void;
};

export type RedactorOptions = RedactOptions & {
  /** Whether to look for values to replace. Default true. False keeps only the fixed `replace` rules. */
  redact?: boolean;
  /** Fixed two-way replacements made in the same pass, such as the zknight CLI's home folder and host name. */
  replace?: readonly Replacement[];
};

/** A request body as it should be sent, and what puts the values back in its answer. */
export type PreparedRequest = {
  body: Record<string, unknown>;
  /** What was replaced, in order of first appearance: placeholders and labels, never the values. */
  redacted: Redaction[];
  answers: Answers;
};

/** Where a found value stands on its own when it is replaced again elsewhere in the same request. */
const EDGES: Record<RedactionKind, { before: string; after: string }> = {
  secret: { before: "[A-Za-z0-9]", after: "[A-Za-z0-9]" },
  email: { before: "[A-Za-z0-9._%+\\-]", after: "[A-Za-z0-9\\-]" },
  ip: { before: "[0-9A-Za-z.]", after: "[0-9]|\\.\\d" },
  // A card number or an IBAN found once is replaced wherever it appears again, even inside a longer token.
  card: { before: "[0-9]", after: "[0-9]" },
  iban: { before: "[0-9]", after: "[0-9]" },
  term: { before: "[\\p{L}\\p{N}\\p{M}]", after: "[\\p{L}\\p{N}\\p{M}]" },
};

export class Redactor {
  /** Whether values are looked for. */
  readonly redact: boolean;
  /** The pattern kinds looked for. */
  readonly kinds: readonly PatternKind[];
  /** The listed words, cleaned: trimmed, white space collapsed, duplicates dropped, longest first. */
  readonly terms: readonly string[];
  private readonly matcher: Terms;
  private readonly fixed: readonly Replacement[];
  private readonly back: readonly Replacement[];
  private readonly out: Direction;
  private readonly fixedAnswers: Answers;

  constructor(options: RedactorOptions = {}) {
    this.redact = options.redact ?? true;
    const kinds = options.kinds ?? PATTERN_KINDS;
    for (const kind of kinds) if (!PATTERN_KINDS.includes(kind)) throw new TypeError(`Unknown redaction kind ${JSON.stringify(kind)}.`);
    this.kinds = [...new Set(kinds)];
    this.matcher = new Terms(options.terms);
    this.terms = this.matcher.list;
    this.fixed = options.replace ?? [];
    this.back = this.fixed.map(rule => ({ ...rule, from: rule.to, to: rule.from }));
    this.out = outward(this.fixed);
    this.fixedAnswers = new Answers(direction(this.back));
  }

  /** Puts the fixed replacements back, for an answer to a request that had nothing else replaced. */
  get answers(): Answers {
    return this.fixedAnswers;
  }

  /**
   * The body as it should be sent: values replaced with placeholders, numbered in prompt order (tools and system
   * prompt first), with a note on them at the end of the system prompt when anything was replaced. `path` is the API
   * path the body goes to (`/v1/messages`, `/chat/completions`); without it the API is guessed from the body.
   * The body passed in is not changed.
   */
  prepare(body: Record<string, unknown>, path?: string): PreparedRequest {
    let out = this.out;
    let answers = this.fixedAnswers;
    let redacted: Redaction[] = [];
    if (this.redact && (this.kinds.length || this.terms.length)) {
      const taken = new Set(JSON.stringify(body).match(LITERAL_PLACEHOLDER) ?? []);
      const vault = new Vault(taken, { kinds: new Set(this.kinds), terms: this.matcher });
      collectDeep(body, vault, undefined, true);
      if (vault.found.length) {
        const entries = vault.entries;
        // One pass for everything, so a value put in place is never replaced again.
        out = outward([...this.fixed, ...entries.map(({ value, placeholder, kind }) => ({ from: value, to: placeholder, ...EDGES[kind] }))]);
        answers = new Answers(direction([...this.back, ...entries.map(({ value, placeholder }) => ({ from: placeholder, to: value }))]));
        redacted = vault.found;
      }
    }
    const sent = mapDeep(body, out) as Record<string, unknown>;
    if (redacted.length) addNote(sent, apiOf(path, sent));
    return { body: sent, redacted, answers };
  }
}

export { Answers, StreamMap, TextMap, direction, jsonForms, outward, type Direction, type Replacement } from "./transform.js";
export { describeCounts, LITERAL_PLACEHOLDER, placeholderFor, REDACTION_NOTE, type Redaction } from "./vault.js";
export { cardIssuer, findSensitive, IBAN_LENGTHS, ibanValid, luhn, PATTERN_KINDS, publicIp, sensitiveName, Terms, type Finding, type PatternKind, type RedactionKind } from "./detectors.js";
