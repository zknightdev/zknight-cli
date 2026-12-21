import { findSensitive, type FindOptions, type RedactionKind } from "./detectors.js";

const NAMES: Record<RedactionKind, string> = { secret: "SECRET", email: "EMAIL", ip: "IP", card: "CARD", iban: "IBAN", term: "TERM" };

/** The placeholder sent for the `n`th value of a kind, such as `[REDACTED_CARD_1]`. */
export const placeholderFor = (kind: RedactionKind, n: number) => `[REDACTED_${NAMES[kind]}_${n}]`;

/**
 * Added to the system prompt of a request that holds placeholders. Without it some models refuse to write a
 * placeholder back, reading it as a secret they must not repeat; with it they put it where the value belongs. The text
 * is fixed, so a conversation keeps the same prompt prefix and prompt caching keeps working.
 */
export const REDACTION_NOTE =
  "Some values in this conversation were replaced on the user's machine before it was sent. [REDACTED_SECRET_n], [REDACTED_EMAIL_n], [REDACTED_IP_n], [REDACTED_CARD_n], [REDACTED_IBAN_n] and [REDACTED_TERM_n] (n is a number) each stand for one real secret, email address, IP address, payment card number, IBAN, or word the user chose to hide, and the user's own client puts the real value back wherever you write the placeholder, including in tool calls and files. Where the value belongs, write the placeholder exactly as it appears; do not ask for the real value.";

/** A placeholder as it may already appear in a request, for example in a project's own tests. */
export const LITERAL_PLACEHOLDER = /\[REDACTED_(?:SECRET|EMAIL|IP|CARD|IBAN|TERM)_\d+\]/g;

/** One value replaced in a request: its placeholder and what kind of value it is. Never the value itself. */
export type Redaction = { placeholder: string; kind: RedactionKind; label: string };

/**
 * The values found in one request and the placeholder each is sent as. Numbers follow first appearance, so the same
 * request always gives the same placeholders, and a number already written literally in the request is skipped.
 */
export class Vault {
  readonly found: Redaction[] = [];
  private readonly byValue = new Map<string, Redaction & { value: string }>();
  private readonly counts: Record<RedactionKind, number> = { secret: 0, email: 0, ip: 0, card: 0, iban: 0, term: 0 };

  constructor(
    private readonly taken: ReadonlySet<string> = new Set(),
    private readonly find: FindOptions = {},
  ) {}

  /** Finds what `text` holds and gives each new value its placeholder. `decode` turns a match into the value. */
  collect(text: string, decode: (match: string) => string = match => match): void {
    for (const finding of findSensitive(text, this.find)) {
      const value = decode(text.slice(finding.start, finding.end));
      if (!value || this.byValue.has(value)) continue;
      let name: string;
      do name = placeholderFor(finding.kind, ++this.counts[finding.kind]);
      while (this.taken.has(name));
      const entry = { placeholder: name, kind: finding.kind, label: finding.label, value };
      this.byValue.set(value, entry);
      this.found.push({ placeholder: name, kind: finding.kind, label: finding.label });
    }
  }

  get entries(): { value: string; placeholder: string; kind: RedactionKind }[] {
    return [...this.byValue.values()].map(({ value, placeholder, kind }) => ({ value, placeholder, kind }));
  }
}

const COUNT_WORDS: [RedactionKind, string, string][] = [
  ["secret", "secret", "secrets"],
  ["email", "email", "emails"],
  ["ip", "IP", "IPs"],
  ["card", "card number", "card numbers"],
  ["iban", "IBAN", "IBANs"],
  ["term", "listed term", "listed terms"],
];

/** How many of each kind, for a log line: "2 secrets, 1 email". */
export function describeCounts(found: readonly Redaction[]): string {
  const parts: string[] = [];
  for (const [kind, one, many] of COUNT_WORDS) {
    const count = found.filter(item => item.kind === kind).length;
    if (count) parts.push(`${count} ${count === 1 ? one : many}`);
  }
  return parts.join(", ");
}
