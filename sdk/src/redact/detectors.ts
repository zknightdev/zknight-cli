/**
 * Finds secrets, personal details and account numbers in request text, so the client can send a numbered placeholder
 * such as `[REDACTED_SECRET_1]` in their place and put the value back where the placeholder comes back in an answer.
 *
 * Found by pattern: API keys and tokens in the formats their providers publish, private key blocks, JWTs, the value
 * of an assignment whose name says it is a key, secret, token or password, passwords in URLs and Authorization
 * headers, email addresses, public IPv4 addresses, payment card numbers that pass the Luhn check and start with a
 * known issuer prefix, and IBANs that pass the ISO 13616 mod 97 check at their country's length. Words the caller
 * lists are found as written. Nothing else is: a name nobody listed, a street address, a phone number or a secret in a
 * form these patterns do not know goes through as written.
 */

/** Kinds found by pattern. */
export type PatternKind = "secret" | "email" | "ip" | "card" | "iban";
/** Every kind of redacted value: the pattern kinds and words the caller listed. */
export type RedactionKind = PatternKind | "term";
export type Finding = { start: number; end: number; kind: RedactionKind; label: string };

export const PATTERN_KINDS: readonly PatternKind[] = ["secret", "email", "ip", "card", "iban"];

type Detector = {
  label: string;
  kind: PatternKind;
  pattern: RegExp;
  /** The capture group that holds the value; the whole match when absent. */
  group?: number;
  accept?: (value: string, match: RegExpExecArray) => boolean;
};

const hasLetterAndDigit = (value: string) => /[A-Za-z]/.test(value) && /\d/.test(value);

/** Values that stand in for a secret in docs and templates rather than being one. */
function realValue(value: string): boolean {
  if (/^(.)\1*$/.test(value)) return false;
  if (/^(?:changeme|change[_-]?me|placeholder|example|sample|dummy|fake|test|todo|tbd|none|null|nil|undefined|true|false|secret|password|token)$/i.test(value)) return false;
  return !/x{4,}|X{4,}|\*{3,}|\.{3}|redacted|example|placeholder|your[_-]|[_-]here$|<|>|\[|\]/i.test(value);
}

const URL_VALUE = /^[a-z][a-z0-9+.-]*:\/\//i;
const DOTTED_NAME = /^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+$/;

/** A value long and mixed enough to be a key or password, not a word, a number or a reference to one. */
const secretLike = (value: string) =>
  value.length >= 8 && hasLetterAndDigit(value) && realValue(value) && !URL_VALUE.test(value) && !DOTTED_NAME.test(value);

/** Whether an assignment's name says its value is a secret. */
export function sensitiveName(name: string): boolean {
  const flat = name.replace(/[_\-.]/g, "").toLowerCase();
  if (flat === "pwd" || flat === "oldpwd") return false;
  if (/tokeniz|tokens|maxtoken|tokencount|tokenlimit|tokentype|tokenusage|tokenurl|tokenendpoint|secretname|secretref|keyid|publickey|keypath|keyfile|passwordfile|secretfile|tokenfile/.test(flat)) return false;
  return /apikey|secret|token|password|passwd|passphrase|pwd|credential|accesskey|privatekey|authkey|signingkey|encryptionkey|sessionkey|masterkey|dsn|connectionstring/.test(flat);
}

/** A token with a fixed prefix, standing on its own. */
const token = (label: string, body: string, accept: Detector["accept"] = value => realValue(value) && /\d/.test(value)): Detector => ({
  label,
  kind: "secret",
  pattern: new RegExp(`(?<![A-Za-z0-9_\\-])${body}(?![A-Za-z0-9_\\-])`, "dg"),
  accept,
});

const PRIVATE_IP = (a: number, b: number, c: number, d: number) =>
  a === 0 || a === 10 || a === 127 || a >= 224 ||
  (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) ||
  (a === 100 && b >= 64 && b <= 127) || (a === 192 && b === 0 && (c === 0 || c === 2)) ||
  (a === 198 && (b === 18 || b === 19)) || (a === 198 && b === 51 && c === 100) || (a === 203 && b === 0 && c === 113) ||
  d === 0 || d === 255;
const WELL_KNOWN_IPS = new Set(["1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112", "208.67.222.222", "208.67.220.220"]);

/** Whether a dotted IPv4 address is public: not private, reserved, documentation or a well-known resolver. */
export function publicIp(text: string): boolean {
  const [a, b, c, d] = text.split(".").map(Number) as [number, number, number, number];
  return !PRIVATE_IP(a, b, c, d) && !WELL_KNOWN_IPS.has(text);
}

const RESERVED_DOMAIN = /(?:^|\.)(?:example\.(?:com|org|net)|example|test|invalid|localhost)$/i;
const FILE_SUFFIX = /\.(?:png|jpe?g|gif|svg|webp|avif|ico|js|mjs|cjs|ts|tsx|jsx|json|css|scss|html?|md|txt|lock|ya?ml|toml)$/i;

const OCTET = "(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)";

const DETECTORS: Detector[] = [
  token("API key", "sk-[A-Za-z0-9_\\-]{20,}", value => realValue(value) && hasLetterAndDigit(value.slice(3))),
  token("Stripe key", "(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}"),
  token("webhook secret", "whsec_[A-Za-z0-9+/=]{20,}"),
  token("GitHub token", "gh[pousr]_[A-Za-z0-9]{36,}"),
  token("GitHub token", "github_pat_[A-Za-z0-9_]{40,}"),
  token("GitLab token", "glpat-[A-Za-z0-9_\\-]{20,}"),
  token("AWS access key", "(?:AKIA|ASIA)[A-Z0-9]{16}"),
  token("Google API key", "AIza[A-Za-z0-9_\\-]{35}"),
  token("Slack token", "xox[abposr]-[A-Za-z0-9\\-]{10,}"),
  token("Slack webhook", "https://hooks\\.slack\\.com/services/[A-Za-z0-9/]{20,}"),
  token("npm token", "npm_[A-Za-z0-9]{36}"),
  token("Hugging Face token", "hf_[A-Za-z0-9]{30,}"),
  token("SendGrid key", "SG\\.[A-Za-z0-9_\\-]{22}\\.[A-Za-z0-9_\\-]{43}"),
  token("ZKnight API key", "zkn_[A-Za-z0-9]{20,}"),
  token("ZKnight CLI session", "zks_[A-Za-z0-9_\\-]{43}", realValue),
  token("JWT", "eyJ[A-Za-z0-9_\\-]{8,}\\.eyJ[A-Za-z0-9_\\-]{8,}\\.[A-Za-z0-9_\\-]{8,}", realValue),
  {
    label: "private key",
    kind: "secret",
    pattern: /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----/dg,
    accept: value => /[A-Za-z0-9+/=]{64,}/.test(value.replace(/\\n|\\r|\s/g, "")),
  },
  {
    label: "Authorization header",
    kind: "secret",
    pattern: /(?<![A-Za-z0-9_])(?:Bearer|Basic)[ \t]+([A-Za-z0-9_\-.=+/~]{16,})(?![A-Za-z0-9_\-.=+/~])/dg,
    group: 1,
    accept: value => realValue(value) && hasLetterAndDigit(value),
  },
  {
    label: "password in a URL",
    kind: "secret",
    pattern: /(?<![A-Za-z0-9+.\-])[A-Za-z][A-Za-z0-9+.\-]*:\/\/[^\s:/@"'<>]+:([^\s:/@"'<>]+)@/dg,
    group: 1,
    accept: value => value.length >= 4 && realValue(value) && !/^(?:postgres|root|admin|guest|user|pass)$/i.test(value),
  },
  {
    label: "secret assignment",
    kind: "secret",
    pattern: /(?<![A-Za-z0-9_.\-])([A-Za-z_][A-Za-z0-9_.\-]*)["']?[ \t]*(?:=|:|=>|:=)[ \t]*(["'`])([^"'`\s\\]{8,})\2/dg,
    group: 3,
    accept: (value, match) => sensitiveName(match[1]!) && secretLike(value),
  },
  {
    label: "email address",
    kind: "email",
    pattern: /(?<![A-Za-z0-9._%+\-])([A-Za-z0-9._%+\-]+)@((?:[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?\.)+[A-Za-z]{2,})(?![A-Za-z0-9\-]|\.[A-Za-z0-9])/dg,
    accept: (_value, match) => match[1] !== "git" && !RESERVED_DOMAIN.test(match[2]!) && !FILE_SUFFIX.test(match[2]!) && !/^\d+x\./i.test(match[2]!),
  },
  {
    label: "IP address",
    kind: "ip",
    pattern: new RegExp(`(?<![0-9A-Za-z._\\-])(?<![A-Za-z]/)(?:${OCTET}\\.){3}${OCTET}(?![0-9]|\\.\\d)`, "dg"),
    accept: publicIp,
  },
];

// Secret assignments without quotes: `password=...` in a log line, a .env file, a query string or YAML.

/** The name and the sign of an assignment. The value starts where it ends. */
const ASSIGNMENT = /(?<![A-Za-z0-9_.\-])([A-Za-z_][A-Za-z0-9_.\-]*)["']?[ \t]*[=:][ \t]*/g;
const UNQUOTED = /[^\s"'`#;,(){}[\]<>$\\|&]{8,}/y;
/** The end of a line, or a comment that runs to it. */
const LINE_END = /[ \t]*(?:#|\r?\n|$)/y;

/** Dates and times, numbers (`700_000n`), amounts with a unit (`3600seconds`, `32-byte`) and file paths: no secrets. */
const LOG_FIELD = new RegExp(
  "^(?:" +
    "\\d{4}-\\d{2}-\\d{2}(?:[T_]\\d{2}:?\\d{2}\\S*)?" +
    "|[\\d_]+n" +
    "|\\d+[-_]?(?:ms|bits?|bytes?|chars?|characters?|digits?|letters?|words?|sec(?:ond)?s?|min(?:ute)?s?|hours?|days?|weeks?|months?|years?)(?:-[a-z]+)*" +
    "|(?:~|\\.{1,2})?(?:/[A-Z]?[a-z0-9._-]+){2,}/?" +
  ")$",
);

/** Digits that belong to a word: `base64`, `Uint8`, `sha256`, `oauth2`, `v2`. */
const DIGIT_WORD = /base(?:16|32|58|64|85)|sha-?(?:224|256|384|512|[123])|md5|[hrep]s(?:256|384|512)|aes-?(?:128|192|256)|rsa-?(?:2048|4096)|utf-?(?:8|16|32)|int(?:16|32|64|128|256|8)|float(?:32|64)|oauth-?[12]|argon2|pbkdf2|[ex]d?25519|x509|p256|v\d{1,2}/gi;

/** A name in code or a word in prose that holds digits, such as `tokenBase64`, `Uint8Array`, `token_v2` or `password2`. */
const codeName = (value: string) => /^[A-Za-z_\-]+\d?$/.test(value.replace(DIGIT_WORD, "_"));

/**
 * A value that ends its line is a secret when it looks like one. With text behind it the line may also be code, prose or
 * a log with other fields, so more is left alone: dates, amounts and paths everywhere, and names that hold a digit unless
 * the line is written as a log, a query string or a shell command is (`name=value`, then a space, `&` or `;`).
 */
function findAssignments(text: string, out: Finding[]) {
  ASSIGNMENT.lastIndex = 0;
  for (let match = ASSIGNMENT.exec(text); match; match = ASSIGNMENT.exec(text)) {
    // The search goes on inside a value that is no secret: a URL in one may hold `?access_token=...`.
    if (!sensitiveName(match[1]!)) continue;
    const start = ASSIGNMENT.lastIndex;
    UNQUOTED.lastIndex = start;
    const value = UNQUOTED.exec(text)?.[0];
    if (!value) continue;
    const end = start + value.length;
    LINE_END.lastIndex = end;
    const found = LINE_END.test(text) ? secretLike(value) && value : beforeMore(value, text, match, end);
    if (found) {
      out.push({ start, end: start + found.length, kind: "secret", label: "secret assignment" });
      ASSIGNMENT.lastIndex = end;
    } else if (value.length > 2048) {
      // Not a search inside each part of a very long run, which would take time in step with its length squared.
      ASSIGNMENT.lastIndex = end;
    }
  }
  ASSIGNMENT.lastIndex = 0;
}

/** The secret in a value that has more text behind it on its line, or false. */
function beforeMore(run: string, text: string, match: RegExpExecArray, end: number): string | false {
  const next = text.charAt(end);
  if (!/[\s,;&]/.test(next) || run.startsWith("=")) return false;
  // `https://token:...@host` is a password in a URL, which has its own pattern.
  if (run.includes("@") && text.startsWith("://", match.index - 3)) return false;
  // The full stop of a sentence.
  const value = run.replace(/\.$/, "");
  if (!secretLike(value) || LOG_FIELD.test(value)) return false;
  const asLogged = next !== "," && match[0] === `${match[1]}=`;
  return (asLogged || !codeName(value)) && value;
}

// Payment card numbers.

/** The Luhn check (ISO/IEC 7812) over a string of digits. */
export function luhn(digits: string): boolean {
  let sum = 0;
  for (let at = digits.length - 1, double = false; at >= 0; at--, double = !double) {
    let digit = digits.charCodeAt(at) - 48;
    if (double) digit = digit * 2 > 9 ? digit * 2 - 9 : digit * 2;
    sum += digit;
  }
  return sum % 10 === 0;
}

const within = (value: number, low: number, high: number) => value >= low && value <= high;

/**
 * The card network whose issuer prefix a number starts with, when the number has a length that network issues:
 * Visa, Mastercard, American Express, Discover, Diners Club, JCB, UnionPay and Mir. Null for anything else.
 */
export function cardIssuer(digits: string): string | null {
  const length = digits.length;
  const p1 = Number(digits.slice(0, 1));
  const p2 = Number(digits.slice(0, 2));
  const p3 = Number(digits.slice(0, 3));
  const p4 = Number(digits.slice(0, 4));
  if (p1 === 4 && (length === 13 || length === 16 || length === 19)) return "Visa";
  if ((within(p2, 51, 55) || within(p4, 2221, 2720)) && length === 16) return "Mastercard";
  if ((p2 === 34 || p2 === 37) && length === 15) return "American Express";
  if ((p4 === 6011 || within(p3, 644, 649) || p2 === 65) && within(length, 16, 19)) return "Discover";
  if ((within(p3, 300, 305) || p4 === 3095 || p2 === 36 || p2 === 38 || p2 === 39) && within(length, 14, 19)) return "Diners Club";
  if (within(p4, 3528, 3589) && within(length, 16, 19)) return "JCB";
  if (p2 === 62 && within(length, 16, 19)) return "UnionPay";
  if (within(p4, 2200, 2204) && within(length, 16, 19)) return "Mir";
  return null;
}

/** Card numbers card networks and payment processors publish for testing. They are left in place. */
const TEST_CARDS = new Set([
  "4242424242424242", "4111111111111111", "4012888888881881", "4222222222222", "4000056655665556", "4000002500003155",
  "4000000000003220", "4000000000009995", "4000000000000002", "4000000000000077",
  "5555555555554444", "2223003122003222", "5200828282828210", "5105105105105100", "5431111111111111",
  "378282246310005", "371449635398431", "378734493671000",
  "6011111111111117", "6011000990139424", "6011981111111113", "6011000400000000", "6555900000604105",
  "3056930009020004", "36227206271667", "30569309025904", "38520000023237",
  "3566002020360505", "3530111333300000", "6200000000000005",
]);

/** Digits that repeat a short pattern or one digit, as test and filler numbers do. */
const fillerDigits = (digits: string) => /^(\d{1,4})\1{2,}\d{0,4}$/.test(digits) || /^\d{1,4}(\d)\1{8,}\d{0,4}$/.test(digits);

/** Group sizes a printed card number uses: fours (the last group shorter), or 4-6-5 and 4-6-4. */
function cardGroups(groups: number[]): boolean {
  if (groups.length === 1) return true;
  const key = groups.join("-");
  if (key === "4-6-5" || key === "4-6-4") return true;
  return groups.slice(0, -1).every(size => size === 4) && within(groups.at(-1)!, 1, 4);
}

/**
 * A run of digit groups split by spaces (ordinary or no-break, one or more), hyphens or dots. It does not start inside
 * a number, after `+` (a phone number) or after a digit and a decimal point.
 */
const DIGIT_RUN = /(?<![0-9+])(?<!\d[.,])\d+(?:(?:[ \u00a0\u202f]+|-|\.)\d+)*/g;
const SEPARATOR = /([ \u00a0\u202f]+|-|\.)/;
const separatorKind = (separator: string) => (/^[ \u00a0\u202f]+$/.test(separator) ? " " : separator);

/** Whether the digits from group `first` to group `last` of a run are a card number, as printed. */
function cardAt(groups: string[], separators: string[], first: number, last: number): boolean {
  const kind = first < last ? separatorKind(separators[first]!) : null;
  for (let at = first + 1; at < last; at++) if (separatorKind(separators[at]!) !== kind) return false;
  // Not the decimals of a number, and not the whole part of one.
  if (first > 0 && separators[first - 1] === "." && kind !== ".") return false;
  if (last < groups.length - 1 && separators[last] === "." && kind !== ".") return false;
  const kept = groups.slice(first, last + 1);
  const digits = kept.join("");
  return cardGroups(kept.map(group => group.length)) && cardIssuer(digits) !== null && luhn(digits) && !TEST_CARDS.has(digits) && !fillerDigits(digits);
}

function findCards(text: string, out: Finding[]) {
  DIGIT_RUN.lastIndex = 0;
  for (let match = DIGIT_RUN.exec(text); match; match = DIGIT_RUN.exec(text)) {
    const end = match.index + match[0].length;
    const parts = match[0].split(SEPARATOR);
    const groups = parts.filter((_, index) => index % 2 === 0);
    const separators = parts.filter((_, index) => index % 2 === 1);
    const offsets: number[] = [];
    for (let index = 0, at = match.index; index < parts.length; at += parts[index]!.length, index++) if (index % 2 === 0) offsets.push(at);
    // The last group is left out when it runs on into a word or an identifier, or is the whole part of a decimal number.
    if (/[A-Za-z_]/.test(text.charAt(end)) || /^[.,]\d/.test(text.slice(end, end + 2))) {
      groups.pop();
      separators.pop();
    }
    // Every card in the run, each the longest that starts at its group: a card after another number, two cards in a
    // row, and a card followed by more groups (an expiry date, a code) are all found.
    for (let first = 0; first < groups.length;) {
      let found = -1;
      for (let last = first, digits = 0; last < groups.length; last++) {
        digits += groups[last]!.length;
        if (digits > 19) break;
        if (digits >= 13 && cardAt(groups, separators, first, last)) found = last;
      }
      if (found < 0) {
        first++;
        continue;
      }
      out.push({ start: offsets[first]!, end: offsets[found]! + groups[found]!.length, kind: "card", label: "card number" });
      first = found + 1;
    }
  }
  DIGIT_RUN.lastIndex = 0;
}

// IBANs.

/**
 * IBAN length by country, from the SWIFT IBAN Registry (ISO 13616), release 99 of December 2024. Territories that use
 * another country's code (French overseas departments use FR, Aland uses FI) are covered by that code.
 */
export const IBAN_LENGTHS: Readonly<Record<string, number>> = {
  AD: 24, AE: 23, AL: 28, AT: 20, AZ: 28, BA: 20, BE: 16, BG: 22, BH: 22, BI: 27, BR: 29, BY: 28, CH: 21, CR: 22,
  CY: 28, CZ: 24, DE: 22, DJ: 27, DK: 18, DO: 28, EE: 20, EG: 29, ES: 24, FI: 18, FK: 18, FO: 18, FR: 27, GB: 22,
  GE: 22, GI: 23, GL: 18, GR: 27, GT: 28, HN: 28, HR: 21, HU: 28, IE: 22, IL: 23, IQ: 23, IS: 26, IT: 27, JO: 30,
  KW: 30, KZ: 20, LB: 28, LC: 32, LI: 21, LT: 20, LU: 20, LV: 21, LY: 25, MC: 27, MD: 24, ME: 22, MK: 19, MN: 20,
  MR: 27, MT: 31, MU: 30, NI: 28, NL: 18, NO: 15, OM: 23, PK: 24, PL: 28, PS: 29, PT: 25, QA: 29, RO: 24, RS: 22,
  RU: 33, SA: 24, SC: 31, SD: 18, SE: 24, SI: 19, SK: 24, SM: 27, SO: 23, ST: 25, SV: 28, TL: 23, TN: 24, TR: 26,
  UA: 29, VA: 22, VG: 24, XK: 20, YE: 30,
};

/**
 * The ISO 13616 check on an IBAN, written whole or in groups: a registered country, that country's length, and the
 * IBAN with its first four characters moved to the end, read as a number, leaves 1 when divided by 97.
 */
export function ibanValid(iban: string): boolean {
  const upper = iban.replace(/[ \u00a0\u202f-]/g, "").toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]+$/.test(upper) || IBAN_LENGTHS[upper.slice(0, 2)] !== upper.length) return false;
  let remainder = 0;
  for (const char of upper.slice(4) + upper.slice(0, 4)) {
    const value = char >= "A" ? char.charCodeAt(0) - 55 : char.charCodeAt(0) - 48;
    remainder = (remainder * (value > 9 ? 100 : 10) + value) % 97;
  }
  return remainder === 1;
}

/** A country code and two check digits, standing on their own: where an IBAN may start. */
const IBAN_START = /(?<![0-9A-Za-z_])[A-Za-z]{2}\d{2}/g;
const ALNUM = /^[0-9A-Za-z]$/;
const IBAN_SEPARATORS = [" ", "\u00a0", "\u202f", "-"];

/** The end of an IBAN of `length` characters at `start`, written whole or in groups of four, or -1. */
function ibanEnd(text: string, start: number, length: number): number {
  const standsAlone = (end: number) => !/[0-9A-Za-z_]/.test(text.charAt(end));
  if (/^[0-9A-Za-z]+$/.test(text.slice(start, start + length)) && start + length <= text.length && standsAlone(start + length)) return start + length;
  // The printed form: groups of four split by one kind of separator (a space, a no-break space or a hyphen), the last
  // group shorter when the length asks for it.
  const separator = text.charAt(start + 4);
  if (!IBAN_SEPARATORS.includes(separator)) return -1;
  let at = start;
  for (let count = 0; count < length;) {
    if (count > 0) {
      if (text.charAt(at) !== separator) return -1;
      at++;
    }
    const size = Math.min(4, length - count);
    for (let i = 0; i < size; i++, at++) if (!ALNUM.test(text.charAt(at))) return -1;
    count += size;
  }
  return standsAlone(at) ? at : -1;
}

function findIbans(text: string, out: Finding[]) {
  IBAN_START.lastIndex = 0;
  for (let match = IBAN_START.exec(text); match; match = IBAN_START.exec(text)) {
    const length = IBAN_LENGTHS[match[0].slice(0, 2).toUpperCase()];
    if (!length) continue;
    const end = ibanEnd(text, match.index, length);
    if (end < 0 || !ibanValid(text.slice(match.index, end))) continue;
    out.push({ start: match.index, end, kind: "iban", label: "IBAN" });
    IBAN_START.lastIndex = end;
  }
  IBAN_START.lastIndex = 0;
}

// Words the caller lists.

const escapeRegex = (text: string) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/**
 * Words and phrases to find as written: client names, project names, code names. Matched without regard to case and
 * only as whole words (not inside a longer word; `_` counts as a break, so `ACME_KEY` holds `ACME`). A space in a
 * phrase matches any run of white space.
 */
/** Each term as written, composed and decomposed (`ü` as one character or as `u` and a combining mark), longest first. */
const forms = (terms: readonly string[]) =>
  [...new Set(terms.flatMap(term => [term, term.normalize("NFC"), term.normalize("NFD")]))].sort((a, b) => b.length - a.length);

export class Terms {
  readonly list: readonly string[];
  private readonly pattern: RegExp | null;

  constructor(terms: readonly string[] = []) {
    const clean = [...new Set(terms.map(term => term.trim().replace(/\s+/g, " ")).filter(Boolean))];
    for (const term of clean) {
      if (term.replace(/\s/g, "").length < 2) throw new TypeError(`The redaction term ${JSON.stringify(term)} is too short: a term needs at least 2 characters.`);
    }
    clean.sort((a, b) => b.length - a.length);
    this.list = clean;
    this.pattern = clean.length
      ? new RegExp(`(?<![\\p{L}\\p{N}\\p{M}])(?:${forms(clean).map(term => term.split(" ").map(escapeRegex).join("\\s+")).join("|")})(?![\\p{L}\\p{N}\\p{M}])`, "giu")
      : null;
  }

  find(text: string, out: Finding[]) {
    if (!this.pattern) return;
    this.pattern.lastIndex = 0;
    for (let match = this.pattern.exec(text); match; match = this.pattern.exec(text)) {
      out.push({ start: match.index, end: match.index + match[0].length, kind: "term", label: "listed term" });
    }
    this.pattern.lastIndex = 0;
  }
}

export type FindOptions = {
  /** The pattern kinds to look for. Default: all of them. */
  kinds?: ReadonlySet<PatternKind>;
  terms?: Terms;
};

const ALL_KINDS: ReadonlySet<PatternKind> = new Set(PATTERN_KINDS);
const PRIORITY: Record<RedactionKind, number> = { secret: 0, card: 1, iban: 1, email: 2, ip: 2, term: 3 };

/** Every secret, personal detail, account number and listed word in `text`, in order, none overlapping. */
export function findSensitive(text: string, options: FindOptions = {}): Finding[] {
  const kinds = options.kinds ?? ALL_KINDS;
  const all: Finding[] = [];
  for (const detector of DETECTORS) {
    if (!kinds.has(detector.kind)) continue;
    detector.pattern.lastIndex = 0;
    for (let match = detector.pattern.exec(text); match; match = detector.pattern.exec(text)) {
      const span = match.indices?.[detector.group ?? 0];
      if (!span) continue;
      const value = text.slice(span[0], span[1]);
      if (detector.accept && !detector.accept(value, match)) continue;
      all.push({ start: span[0], end: span[1], kind: detector.kind, label: detector.label });
    }
    detector.pattern.lastIndex = 0;
  }
  if (kinds.has("secret")) findAssignments(text, all);
  if (kinds.has("card")) findCards(text, all);
  if (kinds.has("iban")) findIbans(text, all);
  options.terms?.find(text, all);
  // At the same start a secret wins (a URL password reads as an email address too), then the longer match.
  all.sort((a, b) => a.start - b.start || PRIORITY[a.kind] - PRIORITY[b.kind] || b.end - a.end);
  const kept: Finding[] = [];
  for (const finding of all) {
    const last = kept.at(-1);
    if (!last || finding.start >= last.end) kept.push(finding);
  }
  return kept;
}
