/**
 * Finds secrets and personal details in request text, so the proxy can send a numbered placeholder such as
 * `[REDACTED_SECRET_1]` in their place and put the value back where the placeholder comes back in an answer. A tool
 * call that writes `.env` or edits a config file still gets the real value; the gateway and the model provider see
 * the placeholder.
 *
 * Found by pattern: API keys and tokens in the formats their providers publish, private key blocks, JWTs, the value
 * of an assignment whose name says it is a key, secret, token or password, passwords in URLs and Authorization
 * headers, email addresses, and public IPv4 addresses. A secret in a form it does not know (a password in a
 * sentence, a key with no telling prefix or name) goes through as written.
 */

export type RedactionKind = "secret" | "email" | "ip";
export type Finding = { start: number; end: number; kind: RedactionKind; label: string };

const NAMES: Record<RedactionKind, string> = { secret: "SECRET", email: "EMAIL", ip: "IP" };
export const placeholderFor = (kind: RedactionKind, n: number) => `[REDACTED_${NAMES[kind]}_${n}]`;
/**
 * Added to the system prompt of a request that holds placeholders. Without it some models refuse to write a
 * placeholder back, reading it as a secret they must not repeat; with it they put it where the value belongs.
 */
export const REDACTION_NOTE =
  "Some values in this conversation were replaced on the user's machine before it was sent. [REDACTED_SECRET_n], [REDACTED_EMAIL_n] and [REDACTED_IP_n] (n is a number) each stand for one real secret, email address or IP address, and the user's own client puts the real value back wherever you write the placeholder, including in tool calls and files. Where the value belongs, write the placeholder exactly as it appears; do not ask for the real value.";

/** A placeholder as it may already appear in a request, for example in this project's own tests. */
export const LITERAL_PLACEHOLDER = /\[REDACTED_(?:SECRET|EMAIL|IP)_\d+\]/g;

type Detector = {
  label: string;
  kind: RedactionKind;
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
    label: "secret assignment",
    kind: "secret",
    pattern: /(?<![A-Za-z0-9_.\-])([A-Za-z_][A-Za-z0-9_.\-]*)["']?[ \t]*[=:][ \t]*([^\s"'`#;,(){}[\]<>$\\|&]{8,})(?=[ \t]*(?:#[^\n]*)?(?:\r?\n|$))/dg,
    group: 2,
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

/** Every secret and personal detail in `text`, in order, none overlapping. */
export function findSensitive(text: string): Finding[] {
  const all: Finding[] = [];
  for (const detector of DETECTORS) {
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
  // At the same start a secret wins (a URL password reads as an email address too), then the longer match.
  const priority = (kind: RedactionKind) => (kind === "secret" ? 0 : 1);
  all.sort((a, b) => a.start - b.start || priority(a.kind) - priority(b.kind) || b.end - a.end);
  const kept: Finding[] = [];
  for (const finding of all) {
    const last = kept.at(-1);
    if (!last || finding.start >= last.end) kept.push(finding);
  }
  return kept;
}

export type Redaction = { placeholder: string; kind: RedactionKind; label: string };

/**
 * The values found in one request and the placeholder each is sent as. Numbers follow first appearance, so the same
 * request always gives the same placeholders, and a number already written literally in the request is skipped.
 */
export class Vault {
  readonly found: Redaction[] = [];
  private readonly byValue = new Map<string, Redaction & { value: string }>();
  private readonly counts: Record<RedactionKind, number> = { secret: 0, email: 0, ip: 0 };

  constructor(private readonly taken: ReadonlySet<string> = new Set()) {}

  /** Finds what `text` holds and gives each new value its placeholder. `decode` turns a match into the value. */
  collect(text: string, decode: (match: string) => string = match => match): void {
    for (const finding of findSensitive(text)) {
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

/** How many of each kind, for a log line: "2 secrets, 1 email". */
export function describeCounts(found: readonly Redaction[]): string {
  const count = (kind: RedactionKind) => found.filter(item => item.kind === kind).length;
  const parts: string[] = [];
  const secrets = count("secret");
  const emails = count("email");
  const ips = count("ip");
  if (secrets) parts.push(`${secrets} secret${secrets === 1 ? "" : "s"}`);
  if (emails) parts.push(`${emails} email${emails === 1 ? "" : "s"}`);
  if (ips) parts.push(`${ips} IP${ips === 1 ? "" : "s"}`);
  return parts.join(", ");
}
