/**
 * Finds secrets, personal details and account numbers in request text, so the client can send a numbered placeholder
 * such as `[REDACTED_SECRET_1]` in their place and put the value back where the placeholder comes back in an answer.
 *
 * Found by pattern: API keys and tokens in the formats their providers publish, private key blocks, JWTs, the value
 * of an assignment whose name says it is a key, secret, token or password, passwords in URLs and Authorization
 * headers, wallet recovery phrases (12 or more words of the English BIP-39 list), wallet private keys (in an export
 * format, or where the text says that a key is one), email addresses, public IPv4 addresses, payment card numbers that
 * pass the Luhn check and start with a known issuer prefix, and IBANs that pass the ISO 13616 mod 97 check at their
 * country's length. Words the caller
 * lists are found as written. Nothing else is: a name nobody listed, a street address, a phone number or a secret in a
 * form these patterns do not know goes through as written.
 */

import { SEED_WORDS } from "./seed-words.js";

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

/** The word before `key` in a name written as two words: `API key: ...`, `private key: ...`. */
const KEY_OF = /(?:^|[^A-Za-z0-9_])(?:api|private|secret|access|auth|signing|encryption|session|master)[ \t]$/i;

/** Whether the assignment whose name starts at `at` says its value is a secret. */
const namesSecret = (name: string, text: string, at: number) =>
  sensitiveName(name) || (/^key$/i.test(name) && KEY_OF.test(text.slice(Math.max(0, at - 12), at)));

const BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/** Whether base58 text is a Bitcoin private key in wallet import format: 0x80, 32 bytes, 01 when compressed, a checksum. */
function bitcoinKey(text: string): boolean {
  let value = 0n;
  for (const char of text) value = value * 58n + BigInt(BASE58.indexOf(char));
  const hex = value.toString(16);
  return hex.startsWith("80") && (hex.length === 74 || (hex.length === 76 && hex.slice(66, 68) === "01"));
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
    label: "private key",
    kind: "secret",
    pattern: /(?<![A-Za-z0-9_])(?:5[HJK][1-9A-HJ-NP-Za-km-z]{49}|[KL][1-9A-HJ-NP-Za-km-z]{51})(?![A-Za-z0-9_])/dg,
    accept: value => bitcoinKey(value),
  },
  token("private key", "[xyztuvYZUV]prv[1-9A-HJ-NP-Za-km-z]{107,108}"),
  token("private key", "suiprivkey1[02-9ac-hj-np-z]{59}"),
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
    accept: (value, match) => namesSecret(match[1]!, match.input, match.index) && secretLike(value),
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

/**
 * The name and the sign of an assignment, or a command's option and the space after it (`--password ...`). The value
 * starts where it ends.
 */
const ASSIGNMENT = /(?<![A-Za-z0-9_.\-])(?:(?:--?)?([A-Za-z_][A-Za-z0-9_.\-]*)["']?[ \t]*[=:][ \t]*|--?([A-Za-z][A-Za-z0-9_\-]*)[ \t]+(?!-))/g;
const UNQUOTED = /[^\s"'`#;,(){}[\]<>$\\|&]{8,}/y;
/** The end of a line, or a comment that runs to it. */
const LINE_END = /[ \t]*(?:#|\r?\n|$)/y;
/** What may stand behind a value on its line. A backslash only where it starts an escaped character, as in JSON. */
const VALUE_END = /[\s,;&"'`)\]}|>]|\\[nrt"'`]/y;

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
const DIGIT_WORD = /base(?:16|32|58|64|85)|sha-?(?:224|256|384|512|[123])|md5|secp256k1|bls12-?381|[hrep]s(?:256|384|512)|aes-?(?:128|192|256)|rsa-?(?:2048|4096)|utf-?(?:8|16|32)|int(?:16|32|64|128|256|8)|float(?:32|64)|oauth-?[12]|argon2|pbkdf2|[ex]d?25519|x509|p256|v\d{1,2}/gi;

/** A name in code or a word in prose that holds digits, such as `tokenBase64`, `Uint8Array`, `token_v2` or `password2`. */
const codeName = (value: string) => /^[A-Za-z_\-]+\d?$/.test(value.replace(DIGIT_WORD, "_"));

/**
 * A value that ends its line is a secret when it looks like one. With text behind it the line may also be code, prose or
 * a log with other fields, so more is left alone: dates, amounts and paths everywhere, and names that hold a digit unless
 * the line is written as a log, a query string or a command is (`name=value` or `--name value`, and not a `,` or a closing
 * bracket behind it, as in the arguments of a call).
 */
function findAssignments(text: string, out: Finding[]) {
  ASSIGNMENT.lastIndex = 0;
  for (let match = ASSIGNMENT.exec(text); match; match = ASSIGNMENT.exec(text)) {
    // The search goes on inside a value that is no secret: a URL in one may hold `?access_token=...`.
    const option = text.charAt(match.index) === "-";
    const name = match[1] ?? match[2]!;
    if (!namesSecret(name, text, match.index)) continue;
    let start = ASSIGNMENT.lastIndex;
    if (option && /["']/.test(text.charAt(start))) start++;
    UNQUOTED.lastIndex = start;
    const value = UNQUOTED.exec(text)?.[0];
    if (!value) continue;
    const end = start + value.length;
    LINE_END.lastIndex = end;
    const asLogged = match[1] === undefined || match[0].endsWith(`${name}=`);
    const found = LINE_END.test(text) ? secretLike(value) && value : beforeMore(value, text, match.index, end, asLogged);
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
function beforeMore(run: string, text: string, at: number, end: number, asLogged: boolean): string | false {
  VALUE_END.lastIndex = end;
  if (!VALUE_END.test(text) || run.startsWith("=")) return false;
  // `https://token:...@host` is a password in a URL, which has its own pattern.
  if (run.includes("@") && text.startsWith("://", at - 3)) return false;
  // The full stop of a sentence.
  const value = run.replace(/\.$/, "");
  if (!secretLike(value) || LOG_FIELD.test(value)) return false;
  return ((asLogged && !/[,)\]}]/.test(text.charAt(end))) || !codeName(value)) && value;
}

// Wallet recovery phrases.

/** The numbers of words a recovery phrase has. */
const PHRASE_LENGTHS = [24, 21, 18, 15, 12];
/** Between two words of a phrase: spaces, a line break or a comma, with quotes, a list number or a bullet around it. */
const PHRASE_GAP = /^["'`]?(?:\s*,\s*|\s+)(?:\d{1,2}[.):]?\s+|\d{1,2}[.):]|[-*]\s+)?["'`]?$/;
/** Text that says a phrase follows, and up to 24 words after it. */
const NAMED_PHRASE = /(?:(?:seed|recovery|backup)[ _-]?(?:phrase|words)|mnemonic)(?:[ _-]?phrase)?["']?[ \t]*(?:[:=]|is\b:?)\s*["'`]?([A-Za-z]{2,10}(?:[ \t,]+[A-Za-z]{2,10}){11,23})(?![A-Za-z])/dgi;

const inSeedList = (word: string) => word.length >= 3 && word.length <= 8 && SEED_WORDS.has(word.toLowerCase());

/** Whether a run of words from the list is a phrase rather than part of a list of words. */
function phraseLike(words: string[], listed: boolean): boolean {
  if (words.length < 12 || (listed && !PHRASE_LENGTHS.includes(words.length))) return false;
  // One word over and over is filler, and words in alphabetical order are a dictionary.
  return words.some((word, at) => at > 1 && word !== words[1]) && !words.every((word, at) => at === 0 || word > words[at - 1]!);
}

/**
 * Runs of 12 or more words that are all in the list: prose breaks a run within a few words, since the list has no `the`,
 * `a`, `is`, `of` or `to`. The checksum is not checked, so a phrase with two words swapped is found too. A phrase with
 * words outside the list, such as a misspelled one, is found where the text says what it is.
 */
function findPhrases(text: string, out: Finding[]) {
  const spans: [start: number, end: number][] = [];
  let words: string[] = [];
  let start = 0, end = 0, listed = false;
  const close = () => {
    if (phraseLike(words, listed)) spans.push([start, end]);
    words = [];
    listed = false;
  };
  for (const { 0: word, index } of text.matchAll(/[A-Za-z]+/g)) {
    if (!inSeedList(word)) {
      if (words.length) close();
      continue;
    }
    if (words.length) {
      const gap = index - end > 40 ? "" : text.slice(end, index);
      if (!PHRASE_GAP.test(gap)) close();
      else if (/[,"'`]/.test(gap)) listed = true;
    }
    if (!words.length) start = index;
    words.push(word.toLowerCase());
    end = index + word.length;
  }
  close();
  for (const match of text.matchAll(NAMED_PHRASE)) {
    const [from] = match.indices![1]!;
    const named = [...match[1]!.matchAll(/[A-Za-z]+/g)];
    const known = named.map(({ 0: word }) => inSeedList(word));
    const length = PHRASE_LENGTHS.find(count => count <= named.length && known.slice(0, count).filter(Boolean).length * 3 >= count * 2);
    if (length) spans.push([from, from + named[length - 1]!.index + named[length - 1]![0].length]);
  }
  // A phrase on two lines with a misspelled word is found once by each way, in part: both parts are hidden.
  spans.sort((a, b) => a[0] - b[0]);
  for (let at = 0; at < spans.length;) {
    let [from, to] = spans[at++]!;
    while (at < spans.length && spans[at]![0] <= to) to = Math.max(to, spans[at++]![1]);
    out.push({ start: from, end: to, kind: "secret", label: "recovery phrase" });
  }
}

// Wallet private keys.

/** A run as long as a private key: 64 hex digits, or the base58 and base32 forms other chains use. Not a part of base64. */
const KEY_RUN = /(?<![A-Za-z0-9_+/])[A-Za-z0-9]{50,130}(?![A-Za-z0-9_+/])/g;
const KEY_NAME =
  "(?:(?:private|secret)[ _-]?keys?|(?<![a-z0-9])(?:(?:priv|prv|signing|signer|deployer|spending|wallet|metamask|phantom|eth(?:ereum)?|evm|sol(?:ana)?|btc|bitcoin)[ _-]?keys?" +
  "|(?:wallet|account)[ _-]secret|my[ _-]key|pk|keys?[ ]+(?:to|for|of)[ ]+(?:(?:my|the|our|this)[ ]+)?(?:[a-z]+[ ]+)?wallet))(?![a-z0-9])";
const KEY_NAMES = new RegExp(KEY_NAME, "gi");
/** Text right behind a key that says what it is: `... is my private key`, `... (private key)`, `... <- wallet key`. */
const KEY_NAMED_AFTER = new RegExp(
  "^[\"'`]?[ \\t]*(?:(?:\\(|=|<?-+|\u2190)[ \\t]*|(?=(?:is|was|as|an?|this is|that is|that's|it's|it is)[ \\t]))" +
  "(?:(?:is|was|as|this|that|that's|it|it's|an?|my|the|our|old|new|main|valid|safe|real|raw|test|dev|hot|burner|backup|account|wallet|metamask|phantom|eth|ethereum|solana|bitcoin)(?:'s)?[ \\t]+){0,5}" +
  KEY_NAME, "i");
/** Code and commands whose first value is a private key: `new Wallet("..."`, `privateKeyToAccount("..."`, a Hardhat network. */
const KEY_TAKEN = /(?:\bnew\s+(?:\w+\.)*(?:Wallet|SigningKey)|(?:private_?key|secret_?key|from_?key|fromSecp256k1|startBroadcast|rememberKey|vm\.(?:addr|sign))\w*)\(\s*(?:\*\s*)?(?:[\w.]+\(\s*)?["'`]?$|\baccounts["']?\s*:\s*\[\s*["'`]?$|\bcast\s+wallet\s+address\s+["']?$/i;

/** Words for long values that are no secret. Between a key's name and a value, they say the value is one of those. */
const PUBLIC_VALUE = /\b(?:tx(?:n|id|hash)?|transactions?|hash(?:e[sd])?|blocks?|public|pub(?:key)?s?|sign(?:s|ed|atures?)?|sig|digest|checksum|sha-?\d*|keccak\w*|commit\w*|root|salt|nonce|topic|slot|proof|nullifier|leaf|message|msg|payload|calldata|bytes32|outputs?|results?)\b|:\/\//i;
/** What a key belongs to. Its name may stand between the key's name and the key: `private key of this address is ...`. */
const KEY_OWNER = /\b(?:addr(?:ess)?|accounts?|contract|id)\b/i;
const OWNED_BY = /^[ \t]*(?:for|of|to|from|behind|on)\b/i;
const EQUALS = /(?:\b(?:is|are|was)|[:=|>\u2192])[\s"'`([{*]*$/i;
/** A value behind `for` or `in` is what the key is for, or where it is. */
const NOT_THE_KEY = /\b(?:for|of|to|from|behind|at|in|on|by|with|see|via)\s+(?:(?:my|the|this|our|your)\s+)?["'`(]*$/i;
/** A new statement: `my private key is safe and the result is ...`. */
const NEW_STATEMENT = /\b(?:and|but|so|because|while|then)\b.*\b(?:is|was|are|were|got|gives?|gave|found|saw|see|returns?|returned|prints?|printed)\b/i;
const EVM_ADDRESS = /\b0x[0-9a-f]{40}\b/gi;

/** Whether the text between a key's name and a value says that the value is the key. */
function leadsToKey(name: string, between: string): boolean {
  const gap = between.replace(EVM_ADDRESS, "@");
  if (!/[a-z]/i.test(gap)) return !(/^[a-z_-]+$/i.test(name) && /^[ \t]*[,)]/.test(gap));
  // Another statement of code.
  if (/[;{}]/.test(gap)) return false;
  const owned = OWNED_BY.test(gap);
  const stop = gap.search(/[.!?](?:\s|$)/);
  // After a full stop only where the key is all that follows, as in `Is this private key valid? 0x...`.
  if (stop >= 0 && (!(owned || gap.charAt(stop) === "?") || /[a-z]/i.test(gap.slice(stop)))) return false;
  const line = gap.indexOf("\n");
  if (line >= 0 && /[a-z]/i.test(gap.slice(line))) return false;
  if (PUBLIC_VALUE.test(gap) || NOT_THE_KEY.test(gap)) return false;
  if (KEY_OWNER.test(gap)) return owned && EQUALS.test(gap);
  return owned || !NEW_STATEMENT.test(gap);
}

/** Hex of 32 or 64 bytes, or letters and digits of another alphabet. Not a number in 32 bytes, or a public key's length. */
function keyShaped(run: string): boolean {
  const digits = run.replace(/^0x/i, "");
  if (/^[0-9a-f]+$/i.test(digits)) return (digits.length === 64 || digits.length === 128) && !/^0{40}/.test(digits) && hasLetterAndDigit(digits) && realValue(digits);
  return digits === run && /[a-z]/i.test(run) && /\d/.test(run) && realValue(run);
}

/**
 * Private keys in sentences and code. A key has the shape of a transaction hash, so only the words around it tell them
 * apart: the name of a key before it with nothing in between that names something else, a name right behind it, or a call
 * that takes a private key. Keys that follow a found one in a list are found too.
 */
function findWalletKeys(text: string, out: Finding[]) {
  let last = -1;
  for (const { 0: run, index } of text.matchAll(KEY_RUN)) {
    if (!keyShaped(run)) continue;
    const end = index + run.length;
    const from = Math.max(0, index - 160, last);
    const before = text.slice(from, index);
    let found = KEY_TAKEN.test(before) || last === from && /^["'`]?[^a-z]*(?:(?:and|or)\b[^a-z]*)?$/i.test(before.replace(EVM_ADDRESS, "@"));
    if (!found) {
      const name = [...before.matchAll(KEY_NAMES)].at(-1);
      found = name !== undefined && leadsToKey(name[0], before.slice(name.index + name[0].length));
    }
    if (!found) {
      const behind = text.slice(end, end + 120);
      const name = KEY_NAMED_AFTER.exec(behind)?.[0];
      // Not where the name leads on to a key of its own: `0x... - private key: 0x...`.
      found = name !== undefined && !/^[^.\n]{0,30}?[0-9a-f]{20}/i.test(behind.slice(name.length)) && !PUBLIC_VALUE.test(/^[ \t]*\w*/.exec(behind.slice(name.length))![0]);
    }
    if (!found) continue;
    out.push({ start: index, end, kind: "secret", label: "private key" });
    last = end;
  }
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
  if (kinds.has("secret")) {
    findAssignments(text, all);
    findPhrases(text, all);
    findWalletKeys(text, all);
  }
  if (kinds.has("card")) findCards(text, all);
  if (kinds.has("iban")) findIbans(text, all);
  options.terms?.find(text, all);
  // At the same start a secret wins (a URL password reads as an email address too), then the longer match.
  all.sort((a, b) => a.start - b.start || PRIORITY[a.kind] - PRIORITY[b.kind] || b.end - a.end);
  const kept: Finding[] = [];
  for (const finding of all) {
    const last = kept.at(-1);
    if (!last || finding.start >= last.end) kept.push(finding);
    // Two secrets that overlap are hidden as one, so no end of the second is left behind.
    else if (last.kind === "secret" && finding.kind === "secret") last.end = Math.max(last.end, finding.end);
  }
  return kept;
}
