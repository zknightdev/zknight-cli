import { homedir, hostname } from "node:os";
import { posix, win32 } from "node:path";
import { LITERAL_PLACEHOLDER, REDACTION_NOTE, Vault, type Redaction, type RedactionKind } from "./redact.js";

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
 * Secrets, email addresses and public IP addresses are swapped for numbered placeholders per request (see
 * redact.ts) and put back in that request's answer.
 *
 * Not touched: the username outside paths, project names, file contents other than what redact.ts finds, and writing
 * style. Those still reach the model provider.
 */

export const HOST_PLACEHOLDER = "zknight-host";
const PLACEHOLDER_USER = "user";

type Rule = { from: string; to: string; before?: string; after?: string };

/** Characters that continue a path segment, an encoded project folder or a host name. */
const PATH_NEXT = "[A-Za-z0-9_\\-]";
const ENCODED_NEXT = "[A-Za-z0-9]";
const HOST_EDGE = "[A-Za-z0-9\\-]";

const escapeRegex = (text: string) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
/** The text as it appears inside a JSON string. */
const inJson = (text: string) => JSON.stringify(text).slice(1, -1);
const encodeFolder = (path: string) => path.replace(/[^a-zA-Z0-9]/g, "-");

/** Replaces each rule's text with its replacement where the text stands on its own (not inside a longer name). */
export class TextMap {
  private readonly pattern: RegExp | null;
  private readonly replacements: Map<string, string>;
  private readonly froms: string[];
  private readonly longest: number;

  constructor(rules: Rule[]) {
    const unique = new Map<string, Rule>();
    for (const rule of rules) if (rule.from && rule.from !== rule.to && !unique.has(rule.from)) unique.set(rule.from, rule);
    const sorted = [...unique.values()].sort((a, b) => b.from.length - a.from.length);
    this.replacements = new Map(sorted.map(rule => [rule.from, rule.to]));
    this.froms = sorted.map(rule => rule.from);
    this.longest = Math.max(0, ...this.froms.map(from => from.length));
    this.pattern = sorted.length
      ? new RegExp(sorted.map(rule => `${rule.before ? `(?<!${rule.before})` : ""}${escapeRegex(rule.from)}${rule.after ? `(?!${rule.after})` : ""}`).join("|"), "g")
      : null;
  }

  get empty(): boolean {
    return this.pattern === null;
  }

  apply(text: string): string {
    return this.applyRange(text, 0, text.length);
  }

  /**
   * The part of `text` from `start` to `end`, mapped. The characters outside that range only decide whether a match
   * stands on its own; they are not part of the result.
   */
  applyRange(text: string, start: number, end: number): string {
    if (!this.pattern || start >= end) return text.slice(start, end);
    let out = "";
    let at = start;
    this.pattern.lastIndex = start;
    for (let match = this.pattern.exec(text); match; match = this.pattern.exec(text)) {
      if (match.index + match[0].length > end) break;
      out += text.slice(at, match.index) + (this.replacements.get(match[0]) ?? match[0]);
      at = match.index + match[0].length;
    }
    this.pattern.lastIndex = 0;
    return out + text.slice(at, end);
  }

  /** How many characters at the end of `text` could be the start of a match that more text would complete. */
  holdBack(text: string): number {
    for (let size = Math.min(text.length, this.longest); size > 0; size--) {
      const tail = text.slice(-size);
      if (this.froms.some(from => from.startsWith(tail))) return size;
    }
    return 0;
  }
}

/** Applies a map to text that arrives in pieces, holding back the few characters that could be cut through a match. */
export class StreamMap {
  private pending = "";
  private last = "";

  constructor(private readonly map: TextMap) {}

  push(text: string): string {
    if (this.map.empty) return text;
    const all = this.pending + text;
    const keep = this.map.holdBack(all);
    return this.emit(all.slice(0, all.length - keep), all.slice(all.length - keep));
  }

  /** The text held back, once no more is coming. */
  flush(): string {
    return this.emit(this.pending, "");
  }

  private emit(ready: string, rest: string): string {
    this.pending = rest;
    if (!ready) return "";
    // The character before and the one after decide whether a match stands on its own.
    const out = this.map.applyRange(this.last + ready + rest.charAt(0), this.last.length, this.last.length + ready.length);
    this.last = ready.slice(-1);
    return out;
  }
}

export type Direction = { text: TextMap; json: TextMap };

const direction = (rules: Rule[]): Direction => ({
  text: new TextMap(rules),
  json: new TextMap(rules.map(rule => ({ ...rule, from: inJson(rule.from), to: inJson(rule.to) }))),
});

export type MachineDetails = { home?: string; host?: string; platform?: NodeJS.Platform };

/** Where a found value may stand on its own when it is replaced again elsewhere in the same request. */
const EDGES: Record<RedactionKind, { before: string; after: string }> = {
  secret: { before: "[A-Za-z0-9]", after: "[A-Za-z0-9]" },
  email: { before: "[A-Za-z0-9._%+\\-]", after: "[A-Za-z0-9\\-]" },
  ip: { before: "[0-9A-Za-z.]", after: "[0-9]|\\.\\d" },
};

/** Puts this machine's details back in answers: whole JSON answers and streamed ones. */
export class Answers {
  constructor(private readonly direction: Direction) {}

  /** A whole JSON answer with the details put back. Not JSON: unchanged. */
  answer(text: string): string {
    try {
      return JSON.stringify(mapDeep(JSON.parse(text), this.direction));
    } catch {
      return text;
    }
  }

  /** A streamed answer (server-sent events) with the details put back as the text arrives. */
  stream(body: ReadableStream<Uint8Array>): ReadableStream<Uint8Array> {
    const events = new EventMapper(this.direction);
    const decoder = new TextDecoder();
    const encoder = new TextEncoder();
    let buffer = "";
    const emit = (controller: TransformStreamDefaultController<Uint8Array>, raw: string[]) => {
      if (raw.length) controller.enqueue(encoder.encode(raw.map(event => `${event}\n\n`).join("")));
    };
    return body.pipeThrough(new TransformStream<Uint8Array, Uint8Array>({
      transform(chunk, controller) {
        buffer += decoder.decode(chunk, { stream: true });
        const parts = buffer.split(/\r?\n\r?\n/);
        buffer = parts.pop() ?? "";
        emit(controller, parts.flatMap(part => events.event(part)));
      },
      flush(controller) {
        buffer += decoder.decode();
        const rest = buffer.trim() ? events.event(buffer.replace(/(\r?\n)+$/, "")) : [];
        emit(controller, [...rest, ...events.end()]);
      },
    }));
  }
}

/** A request as it will be sent, with what puts its details back in its answer. */
export type Prepared = { body: Uint8Array; answers: Answers; redacted: Redaction[] };

export class Scrubber {
  /** From this machine's details to what is sent. */
  readonly out: Direction;
  /** From what comes back to this machine's details. */
  readonly in: Direction;
  /** What is replaced, for the proxy's startup message and `zknight scrub`. */
  readonly replaced: { from: string; to: string }[];
  /** Whether secrets, email addresses and public IP addresses are swapped for placeholders. */
  readonly redact: boolean;
  private readonly rules: Rule[];
  private readonly back: Rule[];
  private readonly answers: Answers;

  constructor(rules: Rule[], options: { redact?: boolean } = {}) {
    this.rules = rules;
    this.back = rules.map(rule => ({ ...rule, from: rule.to, to: rule.from }));
    this.out = direction(rules);
    this.in = direction(this.back);
    this.answers = new Answers(this.in);
    this.redact = options.redact ?? true;
    const seen = new Set<string>();
    this.replaced = [];
    for (const { from, to } of rules) {
      if (from === to || seen.has(from)) continue;
      seen.add(from);
      this.replaced.push({ from, to });
    }
  }

  /** The rules for this machine: its home folder and its host name. */
  static forMachine(details: MachineDetails = {}, options: { redact?: boolean } = {}): Scrubber {
    const platform = details.platform ?? process.platform;
    const home = details.home ?? homedir();
    const host = details.host ?? hostname();
    const paths = platform === "win32" ? win32 : posix;
    const rules: Rule[] = [];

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
    const unchanged: Prepared = { body, answers: this.answers, redacted: [] };
    if (!body.byteLength) return unchanged;
    let raw: string;
    let parsed: unknown;
    try {
      raw = new TextDecoder().decode(body);
      parsed = JSON.parse(raw);
    } catch {
      return unchanged;
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return unchanged;

    let out = this.out;
    let answers = this.answers;
    let redacted: Redaction[] = [];
    if (this.redact) {
      const vault = new Vault(new Set(raw.match(LITERAL_PLACEHOLDER) ?? []));
      collectDeep(parsed, vault, undefined, true);
      if (vault.found.length) {
        const entries = vault.entries;
        // One pass for everything, so a value put in place is never replaced again.
        out = direction([...this.rules, ...entries.map(({ value, placeholder, kind }) => ({ from: value, to: placeholder, ...EDGES[kind] }))]);
        answers = new Answers(direction([...this.back, ...entries.map(({ value, placeholder }) => ({ from: placeholder, to: value }))]));
        redacted = vault.found;
      }
    }
    const scrubbed = mapDeep(parsed, out) as Record<string, unknown>;
    removeIdentifiers(scrubbed);
    if (redacted.length) addNote(scrubbed, apiOf(path, scrubbed));
    const after = JSON.stringify(scrubbed);
    return { body: after === JSON.stringify(parsed) ? body : new TextEncoder().encode(after), answers, redacted };
  }

  /** The request body as it should be sent. */
  request(body: Uint8Array): Uint8Array {
    return this.prepare(body).body;
  }

  /** A whole JSON answer with this machine's details put back. Not JSON: unchanged. */
  answer(text: string): string {
    return this.answers.answer(text);
  }

  /** A streamed answer (server-sent events) with this machine's details put back as the text arrives. */
  answerStream(body: ReadableStream<Uint8Array>): ReadableStream<Uint8Array> {
    return this.answers.stream(body);
  }
}

type Api = "messages" | "chat" | "responses" | "other";

/** Which API a body is for: from its path, or guessed from its shape for `zknight scrub`. */
function apiOf(path: string | undefined, body: Record<string, unknown>): Api {
  if (path) {
    if (path.startsWith("/v1/messages")) return "messages";
    if (path === "/v1/chat/completions") return "chat";
    if (path === "/v1/responses") return "responses";
    return "other";
  }
  if (typeof body.instructions === "string" || (Array.isArray(body.input) && body.input.some(item => item && typeof item === "object"))) return "responses";
  if (!Array.isArray(body.messages)) return "other";
  if ("system" in body) return "messages";
  const messages = body.messages as { role?: unknown }[];
  if (messages.some(message => ["system", "developer", "tool"].includes(String(message?.role)))) return "chat";
  return /"type":"tool_(?:use|result)"/.test(JSON.stringify(messages)) ? "messages" : "chat";
}

/** Puts REDACTION_NOTE at the end of the system prompt, after anything the tool cached. */
function addNote(body: Record<string, unknown>, api: Api) {
  const text = (value: unknown) => (typeof value === "string" && value ? `${value}\n\n${REDACTION_NOTE}` : REDACTION_NOTE);
  if (api === "messages") {
    body.system = Array.isArray(body.system) ? [...body.system, { type: "text", text: REDACTION_NOTE }] : text(body.system);
  } else if (api === "responses") {
    if (body.instructions === undefined || typeof body.instructions === "string") body.instructions = text(body.instructions);
  } else if (api === "chat" && Array.isArray(body.messages)) {
    const messages = [...(body.messages as Record<string, unknown>[])];
    let last = -1;
    while (last + 1 < messages.length && ["system", "developer"].includes(String(messages[last + 1]?.role))) last++;
    if (last < 0) {
      messages.unshift({ role: "system", content: REDACTION_NOTE });
    } else {
      const message = messages[last]!;
      messages[last] = { ...message, content: Array.isArray(message.content) ? [...message.content, { type: "text", text: REDACTION_NOTE }] : text(message.content) };
    }
    body.messages = messages;
  }
}

/** Fields that hold signed or encrypted data: never changed. */
const opaque = (object: Record<string, unknown>, name: string) =>
  name === "signature" || name === "encrypted_content" || (name === "data" && (object.type === "base64" || object.type === "redacted_thinking"));

/** Tool definitions and the system prompt come first in the prompt, so numbering them first keeps it stable. */
const FIRST = ["tools", "system", "instructions"];
const LAST = ["messages", "input", "contents", "prompt"];
const rank = (name: string) => (FIRST.includes(name) ? 0 : LAST.includes(name) ? 2 : 1);

const decodeJsonString = (match: string) => {
  try {
    return JSON.parse(`"${match}"`) as string;
  } catch {
    return match;
  }
};

/** Gives every secret and personal detail in a request its placeholder, in prompt order. */
function collectDeep(value: unknown, vault: Vault, key?: string, top = false): void {
  if (typeof value === "string") {
    if (key === "arguments" || key === "partial_json") {
      try {
        const inner: unknown = JSON.parse(value);
        if (inner && typeof inner === "object") return collectDeep(inner, vault);
      } catch {
        // Not whole JSON: look at the text as it is.
      }
      return vault.collect(value, decodeJsonString);
    }
    return vault.collect(value);
  }
  if (Array.isArray(value)) {
    for (const item of value) collectDeep(item, vault);
    return;
  }
  if (value && typeof value === "object") {
    const object = value as Record<string, unknown>;
    const names = Object.keys(object);
    if (top) names.sort((a, b) => rank(a) - rank(b));
    for (const name of names) if (!opaque(object, name)) collectDeep(object[name], vault, name);
  }
}

/** Every string in a JSON value mapped. Strings that hold JSON text (tool arguments) use the JSON forms. */
function mapDeep(value: unknown, direction: Direction, key?: string): unknown {
  if (typeof value === "string") return key === "arguments" || key === "partial_json" ? direction.json.apply(value) : direction.text.apply(value);
  if (Array.isArray(value)) return value.map(item => mapDeep(item, direction));
  if (value && typeof value === "object") {
    const object = value as Record<string, unknown>;
    const out: Record<string, unknown> = {};
    for (const [name, item] of Object.entries(object)) {
      // Base64 attachments, signatures and encrypted reasoning are not text.
      out[name] = opaque(object, name) ? item : mapDeep(item, direction, name);
    }
    return out;
  }
  return value;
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

type Open = { stream: StreamMap; flushed: (rest: string) => string[] };
type Json = Record<string, unknown>;

/** Maps the text in streamed answers: Anthropic Messages, OpenAI Chat Completions and OpenAI Responses events. */
class EventMapper {
  private readonly open = new Map<string, Open>();
  private lastChunk: Json = {};

  constructor(private readonly direction: Direction) {}

  private stream(key: string, json: boolean, flushed: Open["flushed"]): StreamMap {
    let entry = this.open.get(key);
    if (!entry) {
      entry = { stream: new StreamMap(json ? this.direction.json : this.direction.text), flushed };
      this.open.set(key, entry);
    }
    return entry.stream;
  }

  /** Ends the streams under `prefix` and returns what each still held. */
  private close(prefix: string): { key: string; rest: string; entry: Open }[] {
    const closed = [];
    for (const [key, entry] of [...this.open]) {
      if (key !== prefix && !key.startsWith(`${prefix}|`)) continue;
      this.open.delete(key);
      const rest = entry.stream.flush();
      if (rest) closed.push({ key, rest, entry });
    }
    return closed;
  }

  /** One event in, the events to send in its place. */
  event(raw: string): string[] {
    const lines = raw.split(/\r?\n/);
    const head = lines.filter(line => !line.startsWith("data:"));
    const data = lines.filter(line => line.startsWith("data:")).map(line => line.slice(line.startsWith("data: ") ? 6 : 5));
    if (!data.length) return [raw];
    const payload = data.join("\n");
    if (payload.trim() === "[DONE]") return [...this.end(), raw];
    let value: unknown;
    try {
      value = JSON.parse(payload);
    } catch {
      return [raw];
    }
    if (!value || typeof value !== "object" || Array.isArray(value)) return [raw];
    const object = value as Json;
    const rebuild = (next: unknown) => [...head, `data: ${JSON.stringify(next)}`].join("\n");

    if (Array.isArray(object.choices)) return [rebuild(this.chatChunk(object))];
    const type = typeof object.type === "string" ? object.type : "";
    if (type === "content_block_delta") return [rebuild(this.messagesDelta(object))];
    if (type === "content_block_stop") return [...this.close(`a${String(object.index)}`).flatMap(({ rest, entry }) => entry.flushed(rest)), raw];
    if (type.startsWith("response.") && type.endsWith(".delta") && typeof object.delta === "string") {
      const base = type.slice(0, -".delta".length);
      const flushed = (rest: string) => [rebuild({ ...object, delta: rest })];
      return [rebuild({ ...object, delta: this.stream(responsesKey(base, object), base.includes("arguments"), flushed).push(object.delta) })];
    }
    if (type.startsWith("response.") && type.endsWith(".done")) {
      const closed = this.close(responsesKey(type.slice(0, -".done".length), object));
      return [...closed.flatMap(({ rest, entry }) => entry.flushed(rest)), rebuild(mapDeep(object, this.direction))];
    }
    return [rebuild(mapDeep(object, this.direction))];
  }

  /** What is still held back when the stream ends without closing its blocks. */
  end(): string[] {
    const out: string[] = [];
    for (const [key, entry] of [...this.open]) {
      this.open.delete(key);
      const rest = entry.stream.flush();
      if (rest) out.push(...entry.flushed(rest));
    }
    return out;
  }

  private messagesDelta(object: Json): Json {
    const delta = object.delta as Json | undefined;
    if (!delta) return object;
    const field = delta.type === "text_delta" ? "text" : delta.type === "input_json_delta" ? "partial_json" : delta.type === "thinking_delta" ? "thinking" : null;
    if (!field || typeof delta[field] !== "string") return mapDeep(object, this.direction) as Json;
    const index = object.index;
    const deltaType = delta.type;
    const flushed = (rest: string) => [`event: content_block_delta\ndata: ${JSON.stringify({ type: "content_block_delta", index, delta: { type: deltaType, [field]: rest } })}`];
    const stream = this.stream(`a${String(index)}|${field}`, field === "partial_json", flushed);
    return { ...object, delta: { ...delta, [field]: stream.push(delta[field] as string) } };
  }

  /** A Chat Completions chunk; the text a choice still holds goes out with the chunk that finishes it. */
  private chatChunk(object: Json): Json {
    this.lastChunk = object;
    const choices = (object.choices as Json[]).map(choice => {
      const index = String(choice.index ?? 0);
      const delta: Json = { ...((choice.delta as Json | undefined) ?? {}) };
      for (const field of ["content", "reasoning_content", "reasoning"]) {
        if (typeof delta[field] === "string") delta[field] = this.chatStream(index, field).push(delta[field] as string);
      }
      if (Array.isArray(delta.tool_calls)) {
        delta.tool_calls = (delta.tool_calls as Json[]).map(call => {
          const fn = call.function as Json | undefined;
          if (!fn || typeof fn.arguments !== "string") return call;
          return { ...call, function: { ...fn, arguments: this.chatStream(index, `tool${String(call.index ?? 0)}`).push(fn.arguments) } };
        });
      }
      if (choice.finish_reason) {
        for (const { key, rest } of this.close(`c${index}`)) addToDelta(delta, key.split("|")[1] ?? "", rest);
      }
      return { ...choice, delta };
    });
    return { ...object, choices };
  }

  private chatStream(index: string, field: string): StreamMap {
    const flushed = (rest: string) => {
      const delta: Json = {};
      addToDelta(delta, field, rest);
      return [`data: ${JSON.stringify({ ...this.lastChunk, choices: [{ index: Number(index), delta, finish_reason: null }] })}`];
    };
    return this.stream(`c${index}|${field}`, field.startsWith("tool"), flushed);
  }
}

function addToDelta(delta: Json, field: string, rest: string) {
  if (!field.startsWith("tool")) {
    delta[field] = `${typeof delta[field] === "string" ? delta[field] : ""}${rest}`;
    return;
  }
  const index = Number(field.slice(4));
  const calls = Array.isArray(delta.tool_calls) ? [...(delta.tool_calls as Json[])] : [];
  const at = calls.findIndex(call => (call.index ?? 0) === index);
  if (at >= 0) {
    const call = calls[at]!;
    const fn = (call.function as Json | undefined) ?? {};
    calls[at] = { ...call, function: { ...fn, arguments: `${typeof fn.arguments === "string" ? fn.arguments : ""}${rest}` } };
  } else {
    calls.push({ index, function: { arguments: rest } });
  }
  delta.tool_calls = calls;
}

function responsesKey(base: string, object: Json): string {
  return [base, object.item_id, object.output_index, object.content_index, object.summary_index].map(part => String(part ?? "")).join("|");
}
