import { REDACTION_NOTE, type Vault } from "./vault.js";

/**
 * The text replacement under redaction: replacing values with placeholders in a request, and placeholders with values
 * in its answer, whole or as it streams in. Plain TypeScript with no Node.js imports.
 */

/** Replace `from` with `to` where it stands on its own: not after `before` and not before `after` (regex classes). */
export type Replacement = { from: string; to: string; before?: string; after?: string };

const escapeRegex = (text: string) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
/** The text as it appears inside a JSON string. */
const inJson = (text: string) => JSON.stringify(text).slice(1, -1);

/** Replaces each rule's text with its replacement where the text stands on its own (not inside a longer name). */
export class TextMap {
  private readonly pattern: RegExp | null;
  private readonly replacements: Map<string, string>;
  private readonly froms: string[];
  private readonly longest: number;

  constructor(rules: readonly Replacement[]) {
    const unique = new Map<string, Replacement>();
    for (const rule of rules) if (rule.from && rule.from !== rule.to && !unique.has(rule.from)) unique.set(rule.from, rule);
    const sorted = [...unique.values()].sort((a, b) => b.from.length - a.from.length);
    this.replacements = new Map(sorted.map(rule => [rule.from, rule.to]));
    this.froms = sorted.map(rule => rule.from);
    this.longest = Math.max(0, ...this.froms.map(from => from.length));
    this.pattern = sorted.length
      ? new RegExp(sorted.map(rule => `${rule.before ? `(?<!${rule.before})` : ""}${escapeRegex(rule.from)}${rule.after ? `(?!${rule.after})` : ""}`).join("|"), "gu")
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

/** One direction of replacement, for plain text and for text inside a JSON string (tool call arguments). */
export type Direction = { text: TextMap; json: TextMap };

export const direction = (rules: readonly Replacement[]): Direction => ({
  text: new TextMap(rules),
  json: new TextMap(rules.map(rule => ({ ...rule, from: inJson(rule.from), to: inJson(rule.to) }))),
});

const hex = (char: string, upper: boolean) => {
  const code = char.charCodeAt(0).toString(16).padStart(4, "0");
  return `\\u${upper ? code.toUpperCase() : code}`;
};

/**
 * Every way a JSON encoder may write `text` inside a string: as JavaScript does, with characters past ASCII escaped (in
 * either case of hex, as Python and Java do), with `<`, `>` and `&` escaped (as Go does), and with `/` escaped (as PHP
 * does).
 */
export function jsonForms(text: string): string[] {
  const base = inJson(text);
  const forms = new Set<string>();
  for (const ascii of [base, base.replace(/[\u0080-\uffff]/g, char => hex(char, false)), base.replace(/[\u0080-\uffff]/g, char => hex(char, true))]) {
    for (const html of [ascii, ascii.replace(/[<>&]/g, char => hex(char, false))]) {
      forms.add(html);
      forms.add(html.replace(/\//g, "\\/"));
    }
  }
  return [...forms];
}

/**
 * The direction for a request: every string is searched for each value as written and in each form a JSON encoder may
 * give it, wherever the string sits, so a value is replaced in tool arguments, in pasted JSON and in plain text alike.
 */
export const outward = (rules: readonly Replacement[]): Direction => {
  const all = new TextMap(rules.flatMap(rule => [rule, ...jsonForms(rule.from).map(from => ({ ...rule, from, to: inJson(rule.to) }))]));
  return { text: all, json: all };
};

/** Strings that may hold JSON text: tool call arguments as sent and as streamed. */
const jsonText = (key: string | undefined) => key === "arguments" || key === "partial_json";

/** Whether a string is JSON text as a whole. */
const isJson = (text: string) => {
  try {
    JSON.parse(text);
    return true;
  } catch {
    return false;
  }
};

/** Object keys that read as field names (`role`, `input_schema`): left as they are, so a listed word never renames one. */
const fieldName = (name: string) => /^[a-z][a-z0-9_]*$/.test(name);

/** Fields that hold signed or encrypted data: never changed. */
const opaque = (object: Record<string, unknown>, name: string) =>
  name === "signature" || name === "encrypted_content" || (name === "data" && (object.type === "base64" || object.type === "redacted_thinking"));

/** Every string in a JSON value mapped. Strings that hold JSON text (tool arguments) use the JSON forms. */
export function mapDeep(value: unknown, dir: Direction, key?: string): unknown {
  if (typeof value === "string") return jsonText(key) && isJson(value) ? dir.json.apply(value) : dir.text.apply(value);
  if (Array.isArray(value)) return value.map(item => mapDeep(item, dir));
  if (value && typeof value === "object") {
    const object = value as Record<string, unknown>;
    const out: Record<string, unknown> = {};
    // Base64 attachments, signatures and encrypted reasoning are not text.
    for (const [name, item] of Object.entries(object)) {
      out[fieldName(name) ? name : dir.text.apply(name)] = opaque(object, name) ? item : mapDeep(item, dir, name);
    }
    return out;
  }
  return value;
}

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

/** Gives every value to redact in a request its placeholder, in prompt order. */
export function collectDeep(value: unknown, vault: Vault, key?: string, top = false): void {
  if (typeof value === "string") {
    if (jsonText(key)) {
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
    for (const name of names) {
      if (!fieldName(name)) vault.collect(name);
      if (!opaque(object, name)) collectDeep(object[name], vault, name);
    }
  }
}

export type Api = "messages" | "chat" | "responses" | "other";

/** Which API a body is for: from its path (with or without the /v1 prefix), or guessed from its shape. */
export function apiOf(path: string | undefined, body: Record<string, unknown>): Api {
  if (path) {
    const bare = path.replace(/[?#].*$/, "").replace(/^\/v1(?=\/)/, "");
    if (bare.startsWith("/messages")) return "messages";
    if (bare === "/chat/completions") return "chat";
    if (bare === "/responses") return "responses";
    return "other";
  }
  if (typeof body.instructions === "string" || (Array.isArray(body.input) && body.input.some(item => item && typeof item === "object"))) return "responses";
  if (!Array.isArray(body.messages)) return "other";
  if ("system" in body) return "messages";
  const messages = body.messages as { role?: unknown }[];
  if (messages.some(message => ["system", "developer", "tool"].includes(String(message?.role)))) return "chat";
  return /"type":"tool_(?:use|result)"/.test(JSON.stringify(messages)) ? "messages" : "chat";
}

/** Puts REDACTION_NOTE at the end of the system prompt, after anything the caller cached. */
export function addNote(body: Record<string, unknown>, api: Api) {
  const text = (value: unknown) => (typeof value === "string" && value ? `${value}\n\n${REDACTION_NOTE}` : REDACTION_NOTE);
  if (api === "messages") {
    body.system = Array.isArray(body.system) ? [...body.system, { type: "text", text: REDACTION_NOTE }] : text(body.system);
  } else if (api === "responses") {
    if (body.instructions === undefined || body.instructions === null || typeof body.instructions === "string") body.instructions = text(body.instructions);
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

/** Puts the values back in answers: whole JSON answers, parsed values and streamed ones. */
export class Answers {
  constructor(private readonly dir: Direction) {}

  /** Whether there is nothing to put back. */
  get empty(): boolean {
    return this.dir.text.empty;
  }

  /** A parsed answer with the values put back. */
  restore<T>(value: T): T {
    return this.empty ? value : (mapDeep(value, this.dir) as T);
  }

  /** A whole JSON answer with the values put back. Not JSON: unchanged. */
  answer(text: string): string {
    if (this.empty) return text;
    try {
      return JSON.stringify(mapDeep(JSON.parse(text), this.dir));
    } catch {
      return text;
    }
  }

  /** A streamed answer (server-sent events) with the values put back as the text arrives. */
  stream(body: ReadableStream<Uint8Array>): ReadableStream<Uint8Array> {
    if (this.empty) return body;
    const events = new EventMapper(this.dir);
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

type Open = { stream: StreamMap; flushed: (rest: string) => string[] };
type Json = Record<string, unknown>;

/** Maps the text in streamed answers: Anthropic Messages, OpenAI Chat Completions and OpenAI Responses events. */
class EventMapper {
  private readonly open = new Map<string, Open>();
  private lastChunk: Json = {};

  constructor(private readonly dir: Direction) {}

  private stream(key: string, json: boolean, flushed: Open["flushed"]): StreamMap {
    let entry = this.open.get(key);
    if (!entry) {
      entry = { stream: new StreamMap(json ? this.dir.json : this.dir.text), flushed };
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
      return [...closed.flatMap(({ rest, entry }) => entry.flushed(rest)), rebuild(mapDeep(object, this.dir))];
    }
    return [rebuild(mapDeep(object, this.dir))];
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
    if (!field || typeof delta[field] !== "string") return mapDeep(object, this.dir) as Json;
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
