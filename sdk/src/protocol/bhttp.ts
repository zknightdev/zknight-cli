// Copied from zknight-app src/gateway/privacy/bhttp.ts: the gateway runs the same code. Keep the two in step.
/**
 * Binary HTTP messages (RFC 9292): the plaintext that Oblivious HTTP encrypts. Requests are encoded in the
 * known-length form; responses are streamed in the indeterminate-length form, so a response body and its trailer
 * section can be sent as they are produced. Pure code, shared with the open-source ZKnight CLI.
 */
import { ByteQueue, WireError, concat, encodeVarint, fromUtf8, utf8, withLength } from "./wire.js";

export type Fields = [name: string, value: string][];

export type BinaryRequest = {
  method: string;
  scheme: string;
  authority: string;
  path: string;
  headers: Fields;
  body: Uint8Array;
  trailers: Fields;
};

export type ResponseEvent =
  | { type: "head"; status: number; headers: Fields }
  | { type: "data"; bytes: Uint8Array }
  | { type: "end"; trailers: Fields };

const limits = { name: 256, value: 262_144, section: 1_048_576, control: 8_192, content: 64 * 1024 * 1024 };

function fieldLine(name: string, value: string): Uint8Array {
  const lower = name.toLowerCase();
  if (!/^[!#$%&'*+.^_`|~0-9a-z-]+$/.test(lower)) throw new WireError(`invalid field name ${JSON.stringify(name)}`);
  return concat([withLength(utf8.encode(lower)), withLength(utf8.encode(value))]);
}

const knownSection = (fields: Fields) => withLength(concat(fields.map(([name, value]) => fieldLine(name, value))));
const openSection = (fields: Fields) => concat([...fields.map(([name, value]) => fieldLine(name, value)), encodeVarint(0)]);

/** A request in the known-length form, with an empty trailer section. */
export function encodeRequest(request: Omit<BinaryRequest, "trailers"> & { trailers?: Fields }): Uint8Array {
  return concat([
    encodeVarint(0),
    withLength(utf8.encode(request.method)),
    withLength(utf8.encode(request.scheme)),
    withLength(utf8.encode(request.authority)),
    withLength(utf8.encode(request.path)),
    knownSection(request.headers),
    withLength(request.body),
    knownSection(request.trailers ?? []),
  ]);
}

function readKnownSection(queue: ByteQueue): Fields {
  if (!queue.length) return [];
  const section = queue.prefixed(limits.section);
  if (section === null) throw new WireError("truncated field section");
  const inner = new ByteQueue();
  inner.push(section);
  const fields: Fields = [];
  while (inner.length) {
    const name = inner.prefixed(limits.name);
    const value = name === null ? null : inner.prefixed(limits.value);
    if (name === null || value === null || !name.byteLength) throw new WireError("malformed field line");
    fields.push([fromUtf8(name), fromUtf8(value)]);
  }
  return fields;
}

/** One field section in the indeterminate form, or null (consuming nothing) until its terminator has arrived. */
function readOpenSection(queue: ByteQueue): Fields | null {
  const mark = queue.mark();
  const fields: Fields = [];
  for (;;) {
    const nameLength = queue.smallVarint(limits.name);
    if (nameLength === null) {
      queue.reset(mark);
      return null;
    }
    if (nameLength === 0) return fields;
    const name = queue.bytes(nameLength);
    const value = name === null ? null : queue.prefixed(limits.value);
    if (name === null || value === null) {
      queue.reset(mark);
      return null;
    }
    fields.push([fromUtf8(name), fromUtf8(value)]);
  }
}

function requireOpenSection(queue: ByteQueue): Fields {
  const fields = readOpenSection(queue);
  if (fields === null) throw new WireError("truncated field section");
  return fields;
}

/** Padding is zero bytes; anything else after a complete message is an error. */
function checkPadding(queue: ByteQueue) {
  for (const byte of queue.rest()) if (byte !== 0) throw new WireError("trailing data after message");
}

/** Decodes a complete request in either form. Sections cut off at the end of the message are empty (RFC 9292 3.8). */
export function decodeRequest(bytes: Uint8Array): BinaryRequest {
  const queue = new ByteQueue();
  queue.push(bytes);
  const framing = queue.smallVarint(3);
  if (framing !== 0 && framing !== 2) throw new WireError("not a binary HTTP request");
  const control: string[] = [];
  for (let i = 0; i < 4; i++) {
    const part = queue.prefixed(limits.control);
    if (part === null) throw new WireError("truncated request control data");
    control.push(fromUtf8(part));
  }
  const [method = "", scheme = "", authority = "", path = ""] = control;
  let headers: Fields = [], trailers: Fields = [];
  let body: Uint8Array = new Uint8Array(0);
  if (framing === 0) {
    headers = readKnownSection(queue);
    if (queue.length) {
      const content = queue.prefixed(limits.content);
      if (content === null) throw new WireError("truncated content");
      body = content;
    }
    trailers = readKnownSection(queue);
  } else {
    if (queue.length) headers = requireOpenSection(queue);
    const chunks: Uint8Array[] = [];
    let size = 0;
    while (queue.length) {
      const chunk = queue.prefixed(limits.content);
      if (chunk === null) throw new WireError("truncated content");
      if (!chunk.byteLength) break;
      size += chunk.byteLength;
      if (size > limits.content) throw new WireError("content too large");
      chunks.push(chunk);
    }
    body = concat(chunks);
    if (queue.length) trailers = requireOpenSection(queue);
  }
  checkPadding(queue);
  if (!/^[A-Z]+$/.test(method)) throw new WireError("invalid method");
  if (!path.startsWith("/")) throw new WireError("invalid path");
  return { method, scheme, authority, path, headers, body, trailers };
}

/** Writes a response in the indeterminate-length form, piece by piece. */
export class ResponseEncoder {
  head(status: number, headers: Fields): Uint8Array {
    if (!Number.isInteger(status) || status < 200 || status > 599) throw new WireError("invalid status");
    return concat([encodeVarint(3), encodeVarint(status), openSection(headers)]);
  }

  /** One content chunk. Empty input yields nothing, since a zero-length chunk would end the content. */
  chunk(bytes: Uint8Array): Uint8Array {
    return bytes.byteLength ? withLength(bytes) : new Uint8Array(0);
  }

  end(trailers: Fields = []): Uint8Array {
    return concat([encodeVarint(0), openSection(trailers)]);
  }
}

/** A response in the known-length form, for whole responses. */
export function encodeResponse(status: number, headers: Fields, body: Uint8Array, trailers: Fields = []): Uint8Array {
  return concat([encodeVarint(1), encodeVarint(status), knownSection(headers), withLength(body), knownSection(trailers)]);
}

/**
 * Parses a response in either form as its bytes arrive. Informational (1xx) responses are skipped. `finish()` must be
 * called at the end of the stream: it reports sections that were cut off, which RFC 9292 treats as empty.
 */
export class ResponseParser {
  private queue = new ByteQueue();
  private state: "framing" | "status" | "headers" | "content" | "trailers" | "done" = "framing";
  private known = false;
  private status = 0;

  push(bytes: Uint8Array): ResponseEvent[] {
    this.queue.push(bytes);
    const events: ResponseEvent[] = [];
    for (;;) {
      const before = this.state, unread = this.queue.length;
      const event = this.step();
      if (event) events.push(event);
      if (this.state === before && !event && this.queue.length === unread) return events;
    }
  }

  finish(): ResponseEvent[] {
    const events: ResponseEvent[] = [];
    if (this.state === "framing" || this.state === "status") throw new WireError("truncated response");
    if (this.state === "headers") {
      events.push({ type: "head", status: this.status, headers: [] });
      this.state = "content";
    }
    if (this.state === "content" || this.state === "trailers") {
      if (this.queue.length) throw new WireError("truncated response");
      events.push({ type: "end", trailers: [] });
      this.state = "done";
    }
    checkPadding(this.queue);
    return events;
  }

  get done(): boolean {
    return this.state === "done";
  }

  private section(): Fields | null {
    if (!this.known) return readOpenSection(this.queue);
    const mark = this.queue.mark();
    if (this.queue.prefixed(limits.section) === null) return null;
    this.queue.reset(mark);
    return readKnownSection(this.queue);
  }

  private step(): ResponseEvent | null {
    const queue = this.queue;
    switch (this.state) {
      case "framing": {
        const framing = queue.smallVarint(3);
        if (framing === null) return null;
        if (framing !== 1 && framing !== 3) throw new WireError("not a binary HTTP response");
        this.known = framing === 1;
        this.state = "status";
        return null;
      }
      case "status": {
        const mark = queue.mark();
        const status = queue.smallVarint(599);
        if (status === null) return null;
        if (status < 100) throw new WireError("invalid status");
        if (status < 200) {
          // An informational response: its field section follows, then the next status. Consumed, so the loop goes on.
          if (this.section() === null) queue.reset(mark);
          return null;
        }
        this.status = status;
        this.state = "headers";
        return null;
      }
      case "headers": {
        const headers = this.section();
        if (headers === null) return null;
        this.state = "content";
        return { type: "head", status: this.status, headers };
      }
      case "content": {
        const chunk = queue.prefixed(limits.content);
        if (chunk === null) return null;
        if (this.known || !chunk.byteLength) this.state = "trailers";
        return chunk.byteLength ? { type: "data", bytes: chunk } : null;
      }
      case "trailers": {
        const trailers = this.section();
        if (trailers === null) return null;
        this.state = "done";
        return { type: "end", trailers };
      }
      case "done":
        return null;
    }
  }
}

/** Decodes a complete response in either form. */
export function decodeResponse(bytes: Uint8Array): { status: number; headers: Fields; body: Uint8Array; trailers: Fields } {
  const parser = new ResponseParser();
  const events = [...parser.push(bytes), ...parser.finish()];
  let head: Extract<ResponseEvent, { type: "head" }> | undefined;
  let end: Extract<ResponseEvent, { type: "end" }> | undefined;
  const chunks: Uint8Array[] = [];
  for (const event of events) {
    if (event.type === "head") head = event;
    else if (event.type === "end") end = event;
    else chunks.push(event.bytes);
  }
  if (!head || !end) throw new WireError("incomplete response");
  return { status: head.status, headers: head.headers, body: concat(chunks), trailers: end.trailers };
}
