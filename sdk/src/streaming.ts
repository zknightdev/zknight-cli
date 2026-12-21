import { APIConnectionError, APIError, APIUserAbortError, ZKnightError } from "./errors.js";

/** One server-sent event. */
export type ServerSentEvent = { event: string | null; data: string };

/** Parses a text/event-stream body as it arrives (the WHATWG event stream format: data, event, comments). */
export async function* serverSentEvents(body: ReadableStream<Uint8Array>): AsyncGenerator<ServerSentEvent> {
  const reader = body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  let event: string | null = null;
  let data: string[] = [];
  const dispatch = (): ServerSentEvent | null => {
    const out = data.length ? { event, data: data.join("\n") } : null;
    event = null;
    data = [];
    return out;
  };
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      for (let end = buffer.search(/\r\n|\r|\n/); end >= 0; end = buffer.search(/\r\n|\r|\n/)) {
        // A CR at the end of what arrived may be the first half of a CRLF: wait for the next read.
        if (end === buffer.length - 1 && buffer[end] === "\r") break;
        const line = buffer.slice(0, end);
        buffer = buffer.slice(buffer.startsWith("\r\n", end) ? end + 2 : end + 1);
        if (line === "") {
          const next = dispatch();
          if (next) yield next;
          continue;
        }
        if (line.startsWith(":")) continue;
        const colon = line.indexOf(":");
        const field = colon < 0 ? line : line.slice(0, colon);
        const value = colon < 0 ? "" : line.slice(colon + 1).replace(/^ /, "");
        if (field === "event") event = value;
        else if (field === "data") data.push(value);
      }
    }
    buffer = (buffer + decoder.decode()).replace(/\r$/, "");
    if (buffer) {
      const colon = buffer.indexOf(":");
      if (buffer.slice(0, colon) === "data") data.push(buffer.slice(colon + 1).replace(/^ /, ""));
    }
    const last = dispatch();
    if (last) yield last;
  } finally {
    await reader.cancel().catch(() => {});
  }
}

/**
 * A streamed answer: iterate it with `for await` to get each event, parsed. An error event in the stream is thrown
 * as an `APIError`. Breaking out of the loop, or `abort()`, closes the connection.
 */
export class Stream<Event> implements AsyncIterable<Event> {
  private used = false;

  constructor(
    /** The HTTP response the events come from. */
    readonly response: Response,
    readonly controller: AbortController,
  ) {}

  /** The X-Request-Id of this request. */
  get requestId(): string | null {
    return this.response.headers.get("x-request-id");
  }

  abort(): void {
    this.controller.abort();
  }

  async *[Symbol.asyncIterator](): AsyncIterator<Event> {
    if (this.used) throw new Error("A stream can be iterated once.");
    this.used = true;
    if (!this.response.body) return;
    let finished = false;
    try {
      for await (const sse of serverSentEvents(this.response.body)) {
        if (sse.data === "[DONE]") {
          finished = true;
          return;
        }
        let parsed: unknown;
        try {
          parsed = JSON.parse(sse.data);
        } catch {
          throw new APIError(undefined, undefined, `The stream sent an event that is not JSON: ${sse.data.slice(0, 200)}`, this.response.headers);
        }
        const object = parsed && typeof parsed === "object" ? (parsed as Record<string, unknown>) : {};
        if ("error" in object && !("choices" in object)) throw APIError.from(undefined, parsed, this.response.headers);
        // The Responses format's error event carries the error's fields at the top level.
        if (sse.event === "error" || object.type === "error") throw APIError.from(undefined, { error: object }, this.response.headers);
        yield parsed as Event;
      }
      finished = true;
    } catch (error) {
      // The connection broke mid-stream: report it as the SDK's own error, so one catch covers every failure.
      if (error instanceof ZKnightError) throw error;
      if (this.controller.signal.aborted) throw new APIUserAbortError();
      throw new APIConnectionError("The stream was cut off before it finished.", { cause: error });
    } finally {
      if (!finished) this.controller.abort();
    }
  }

  /** Reads the whole stream into an array. */
  async toArray(): Promise<Event[]> {
    const events: Event[] = [];
    for await (const event of this) events.push(event);
    return events;
  }
}
