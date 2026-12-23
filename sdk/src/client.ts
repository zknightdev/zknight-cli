import { APIConnectionError, APIError, APITimeoutError, APIUserAbortError, ExposureUnavailableError, InvalidKeyFormatError, ZKnightError } from "./errors.js";
import { EXPOSURE_HEADER, ExposureCheck, SERVED_EXPOSURE_HEADER, confirmExposure, exposureOption, modelPath, servedExposure, type Exposure, type ServedExposure } from "./exposure.js";
import { parseKey } from "./key.js";
import { pathOption, requirePath, type RequiredPath } from "./path.js";
import { Redactor, type PreparedRequest, type RedactOptions } from "./redact/index.js";
import { Stream } from "./streaming.js";
import type {
  ChatCompletion, ChatCompletionChunk, ChatCompletionCreateParams, ChatCompletionCreateParamsNonStreaming, ChatCompletionCreateParamsStreaming,
  EmbeddingCreateParams, EmbeddingList, Message, MessageCountTokensParams, MessageCreateParams, MessageCreateParamsNonStreaming,
  MessageCreateParamsStreaming, MessageStreamEvent, MessageTokensCount, Model, ModelList, Response as ApiResponse, ResponseCreateParams,
  ResponseCreateParamsNonStreaming, ResponseCreateParamsStreaming, ResponseStreamEvent,
} from "./types.js";

export const DEFAULT_BASE_URL = "https://api.zknight.run/v1";
/** The Anthropic API version sent with /v1/messages requests. */
export const ANTHROPIC_VERSION = "2023-06-01";

export type FetchLike = (input: string | URL | Request, init?: RequestInit) => Promise<Response>;

export type ClientOptions = {
  /** A zkn_ key. Defaults to the ZKNIGHT_API_KEY environment variable. Not used with `relay`. */
  apiKey?: string;
  /** Defaults to ZKNIGHT_BASE_URL, else https://api.zknight.run/v1. */
  baseURL?: string;
  /**
   * Send every request sealed through the Oblivious HTTP relay, from `relay()` in `zknight-sdk/relay`. The relay
   * pays with credit tokens or with its own key; this client then sends no key of its own.
   */
  relay?: { fetch: FetchLike };
  /** A fetch to use in place of the global one. */
  fetch?: FetchLike;
  /** How many times to retry a request that failed in a way a retry can fix. Default 2. */
  maxRetries?: number;
  /** Milliseconds to wait for an answer (for a stream, for its first byte) before giving up. Default 600000. */
  timeout?: number;
  /** Headers sent with every request. */
  defaultHeaders?: Record<string, string>;
  /**
   * Replace secrets, email addresses, public IP addresses, card numbers, IBANs and words you list with numbered
   * placeholders before each request leaves this machine, and put the values back in the answer. Off by default.
   * `true` finds every kind by pattern; pass options to choose kinds or list words. See `zknight-sdk/redact`.
   */
  redact?: boolean | RedactOptions;
  /**
   * `"zero-retention"`: send requests only to providers that declare they do not routinely keep prompts or responses.
   * A model that does not offer it is refused with `ExposureUnavailableError` before the request is sent, and so is an
   * answer that does not confirm it. Checking needs the `models:read` scope on the key. Default: `"standard"`.
   */
  exposure?: Exposure;
  /**
   * `"relay"`: every request goes through `relay`, or the client is not created. Without it, a `relay` that turns out to
   * be undefined leaves a client that sends directly with ZKNIGHT_API_KEY. Throws `PathUnavailableError`.
   */
  path?: RequiredPath;
  /** Called with the level an answer reports in `X-ZKnight-Exposure`, when it reports one. */
  onExposure?: (served: ServedExposure, context: { path: string }) => void;
};

export type RequestOptions = {
  signal?: AbortSignal;
  timeout?: number;
  maxRetries?: number;
  /** Sent as Idempotency-Key, the same on every retry. A fresh one is made for each POST when left out. */
  idempotencyKey?: string;
  headers?: Record<string, string>;
  /** Redaction for this request: `false` turns it off, `true` uses the client's setting or the defaults, and options change the fields they name in the client's setting. */
  redact?: boolean | RedactOptions;
  /** The exposure this request accepts, in place of the client's setting. It wins over a `ZKnight-Exposure` header in `headers`. */
  exposure?: Exposure;
  /**
   * `"relay"`: refuse this request with `PathUnavailableError`, before anything is sent, unless this client sends through
   * the relay. It does not switch a client that sends directly to the relay.
   */
  path?: RequiredPath;
};

const redaction = (options: RedactOptions) => ({ redactor: new Redactor(options), options });

const env = (name: string): string | undefined => (globalThis as { process?: { env?: Record<string, string | undefined> } }).process?.env?.[name];
const sleep = (ms: number) => new Promise(resolve => setTimeout(resolve, ms));
const TIMEOUT = Symbol("timeout");

/** Statuses a retry can fix. 402 is never retried: it needs credit or a higher limit, not another attempt. */
function retryable(status: number, code: string | null): boolean {
  if (status === 409) return code === "request_in_progress";
  return status === 408 || status === 429 || status === 500 || status === 502 || status === 503 || status === 504;
}

/** The longest Retry-After the client waits for by itself. A longer one is handed back to the caller as the error. */
const MAX_RETRY_AFTER_MS = 60_000;

/**
 * How long to wait before the next attempt: Retry-After in seconds or as an HTTP date, else exponential backoff with
 * jitter. Null when Retry-After asks for more than a minute: retrying sooner would only fail again, so the error goes
 * back to the caller, with the header, to wait or give up.
 */
function retryDelay(headers: Headers | null, attempt: number): number | null {
  const header = headers?.get("retry-after");
  if (header) {
    const seconds = Number(header);
    const ms = Number.isFinite(seconds) ? seconds * 1000 : Date.parse(header) - Date.now();
    if (Number.isFinite(ms)) return ms > MAX_RETRY_AFTER_MS ? null : Math.max(0, ms);
  }
  return Math.min(500 * 2 ** attempt, 8_000) * (1 - Math.random() * 0.25);
}

/** An error from the relay path that says another attempt can help (`retryable: true`), such as a relay 503. */
const retryableFailure = (error: unknown) =>
  error instanceof ZKnightError && (error as { retryable?: unknown }).retryable === true;

function validBaseUrl(value: string): string {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new ZKnightError(`The base URL ${JSON.stringify(value)} is not a URL.`);
  }
  const local = ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
  if (url.protocol !== "https:" && !local) throw new ZKnightError("The base URL must use https.");
  return url.origin + url.pathname.replace(/\/+$/, "");
}

/** A list that can be awaited whole or iterated item by item with `for await`. */
export class ListPromise<Item, List extends { data: Item[] }> implements PromiseLike<List>, AsyncIterable<Item> {
  private promise: Promise<List> | null = null;

  constructor(private readonly load: () => Promise<List>) {}

  private loaded(): Promise<List> {
    this.promise ??= this.load();
    return this.promise;
  }

  then<A = List, B = never>(onfulfilled?: ((value: List) => A | PromiseLike<A>) | null, onrejected?: ((reason: unknown) => B | PromiseLike<B>) | null): Promise<A | B> {
    return this.loaded().then(onfulfilled, onrejected);
  }

  async *[Symbol.asyncIterator](): AsyncIterator<Item> {
    yield* (await this.loaded()).data;
  }
}

/**
 * The ZKnight API v1 client: Chat Completions, Responses and Embeddings in the OpenAI format, Messages in the
 * Anthropic format, and the model list.
 *
 * ```ts
 * const client = new ZKnight(); // reads ZKNIGHT_API_KEY
 * const reply = await client.chat.completions.create({ model: "openai/gpt-oss-120b", messages: [{ role: "user", content: "Hi" }] });
 * ```
 */
export class ZKnight {
  readonly baseURL: string;
  readonly maxRetries: number;
  readonly timeout: number;
  private readonly apiKey: string | null;
  private readonly fetcher: FetchLike;
  private readonly defaultHeaders: Record<string, string>;
  private readonly redaction: { redactor: Redactor; options: RedactOptions } | null;
  private defaultRedaction: { redactor: Redactor; options: RedactOptions } | null = null;
  private readonly exposure: Exposure | undefined;
  private readonly onExposure: ClientOptions["onExposure"];
  private readonly exposures = new ExposureCheck();

  constructor(options: ClientOptions = {}) {
    this.baseURL = validBaseUrl(options.baseURL ?? env("ZKNIGHT_BASE_URL") ?? DEFAULT_BASE_URL);
    this.maxRetries = options.maxRetries ?? 2;
    this.timeout = options.timeout ?? 600_000;
    this.defaultHeaders = options.defaultHeaders ?? {};
    this.redaction = options.redact ? redaction(options.redact === true ? {} : options.redact) : null;
    const exposure = exposureOption(options.exposure);
    // "standard" is what a request gets anyway, so on the client it does not undo a header that asks for more.
    this.exposure = exposure === "standard" ? undefined : exposure;
    this.onExposure = options.onExposure;
    // Before the key is looked for: a client that must use the relay should say so, not ask for a key.
    const sender = options.relay ? options.relay.fetch : options.fetch;
    requirePath(pathOption(options.path), sender, Boolean(options.relay));
    if (options.relay) {
      this.apiKey = null;
      this.fetcher = sender as FetchLike;
    } else {
      const key = options.apiKey ?? env("ZKNIGHT_API_KEY");
      if (!key) throw new ZKnightError("No API key. Pass apiKey, set ZKNIGHT_API_KEY, or send requests through the relay.");
      const parsed = parseKey(key);
      if (!parsed.ok) throw new InvalidKeyFormatError(parsed.reason);
      this.apiKey = parsed.key;
      this.fetcher = sender ?? ((input, init) => fetch(input, init));
    }
  }

  readonly models = {
    /** The models this key can call. Await it for the list, or iterate it with `for await`. */
    list: (options?: RequestOptions): ListPromise<Model, ModelList> => new ListPromise(() => this.json<ModelList>("GET", "/models", undefined, options)),
    /** One model by its ID, such as `anthropic/claude-fable-5.2`. */
    retrieve: (id: string, options?: RequestOptions): Promise<Model> =>
      this.json<Model>("GET", modelPath(id), undefined, options),
  };

  readonly chat = {
    completions: {
      create: ((params: ChatCompletionCreateParams, options?: RequestOptions) =>
        params.stream ? this.stream("/chat/completions", params, options) : this.json("POST", "/chat/completions", params, options)) as {
        (params: ChatCompletionCreateParamsStreaming, options?: RequestOptions): Promise<Stream<ChatCompletionChunk>>;
        (params: ChatCompletionCreateParamsNonStreaming, options?: RequestOptions): Promise<ChatCompletion>;
        (params: ChatCompletionCreateParams, options?: RequestOptions): Promise<ChatCompletion | Stream<ChatCompletionChunk>>;
      },
    },
  };

  readonly messages = {
    create: ((params: MessageCreateParams, options?: RequestOptions) => {
      const anthropic = this.anthropic(options);
      return params.stream ? this.stream("/messages", params, anthropic) : this.json("POST", "/messages", params, anthropic);
    }) as {
      (params: MessageCreateParamsStreaming, options?: RequestOptions): Promise<Stream<MessageStreamEvent>>;
      (params: MessageCreateParamsNonStreaming, options?: RequestOptions): Promise<Message>;
      (params: MessageCreateParams, options?: RequestOptions): Promise<Message | Stream<MessageStreamEvent>>;
    },
    /** Counts a request's input tokens without running it. Free. */
    countTokens: (params: MessageCountTokensParams, options?: RequestOptions): Promise<MessageTokensCount> =>
      this.json("POST", "/messages/count_tokens", params, this.anthropic(options)),
  };

  readonly responses = {
    create: ((params: ResponseCreateParams, options?: RequestOptions) =>
      params.stream ? this.stream("/responses", params, options) : this.json("POST", "/responses", params, options)) as {
      (params: ResponseCreateParamsStreaming, options?: RequestOptions): Promise<Stream<ResponseStreamEvent>>;
      (params: ResponseCreateParamsNonStreaming, options?: RequestOptions): Promise<ApiResponse>;
      (params: ResponseCreateParams, options?: RequestOptions): Promise<ApiResponse | Stream<ResponseStreamEvent>>;
    },
  };

  readonly embeddings = {
    create: (params: EmbeddingCreateParams, options?: RequestOptions): Promise<EmbeddingList> => this.json("POST", "/embeddings", params, options),
  };

  private anthropic(options: RequestOptions = {}): RequestOptions {
    return { ...options, headers: { "anthropic-version": ANTHROPIC_VERSION, ...options.headers } };
  }

  /** The request as it should be sent, when redaction is on for it: placeholders in the body, and what puts values back. */
  private redacted(method: "GET" | "POST", path: string, body: unknown, options: RequestOptions): PreparedRequest | null {
    if (method !== "POST" || !body || typeof body !== "object" || Array.isArray(body)) return null;
    const setting = options.redact;
    let chosen = this.redaction;
    if (setting === false) chosen = null;
    else if (setting === true) chosen = this.redaction ?? (this.defaultRedaction ??= redaction({}));
    // Options for one request change only the fields they name; the rest come from the client's.
    else if (setting) chosen = redaction({ ...this.redaction?.options, ...setting });
    if (!chosen) return null;
    const prepared = chosen.redactor.prepare(body as Record<string, unknown>, path);
    if (prepared.redacted.length) chosen.options.onRedact?.(prepared.redacted, { path });
    return prepared;
  }

  private async json<T>(method: "GET" | "POST", path: string, body: unknown, options: RequestOptions = {}): Promise<T> {
    const prepared = this.redacted(method, path, body, options);
    const { response, timedOut, done } = await this.send(method, path, prepared ? prepared.body : body, options);
    try {
      const text = await response.text();
      let parsed: T;
      try {
        parsed = JSON.parse(text) as T;
      } catch {
        throw new APIError(response.status, undefined, `The API answered HTTP ${response.status} with a body that is not JSON.`, response.headers);
      }
      return prepared ? prepared.answers.restore(parsed) : parsed;
    } catch (error) {
      if (error instanceof ZKnightError) throw error;
      if (options.signal?.aborted) throw new APIUserAbortError();
      if (timedOut()) throw new APITimeoutError(options.timeout ?? this.timeout);
      throw new APIConnectionError("The connection broke while reading the answer.", { cause: error });
    } finally {
      done();
    }
  }

  private async stream<Event>(path: string, body: unknown, options: RequestOptions = {}): Promise<Stream<Event>> {
    const prepared = this.redacted("POST", path, body, options);
    const { response, controller, done } = await this.send("POST", path, prepared ? prepared.body : body, options);
    // The timeout covers the wait for the first byte; a stream may then run as long as the model writes.
    done();
    options.signal?.addEventListener("abort", () => controller.abort(), { once: true });
    if (!prepared || prepared.answers.empty || !response.body) return new Stream<Event>(response, controller);
    // Placeholders go back to values as the events arrive, also when one is cut across two events.
    const restored = new Response(prepared.answers.stream(response.body), { status: response.status, statusText: response.statusText, headers: response.headers });
    return new Stream<Event>(restored, controller);
  }

  /** Sends one request, retrying what a retry can fix. Resolves with a successful response; throws an APIError otherwise. */
  private async send(method: "GET" | "POST", path: string, body: unknown, options: RequestOptions) {
    // First, since checking the exposure below sends a request of its own.
    requirePath(pathOption(options.path), this.fetcher, this.apiKey === null);
    const maxRetries = options.maxRetries ?? this.maxRetries;
    const timeout = options.timeout ?? this.timeout;
    const headers: Record<string, string> = { accept: "application/json", ...this.defaultHeaders, ...options.headers };
    if (this.apiKey) headers.authorization = `Bearer ${this.apiKey}`;
    if (method === "POST") {
      headers["content-type"] = "application/json";
      headers["idempotency-key"] = options.idempotencyKey ?? `sdk_${crypto.randomUUID()}`;
    }
    const encoded = body === undefined ? undefined : JSON.stringify(body);
    const exposure = method === "POST" ? exposureOption(options.exposure) ?? this.exposure : undefined;
    if (exposure) {
      // The option decides, so a header set by hand cannot weaken it or be sent next to it.
      for (const name of Object.keys(headers)) if (name.toLowerCase() === EXPOSURE_HEADER) delete headers[name];
      if (exposure !== "standard") {
        const model = (body as { model?: unknown } | undefined)?.model;
        await this.exposures.require(exposure, model, id => this.models.retrieve(id, { signal: options.signal, timeout, maxRetries }).catch((error: unknown) => {
          // The gateway's message is about the lookup, which the caller did not ask for.
          if (!(error instanceof APIError) || error.code !== "insufficient_scope") throw error;
          throw new ExposureUnavailableError(`Checking ${exposure} needs an API key with the models:read scope. The request was not sent.`, { model: id, sent: false });
        }));
        headers[EXPOSURE_HEADER] = exposure;
      }
    }

    for (let attempt = 0; ; attempt++) {
      if (options.signal?.aborted) throw new APIUserAbortError();
      const controller = new AbortController();
      const onAbort = () => controller.abort();
      options.signal?.addEventListener("abort", onAbort, { once: true });
      const timer = setTimeout(() => controller.abort(TIMEOUT), timeout);
      const done = () => {
        clearTimeout(timer);
        options.signal?.removeEventListener("abort", onAbort);
      };
      const timedOut = () => controller.signal.reason === TIMEOUT;

      let response: Response;
      try {
        response = await this.fetcher(this.baseURL + path, { method, headers, body: encoded, signal: controller.signal });
      } catch (error) {
        done();
        if (options.signal?.aborted) throw new APIUserAbortError();
        const failure = timedOut() ? new APITimeoutError(timeout) : error instanceof ZKnightError ? error : new APIConnectionError(undefined, { cause: error });
        if ((failure instanceof APIConnectionError || retryableFailure(failure)) && attempt < maxRetries) {
          await sleep(retryDelay(null, attempt) ?? 0);
          continue;
        }
        throw failure;
      }
      if (response.ok) {
        const served = response.headers.get(SERVED_EXPOSURE_HEADER);
        try {
          if (exposure) confirmExposure(exposure, served);
          const level = servedExposure(served);
          if (level) this.onExposure?.(level, { path });
        } catch (error) {
          await response.body?.cancel().catch(() => {});
          done();
          throw error;
        }
        return { response, controller, timedOut, done };
      }

      const text = await response.text().catch(() => "");
      done();
      let parsed: unknown;
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = undefined;
      }
      const error = APIError.from(response.status, parsed, response.headers);
      const delay = retryDelay(response.headers, attempt);
      if (attempt < maxRetries && retryable(response.status, error.code) && delay !== null) {
        await sleep(delay);
        continue;
      }
      throw error;
    }
  }
}
