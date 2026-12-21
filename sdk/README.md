# @zknight/sdk

A typed TypeScript client for the ZKnight API v1: Chat Completions, Responses and Embeddings in the OpenAI format, Messages in the Anthropic format, and the model list. An optional second entry point, `@zknight/sdk/relay`, sends the same requests sealed with Oblivious HTTP through a relay run apart from the gateway, paid with blind-signature credit tokens instead of an API key.

Node.js 20.11 or later. The main entry point has no Node.js imports and needs only `fetch` and Web Crypto; the relay entry point needs Node.js.

```bash
npm install @zknight/sdk
```

## Call the API

```ts
import { ZKnight } from "@zknight/sdk";

const client = new ZKnight(); // reads ZKNIGHT_API_KEY

const reply = await client.chat.completions.create({
  model: "anthropic/claude-fable-5.2",
  messages: [{ role: "user", content: "Say hello in five words." }],
});
console.log(reply.choices[0]?.message.content);
```

Streams are async iterables:

```ts
const stream = await client.messages.create({
  model: "anthropic/claude-fable-5.2",
  max_tokens: 1024,
  messages: [{ role: "user", content: "Write a haiku about knights." }],
  stream: true,
});
for await (const event of stream) {
  if (event.type === "content_block_delta") process.stdout.write(String((event.delta as { text?: string }).text ?? ""));
}
```

| Method | Endpoint |
| --- | --- |
| `client.models.list()` | `GET /v1/models` (await it, or iterate it with `for await`) |
| `client.models.retrieve(id)` | `GET /v1/models/{id}` |
| `client.chat.completions.create(params)` | `POST /v1/chat/completions` |
| `client.responses.create(params)` | `POST /v1/responses` |
| `client.messages.create(params)` | `POST /v1/messages` |
| `client.messages.countTokens(params)` | `POST /v1/messages/count_tokens` |
| `client.embeddings.create(params)` | `POST /v1/embeddings` |

Every method takes a second argument with `signal`, `timeout`, `maxRetries`, `idempotencyKey` and `headers`.

## Keys

A key is `zkn_` followed by 49 letters and digits; the last 6 are a checksum. The client checks it when it is created and throws `InvalidKeyFormatError` for a mistyped or truncated key, before anything is sent.

## Errors and retries

Errors from the API are thrown as `APIError` subclasses with the gateway's stable `code`, the HTTP `status`, `param` and the `requestId` to quote to support:

| Class | Status | Retried |
| --- | --- | --- |
| `BadRequestError` | 400 | no |
| `AuthenticationError` | 401 | no |
| `PaymentRequiredError` | 402: credit, a monthly limit, or token value | no |
| `PermissionDeniedError` | 403 | no |
| `NotFoundError` | 404 | no |
| `ConflictError` | 409 | only `request_in_progress` |
| `RequestTooLargeError` | 413 | no |
| `RateLimitError` | 429 | yes |
| `InternalServerError` | 5xx | 500, 502, 503 and 504 |
| `APIConnectionError`, `APITimeoutError` | no answer | yes |

Retries wait for `Retry-After` when the API sends it, else back off exponentially, and send the same `Idempotency-Key` every time, so a retried request is charged once. A `Retry-After` longer than a minute is not waited for: the error comes back to you with the header. A connection cut in the middle of a stream is thrown as `APIConnectionError`. The default is 2 retries; set `maxRetries` on the client or per request. Error codes are listed at https://docs.zknight.run/api-reference/errors.

## Through the relay, paid with credit tokens

```ts
import { ZKnight } from "@zknight/sdk";
import { relay } from "@zknight/sdk/relay";

const sealed = relay(); // pays with credit tokens by default
await sealed.wallet.buy({ usd: "5", apiKey: process.env.ZKNIGHT_API_KEY }); // once; spends organization credit

const client = new ZKnight({ relay: sealed }); // no key on requests
const reply = await client.chat.completions.create({ model: "openai/gpt-oss-120b", messages: [{ role: "user", content: "Hi" }] });
await sealed.idle(); // collect the change before the process exits
```

Each request is sealed to the gateway's published key (Oblivious HTTP, RFC 9458) and sent through the relay: the relay sees your address and not the request; the gateway sees the request and the relay's address. A paid request carries Privacy Pass tokens (RFC 9578, blind RSA, RFC 9474) instead of a key. The gateway signed them blinded when they were bought, which is designed to keep it from linking a spent token to the purchase. Change comes back as new tokens.

| Option | Default | |
| --- | --- | --- |
| `pay` | `"tokens"` | `"key"` sends `apiKey` inside each sealed request: the relay still sees no content, and the gateway knows the organization. |
| `apiKey` | `ZKNIGHT_API_KEY` | Needed for `pay: "key"` and for buying tokens. |
| `maxUsd` | `"5"` | The most one request may bring in tokens. The change comes back. |
| `store` | the zknight CLI's folder | Where the wallet and pinned keys live: `FileStore` (mode 600 files, shared with the CLI) or `MemoryStore` (lost on exit, with the tokens in it). |
| `pin` | `true` | Pin the gateway's keys on first use and throw `KeyChangedError` if they change. |
| `relayUrl` | ZKnight's public relay | Or `ZKNIGHT_RELAY_URL`. |

An empty wallet answers 402 with the code `no_tokens`. A failure of the relay itself is thrown as `RelayError` with its HTTP `status`; only 429 and 5xx from the relay are retried, since each attempt on the token path sets tokens aside again.

Read every paid stream to its end, or call `stream.abort()`: the change is collected when the stream ends. A stream left unread keeps its tokens pending until a later run collects the change. `sealed.fetch` is a plain fetch for `https://api.zknight.run/v1/...` URLs, so other HTTP clients that take a fetch can use the relay too.

What the relay path does not hide: one team runs both the relay and the gateway, on separate providers; timing and size can still link requests; and the model provider sees each prompt. Details: https://docs.zknight.run/privacy/overview

## License

MIT
