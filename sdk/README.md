# zknight-sdk

A typed TypeScript client for the ZKnight API v1: Chat Completions, Responses and Embeddings in the OpenAI format, Messages in the Anthropic format, and the model list. An optional second entry point, `zknight-sdk/relay`, sends the same requests sealed with Oblivious HTTP through a relay run apart from the gateway, paid with blind-signature credit tokens instead of an API key. Redaction, off by default, replaces secrets, personal details, card numbers, IBANs and words you list with placeholders on your machine before a request is sent. The `exposure` option limits requests to providers that declare zero retention, and the `path` option refuses to send anything outside the relay.

Node.js 20.11 or later. The main entry point has no Node.js imports and needs only `fetch` and Web Crypto; the relay entry point needs Node.js.

```bash
npm install zknight-sdk
```

## Call the API

```ts
import { ZKnight } from "zknight-sdk";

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

Every method takes a second argument with `signal`, `timeout`, `maxRetries`, `idempotencyKey`, `headers`, `redact`, `exposure` and `path`.

## Redact before sending

Redaction is off by default. Turned on, the client replaces values it finds in a request with numbered placeholders on your machine, before the request is sent, and writes the values back where the answer uses a placeholder: in text, in tool calls and in streams.

```ts
const client = new ZKnight({ redact: { terms: ["Acme Corp"] } });

const reply = await client.chat.completions.create({
  model: "your-model",
  messages: [{ role: "user", content: "Write a payment note for Acme Corp to GB82 WEST 1234 5698 7654 32." }],
});
// Sent: "Write a payment note for [REDACTED_TERM_1] to [REDACTED_IBAN_1]."
// The reply comes back with "Acme Corp" and the IBAN where the model wrote the placeholders.
```

| Found | Placeholder |
| --- | --- |
| API keys and tokens with a known prefix, JWTs, private key blocks, values of assignments and command options named like a key, secret, token or password, and passwords in URLs and `Authorization` headers | `[REDACTED_SECRET_1]` |
| Wallet recovery phrases: 12 or more words in a row from the standard English list (BIP-39), or a phrase of 12 to 24 words the text calls a seed or recovery phrase when at least two thirds of them are in the list | `[REDACTED_SECRET_2]` |
| Wallet private keys: 64 hex digits, or the longer forms Solana and other chains use, where the words or the code around them say what they are (`my private key is 0x...`, `new Wallet("0x...")`), and Bitcoin (WIF), extended (`xprv...`) and Sui (`suiprivkey1...`) keys anywhere | `[REDACTED_SECRET_3]` |
| Email addresses | `[REDACTED_EMAIL_1]` |
| Public IPv4 addresses | `[REDACTED_IP_1]` |
| Payment card numbers, 13 to 19 digits, plain or in printed groups (spaces, hyphens or dots), that pass the Luhn check and start with a Visa, Mastercard, American Express, Discover, Diners Club, JCB, UnionPay or Mir prefix at a length that network issues | `[REDACTED_CARD_1]` |
| IBANs, whole or in groups of four (spaces or hyphens), with a registered country code, that country's length and check digits that pass mod 97 (ISO 13616) | `[REDACTED_IBAN_1]` |
| Words and phrases you list in `terms`, matched as whole words in any case | `[REDACTED_TERM_1]` |

| Option | |
| --- | --- |
| `redact: true` | Every kind above except terms. |
| `redact: { kinds, terms, onRedact }` | `kinds` picks from `"secret"`, `"email"`, `"ip"`, `"card"` and `"iban"` (all by default). `terms` lists words to hide; each needs at least 2 characters. `onRedact(redacted, { path })` is called after a request is redacted, with each placeholder and its kind, never the value. |

Set `redact` on the client for every request, or in a method's second argument for one: `{ redact: false }` sends one request as written, `{ redact: true }` turns it on for one, and options change only the fields they name, so `{ redact: { kinds: ["card"] } }` keeps the client's `terms`. A value found once is replaced everywhere in the request, numbers follow the order in which values first appear so prompt caching keeps working, and a request that holds placeholders gets a short note at the end of its system prompt saying they stand for real values the client puts back. The values stay in memory for that one request; retries send the same redacted body. Embeddings are redacted too, so the vector you get back is of the text with placeholders, and token counts are of the request as it would be sent. Error bodies are not changed.

Finding is by pattern and by your list. The client finds no names by itself, only the words you list. It looks at text, object keys included, and not at JSON numbers or images and files sent as encoded data. It leaves a secret in a form it does not know, a wallet key in hex with nothing around it that says what it is, a recovery phrase in another language or word list, street addresses, phone numbers, ID numbers, bank account numbers in other formats and IPv6 addresses as written. Example values, private addresses, example domains and the test card numbers payment processors publish (`4242 4242 4242 4242`) are left as they are, and so are numbers that fail their check digits.

To use the same redaction with another client, `zknight-sdk/redact` exports `Redactor`:

```ts
import { Redactor } from "zknight-sdk/redact";

const redactor = new Redactor({ terms: ["Acme Corp"] });
const { body, answers, redacted } = redactor.prepare(params, "/v1/messages");
// send body; then answers.restore(json) for a JSON answer, or answers.stream(response.body) for a stream
```

The `zknight` CLI's proxy uses this redaction for every request, with `--redact-terms <file>` for the list.

## Zero retention

```ts
const client = new ZKnight({
  exposure: "zero-retention",
  onExposure: (served, { path }) => console.log(path, served.level, served.basis), // zero-retention declared
});

const reply = await client.chat.completions.create({
  model: "z-ai/glm-4.7",
  messages: [{ role: "user", content: "Is this auth bypass exploitable?" }],
});
```

Requests then go only to providers that declare they do not routinely keep prompts or responses, or they are refused. Set `exposure` on the client for every request, or in a method's second argument for one: `{ exposure: "standard" }` sends one request as usual.

- **Before the request is sent,** the client looks the model up with `GET /v1/models/{id}` and remembers for five minutes that it offers the level. A model that does not is refused with `ExposureUnavailableError`, whose `sent` is `false`: the prompt did not leave your machine. With an API key, the lookup needs the `models:read` scope.
- **The gateway checks again.** Its refusal is a `BadRequestError` with the same `code`, `exposure_unavailable`.
- **The answer has to confirm it.** The gateway names the level it applied in `X-ZKnight-Exposure`. An answer without it is thrown away as `ExposureUnavailableError` with `sent: true`. `onExposure` is called with the level each answer reports.

It works the same through the relay. To send the header yourself, put `"ZKnight-Exposure": "zero-retention"` in `headers`: it reaches the gateway, directly or through the relay, without the two checks above. Versions before 0.3.0 dropped it on the relay path without an error. When both are set, the option decides, except that `exposure: "standard"` on the client leaves a header that asks for more as it is.

List the models that offer it:

```ts
for await (const model of client.models.list()) {
  if (model.exposure?.some(offer => offer.level === "zero-retention")) console.log(model.id);
}
```

Zero retention rests on what providers declare. ZKnight cannot audit their servers, providers can make exceptions for legal or safety reasons, and the provider still reads the prompt to answer it. More: https://docs.zknight.run/privacy/zero-retention

## Keys

A key is `zkn_` followed by 49 letters and digits; the last 6 are a checksum. The client checks it when it is created and throws `InvalidKeyFormatError` for a mistyped or truncated key, before anything is sent.

## Errors and retries

Errors from the API are thrown as `APIError` subclasses with the gateway's stable `code`, the HTTP `status`, `param` and the `requestId` to quote to support:

| Class | Status | Retried |
| --- | --- | --- |
| `ExposureUnavailableError` (not an `APIError`) | refused on your machine, or an answer that does not confirm the level | no |
| `PathUnavailableError` (not an `APIError`) | refused on your machine: `path: "relay"` on a client that does not use the relay | no |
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
import { ZKnight } from "zknight-sdk";
import { relay } from "zknight-sdk/relay";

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

### Require the relay

A client without a `relay` sends requests directly, with the API key from `ZKNIGHT_API_KEY`. So when `relay` turns out to be undefined, because a setting is missing for example, requests go out directly and nothing says so. Set `path` to rule that out:

```ts
const client = new ZKnight({
  relay: sealed,
  path: "relay", // through the relay, or not at all
  exposure: "zero-retention", // and only to providers that declare it
});
```

- **On the client,** `path: "relay"` throws `PathUnavailableError` when the client is created without a relay.
- **On one request,** in a method's second argument, it refuses that request unless the client sends through the relay. Use it in code that is handed a client it did not create. It does not switch a direct client to the relay.

The check runs on your machine, because only your machine can make it: by the time the gateway could refuse a direct request, it has seen your address and your key. It comes before anything is sent, the model lookup for `exposure` included, so `sent` on the error is always `false`. It looks at the function that sends, so a relay that `relay()` did not make is refused, and so is a wrapper around its `fetch`. When the relay fails, the request fails: the client never tries the direct path instead.

What the gateway still learns depends on how the relay pays:

| Relay | Your network address | Your organization |
| --- | --- | --- |
| `pay: "tokens"`, the default | Not sent to the gateway | Not sent with the request |
| `pay: "key"` | Not sent to the gateway | Known from the key |

`path` accepts both. It covers the route a request takes, not who pays for it.

### What it does not hide

One team runs both the relay and the gateway, on separate providers; timing and size can still link requests; and the model provider sees each prompt. Details: https://docs.zknight.run/privacy/overview

## License

MIT
