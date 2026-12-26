# zknight

The ZKnight command line tool. It runs a local proxy that serves the OpenAI and Anthropic APIs on `127.0.0.1`, so tools such as Claude Code and OpenCode work unchanged, and sends every request to the ZKnight gateway as Oblivious HTTP through a separate relay, paid with unlinkable credit tokens instead of an API key.

```
your tool ──▶ zknight proxy (127.0.0.1) ──▶ relay (Cloudflare) ──▶ gateway (api.zknight.run) ──▶ model provider
              seals the request,           sees your address,      sees the request,
              attaches tokens               not the content         not your address or account
```

This repository holds the CLI, the relay and the TypeScript SDK, [`zknight-sdk`](sdk), which the CLI is built on. The gateway half runs in the ZKnight API; its protocol code is the same as [`sdk/src/protocol`](sdk/src/protocol).

## What it uses

| Part | Standard | Here |
| --- | --- | --- |
| Request relay | Oblivious HTTP, [RFC 9458](https://www.rfc-editor.org/rfc/rfc9458), with chunked OHTTP ([draft-ietf-ohai-chunked-ohttp](https://datatracker.ietf.org/doc/draft-ietf-ohai-chunked-ohttp/)) for streaming | HPKE X25519, HKDF-SHA256, AES-128-GCM. Requests inside are Binary HTTP, [RFC 9292](https://www.rfc-editor.org/rfc/rfc9292). |
| Credit tokens | Privacy Pass, [RFC 9578](https://www.rfc-editor.org/rfc/rfc9578), token type 2 | Blind RSA, [RFC 9474](https://www.rfc-editor.org/rfc/rfc9474), RSABSSA-SHA384-PSS-Deterministic, 2048-bit keys. One issuer key for each of 17 denominations, from $0.0001 to $6.5536. |

## Install

Node.js 20.11 or later.

```bash
npm install -g zknight
```

## Use it with Claude Code

```bash
zknight login                 # approve a code in the console; the CLI gets an API key
zknight tokens buy --usd 5    # spends $5 of your organization's credit on tokens
zknight proxy                 # leave it running
```

In another shell:

```bash
eval "$(zknight env claude)"
claude
```

`zknight env opencode` prints the provider block for `opencode.json` instead.

The API key is used for one thing: buying tokens, through the relay. Requests paid with tokens carry no key. `zknight proxy --pay key` sends the key inside the sealed request instead; the gateway then knows the organization, and the relay still does not see the content.

## Sign in and manage keys

`zknight login` uses the OAuth 2.0 device flow (RFC 8628), the way you sign in to a TV app. It prints a code such as `BCDF-GHJK` and opens the console's `/cli` page; you sign in there, check that the code matches, pick the organization, and approve. The CLI then receives two things, once:

- an API key with the scopes `inference` and `models:read`, for buying tokens and `--pay key`;
- a session of its own (`zks_...`), which manages keys with your role in the organization you approved, and in no other. API keys never manage keys.

Both are saved in `config.json` in `~/.config/zknight` (or `$ZKNIGHT_HOME`), mode 600. The session lasts 90 days, or 30 without use, and shows in the console under Settings, Your sessions, where you can end it.

```bash
zknight login --no-browser    # print the URL instead of opening it (over SSH it never opens one)
zknight whoami                # the session and the organization it manages keys in
zknight keys list             # keys in the organization; the one this CLI uses is marked
zknight keys rotate ci --overlap 1h    # new secret, shown once; the old one works for an hour
zknight keys revoke ci        # asks first; --yes without a terminal
zknight logout                # revokes the key login created and ends the session
zknight logout --keep-key     # ends the session, keeps the key on this machine
```

Keys are named by ID, name, or the first 6 or more characters of the ID. Rotating the CLI's own key saves the new secret instead of printing it. Developers manage only keys they created; admins and owners manage every key, as in the console. To manage keys in another organization, `zknight logout` and sign in again, approving that one: a leaked session reaches one organization at most. Credit tokens stay in the wallet when you sign out: they belong to no account.

To use a key you already have, `zknight login --key` asks for it without echo, and `echo "$KEY" | zknight login` reads it from stdin. The key's checksum is checked before it is saved. Set `ZKNIGHT_CONSOLE_URL` to sign in to another console.

## What the proxy takes out of requests

Tools put details about your machine into every request. Claude Code's system prompt names your working directory, which usually holds your username, and its request body carries a stable account and session id. The proxy changes these on your machine, before the request is sealed:

| On your machine | Sent as |
| --- | --- |
| Your home folder, for example `/Users/alice` | `/Users/user` |
| The same folder in Claude Code's project folders, `-Users-alice-...` | `-Users-user-...` |
| Your host name, for example `Alices-MacBook-Pro.local` | `zknight-host` |
| `metadata.user_id` (Anthropic), `user` and `safety_identifier` (OpenAI) | removed |

Answers are changed back as they stream in, so tools that work with absolute paths keep working, and the replacement is fixed text, so prompt caching still works. `zknight proxy` prints what it replaces when it starts; `--no-scrub` turns it off. To see exactly what the proxy would send for a request body:

```bash
zknight scrub < request.json
```

### Secrets, personal details, account numbers and your own words

The proxy also looks through each request for secrets, personal details and account numbers, and sends a numbered placeholder in place of each value it finds. This is the redaction in [`zknight-sdk`](sdk), which the proxy uses:

| Found | Sent as |
| --- | --- |
| API keys and tokens with a known prefix (`sk-`, `ghp_`, `github_pat_`, `glpat-`, `AKIA`, `AIza`, `xoxb-`, `npm_`, `hf_`, `sk_live_`, `zkn_` and others), JWTs and private key blocks | `[REDACTED_SECRET_1]` |
| The value of an assignment whose name says it is a key, secret, token or password (`API_KEY=...`, `"password": "..."`, `--password ...`), on a line of its own or among other fields, and passwords in URLs and `Authorization` headers | `[REDACTED_SECRET_2]` |
| Wallet recovery phrases: 12 or more words in a row from the standard English list (BIP-39), or a phrase of 12 to 24 words the text calls a seed or recovery phrase when at least two thirds of them are in the list | `[REDACTED_SECRET_3]` |
| Wallet private keys: 64 hex digits, or the longer forms Solana and other chains use, where the words or the code around them say what they are (`my private key is 0x...`, `new Wallet("0x...")`), and Bitcoin (WIF), extended (`xprv...`) and Sui (`suiprivkey1...`) keys anywhere | `[REDACTED_SECRET_4]` |
| Email addresses | `[REDACTED_EMAIL_1]` |
| Public IPv4 addresses | `[REDACTED_IP_1]` |
| Payment card numbers: 13 to 19 digits, plain or in printed groups (spaces, hyphens or dots), that pass the Luhn check and start with a Visa, Mastercard, American Express, Discover, Diners Club, JCB, UnionPay or Mir prefix at a length that network issues | `[REDACTED_CARD_1]` |
| IBANs, whole or in groups of four (spaces or hyphens), with a registered country code, that country's length, and check digits that pass mod 97 (ISO 13616) | `[REDACTED_IBAN_1]` |
| Words and phrases you list with `--redact-terms <file>`, such as client or project names: whole words, in any case | `[REDACTED_TERM_1]` |

The values stay on your machine, held for that one request. Where a placeholder comes back in the answer, in text or in a tool call, the proxy writes the value in its place, so an agent that edits your `.env` still writes the real key. A value found once is replaced everywhere else it appears in the request. Numbers follow the order in which values first appear, so a conversation keeps the same placeholders from one request to the next and prompt caching keeps working. A request that holds placeholders also gets a short note at the end of its system prompt saying that they stand for real values the client puts back; without it, some models refuse to write a placeholder back. `zknight scrub` lists what it redacted, and `--no-redact` turns redaction off and keeps the rest of the scrub.

The terms file has one word or phrase per line; blank lines and lines starting with `#` are skipped. A term needs at least 2 characters. Each spelling found (`Acme`, `ACME`) gets its own placeholder, so the answer comes back with the spelling you wrote. The proxy prints how many terms it loaded, not the terms.

```bash
printf 'Acme Corp\nProject Falcon\n' > ~/.config/zknight/terms.txt
zknight proxy --redact-terms ~/.config/zknight/terms.txt
```

Finding is by pattern. A secret in a form it does not know, such as a password in a sentence, a key with no telling prefix or name, or a recovery phrase in another language, goes through as written. A private key in hex has the shape of a transaction hash, so one with nothing around it that says what it is goes through as written too. Example values (`your-key-here`, `sk-...xxxx`), private addresses (`192.168.x.x`, `10.x.x.x`), example domains (`example.com`) and the test card numbers payment processors publish (`4242 4242 4242 4242`) are left as they are. Card numbers that fail Luhn, timestamps, phone numbers and other long numbers are left too, and so are IBAN-shaped strings that fail the check.

Nothing else is changed. The proxy finds no names by itself, only the words you list. Street addresses, phone numbers, ID numbers, bank account numbers in other formats, IPv6 addresses, numbers sent as JSON numbers rather than text, your username outside paths (in `ls -l` output), file contents other than what the redaction finds, and how you write still reach the gateway and the model provider. Rewriting a prompt does not reliably hide who wrote it, so the proxy does not try. A file that already contains `/Users/user/...` comes back with your home folder in its place.

## Zero retention

```bash
zknight proxy --exposure zero-retention
```

Every request then goes only to providers that declare they do not routinely keep prompts or responses, or it is refused. The proxy states this to the gateway with the header `ZKnight-Exposure: zero-retention`, and checks it on both sides of the request:

1. Before a prompt leaves your machine, the proxy looks the model up in the gateway's public list, through the relay and with no key or tokens. A model that does not offer zero retention is refused here with `400` and the code `exposure_unavailable`.
2. The gateway checks again and has the last word.
3. The answer has to carry `X-ZKnight-Exposure`, which the proxy passes on to your tool. An answer without it is not passed on: you get a `400` with the same code that says the request had already been sent.

The proxy's log shows the level of each answer, such as `POST /v1/messages -> 200, zero-retention (declared)`. Not every model offers it, and no Claude model did when this version was written. List the ones that do, and point your tool at one:

```bash
zknight models --exposure zero-retention
eval "$(zknight env claude --exposure zero-retention)"    # a model that offers it, and the header on every request
```

Without the flag on the proxy, a tool can ask for it itself by sending `ZKnight-Exposure: zero-retention`, for one request or all of them; the proxy checks and forwards it the same way. The settings from `zknight env --exposure zero-retention` make Claude Code and OpenCode send it. With the flag, a tool cannot ask for less. Versions before 0.6.0 dropped the header without an error.

Zero retention rests on what providers declare. ZKnight cannot audit their servers, providers can make exceptions for legal or safety reasons, and the provider still reads the prompt to answer it. More: https://docs.zknight.run/privacy/zero-retention

## How a request is paid

1. `tokens buy` makes random token inputs, blinds them, and asks the gateway to sign them. The gateway charges your organization and signs without seeing the inputs.
2. For each request the proxy picks tokens worth at least the most the request can cost: its input, and its output cap at the model's price, plus 10%. It also sends blinded change requests and a random claim secret.
3. The gateway checks the signatures, marks each token spent, runs the request, and charges the actual cost.
4. The proxy collects the change with the claim secret, through the relay: fresh tokens signed blind, worth what was not used, rounded down to $0.0001.

The wallet is a file in `~/.config/zknight` (or `$ZKNIGHT_HOME`), readable only by you. Anyone with the file can spend its tokens, the same as cash. If the proxy stops mid-request, the next start collects the change.

## Check it yourself

```bash
zknight verify
```

It fetches the gateway's keys through the relay and directly, compares them, checks every token in the wallet against them, and sends one sealed request. The CLI pins the keys the first time it uses them. If they change later, it stops and asks you to check them with `zknight verify` and accept them with `zknight verify --accept-keys`. Add `--no-direct` to skip the direct request.

You can also read the code that runs on each side: the relay is [`relay/src/index.ts`](relay/src/index.ts), deployed from this repository, and the protocol is [`sdk/src/protocol`](sdk/src/protocol).

## What each side sees

| | Sees | Does not see |
| --- | --- | --- |
| Relay | Your network address, when you send, and the size of each sealed message | The request, the response, your account |
| Gateway | The request and the response, the tokens and their value, the relay's address | Your network address. With tokens: which organization bought them |
| Model provider | The request, from ZKnight's servers under ZKnight's account | Your address, account, key or tokens. With the scrub on: your home folder, host name, client ids, and the secrets, email addresses, IP addresses, card numbers, IBANs and listed words the redaction finds |

## Limits

- **One team runs both the relay and the gateway.** They run on different providers and the relay code stores nothing, but you are trusting ZKnight not to combine what each side sees. Cloudflare, which runs the relay, handles your address. You can run the relay yourself (below) or point `--relay` at another party's relay.
- **Timing and size.** Someone who can watch both the relay and the gateway can try to match requests by when they happen and how big they are.
- **Amounts.** A purchase and later requests can be matched by value if few people buy tokens. Denominations are fixed so that tokens look alike, and change comes back as fresh tokens.
- **The prompt itself.** The model provider, and the gateway while it handles a request, read the prompt. The proxy takes out your home folder, host name and client ids (above); if the rest of the prompt names you, nothing here hides that.
- **The wallet file.** Tokens are bearer value. Back the file up if it holds much, and keep it private.

## Run your own relay

The relay is a Cloudflare Worker that keeps no state of its own. It forwards only sealed messages and two key documents.

```bash
cd relay
npx wrangler deploy
zknight relay https://zknight-relay.<your-subdomain>.workers.dev
```

Then run `zknight verify`: it fetches the gateway's keys through your relay and directly, and shows whether they match.

## Check your own site

```bash
zknight site meridian.example
```

This is for Visor's site tools. It checks a site of yours from this computer, once DNS proves the site is yours:

1. The console looks for a TXT record, `zknight-site=...`, on the site's name or on `_zknight.<name>`. Visor shows it, and so does the command when it is missing. Until the console finds it, the command prints the record to add and stops before anything is sent to the site. DNS can take a few minutes to show a new record.
2. The CLI looks up the site's addresses. If any of them is not on the public internet (private, loopback, link-local and the like), it stops. Every connection goes to one address, looked up once.
3. It tries the 18 usual ports (21, 22, 25, 80, 110, 143, 443, 465, 587, 993, 995, 3306, 3389, 5432, 6379, 8080, 8443 and 9200) with a TCP connection, and sends nothing on them.
4. It asks once for each of 22 files that should never be public, such as `/.git/HEAD`, `/.env`, `/id_rsa` and `/backup.sql`. A file counts as found only when its content looks like the real file, so a "not found" page that answers 200 is not a hit. In a found file it counts the keys and passwords, with the redaction in [`zknight-sdk`](sdk).
5. It reads `robots.txt` and asks once for each folder it names, up to 25, and says whether the folder lists its files, opens, asks for a password, is refused, redirects or is not there.

Requests go over https, follow no redirects and read at most 64 KB; what they read stays in memory. The command prints what it found. If a Visor chat is waiting for the site, Visor gets the open port numbers, the names of the files found with their counts, and the folder names with what each answered. Not what is in any file, and not the site's address. With no chat waiting, nothing is sent. `--json` prints exactly what Visor gets.

The check runs from your computer, so it shows what your network reaches. A firewall can treat other networks differently.

## Develop

```bash
npm install
npm run check     # typecheck, tests, build (the SDK first, then the CLI)
```

The repository is an npm workspace: the CLI at the root and the SDK in [`sdk`](sdk). In development, TypeScript and the tests read the SDK's sources through the `zknight-source` export condition; the built CLI imports the SDK's build.

The tests run the real relay code in front of an in-memory gateway, and check that the gateway receives only `content-type` and `incremental` from the relay, and no key with a token-paid request.

## License

MIT
