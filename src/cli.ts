#!/usr/bin/env node
import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import { createInterface } from "node:readline/promises";
import { parseArgs } from "node:util";
import { offersExposure, parseExposure, type Exposure } from "zknight-sdk";
import { parseDirectory, valueNanos } from "zknight-sdk/protocol/tokens";
import {
  Payments, Pricing, Transport, nanosFromUsd, pendingValue, readJsonBody, readPins, sha256Hex, unitsFromUsd, walletValue, writePins,
} from "zknight-sdk/relay";
import { listKeys, loginWithDevice, loginWithKey, logout, revokeKey, rotateKey, whoami, type Io } from "./account.js";
import { API_ORIGIN, apiKey, loadConfig, proxySecret, relayUrl, saveConfig } from "./config.js";
import { envLines, exampleFrom, type Listed } from "./env.js";
import { startProxy } from "./proxy.js";
import { Scrubber, parseTerms } from "./scrub.js";
import { checkSite } from "./site.js";
import { files, home } from "./store.js";

const VERSION = (JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")) as { version: string }).version;

const HELP = `zknight ${VERSION}: unlinkable credit tokens and an Oblivious HTTP proxy for the ZKnight API

Usage
  zknight login [--no-browser]      sign in: approve a code in the console, get an API key
                                    and a session that manages keys
  zknight login --key               save an API key instead (read from stdin or typed, never echoed)
  zknight logout [--keep-key]       end the session and revoke the key login created
  zknight whoami [--json]           the session and the organization it manages keys in
  zknight keys list [--json]
  zknight keys rotate <id|name> [--overlap 0|1h|24h|7d]
  zknight keys revoke <id|name> [--yes]
  zknight relay [url]               show or set the relay
  zknight tokens buy --usd <n>      buy credit tokens with the API key's organization credits
  zknight tokens balance            collect pending change and show what the wallet holds
  zknight models [--exposure zero-retention]
                                    list models and prices, through the relay; with --exposure,
                                    only the models that offer that level
  zknight proxy [--port 8787] [--pay tokens|key] [--max-usd 5] [--no-scrub] [--no-redact]
                [--redact-terms <file>] [--exposure zero-retention]
                                    serve the OpenAI and Anthropic APIs on 127.0.0.1;
                                    takes your home folder, host name, secrets, email
                                    addresses, IP addresses, card numbers, IBANs and the
                                    words in the terms file out of requests; with --exposure
                                    zero-retention, every request goes only to providers that
                                    declare zero retention, or is refused before it is sent
  zknight scrub [--no-redact] [--redact-terms <file>]
                                    read a request body (JSON) on stdin and print what the proxy sends
  zknight env claude|opencode [--port 8787] [--exposure zero-retention]
                                    print the settings that point a tool at the proxy
  zknight verify [--accept-keys] [--no-direct]
                                    check the relay, the gateway's keys and the wallet
  zknight site <domain> [--json]    check your own site from this computer: the 18 usual
                                    ports, 22 files that should be private and the folders
                                    robots.txt names; a DNS TXT record proves the site is
                                    yours, and Visor gets only what was found

Options
  --relay <url>                     use another relay (or set ZKNIGHT_RELAY_URL)
  ZKNIGHT_CONSOLE_URL               use another console for login, keys and site checks

Files live in ${home()} (mode 600). Docs: https://docs.zknight.run
`;

const usd = (nanos: bigint) => `$${(Number(nanos) / 1e9).toFixed(4)}`;
const out = (line = "") => process.stdout.write(`${line}\n`);
const note = (line: string) => process.stderr.write(`${line}\n`);

async function readSecret(prompt: string): Promise<string> {
  const stdin = process.stdin;
  if (!stdin.isTTY) {
    let data = "";
    for await (const chunk of stdin) data += String(chunk);
    return data.trim();
  }
  process.stderr.write(prompt);
  stdin.setRawMode(true);
  stdin.resume();
  stdin.setEncoding("utf8");
  return new Promise((resolve, reject) => {
    let value = "";
    const stop = () => {
      stdin.off("data", onData);
      stdin.setRawMode(false);
      stdin.pause();
      process.stderr.write("\n");
    };
    const onData = (chunk: string) => {
      for (const char of chunk) {
        if (char === "\r" || char === "\n") {
          stop();
          resolve(value.trim());
          return;
        }
        if (char === "\u0003") {
          stop();
          reject(new Error("Cancelled."));
          return;
        }
        value = char === "\u007f" || char === "\b" ? value.slice(0, -1) : value + char;
      }
    };
    stdin.on("data", onData);
  });
}

async function confirm(question: string): Promise<boolean> {
  const prompt = createInterface({ input: process.stdin, output: process.stderr });
  try {
    return /^y(es)?$/i.test((await prompt.question(question)).trim());
  } finally {
    prompt.close();
  }
}

/** Opens the console's page in the browser. Nothing is opened over SSH, where the browser is on another machine. */
function openBrowser(url: string): Promise<boolean> {
  if (process.env.SSH_CONNECTION || process.env.SSH_TTY) return Promise.resolve(false);
  const [command, args] = process.platform === "darwin" ? ["open", [url]] : process.platform === "win32" ? ["cmd", ["/c", "start", "", url]] : ["xdg-open", [url]];
  return new Promise(resolve => {
    try {
      const child = spawn(command as string, args as string[], { stdio: "ignore", detached: true });
      child.once("error", () => resolve(false));
      child.once("spawn", () => {
        child.unref();
        resolve(true);
      });
    } catch {
      resolve(false);
    }
  });
}

const io: Io = {
  out,
  note,
  fetch: (input, init) => fetch(input, init),
  sleep: ms => new Promise(resolve => setTimeout(resolve, ms)),
  openBrowser,
  confirm,
  readSecret,
  interactive: Boolean(process.stdin.isTTY && process.stdout.isTTY),
};

function services(relayFlag?: string) {
  return (async () => {
    const config = await loadConfig();
    const transport = new Transport(relayUrl(config, relayFlag), { store: files() });
    return { config, transport, payments: new Payments(transport), pricing: new Pricing(transport) };
  })();
}

async function buy(usdText: string | undefined, relayFlag?: string) {
  if (!usdText) throw new Error("Say how much: `zknight tokens buy --usd 5`.");
  const units = unitsFromUsd(usdText);
  if (units < 1n || units > 10_000_000n) throw new Error("Buy between $0.0001 and $1000 at a time.");
  const { config, payments } = await services(relayFlag);
  const key = apiKey(config);
  const resumed = await payments.resumePurchases(key);
  if (resumed) note(`Finished an earlier purchase: ${usd(resumed)}.`);
  const added = await payments.buy(key, units);
  const wallet = await payments.wallet();
  out(`Bought ${usd(added)} in credit tokens. Wallet: ${usd(walletValue(wallet))} in ${wallet.tokens.length} tokens.`);
}

async function balance(json: boolean, relayFlag?: string) {
  const { config, payments } = await services(relayFlag);
  if (config.apiKey || process.env.ZKNIGHT_API_KEY) await payments.resumePurchases(apiKey(config)).catch(() => 0n);
  await payments.settleAll().catch(error => note(`Some change is still pending: ${error instanceof Error ? error.message : error}`));
  const wallet = await payments.wallet();
  const counts = new Map<number, number>();
  for (const token of wallet.tokens) counts.set(token.denomination, (counts.get(token.denomination) ?? 0) + 1);
  if (json) {
    out(JSON.stringify({ usd: Number(walletValue(wallet)) / 1e9, tokens: wallet.tokens.length, pending_usd: Number(pendingValue(wallet)) / 1e9, pending_requests: wallet.payments.length }));
    return;
  }
  out(`Wallet: ${usd(walletValue(wallet))} in ${wallet.tokens.length} tokens`);
  for (const [denomination, count] of [...counts].sort((a, b) => b[0] - a[0])) out(`  ${count} x ${usd(valueNanos(denomination))}`);
  if (wallet.payments.length) out(`Waiting for change: ${wallet.payments.length} request(s), ${usd(pendingValue(wallet))} brought`);
}

/** The --exposure flag. A level this version does not know is an error, never ignored. */
function exposureFlag(value: string | undefined): Exposure {
  if (value === undefined) return "standard";
  const level = parseExposure(value);
  if (!level) throw new Error("--exposure takes standard or zero-retention.");
  return level;
}

/** The public model list, through the relay: all of it, or the models that offer a level. */
async function listModels(transport: Transport, exposure: Exposure): Promise<Listed[]> {
  const response = await transport.send({ method: "GET", path: "/v1/models", headers: [["accept", "application/json"]] });
  const body = await readJsonBody(response);
  if (response.status !== 200) throw new Error(`The gateway answered HTTP ${response.status}.`);
  const all = (body.data as Listed[]) ?? [];
  const offering = all.filter(model => offersExposure(model, exposure));
  if (exposure !== "standard" && !offering.length) throw new Error(`No model offers ${exposure} through this gateway now.`);
  return offering;
}

async function models(flags: { relay?: string; exposure?: string }) {
  const exposure = exposureFlag(flags.exposure);
  const { transport } = await services(flags.relay);
  for (const model of await listModels(transport, exposure)) {
    const price = model.pricing ? `$${model.pricing.input ?? 0} in / $${model.pricing.output ?? 0} out per 1M tokens` : "";
    out(`${model.id.padEnd(48)} ${(model.type ?? "").padEnd(10)} ${price}`);
  }
}

function scrubLines(scrub: Scrubber): string[] {
  const lines = scrub.replaced.length
    ? ["Replaced in requests and put back in answers:", ...scrub.replaced.map(({ from, to }) => `  ${from} -> ${to}`)]
    : ["Nothing on this machine to replace."];
  const terms = scrub.terms.length ? `, and ${scrub.terms.length} listed term${scrub.terms.length === 1 ? "" : "s"}` : "";
  lines.push(scrub.redact
    ? `Redacted per request and put back in answers: API keys and tokens, private keys, recovery phrases, passwords, email addresses, public IP addresses, card numbers, IBANs${terms} (--no-redact turns this off).`
    : "Redaction is off (--no-redact): secrets, email addresses, IP addresses, card numbers and IBANs go as written.");
  lines.push("Removed: metadata.user_id, user, safety_identifier.");
  return lines;
}

type ScrubFlags = { "no-redact"?: boolean; "redact-terms"?: string };

/** The scrub the flags ask for: redaction on unless --no-redact, with the words in --redact-terms. */
function scrubFor(flags: ScrubFlags): Scrubber {
  const file = flags["redact-terms"];
  if (file && flags["no-redact"]) throw new Error("--redact-terms needs redaction on: leave out --no-redact.");
  let terms: string[] = [];
  if (file) {
    try {
      terms = parseTerms(readFileSync(file, "utf8"));
    } catch (error) {
      throw new Error(`Could not read the terms file ${file}: ${error instanceof Error ? error.message : String(error)}`);
    }
    if (!terms.length) throw new Error(`The terms file ${file} lists no words: put one word or phrase on each line.`);
  }
  return Scrubber.forMachine({}, { redact: !flags["no-redact"], terms });
}

async function scrubStdin(flags: ScrubFlags) {
  if (process.stdin.isTTY) throw new Error("Pipe a request body in, for example: zknight scrub < request.json");
  const scrub = scrubFor(flags);
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) chunks.push(chunk as Buffer);
  const prepared = scrub.prepare(new Uint8Array(Buffer.concat(chunks)));
  const body = new TextDecoder().decode(prepared.body);
  try {
    out(JSON.stringify(JSON.parse(body), null, 2));
  } catch {
    out(body);
  }
  for (const line of scrubLines(scrub)) note(line);
  if (prepared.redacted.length) {
    note("Redacted in this request (the values stay on this machine):");
    for (const { placeholder, label } of prepared.redacted) note(`  ${placeholder}  ${label}`);
  } else if (scrub.redact) {
    note("Nothing to redact in this request.");
  }
}

async function proxy(flags: { port?: string; pay?: string; "max-usd"?: string; relay?: string; "no-scrub"?: boolean; exposure?: string } & ScrubFlags) {
  if (flags["no-scrub"] && flags["redact-terms"]) throw new Error("--redact-terms needs the scrub on: leave out --no-scrub.");
  const scrub = flags["no-scrub"] ? undefined : scrubFor(flags);
  const port = Number(flags.port ?? 8787);
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Error("--port takes a port number.");
  const pay = (flags.pay ?? "tokens") as "tokens" | "key";
  if (pay !== "tokens" && pay !== "key") throw new Error("--pay takes tokens or key.");
  const maxNanos = nanosFromUsd(flags["max-usd"] ?? "5");
  const exposure = exposureFlag(flags.exposure);
  const { config, transport, payments, pricing } = await services(flags.relay);
  const secret = await proxySecret();
  const key = pay === "key" ? apiKey(config) : undefined;
  if (pay === "tokens") {
    await payments.keys();
    const wallet = await payments.wallet();
    if (!wallet.tokens.length && !wallet.payments.length) note("The wallet is empty: buy tokens with `zknight tokens buy --usd 5` before sending requests.");
  }
  const offering = exposure === "standard" ? null : await listModels(transport, exposure);
  const running = await startProxy({
    port, secret, transport, payments, pricing, pay, apiKey: key, maxNanos, scrub, exposure,
    log: line => note(`${new Date().toISOString().slice(11, 19)} ${line}`),
  });
  out(`ZKnight proxy on ${running.url}`);
  out(`Relay ${transport.relayUrl}; paying with ${pay === "tokens" ? "credit tokens (no API key in requests)" : "the API key, inside sealed requests"}.`);
  if (scrub) for (const line of scrubLines(scrub)) out(line);
  else out("Scrubbing is off (--no-scrub): requests go as your tools write them.");
  if (offering) {
    out(`Zero retention is on for every request: only providers that declare it, or the request is refused before it is sent. ${offering.length} models offer it (\`zknight models --exposure ${exposure}\`).`);
  }
  const flag = offering ? ` --exposure ${exposure}` : "";
  out("");
  out("Claude Code:");
  for (const line of envLines("claude", running.port, secret, offering ? { example: exampleFrom(offering), exposure } : {})) out(`  ${line}`);
  out("");
  out(`OpenCode: run \`zknight env opencode${flag}\` for the provider block.`);
  const stop = async () => {
    note("Stopping: collecting change for requests still open...");
    await running.close();
    await running.idle();
    process.exit(0);
  };
  process.once("SIGINT", stop);
  process.once("SIGTERM", stop);
}

async function verify(flags: { "accept-keys"?: boolean; "no-direct"?: boolean; relay?: string }) {
  const { transport, payments } = await services(flags.relay);
  const relayKeys = await transport.keyConfig();
  const relayDirectory = await (await fetch(`${transport.relayUrl}/token-keys`)).json();
  const relayIds = parseDirectory(relayDirectory).map(key => Buffer.from(key.publicKey.id).toString("hex"));
  const relayServer = (await fetch(`${transport.relayUrl}/ohttp-keys`)).headers.get("server") ?? "unknown";
  const pins = await readPins(transport.store);

  out(`Relay     ${transport.relayUrl} (server: ${relayServer})`);
  out(`Gateway   ${API_ORIGIN}`);
  out("");
  out("Oblivious HTTP key (RFC 9458, X25519 / HKDF-SHA256 / AES-128-GCM)");
  out(`  through the relay  sha256 ${sha256Hex(relayKeys)}`);
  let same = true;
  if (!flags["no-direct"]) {
    // One direct request to the gateway, to compare its keys with the relay's copy. It reveals only that this
    // machine checked; add --no-direct to skip it.
    const direct = await fetch(`${API_ORIGIN}/v1/ohttp/keys`);
    const directKeys = new Uint8Array(await direct.arrayBuffer());
    const directIds = parseDirectory(await (await fetch(`${API_ORIGIN}/v1/tokens/keys`)).json()).map(key => Buffer.from(key.publicKey.id).toString("hex"));
    const keysMatch = sha256Hex(directKeys) === sha256Hex(relayKeys);
    const idsMatch = directIds.join() === relayIds.join();
    same = keysMatch && idsMatch;
    out(`  from the gateway   sha256 ${sha256Hex(directKeys)} ${keysMatch ? "(same)" : "(DIFFERENT)"}  server: ${direct.headers.get("server") ?? "unknown"}`);
    out(`Token issuer keys (RFC 9578 type 2): ${relayIds.length} denominations, relay and gateway ${idsMatch ? "agree" : "DISAGREE"}`);
  } else {
    out(`Token issuer keys (RFC 9578 type 2): ${relayIds.length} denominations`);
  }
  for (const [denomination, id] of relayIds.entries()) out(`  ${usd(valueNanos(denomination)).padStart(10)}  ${id}`);
  const pinnedOk = (!pins.ohttpConfigSha256 || pins.ohttpConfigSha256 === sha256Hex(relayKeys)) && (!pins.issuerKeyIds || pins.issuerKeyIds.join() === relayIds.join());
  out(`Pinned on this machine: ${pins.ohttpConfigSha256 ? (pinnedOk ? "same keys" : "DIFFERENT keys") : "nothing yet"}`);
  if (flags["accept-keys"]) {
    if (!same) throw new Error("Not pinning: the relay and the gateway disagree about the keys.");
    await writePins(transport.store, { ohttpConfigSha256: sha256Hex(relayKeys), issuerKeyIds: relayIds });
    out("Pinned the current keys.");
  }

  const answer = await transport.send({ method: "GET", path: "/v1/models", headers: [] });
  const listed = await readJsonBody(answer);
  out(`Sealed request through the relay: GET /v1/models -> ${answer.status} (${Array.isArray(listed.data) ? listed.data.length : 0} models)`);
  const wallet = await payments.wallet().catch(() => null);
  if (wallet && pinnedOk) {
    const invalid = await payments.invalidTokens();
    out(`Wallet: ${wallet.tokens.length} tokens, ${usd(walletValue(wallet))}, ${invalid.length ? `${invalid.length} with a bad signature` : "every signature valid"}`);
  }
  out("");
  out("What each side sees");
  out("  Relay (Cloudflare): your address, when you send, and how big each sealed message is. Not the content.");
  out("  Gateway (ZKnight): the request, from the relay's address. With tokens, no account: it checks the token");
  out("  signature and spends it. It signed the token blinded, which is designed to keep it from linking the");
  out("  token to the purchase.");
  out("Limits: one team runs both the relay and the gateway on separate providers; timing and size can still");
  out("correlate requests; the model provider sees each prompt. Details: https://docs.zknight.run/privacy/verify");
}

async function main(argv: string[]) {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    strict: true,
    options: {
      relay: { type: "string" },
      usd: { type: "string" },
      port: { type: "string" },
      pay: { type: "string" },
      "max-usd": { type: "string" },
      json: { type: "boolean" },
      key: { type: "boolean" },
      "no-browser": { type: "boolean" },
      "keep-key": { type: "boolean" },
      overlap: { type: "string" },
      yes: { type: "boolean", short: "y" },
      "accept-keys": { type: "boolean" },
      "no-direct": { type: "boolean" },
      "no-scrub": { type: "boolean" },
      "no-redact": { type: "boolean" },
      "redact-terms": { type: "string" },
      exposure: { type: "string" },
      help: { type: "boolean", short: "h" },
      version: { type: "boolean", short: "v" },
    },
  });
  const [command, sub, target] = positionals;
  if (values.version) return out(VERSION);
  if (values.help || !command || command === "help") return out(HELP);
  switch (command) {
    case "login":
      // A key piped in (echo $KEY | zknight login) keeps working as before.
      if (values.key || !process.stdin.isTTY) return loginWithKey(io);
      return void (await loginWithDevice(io, { browser: !values["no-browser"] }));
    case "logout":
      return logout(io, { keepKey: Boolean(values["keep-key"]) });
    case "whoami":
      return whoami(io, { json: Boolean(values.json) });
    case "keys":
      if (sub === "list" || sub === undefined) return listKeys(io, { json: Boolean(values.json) });
      if (sub === "rotate") return rotateKey(io, target, { overlap: values.overlap, json: Boolean(values.json) });
      if (sub === "revoke") return revokeKey(io, target, { yes: Boolean(values.yes) });
      throw new Error("Use `zknight keys list`, `zknight keys rotate <key>` or `zknight keys revoke <key>`.");
    case "relay": {
      const config = await loadConfig();
      if (sub) {
        await saveConfig({ ...config, relayUrl: relayUrl({}, sub) });
        return out(`Relay set to ${relayUrl({}, sub)}.`);
      }
      return out(relayUrl(config, values.relay));
    }
    case "tokens":
      if (sub === "buy") return buy(values.usd, values.relay);
      if (sub === "balance") return balance(Boolean(values.json), values.relay);
      throw new Error("Use `zknight tokens buy --usd <n>` or `zknight tokens balance`.");
    case "models":
      return models(values);
    case "proxy":
      return proxy(values);
    case "scrub":
      return scrubStdin(values);
    case "env": {
      const port = Number(values.port ?? 8787);
      const exposure = exposureFlag(values.exposure);
      const example = exposure === "standard" ? undefined : exampleFrom(await listModels((await services(values.relay)).transport, exposure));
      for (const line of envLines(sub ?? "", port, await proxySecret(), { example, exposure })) out(line);
      return;
    }
    case "verify":
      return verify(values);
    case "site":
      return checkSite(io, sub, { json: Boolean(values.json) });
    default:
      throw new Error(`Unknown command ${command}. Run \`zknight help\`.`);
  }
}

main(process.argv.slice(2)).catch(error => {
  note(`zknight: ${error instanceof Error ? error.message : String(error)}`);
  process.exit(1);
});
