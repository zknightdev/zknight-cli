import { lookup } from "node:dns/promises";
import { request } from "node:https";
import { BlockList, connect as tcp, isIP, type LookupFunction } from "node:net";
import { findSensitive } from "zknight-sdk/redact";
import type { Io } from "./account.js";
import { consoleUrl, loadConfig } from "./config.js";
import { ConsoleClient, type FolderState, type OwnResult, type SiteAnswer } from "./console.js";

/**
 * `zknight site <domain>`: checks a site of yours from this computer, for Visor. The console first checks the DNS TXT
 * record that proves the site is yours; until it does, nothing is sent to the site. Then the CLI tries the 18 usual
 * ports, asks for 22 files that should be private, and asks for each folder robots.txt names. Visor gets the port
 * numbers, file names and folder names: never what is in a file, and never the site's address.
 *
 * Every connection goes to one public address, looked up once and pinned, so DNS cannot send a later request to a
 * private network. Redirects are not followed, and bodies are cut at 64 KB and kept in memory only.
 */

export class SiteError extends Error {}

export const PORTS: readonly number[] = [21, 22, 25, 80, 110, 143, 443, 465, 587, 993, 995, 3306, 3389, 5432, 6379, 8080, 8443, 9200];
const PORT_TIMEOUT_MS = 3_000;
const GET_TIMEOUT_MS = 10_000;
const BODY_LIMIT = 64 * 1024;
/** Requests at a time, for files and for folders. */
const AT_ONCE = 4;
const MAX_FOLDERS = 25;
const MAX_LISTED = 10_000;
const MAX_KEYS = 999;
const USER_AGENT = "zknight site (https://docs.zknight.run)";

// ── Site names ──────────────────────────────────────────────────

const LABEL = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/;

/**
 * The host name in `meridian.example` or `https://meridian.example/x`: lowercase, an international name in its
 * xn-- form. Refuses IP addresses, single names such as `localhost`, and anything that is not a host name.
 */
export function siteName(input: string | undefined): string {
  const text = (input ?? "").trim();
  if (!text) throw new SiteError("Say which site: `zknight site meridian.example`.");
  const refuse = () => new SiteError(`${JSON.stringify(text)} is not a site name. Give one such as meridian.example or https://meridian.example.`);
  let url: URL;
  try {
    url = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(text) ? text : `https://${text}`);
  } catch {
    throw refuse();
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") throw refuse();
  const host = url.hostname.replace(/\.$/, "");
  if (host.startsWith("[") || isIP(host)) {
    throw new SiteError("Give the site's name, not an IP address: the TXT record that proves the site is yours lives in DNS.");
  }
  const labels = host.split(".");
  if (labels.length < 2 || host.length > 253 || !labels.every(label => LABEL.test(label)) || /^\d+$/.test(labels.at(-1)!)) throw refuse();
  return host;
}

// ── Public addresses ────────────────────────────────────────────

const privateV4 = new BlockList();
for (const [address, prefix] of [
  ["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16], ["172.16.0.0", 12], ["192.0.0.0", 24],
  ["192.0.2.0", 24], ["192.168.0.0", 16], ["198.18.0.0", 15], ["198.51.100.0", 24], ["203.0.113.0", 24], ["224.0.0.0", 3],
] as const) privateV4.addSubnet(address, prefix, "ipv4");
/** IPv6 on the public internet is 2000::/3, less Teredo, documentation and 6to4. That leaves out ::1, fc00::/7, fe80::/10 and multicast. */
const globalV6 = new BlockList();
globalV6.addSubnet("2000::", 3, "ipv6");
const reservedV6 = new BlockList();
for (const [address, prefix] of [["2001::", 32], ["2001:db8::", 32], ["2002::", 16]] as const) reservedV6.addSubnet(address, prefix, "ipv6");
const mappedV6 = new BlockList();
mappedV6.addSubnet("::ffff:0:0", 96, "ipv6");

/** Whether an address is on the public internet: not private, loopback, link-local, shared (CGNAT), documentation or multicast. */
export function isPublicAddress(address: string): boolean {
  try {
    const family = isIP(address);
    if (family === 4) return !privateV4.check(address, "ipv4");
    if (family !== 6) return false;
    // An IPv4 address written as IPv6 (::ffff:10.0.0.1) is judged as the IPv4 address it holds.
    if (mappedV6.check(address, "ipv6")) return !privateV4.check(address, "ipv6");
    return globalV6.check(address, "ipv6") && !reservedV6.check(address, "ipv6");
  } catch {
    return false;
  }
}

export type Address = { address: string; family: 4 | 6 };

/**
 * The one address every check connects to. All of the site's addresses must be public, or nothing is checked: a name
 * that also points into a private network could reach machines that are not the site. IPv4 first.
 */
export async function pinAddress(host: string, resolve: SiteDeps["resolve"]): Promise<Address> {
  let answers: { address: string }[];
  try {
    answers = await resolve(host);
  } catch {
    throw new SiteError(`DNS did not answer for ${host}. Try again in a minute.`);
  }
  if (!answers.length) throw new SiteError(`${host} has no address in DNS.`);
  if (answers.some(answer => !isPublicAddress(answer.address))) {
    throw new SiteError(`${host} points to an address that is not on the public internet. This check only looks at sites on the public internet.`);
  }
  const pinned = answers.find(answer => isIP(answer.address) === 4) ?? answers[0]!;
  return { address: pinned.address, family: isIP(pinned.address) as 4 | 6 };
}

// ── Files that should be private ────────────────────────────────

const notHtml = (body: string) => !/<(html|!doctype|body)\b/i.test(body.slice(0, 2000));
const envFile = (body: string) => notHtml(body) && /^[A-Z][A-Z0-9_]{1,60}=/m.test(body);
const sqlDump = (body: string) => notHtml(body) && /(CREATE TABLE|INSERT INTO)\s/i.test(body);
const phpInfo = (body: string) => /phpinfo\(\)|<title>PHP \d/i.test(body);
const apiDescription = (body: string) => /"(swagger|openapi)"\s*:/.test(body);

export type Probe = { path: string; label: string; matches(body: string): boolean };

/**
 * Paths that should never be public, each with a sign of the real file, so a custom "not found" page that answers 200
 * is not taken for it. The paths and signs are Noumen's.
 */
export const FILE_PROBES: readonly Probe[] = [
  { path: "/.git/HEAD", label: "Git data", matches: body => /^(ref: refs\/|[0-9a-f]{40}\s*$)/.test(body.trim()) },
  { path: "/.git/config", label: "Git settings", matches: body => /^\[core\]/m.test(body) && notHtml(body) },
  { path: "/.env", label: "A settings file", matches: envFile },
  { path: "/.env.production", label: "A settings file", matches: envFile },
  { path: "/.aws/credentials", label: "Cloud keys", matches: body => /aws_access_key_id/i.test(body) && notHtml(body) },
  { path: "/id_rsa", label: "A private SSH key", matches: body => /-----BEGIN (OPENSSH|RSA|EC|DSA) PRIVATE KEY-----/.test(body) },
  { path: "/.htpasswd", label: "A password file", matches: body => notHtml(body) && /^[^:\s<]{1,64}:(\$apr1\$|\$2[aby]\$|\{SHA\})/m.test(body) },
  { path: "/wp-config.php.bak", label: "A WordPress settings backup", matches: body => /DB_PASSWORD/.test(body) },
  { path: "/backup.sql", label: "A database copy", matches: sqlDump },
  { path: "/dump.sql", label: "A database copy", matches: sqlDump },
  { path: "/actuator/env", label: "A server settings page", matches: body => /"activeProfiles"|"propertySources"/.test(body) },
  { path: "/server-status", label: "A server status page", matches: body => /Apache Server Status/i.test(body) },
  { path: "/phpinfo.php", label: "A PHP settings page", matches: phpInfo },
  { path: "/info.php", label: "A PHP settings page", matches: phpInfo },
  { path: "/.svn/entries", label: "Subversion data", matches: body => notHtml(body) && /^(\d{1,2}|dir)\s*$/m.test(body.slice(0, 40)) },
  { path: "/elmah.axd", label: "An error log", matches: body => /Error Log for/i.test(body) },
  { path: "/debug/pprof/", label: "A profiler", matches: body => /Types of profiles available/i.test(body) },
  { path: "/.DS_Store", label: "A Mac folder index", matches: body => body.startsWith("\u0000\u0000\u0000\u0001Bud1") },
  { path: "/crossdomain.xml", label: "A policy that lets any site read this one", matches: body => /allow-access-from\s+domain="\*"/i.test(body) },
  { path: "/swagger.json", label: "An API description", matches: apiDescription },
  { path: "/openapi.json", label: "An API description", matches: apiDescription },
  { path: "/v2/api-docs", label: "An API description", matches: apiDescription },
];

const SECRETS = new Set(["secret"] as const);

/** How many keys, tokens, passwords and private keys a file holds, by the SDK's redaction patterns. Only the count leaves. */
export const keyCount = (body: string) => Math.min(MAX_KEYS, findSensitive(body, { kinds: SECRETS }).length);

// ── Folders robots.txt names ────────────────────────────────────

/** A path as the console accepts it: "/" and up to 199 visible ASCII characters. */
const SENDABLE_PATH = /^\/[\x21-\x7e]{0,199}$/;

/**
 * The plain paths a robots.txt disallows: starting with "/", no "*" or "$" patterns, not "/" itself, each once. Letters
 * outside ASCII are percent-encoded, as they are sent; a path that is still not plain visible ASCII of at most 200
 * characters is left out, so control characters never reach the terminal and the console accepts every path.
 */
export function robotsFolders(body: string): string[] {
  const found = new Set<string>();
  for (const line of body.replace(/^\uFEFF/, "").split(/\r\n|\r|\n/)) {
    const path = /^\s*disallow\s*:\s*(\S+)/i.exec(line.split("#")[0]!)?.[1];
    if (!path || !path.startsWith("/") || path === "/" || /[*$]/.test(path)) continue;
    if (/[\u0000-\u001f\u007f-\u009f]/.test(path)) continue;
    const sent = requestPath(path);
    if (SENDABLE_PATH.test(sent)) found.add(sent);
  }
  return [...found];
}

/** What a folder's answer says about it. */
export function folderState(got: Fetched | null): FolderState {
  if (!got) return "no_answer";
  if (got.status === 200) return /Index of \/|Directory listing for/.test(got.body) ? "listing" : "open";
  if (got.status === 401) return "password";
  if (got.status === 403) return "refused";
  if ([301, 302, 303, 307, 308].includes(got.status)) return "moved";
  if (got.status === 404 || got.status === 410) return "missing";
  return "no_answer";
}

// ── The checks ──────────────────────────────────────────────────

export type Fetched = { status: number; body: string };
export type Target = Address & { host: string; path: string };

export type SiteDeps = {
  /** Every address DNS gives for the name; an empty list when it has none. */
  resolve(host: string): Promise<{ address: string; family: number }[]>;
  /** Whether a TCP connection to the address and port opens within 3 seconds. */
  connect(address: string, family: 4 | 6, port: number): Promise<boolean>;
  /** One https GET to the pinned address, no redirect followed, the body cut at 64 KB. Null when nothing answered. */
  get(target: Target): Promise<Fetched | null>;
  /** Progress, for stderr. */
  note(line: string): void;
};

async function mapLimit<T, R>(items: readonly T[], limit: number, run: (item: T) => Promise<R>): Promise<R[]> {
  const out: R[] = new Array(items.length);
  let next = 0;
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (next < items.length) {
      const at = next++;
      out[at] = await run(items[at]!);
    }
  }));
  return out;
}

/**
 * Checks the site from this computer and returns what Visor may see. Throws a SiteError, before anything is sent to
 * the site, when the name has no address or any of its addresses is not public.
 */
export async function runSiteChecks(host: string, deps: Partial<SiteDeps> = {}): Promise<OwnResult> {
  const { resolve, connect, get, note } = { ...network, ...deps };
  const { address, family } = await pinAddress(host, resolve);
  let reached = false;
  const fetchPath = async (path: string) => {
    const got = await get({ host, address, family, path }).catch(() => null);
    if (got) reached = true;
    return got;
  };

  note(`Trying the ${PORTS.length} usual ports from this computer...`);
  const open = await Promise.all(PORTS.map(port => connect(address, family, port).catch(() => false)));

  note(`Asking for ${FILE_PROBES.length} files that should be private...`);
  // Each body is read here and dropped: only the path, the label and the count of keys are kept.
  const files = await mapLimit(FILE_PROBES, AT_ONCE, async probe => {
    const got = await fetchPath(probe.path);
    return got?.status === 200 && probe.matches(got.body) ? { path: probe.path, label: probe.label, keys: keyCount(got.body) } : null;
  });
  const found = files.filter(file => file !== null);

  note("Looking at the folders robots.txt names...");
  const robots = await fetchPath("/robots.txt");
  const named = robots?.status === 200 && notHtml(robots.body) ? robotsFolders(robots.body) : [];
  const rows = await mapLimit(named.slice(0, MAX_FOLDERS), AT_ONCE, async path => ({ path, state: folderState(await fetchPath(path)) }));

  return {
    reached,
    ports: { checked: [...PORTS], open: PORTS.filter((_, index) => open[index]) },
    files: { checked: FILE_PROBES.length, found },
    folders: { listed: Math.min(named.length, MAX_LISTED), rows },
  };
}

// ── This computer's network ─────────────────────────────────────

async function resolveName(host: string): Promise<{ address: string; family: number }[]> {
  try {
    return await lookup(host, { all: true });
  } catch (error) {
    if (["ENOTFOUND", "ENODATA", "EAI_NONAME"].includes((error as NodeJS.ErrnoException).code ?? "")) return [];
    throw error;
  }
}

function connectPort(address: string, family: 4 | 6, port: number): Promise<boolean> {
  return new Promise(resolve => {
    const socket = tcp({ host: address, family, port });
    const done = (open: boolean) => {
      clearTimeout(timer);
      socket.destroy();
      resolve(open);
    };
    const timer = setTimeout(() => done(false), PORT_TIMEOUT_MS);
    socket.once("connect", () => done(true));
    socket.once("error", () => done(false));
  });
}

/** Percent-encodes what HTTP does not allow in a request path as written, such as letters outside ASCII. */
const requestPath = (path: string) =>
  path.replace(/[^\x21-\x7e]/gu, char => [...Buffer.from(char, "utf8")].map(byte => `%${byte.toString(16).toUpperCase().padStart(2, "0")}`).join(""));

function httpsGet({ host, address, family, path }: Target): Promise<Fetched | null> {
  return new Promise(resolve => {
    let settled = false;
    let read: (() => void) | null = null;
    const finish = (value: Fetched | null) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(value);
    };
    // The name stays the site's, for the Host header and the certificate; the connection goes to the pinned address.
    const pinned: LookupFunction = (_name, options, callback) => {
      if (options.all) callback(null, [{ address, family }]);
      else callback(null, address, family);
    };
    const req = request({
      host, port: 443, path: requestPath(path), method: "GET", agent: false, lookup: pinned, servername: host,
      headers: { accept: "*/*", "accept-encoding": "identity", "user-agent": USER_AGENT },
    }, response => {
      const chunks: Buffer[] = [];
      let size = 0;
      const done = () => finish({ status: response.statusCode ?? 0, body: Buffer.concat(chunks).toString("utf8") });
      read = done;
      response.on("data", (chunk: Buffer) => {
        if (size < BODY_LIMIT) chunks.push(chunk.subarray(0, BODY_LIMIT - size));
        size += chunk.length;
        if (size >= BODY_LIMIT) {
          done();
          response.destroy();
        }
      });
      response.on("end", done);
      response.on("close", done);
      response.on("error", done);
    });
    const timer = setTimeout(() => {
      if (read) read();
      else finish(null);
      req.destroy();
    }, GET_TIMEOUT_MS);
    req.on("error", () => finish(null));
    req.end();
  });
}

/** The real thing: DNS, TCP and https from this computer. */
export const network: SiteDeps = { resolve: resolveName, connect: connectPort, get: httpsGet, note: () => {} };

// ── What the terminal shows ─────────────────────────────────────

const STATES: Record<FolderState, string> = {
  listing: "lists its files",
  open: "opens",
  password: "asks for a password",
  refused: "refused",
  moved: "redirects",
  missing: "not there",
  no_answer: "no clear answer",
};

const column = (path: string) => `${path.padEnd(20)} `;

/** Where to put the TXT record that proves the site is yours. */
export function proofLines(host: string, proof: SiteAnswer["proof"]): string[] {
  return [
    `${host} is not proved yours yet. Add this TXT record where you manage DNS for ${proof.name}:`,
    `  Name   ${proof.name}`,
    `  Value  ${proof.value}`,
    `It also works on _zknight.${proof.name}, and it covers the names under ${proof.name}.`,
    `DNS can take a few minutes to show a new record. Then run \`zknight site ${host}\` again.`,
  ];
}

/** What was found, for the terminal. Says what answered; never that a site is safe. */
export function resultLines(host: string, result: OwnResult): string[] {
  const { ports, files, folders } = result;
  const lines = [`${host}, from this computer:`];
  lines.push(ports.open.length
    ? `Ports: ${ports.open.length} of the ${ports.checked.length} open: ${ports.open.join(", ")}`
    : `Ports: none of the ${ports.checked.length} open`);
  if (!result.reached) {
    lines.push("Files and folders: the site did not answer over https.");
    return lines;
  }
  lines.push(files.found.length ? `Files: ${files.found.length} of the ${files.checked} found` : `Files: none of the ${files.checked} found`);
  for (const file of files.found) {
    const keys = file.keys ? `, ${file.keys} ${file.keys === 1 ? "secret" : "secrets"} in it` : "";
    lines.push(`  ${column(file.path)}${file.label}${keys}`);
  }
  if (!folders.listed) lines.push("Folders: none named in robots.txt");
  else if (folders.listed > folders.rows.length) lines.push(`Folders: robots.txt names ${folders.listed}; asked for the first ${folders.rows.length}`);
  else lines.push(`Folders: robots.txt names ${folders.listed}`);
  for (const row of folders.rows) lines.push(`  ${column(row.path)}${STATES[row.state]}`);
  return lines;
}

// ── The command ─────────────────────────────────────────────────

/**
 * Asks the console whether the site is proved yours; if not, prints the TXT record and stops before anything is sent
 * to the site. If it is, checks the site, prints what was found, and sends it to the Visor chat that is waiting, if
 * one is.
 */
export async function checkSite(io: Pick<Io, "out" | "note" | "fetch">, input: string | undefined, options: { json: boolean }, deps: Partial<SiteDeps> = {}): Promise<void> {
  const host = siteName(input);
  const config = await loadConfig();
  if (!config.session) throw new Error("Sign in first: run `zknight login`.");
  if (Date.parse(config.session.expiresAt) <= Date.now()) throw new Error("The CLI's session expired. Run `zknight logout`, then `zknight login`.");
  const api = new ConsoleClient(consoleUrl(), config.session.token, io.fetch);
  // With --json, stdout holds only the result.
  const say = options.json ? io.note : io.out;

  io.note(`Checking that ${host} is yours...`);
  const answer = await api.site(host);
  if (answer.site !== host) throw new Error(`The console answered for ${answer.site}, not ${host}. Nothing was checked.`);
  if (!answer.owned) {
    for (const line of proofLines(host, answer.proof)) say(line);
    throw new Error("Nothing was checked: DNS does not hold the record yet.");
  }

  const { job } = answer;
  let result: OwnResult;
  try {
    result = await runSiteChecks(host, { ...deps, note: io.note });
  } catch (error) {
    // Visor is waiting: tell it why nothing comes. The reason never holds the address.
    const reason = error instanceof SiteError ? error.message.slice(0, 200) : "The check stopped on this computer.";
    if (job) await api.siteResult(job, { error: reason }).catch(() => undefined);
    throw error;
  }

  if (options.json) io.out(JSON.stringify(result));
  else for (const line of resultLines(host, result)) io.out(line);
  if (!job) return say("No Visor chat is waiting for this site, so nothing was sent.");
  try {
    await api.siteResult(job, { result });
  } catch (error) {
    throw new Error(`Could not send the result to Visor: ${error instanceof Error ? error.message : String(error)}`);
  }
  say("Sent to Visor: port numbers, file names and folder names. Not what is in any file.");
}
