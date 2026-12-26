import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { saveConfig } from "../src/config.js";
import type { OwnResult } from "../src/console.js";
import {
  FILE_PROBES, PORTS, checkSite, folderState, isPublicAddress, keyCount, pinAddress, robotsFolders, runSiteChecks, siteName,
  type Fetched, type SiteDeps,
} from "../src/site.js";

const CONSOLE = "https://console.test";
const SESSION = "zks_site-test-session";
const PROOF = "zknight-site=Qm9vdHN0cmFwVGhpc0lzQVRlc3RWYWx1ZQ";
const JOB = "4f3c2b1a-0000-4000-8000-000000000001";
const V4 = "93.184.215.14";
const V6 = "2606:2800:21f:cb07:6820:80da:af6b:8b2c";

/** A custom "not found" page that answers 200, as many sites serve for any path. */
const NOT_FOUND_PAGE = "<!doctype html>\n<html>\nPAGE_NOT_FOUND=true\n</html>\n";
const ENV_BODY = [
  "APP_NAME=meridian",
  // Built from parts so the made-up key does not look like a real one to secret scanners.
  "STRIPE_SECRET_KEY=" + ["sk", "live", "51Hx9qLkJ3mN8pQ2rS5tU7vWxYz0aBcD"].join("_"),
  "DATABASE_PASSWORD=Tr0ub4dor-and-3-horses",
  "DEBUG=false",
  "",
].join("\n");

const reply = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

/** A site on the public internet, answering from a table of paths; everything else is the custom "not found" page. */
function fakeSite(pages: Record<string, Fetched | null>, options: { open?: number[]; addresses?: { address: string; family: number }[] } = {}) {
  const seen = { resolved: 0, ports: [] as number[], paths: [] as string[], addresses: new Set<string>(), hosts: new Set<string>() };
  const deps: Partial<SiteDeps> = {
    resolve: async () => {
      seen.resolved++;
      return options.addresses ?? [{ address: V6, family: 6 }, { address: V4, family: 4 }];
    },
    connect: async (address, _family, port) => {
      seen.ports.push(port);
      seen.addresses.add(address);
      return (options.open ?? []).includes(port);
    },
    get: async target => {
      seen.paths.push(target.path);
      seen.addresses.add(target.address);
      seen.hosts.add(target.host);
      return target.path in pages ? pages[target.path]! : { status: 200, body: NOT_FOUND_PAGE };
    },
  };
  return { deps, seen };
}

/** A site with something to find in each kind of check. */
const FOUND_PAGES: Record<string, Fetched | null> = {
  "/.env": { status: 200, body: ENV_BODY },
  "/.git/HEAD": { status: 200, body: "ref: refs/heads/main\n" },
  "/robots.txt": {
    status: 200,
    body: "User-agent: *\nDisallow: /admin/\nDisallow: /backup/\nDisallow: /private/ # staff only\nDisallow: /*.pdf$\nDisallow: /\nDISALLOW: /admin/\nDisallow: /old/\n",
  },
  "/admin/": { status: 200, body: "<html><body>Sign in</body></html>" },
  "/backup/": { status: 200, body: "<html><head><title>Index of /backup</title></head><body><h1>Index of /backup</h1></body></html>" },
  "/private/": { status: 403, body: "Forbidden" },
  "/old/": { status: 301, body: "" },
};

/** The console's /api/cli/site endpoints, recording what is posted. */
function siteConsole(answer: { owned: boolean; job: string | null; site?: string }) {
  const calls: string[] = [];
  const posted: Record<string, unknown>[] = [];
  const fetcher: typeof fetch = async (input, init) => {
    const request = new Request(input, init);
    const url = new URL(request.url);
    if (url.origin !== CONSOLE) throw new Error(`Unexpected fetch to ${request.url}`);
    calls.push(`${request.method} ${url.pathname}`);
    if (request.headers.get("authorization") !== `Bearer ${SESSION}`) return reply(401, { error: { code: "invalid_session", message: "No session." } });
    const body = (await request.json()) as Record<string, unknown>;
    if (url.pathname === "/api/cli/site") {
      return reply(200, {
        site: answer.site ?? body.site,
        org: { handle: "1a2b3c4d5e6f", name: "Personal" },
        proof: { name: "meridian.example", value: PROOF },
        owned: answer.owned,
        job: answer.job,
      });
    }
    if (url.pathname === "/api/cli/site/result") {
      posted.push(body);
      return reply(200, { accepted: true });
    }
    return reply(404, { error: { code: "not_found", message: "Not found." } });
  };
  return { fetcher, calls, posted };
}

function terminal(fetcher: typeof fetch) {
  const lines: string[] = [];
  const notes: string[] = [];
  return { lines, notes, out: (line = "") => void lines.push(line), note: (line: string) => void notes.push(line), fetch: fetcher };
}

let dir: string;

beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), "zknight-site-"));
  process.env.ZKNIGHT_HOME = dir;
  process.env.ZKNIGHT_CONSOLE_URL = CONSOLE;
  await saveConfig({ session: { token: SESSION, expiresAt: "2099-01-01T00:00:00.000Z" } });
});

afterEach(async () => {
  delete process.env.ZKNIGHT_CONSOLE_URL;
  await rm(dir, { recursive: true, force: true });
});

describe("site names", () => {
  it("take a name or a URL, lowercase, with international names in their xn-- form", () => {
    expect(siteName("meridian.example")).toBe("meridian.example");
    expect(siteName("  https://Meridian.Example/x?y=1#z ")).toBe("meridian.example");
    expect(siteName("http://app.meridian.example:8443/")).toBe("app.meridian.example");
    expect(siteName("MERIDIAN.example.")).toBe("meridian.example");
    expect(siteName("bücher.example")).toBe("xn--bcher-kva.example");
  });

  it("refuse IP addresses, single names and what is not a host name", () => {
    for (const ip of ["93.184.215.14", "https://127.0.0.1/", "0x7f.1", "[::1]", "https://[2606:4700::1111]/"]) {
      expect(() => siteName(ip), ip).toThrow("not an IP address");
    }
    for (const bad of ["localhost", "https://intranet/", "foo..example", "-a.example", "a_b.example", "ftp://meridian.example", "foo.123", "https://", `${"a".repeat(64)}.example`]) {
      expect(() => siteName(bad), bad).toThrow("is not a site name");
    }
    expect(() => siteName(undefined)).toThrow("Say which site");
    expect(() => siteName("  ")).toThrow("Say which site");
  });
});

describe("public addresses", () => {
  it("allow addresses on the public internet", () => {
    for (const address of [V4, "8.8.8.8", "172.32.0.1", "100.128.0.1", "2606:4700::1111", V6, "::ffff:8.8.8.8", "::ffff:808:808"]) {
      expect(isPublicAddress(address), address).toBe(true);
    }
  });

  it("refuse private, loopback, link-local, shared, documentation, multicast and reserved IPv4", () => {
    for (const address of [
      "10.0.0.1", "172.16.0.1", "172.31.255.255", "192.168.1.1", "127.0.0.1", "169.254.169.254", "100.64.0.1", "100.127.255.255", "0.1.2.3",
      "192.0.0.8", "192.0.2.1", "198.18.0.1", "198.51.100.7", "203.0.113.9", "224.0.0.1", "240.0.0.1", "255.255.255.255",
    ]) {
      expect(isPublicAddress(address), address).toBe(false);
    }
  });

  it("refuse IPv6 off the public internet, and IPv4-mapped private addresses", () => {
    for (const address of [
      "::1", "::", "fc00::1", "fd12:3456::1", "fe80::1", "fe80::1%en0", "ff02::1", "2001:db8::1", "2002:c000:0204::1", "2001:0:4136:e378::1", "64:ff9b::808:808",
      "::ffff:127.0.0.1", "::ffff:7f00:1", "::ffff:10.0.0.1", "0:0:0:0:0:ffff:a00:1", "::ffff:169.254.169.254",
    ]) {
      expect(isPublicAddress(address), address).toBe(false);
    }
    for (const junk of ["", "meridian.example", "999.1.1.1", "1.2.3"]) expect(isPublicAddress(junk), junk).toBe(false);
  });

  it("pin the first IPv4 address, and refuse a name with no address or any address that is not public", async () => {
    expect(await pinAddress("meridian.example", async () => [{ address: V6, family: 6 }, { address: V4, family: 4 }])).toEqual({ address: V4, family: 4 });
    expect(await pinAddress("meridian.example", async () => [{ address: V6, family: 6 }])).toEqual({ address: V6, family: 6 });
    await expect(pinAddress("meridian.example", async () => [])).rejects.toThrow("meridian.example has no address in DNS.");
    await expect(pinAddress("meridian.example", async () => [{ address: V4, family: 4 }, { address: "10.0.0.5", family: 4 }])).rejects.toThrow("not on the public internet");
    await expect(pinAddress("meridian.example", async () => [{ address: "::ffff:192.168.0.1", family: 6 }])).rejects.toThrow("not on the public internet");
    await expect(pinAddress("meridian.example", async () => {
      throw Object.assign(new Error("timeout"), { code: "ETIMEOUT" });
    })).rejects.toThrow("DNS did not answer");
  });
});

describe("robots.txt", () => {
  it("names plain folders once, without patterns, \"/\" itself, comments or relative paths", () => {
    const body = [
      "\uFEFFUser-agent: *",
      "Disallow: /admin/",
      "disallow:/backup/   # nightly",
      "DISALLOW : /admin/",
      "Disallow: /*.pdf",
      "Disallow: /search$",
      "Disallow: /",
      "Disallow:",
      "Disallow: relative/",
      "Allow: /public/",
      "# Disallow: /commented/",
      `Disallow: /${"x".repeat(200)}`,
      "Disallow: /bad\u001b[31m",
      "Disallow: /old/ extra words",
      "Disallow: /café/",
      `Disallow: /${"é".repeat(40)}`,
      "Sitemap: https://meridian.example/sitemap.xml",
    ].join("\r\n");
    // A name outside ASCII is kept as it is sent, percent-encoded; one that grows past 200 characters that way is left out.
    expect(robotsFolders(body)).toEqual(["/admin/", "/backup/", "/old/", "/caf%C3%A9/"]);
  });

  it("is ignored when it is an HTML page", async () => {
    const { deps, seen } = fakeSite({ "/robots.txt": { status: 200, body: "<!doctype html><html><body>\nDisallow: /admin/\n</body></html>" } });
    const result = await runSiteChecks("meridian.example", deps);
    expect(result.folders).toEqual({ listed: 0, rows: [] });
    expect(seen.paths).not.toContain("/admin/");
  });

  it("asks for the first 25 folders and counts them all", async () => {
    const folders = Array.from({ length: 40 }, (_, index) => `/f${index}/`);
    const { deps, seen } = fakeSite({ "/robots.txt": { status: 200, body: folders.map(path => `Disallow: ${path}`).join("\n") } });
    const result = await runSiteChecks("meridian.example", deps);
    expect(result.folders.listed).toBe(40);
    expect(result.folders.rows.map(row => row.path)).toEqual(folders.slice(0, 25));
    expect(seen.paths.filter(path => path.startsWith("/f"))).toHaveLength(25);
  });
});

describe("folder states", () => {
  it("say what each answer means", () => {
    expect(folderState({ status: 200, body: "<title>Index of /backup</title>" })).toBe("listing");
    expect(folderState({ status: 200, body: "<title>Directory listing for /tmp/</title>" })).toBe("listing");
    expect(folderState({ status: 200, body: "<h1>Welcome</h1>" })).toBe("open");
    expect(folderState({ status: 401, body: "" })).toBe("password");
    expect(folderState({ status: 403, body: "" })).toBe("refused");
    for (const status of [301, 302, 303, 307, 308]) expect(folderState({ status, body: "" })).toBe("moved");
    expect(folderState({ status: 404, body: "" })).toBe("missing");
    expect(folderState({ status: 410, body: "" })).toBe("missing");
    expect(folderState({ status: 500, body: "" })).toBe("no_answer");
    expect(folderState({ status: 204, body: "" })).toBe("no_answer");
    expect(folderState(null)).toBe("no_answer");
  });
});

describe("files that should be private", () => {
  it("are Noumen's 22, each with its own label", () => {
    expect(FILE_PROBES).toHaveLength(22);
    expect(new Set(FILE_PROBES.map(probe => probe.path)).size).toBe(22);
    expect(FILE_PROBES.every(probe => probe.path.startsWith("/") && probe.label.length <= 80)).toBe(true);
  });

  it("count only when the body looks like the real file: a custom 404 page is not a hit", () => {
    const probe = (path: string) => FILE_PROBES.find(item => item.path === path)!;
    expect(probe("/.env").matches(NOT_FOUND_PAGE)).toBe(false);
    expect(probe("/.env").matches(ENV_BODY)).toBe(true);
    expect(probe("/.git/HEAD").matches("ref: refs/heads/main\n")).toBe(true);
    expect(probe("/.git/HEAD").matches("<html>ref: refs/heads/main</html>")).toBe(false);
    expect(probe("/backup.sql").matches("<!DOCTYPE html><p>CREATE TABLE users</p>")).toBe(false);
    expect(probe("/backup.sql").matches("-- dump\nCREATE TABLE users (id int);\n")).toBe(true);
    expect(probe("/.DS_Store").matches("\u0000\u0000\u0000\u0001Bud1\u0000")).toBe(true);
    expect(probe("/crossdomain.xml").matches('<cross-domain-policy><allow-access-from domain="*"/></cross-domain-policy>')).toBe(true);
    expect(probe("/swagger.json").matches('{"openapi": "3.0.0"}')).toBe(true);
  });

  it("count the keys in a real file, never return its content", async () => {
    expect(keyCount(ENV_BODY)).toBe(2);
    expect(keyCount("APP_NAME=meridian\nDEBUG=false\n")).toBe(0);
    const { deps } = fakeSite({ "/.env": { status: 200, body: ENV_BODY }, "/.env.production": { status: 200, body: NOT_FOUND_PAGE } });
    const result = await runSiteChecks("meridian.example", deps);
    expect(result.files.found).toEqual([{ path: "/.env", label: "A settings file", keys: 2 }]);
    const sent = JSON.stringify(result);
    expect(sent).not.toContain("sk_live");
    expect(sent).not.toContain("Tr0ub4dor");
  });

  it("are not found when the answer is not 200, even with the right content", async () => {
    const { deps } = fakeSite({ "/.env": { status: 404, body: ENV_BODY }, "/.git/HEAD": null });
    const result = await runSiteChecks("meridian.example", deps);
    expect(result.files.found).toEqual([]);
  });
});

describe("runSiteChecks", () => {
  it("checks ports, files and folders on the pinned address only, and returns only what Visor may see", async () => {
    const { deps, seen } = fakeSite(FOUND_PAGES, { open: [22, 443, 80] });
    const notes: string[] = [];
    const result = await runSiteChecks("meridian.example", { ...deps, note: line => void notes.push(line) });
    expect(result).toEqual({
      reached: true,
      ports: { checked: [...PORTS], open: [22, 80, 443] },
      files: { checked: 22, found: [{ path: "/.git/HEAD", label: "Git data", keys: 0 }, { path: "/.env", label: "A settings file", keys: 2 }] },
      folders: {
        listed: 4,
        rows: [{ path: "/admin/", state: "open" }, { path: "/backup/", state: "listing" }, { path: "/private/", state: "refused" }, { path: "/old/", state: "moved" }],
      },
    } satisfies OwnResult);
    expect(PORTS).toEqual([21, 22, 25, 80, 110, 143, 443, 465, 587, 993, 995, 3306, 3389, 5432, 6379, 8080, 8443, 9200]);
    expect(seen.ports.sort((a, b) => a - b)).toEqual([...PORTS]);
    expect([...seen.addresses]).toEqual([V4]);
    expect([...seen.hosts]).toEqual(["meridian.example"]);
    expect(seen.paths).toHaveLength(22 + 1 + 4);
    expect(notes).toEqual([
      "Trying the 18 usual ports from this computer...",
      "Asking for 22 files that should be private...",
      "Looking at the folders robots.txt names...",
    ]);
  });

  it("says when the site did not answer over https", async () => {
    const pages = Object.fromEntries([...FILE_PROBES.map(probe => probe.path), "/robots.txt"].map(path => [path, null]));
    const { deps } = fakeSite(pages, { open: [22] });
    expect(await runSiteChecks("meridian.example", deps)).toEqual({
      reached: false,
      ports: { checked: [...PORTS], open: [22] },
      files: { checked: 22, found: [] },
      folders: { listed: 0, rows: [] },
    });
  });

  it("treats a request that throws as no answer", async () => {
    const { deps } = fakeSite({});
    const result = await runSiteChecks("meridian.example", {
      ...deps,
      get: async () => {
        throw new Error("boom");
      },
      connect: async () => {
        throw new Error("boom");
      },
    });
    expect(result.reached).toBe(false);
    expect(result.ports.open).toEqual([]);
  });

  it("connects to nothing when any address is private", async () => {
    const { deps, seen } = fakeSite(FOUND_PAGES, { addresses: [{ address: V4, family: 4 }, { address: "192.168.0.10", family: 4 }] });
    await expect(runSiteChecks("meridian.example", deps)).rejects.toThrow("not on the public internet");
    expect(seen.ports).toEqual([]);
    expect(seen.paths).toEqual([]);
  });
});

describe("zknight site", () => {
  it("when the site is not proved yours, prints the TXT record and touches nothing", async () => {
    const fake = siteConsole({ owned: false, job: null });
    const { deps, seen } = fakeSite(FOUND_PAGES, { open: [22] });
    const io = terminal(fake.fetcher);
    await expect(checkSite(io, "https://Meridian.Example/pricing", { json: false }, deps)).rejects.toThrow("Nothing was checked: DNS does not hold the record yet.");
    expect(io.notes).toEqual(["Checking that meridian.example is yours..."]);
    expect(io.lines).toEqual([
      "meridian.example is not proved yours yet. Add this TXT record where you manage DNS for meridian.example:",
      "  Name   meridian.example",
      `  Value  ${PROOF}`,
      "It also works on _zknight.meridian.example, and it covers the names under meridian.example.",
      "DNS can take a few minutes to show a new record. Then run `zknight site meridian.example` again.",
    ]);
    expect(fake.calls).toEqual(["POST /api/cli/site"]);
    expect(seen).toMatchObject({ resolved: 0, ports: [], paths: [] });
  });

  it("when the site is yours and Visor waits, checks it, prints what it found and posts exactly the OwnResult", async () => {
    const fake = siteConsole({ owned: true, job: JOB });
    const { deps } = fakeSite(FOUND_PAGES, { open: [22, 80, 443] });
    const io = terminal(fake.fetcher);
    await checkSite(io, "meridian.example", { json: false }, deps);
    expect(io.notes).toEqual([
      "Checking that meridian.example is yours...",
      "Trying the 18 usual ports from this computer...",
      "Asking for 22 files that should be private...",
      "Looking at the folders robots.txt names...",
    ]);
    expect(io.lines).toEqual([
      "meridian.example, from this computer:",
      "Ports: 3 of the 18 open: 22, 80, 443",
      "Files: 2 of the 22 found",
      "  /.git/HEAD           Git data",
      "  /.env                A settings file, 2 secrets in it",
      "Folders: robots.txt names 4",
      "  /admin/              opens",
      "  /backup/             lists its files",
      "  /private/            refused",
      "  /old/                redirects",
      "Sent to Visor: port numbers, file names and folder names. Not what is in any file.",
    ]);
    expect(fake.calls).toEqual(["POST /api/cli/site", "POST /api/cli/site/result"]);
    expect(fake.posted).toHaveLength(1);
    const posted = fake.posted[0]!;
    expect(Object.keys(posted).sort()).toEqual(["job", "result"]);
    expect(posted.job).toBe(JOB);
    const result = posted.result as OwnResult;
    expect(Object.keys(result).sort()).toEqual(["files", "folders", "ports", "reached"]);
    expect(Object.keys(result.ports).sort()).toEqual(["checked", "open"]);
    expect(Object.keys(result.files).sort()).toEqual(["checked", "found"]);
    expect(Object.keys(result.folders).sort()).toEqual(["listed", "rows"]);
    for (const file of result.files.found) expect(Object.keys(file).sort()).toEqual(["keys", "label", "path"]);
    for (const row of result.folders.rows) expect(Object.keys(row).sort()).toEqual(["path", "state"]);
    expect(result).toEqual(await runSiteChecks("meridian.example", fakeSite(FOUND_PAGES, { open: [22, 80, 443] }).deps));
    const sent = JSON.stringify(posted);
    for (const secret of [V4, V6, "sk_live", "Tr0ub4dor", "refs/heads/main", "Index of"]) expect(sent).not.toContain(secret);
  });

  it("when the site is yours and no Visor chat waits, checks it and sends nothing", async () => {
    const fake = siteConsole({ owned: true, job: null });
    const { deps, seen } = fakeSite(FOUND_PAGES);
    const io = terminal(fake.fetcher);
    await checkSite(io, "meridian.example", { json: false }, deps);
    expect(seen.paths.length).toBeGreaterThan(0);
    expect(fake.calls).toEqual(["POST /api/cli/site"]);
    expect(fake.posted).toEqual([]);
    expect(io.lines.at(-1)).toBe("No Visor chat is waiting for this site, so nothing was sent.");
  });

  it("with --json prints only the OwnResult on stdout", async () => {
    const fake = siteConsole({ owned: true, job: JOB });
    const { deps } = fakeSite(FOUND_PAGES, { open: [443] });
    const io = terminal(fake.fetcher);
    await checkSite(io, "meridian.example", { json: true }, deps);
    expect(io.lines).toHaveLength(1);
    expect(JSON.parse(io.lines[0]!)).toEqual(fake.posted[0]!.result);
    expect(io.notes.at(-1)).toBe("Sent to Visor: port numbers, file names and folder names. Not what is in any file.");
  });

  it("tells the waiting chat why it stopped when the address is not public, without the address", async () => {
    const fake = siteConsole({ owned: true, job: JOB });
    const { deps, seen } = fakeSite(FOUND_PAGES, { addresses: [{ address: "10.20.30.40", family: 4 }] });
    await expect(checkSite(terminal(fake.fetcher), "meridian.example", { json: false }, deps)).rejects.toThrow("not on the public internet");
    expect(seen.ports).toEqual([]);
    expect(fake.posted).toEqual([{
      job: JOB,
      error: "meridian.example points to an address that is not on the public internet. This check only looks at sites on the public internet.",
    }]);
    expect(JSON.stringify(fake.posted)).not.toContain("10.20.30.40");
  });

  it("needs a terminal sign-in, and checks nothing when the console answers for another site", async () => {
    await saveConfig({});
    const fake = siteConsole({ owned: true, job: JOB });
    await expect(checkSite(terminal(fake.fetcher), "meridian.example", { json: false })).rejects.toThrow("Sign in first: run `zknight login`.");
    expect(fake.calls).toEqual([]);

    await saveConfig({ session: { token: SESSION, expiresAt: "2099-01-01T00:00:00.000Z" } });
    const other = siteConsole({ owned: true, job: JOB, site: "elsewhere.example" });
    const { deps, seen } = fakeSite(FOUND_PAGES);
    await expect(checkSite(terminal(other.fetcher), "meridian.example", { json: false }, deps)).rejects.toThrow("answered for elsewhere.example");
    expect(seen.resolved).toBe(0);
    expect(other.posted).toEqual([]);
  });

  it("refuses a bad name before calling the console", async () => {
    const fake = siteConsole({ owned: true, job: JOB });
    await expect(checkSite(terminal(fake.fetcher), "10.0.0.1", { json: false })).rejects.toThrow("not an IP address");
    expect(fake.calls).toEqual([]);
  });
});
