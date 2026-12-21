import { chmod, mkdtemp, readFile, rm, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { findKey, listKeys, loginWithDevice, loginWithKey, logout, overlapSeconds, revokeKey, rotateKey, whoami, type Io } from "../src/account.js";
import type { ApiKey } from "../src/console.js";
import { CONSOLE, USER_CODE, fakeConsole } from "./support/fake-console.js";
import { API_KEY } from "./support/fake-gateway.js";

let dir: string;
let fake: ReturnType<typeof fakeConsole>;

beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), "zknight-cli-"));
  process.env.ZKNIGHT_HOME = dir;
  process.env.ZKNIGHT_CONSOLE_URL = CONSOLE;
  fake = fakeConsole();
});

afterEach(async () => {
  delete process.env.ZKNIGHT_CONSOLE_URL;
  await rm(dir, { recursive: true, force: true });
});

type Recorded = Io & { lines: string[]; notes: string[]; opened: string[]; slept: number[]; questions: string[] };

function terminal(options: { interactive?: boolean; answer?: boolean; secret?: string; onSleep?: (count: number) => void } = {}): Recorded {
  const io: Recorded = {
    lines: [],
    notes: [],
    opened: [],
    slept: [],
    questions: [],
    out: line => void io.lines.push(line ?? ""),
    note: line => void io.notes.push(line),
    fetch: fake.fetcher,
    sleep: async ms => {
      io.slept.push(ms);
      options.onSleep?.(io.slept.length);
    },
    openBrowser: async url => {
      io.opened.push(url);
      return true;
    },
    confirm: async question => {
      io.questions.push(question);
      return options.answer ?? false;
    },
    readSecret: async () => options.secret ?? "",
    interactive: options.interactive ?? true,
  };
  return io;
}

const config = async () => JSON.parse(await readFile(join(dir, "config.json"), "utf8")) as Record<string, unknown>;

/** Signs in, approving on the third poll. */
async function signIn() {
  const io = terminal({ onSleep: count => void (count === 3 && (fake.state.decision = "approve")) });
  const grant = await loginWithDevice(io, { browser: true });
  return { io, grant };
}

describe("zknight login", () => {
  it("shows a code, opens the console's own page, waits for approval and saves the key and the session (mode 600)", async () => {
    fake.state.slowDowns = 1;
    const { io, grant } = await signIn();
    expect(io.lines[0]).toBe(`Your code: ${USER_CODE}`);
    // The page is built from the console URL, never taken from the answer.
    expect(io.opened).toEqual([`${CONSOLE}/cli?code=${USER_CODE}`]);
    // Every 5 s, then 10 s from the slow_down on.
    expect(io.slept).toEqual([5000, 10000, 10000]);
    const saved = await config();
    expect(saved).toMatchObject({ apiKey: grant.apiKey, loginKeyId: grant.key.id, org: "acme", session: { token: fake.state.session, expiresAt: "2027-03-21T00:00:00.000Z" } });
    expect((await stat(join(dir, "config.json"))).mode & 0o777).toBe(0o600);
    expect(io.lines.join("\n")).toContain("Signed in to Acme (acme) as developer.");
    expect(io.lines.join("\n")).not.toContain(grant.apiKey);
    expect(io.lines.join("\n")).not.toContain(fake.state.session!);
  });

  it("never polls faster than a slow_down asked, even if a later answer names a shorter interval", async () => {
    fake.state.slowDowns = 1;
    const io = terminal({
      onSleep: count => {
        if (count === 2) fake.state.interval = 5;
        if (count === 4) fake.state.decision = "approve";
      },
    });
    await loginWithDevice(io, { browser: false });
    expect(io.slept).toEqual([5000, 10000, 10000, 10000]);
  });

  it("keeps waiting through 5xx pages from the edge while the person approves", async () => {
    fake.state.edgeErrors = 2;
    const { io } = await signIn();
    expect(io.notes.filter(note => note.startsWith("Could not reach the console"))).toHaveLength(1);
    expect(await config()).toMatchObject({ org: "acme" });
  });

  it("opens no browser without a terminal or with --no-browser, and prints the URL", async () => {
    const io = terminal({ interactive: false, onSleep: () => void (fake.state.decision = "approve") });
    await loginWithDevice(io, { browser: true });
    expect(io.opened).toEqual([]);
    expect(io.lines[1]).toContain(`${CONSOLE}/cli`);
  });

  it("saves nothing when the code is denied", async () => {
    const io = terminal({ onSleep: () => void (fake.state.decision = "deny") });
    await expect(loginWithDevice(io, { browser: false })).rejects.toThrow("denied in the console");
    await expect(stat(join(dir, "config.json"))).rejects.toThrow();
  });

  it("refuses to sign in twice", async () => {
    await signIn();
    await expect(loginWithDevice(terminal(), { browser: false })).rejects.toThrow("zknight logout");
  });

  it("still takes a pasted key, checksum checked", async () => {
    await loginWithKey(terminal({ secret: API_KEY }));
    expect(await config()).toMatchObject({ apiKey: API_KEY });
    await expect(loginWithKey(terminal({ secret: API_KEY.slice(0, -1) + (API_KEY.endsWith("a") ? "b" : "a") }))).rejects.toThrow("checksum");
    await expect(loginWithKey(terminal({ secret: "zkn_short" }))).rejects.toThrow("does not look like");
  });
});

describe("zknight keys", () => {
  it("lists the organization's keys and marks the one this CLI uses", async () => {
    const { grant } = await signIn();
    fake.addKey("ci");
    const io = terminal();
    await listKeys(io, { json: false });
    expect(io.lines[0]).toMatch(/^NAME\s+ID\s+STATUS\s+KEY\s+LAST USED$/);
    expect(io.lines.find(line => line.startsWith(grant.key.name))).toContain("(this CLI)");
    expect(io.lines.find(line => line.startsWith("ci "))).not.toContain("(this CLI)");
    const json = terminal();
    await listKeys(json, { json: true });
    expect((JSON.parse(json.lines[0]!) as ApiKey[]).map(key => key.name)).toEqual([grant.key.name, "ci"]);
  });

  it("rotates the CLI's own key and saves the new secret without printing it", async () => {
    const { grant } = await signIn();
    const io = terminal();
    await rotateKey(io, grant.key.name, { json: false });
    const saved = await config();
    expect(saved.apiKey).not.toBe(grant.apiKey);
    expect(io.lines.join("\n")).not.toContain(String(saved.apiKey));
    expect(io.lines[0]).toContain("saved the new secret");
  });

  it("rotates another key it may manage and shows the new secret once", async () => {
    await signIn();
    const mine = fake.addKey("deploy", true);
    const io = terminal();
    await rotateKey(io, mine.id.slice(0, 8), { overlap: "1h", json: false });
    expect(io.lines).toContain(mine.secret);
    expect(io.lines.at(-1)).toContain("keeps working for 1h");
  });

  it("shows the CLI's own new secret once if it cannot save it, so a rotation never loses it", async () => {
    const { grant } = await signIn();
    await chmod(dir, 0o500);
    const io = terminal();
    try {
      await expect(rotateKey(io, grant.key.id, { overlap: "0", json: false })).rejects.toThrow("Could not save config.json");
    } finally {
      await chmod(dir, 0o700);
    }
    const secret = fake.state.keys[0]!.secret;
    expect(secret).not.toBe(grant.apiKey);
    expect(io.lines).toContain(secret);
    expect(io.lines.at(-1)).toContain("stopped working now");
  });

  it("passes on the console's refusal for a key it may not manage", async () => {
    await signIn();
    fake.addKey("someone-else");
    await expect(rotateKey(terminal(), "someone-else", { json: false })).rejects.toThrow("Developers manage only keys they created.");
  });

  it("asks before revoking, needs --yes without a terminal, and forgets its own key once revoked", async () => {
    const { grant } = await signIn();
    const declined = terminal({ answer: false });
    await revokeKey(declined, grant.key.id, { yes: false });
    expect(declined.questions[0]).toContain("This is the key this CLI uses");
    expect(declined.lines).toEqual(["Nothing revoked."]);
    await expect(revokeKey(terminal({ interactive: false }), grant.key.id, { yes: false })).rejects.toThrow("--yes");

    await revokeKey(terminal(), grant.key.id, { yes: true });
    expect(fake.state.keys[0]!.status).toBe("revoked");
    const saved = await config();
    expect(saved.apiKey).toBeUndefined();
    expect(saved.session).toBeDefined();
  });

  it("need a terminal sign-in, not a pasted key", async () => {
    await loginWithKey(terminal({ secret: API_KEY }));
    await expect(listKeys(terminal(), { json: false })).rejects.toThrow("zknight login");
    expect(fake.state.calls).toEqual([]);
  });

  it("find keys by ID, name or ID prefix, and take known overlaps only", () => {
    const keys = [
      { id: "11111111-aaaa", name: "ci", status: "active" },
      { id: "22222222-bbbb", name: "ci", status: "revoked" },
      { id: "33333333-cccc", name: "web", status: "active" },
    ] as ApiKey[];
    expect(findKey(keys, "ci").id).toBe("11111111-aaaa");
    expect(findKey(keys, "333333").name).toBe("web");
    expect(findKey(keys, "22222222-bbbb").status).toBe("revoked");
    expect(() => findKey(keys, "nope")).toThrow("No key");
    expect(overlapSeconds(undefined)).toBe(86400);
    expect(overlapSeconds("7d")).toBe(604800);
    expect(() => overlapSeconds("2h")).toThrow("--overlap");
  });
});

describe("zknight logout and whoami", () => {
  it("whoami shows the session and the one organization it manages keys in", async () => {
    await signIn();
    const io = terminal();
    await whoami(io, { json: false });
    expect(io.lines[0]).toContain("session until 2027-03-21");
    expect(io.lines[1]).toBe("Organization: Acme (acme), as developer. The session manages keys there only.");
    const json = terminal();
    await whoami(json, { json: true });
    expect(JSON.parse(json.lines[0]!)).toMatchObject({ signed_in: true, org: { handle: "acme", role: "developer" } });
  });

  it("revokes the key login created, ends the session and forgets both, keeping the wallet", async () => {
    await signIn();
    const io = terminal();
    await logout(io, { keepKey: false });
    expect(fake.state.keys[0]!.status).toBe("revoked");
    expect(fake.state.sessionEnded).toBe(true);
    expect(await config()).toEqual({});
    expect(io.lines[0]).toBe("Signed out and revoked the key `zknight login` created.");
    expect(io.notes).toEqual([]);
  });

  it("with --keep-key ends the session and keeps the key working on this machine", async () => {
    const { grant } = await signIn();
    await logout(terminal(), { keepKey: true });
    expect(fake.state.keys[0]!.status).toBe("active");
    expect(await config()).toEqual({ apiKey: grant.apiKey });
  });

  it("forgets a pasted key without calling the console, and still signs out locally when the console is gone", async () => {
    await loginWithKey(terminal({ secret: API_KEY }));
    await logout(terminal(), { keepKey: false });
    expect(fake.state.calls).toEqual([]);
    expect(await config()).toEqual({});

    await signIn();
    const offline = terminal();
    offline.fetch = async () => {
      throw new TypeError("fetch failed");
    };
    await logout(offline, { keepKey: false });
    expect(await config()).toEqual({});
    expect(offline.notes.join("\n")).toContain("not revoked");
    expect(offline.notes.join("\n")).toContain("session was not ended");
  });
});
