import { randomBytes } from "node:crypto";
import { mkdir, open, readFile, rename, rm, stat, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { join } from "node:path";

/**
 * The CLI's files: $ZKNIGHT_HOME, else $XDG_CONFIG_HOME/zknight, else ~/.config/zknight. The folder is created with
 * mode 700 and every file with mode 600: the wallet holds spendable tokens and the config an API key.
 */
export function home(): string {
  if (process.env.ZKNIGHT_HOME) return process.env.ZKNIGHT_HOME;
  return join(process.env.XDG_CONFIG_HOME || join(homedir(), ".config"), "zknight");
}

const errno = (error: unknown) => (error as NodeJS.ErrnoException | undefined)?.code;

export async function readJson<T>(name: string, fallback: T): Promise<T> {
  const path = join(home(), name);
  let text: string;
  try {
    text = await readFile(path, "utf8");
  } catch (error) {
    if (errno(error) === "ENOENT") return fallback;
    throw error;
  }
  try {
    return JSON.parse(text) as T;
  } catch {
    throw new Error(`${path} is not valid JSON. Fix or move it; nothing was changed.`);
  }
}

/** Replaces a file atomically: a crash leaves either the old file or the new one, never half of one. */
export async function writeJson(name: string, value: unknown): Promise<void> {
  const dir = home();
  await mkdir(dir, { recursive: true, mode: 0o700 });
  const path = join(dir, name);
  const temporary = `${path}.${process.pid}.${randomBytes(4).toString("hex")}.tmp`;
  await writeFile(temporary, `${JSON.stringify(value, null, 2)}\n`, { mode: 0o600 });
  await rename(temporary, path);
}

let queue: Promise<unknown> = Promise.resolve();

/** Runs `work` alone: one at a time in this process, and across processes through a lock file. */
export function exclusive<T>(work: () => Promise<T>): Promise<T> {
  const run = queue.then(() => withLockFile(work));
  queue = run.catch(() => {});
  return run;
}

const STALE_LOCK_MS = 30_000;

async function withLockFile<T>(work: () => Promise<T>): Promise<T> {
  const dir = home();
  await mkdir(dir, { recursive: true, mode: 0o700 });
  const path = join(dir, "wallet.lock");
  for (let attempt = 0; ; attempt++) {
    try {
      await (await open(path, "wx", 0o600)).close();
      break;
    } catch (error) {
      if (errno(error) !== "EEXIST") throw error;
      const info = await stat(path).catch(() => null);
      if (info && Date.now() - info.mtimeMs > STALE_LOCK_MS) {
        await rm(path, { force: true });
        continue;
      }
      if (attempt >= 400) throw new Error(`Another zknight process holds ${path}. If none is running, delete that file.`);
      await new Promise(resolve => setTimeout(resolve, 25));
    }
  }
  try {
    return await work();
  } finally {
    await rm(path, { force: true });
  }
}
