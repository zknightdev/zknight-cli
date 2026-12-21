import { randomBytes } from "node:crypto";
import { mkdir, open, readFile, rename, rm, stat, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { join } from "node:path";

/**
 * Where the relay path keeps its state: the token wallet (`wallet.json`) and the pinned public keys (`keys.json`).
 * The wallet holds spendable tokens, so a store must keep it across runs unless losing it is acceptable.
 */
export interface Store {
  /** The parsed value stored under `name`, or `fallback` when there is none. */
  read<T>(name: string, fallback: T): Promise<T>;
  /** Replaces the value stored under `name`. */
  write(name: string, value: unknown): Promise<void>;
  /** Runs `work` alone: no other `exclusive` call on the same state runs at the same time. */
  exclusive<T>(work: () => Promise<T>): Promise<T>;
}

/**
 * The folder the zknight CLI uses: $ZKNIGHT_HOME, else $XDG_CONFIG_HOME/zknight, else ~/.config/zknight. The SDK uses
 * the same folder by default, so tokens bought with the CLI can be spent from code and the other way round.
 */
export function defaultHome(): string {
  if (process.env.ZKNIGHT_HOME) return process.env.ZKNIGHT_HOME;
  return join(process.env.XDG_CONFIG_HOME || join(homedir(), ".config"), "zknight");
}

const errno = (error: unknown) => (error as NodeJS.ErrnoException | undefined)?.code;
const STALE_LOCK_MS = 30_000;
/** One queue per folder, so two stores on the same folder in one process also take turns. */
const queues = new Map<string, Promise<unknown>>();

/**
 * JSON files in one folder, created with mode 700; every file is written with mode 600 and replaced atomically, so a
 * crash leaves either the old file or the new one, never half of one. `exclusive` takes a lock file, so separate
 * processes (the CLI and a program using the SDK) can share the folder.
 */
export class FileStore implements Store {
  constructor(readonly dir: string = defaultHome()) {}

  async read<T>(name: string, fallback: T): Promise<T> {
    const path = join(this.dir, name);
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

  async write(name: string, value: unknown): Promise<void> {
    await mkdir(this.dir, { recursive: true, mode: 0o700 });
    const path = join(this.dir, name);
    const temporary = `${path}.${process.pid}.${randomBytes(4).toString("hex")}.tmp`;
    await writeFile(temporary, `${JSON.stringify(value, null, 2)}\n`, { mode: 0o600 });
    await rename(temporary, path);
  }

  exclusive<T>(work: () => Promise<T>): Promise<T> {
    const run = (queues.get(this.dir) ?? Promise.resolve()).then(() => this.withLockFile(work));
    queues.set(this.dir, run.catch(() => {}));
    return run;
  }

  private async withLockFile<T>(work: () => Promise<T>): Promise<T> {
    await mkdir(this.dir, { recursive: true, mode: 0o700 });
    const path = join(this.dir, "wallet.lock");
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
}

/**
 * State held in memory only: for tests and short-lived programs. Tokens in a memory store are lost when the process
 * ends, and so is their value.
 */
export class MemoryStore implements Store {
  private readonly values = new Map<string, string>();
  private queue: Promise<unknown> = Promise.resolve();

  async read<T>(name: string, fallback: T): Promise<T> {
    const text = this.values.get(name);
    return text === undefined ? fallback : (JSON.parse(text) as T);
  }

  async write(name: string, value: unknown): Promise<void> {
    this.values.set(name, JSON.stringify(value));
  }

  exclusive<T>(work: () => Promise<T>): Promise<T> {
    const run = this.queue.then(work);
    this.queue = run.catch(() => {});
    return run;
  }
}
