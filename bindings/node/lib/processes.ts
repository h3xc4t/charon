/** Child processes. */

import { CharonError, invalid } from "./errors.ts";
import { File } from "./files.ts";
import type { NativeEngine } from "./native.ts";
import { accepted, type OperationOptions, run } from "./run.ts";

const SIGNALS = [
  "kill",
  "hangup",
  "interrupt",
  "quit",
  "terminate",
  "user1",
  "user2",
  "pipe",
  "alarm",
  "virtualAlarm",
  "profile",
  "child",
  "continue",
  "terminalStop",
  "terminalInput",
  "terminalOutput",
  "windowChange",
  "urgent",
  "io",
  "cpuLimit",
] as const;

export type Signal = (typeof SIGNALS)[number];

export interface SpawnOptions extends OperationOptions {
  readonly environment?: Readonly<Record<string, string>>;
  /** Give the child the variables of this process too. */
  readonly inheritEnvironment?: boolean;
  /** The directory to start in. The program's path must then not be relative. */
  readonly directory?: string;
  readonly stdin?: File;
  readonly stdout?: File;
  /** May be the same file as `stdout`. */
  readonly stderr?: File;
}

export interface WaitOptions extends OperationOptions {
  /** Let the child be waited for again. */
  readonly observe?: boolean;
}

/** How a child process ended: with a code, or by the signal with this number in the system. */
export type Exit =
  | { readonly code: number; readonly signal?: undefined }
  | { readonly code?: undefined; readonly signal: number };

/** A child process. Call `wait` or `release` once for each, or it stays a zombie on Unix. */
export class Child {
  readonly #native: NativeEngine;
  readonly #number: bigint;
  /** Its number in the system. */
  readonly pid: number;

  /** @internal Use `Engine.spawn`. */
  constructor(native: NativeEngine, number: bigint, pid: number) {
    this.#native = native;
    this.#number = number;
    this.pid = pid;
  }

  /**
   * Waits until the child ends. Meanwhile everything else here fails with "Busy": abort the wait
   * first, for example to end the child after some time.
   */
  async wait(options: WaitOptions = {}): Promise<Exit> {
    const request = { file: this.#number, flags: options.observe === true ? 1 : 0 };
    const start = () => this.#native.file("wait_child", request);
    const [code, signal] = pair((await run(this.#native, options.signal, start)).child);
    return signal === 0n ? { code: Number(code) } : { signal: Number(signal) };
  }

  /** Ends the child at once. It must still be waited for. */
  async kill(): Promise<void> {
    await this.signal("kill");
  }

  /** Sends a signal. Windows, illumos and Solaris have only "kill". */
  async signal(signal: Signal): Promise<void> {
    const number = SIGNALS.indexOf(signal) + 1;
    if (number === 0) throw invalid();
    accepted(await this.#native.signalChild(this.#number, number));
  }

  /** Forgets the child, which runs on. */
  async release(): Promise<void> {
    accepted(await this.#native.signalChild(this.#number, 0));
  }
}

function pair(numbers: readonly bigint[] | undefined): readonly [bigint, bigint] {
  const [first, second] = numbers ?? [];
  if (first === undefined || second === undefined) {
    throw new CharonError({ kind: "Other", osCode: 0 });
  }
  return [first, second];
}

/** Each text with a zero byte after it. */
function block(texts: readonly string[]): Uint8Array {
  if (texts.some((text) => text.includes("\0"))) throw invalid();
  return new TextEncoder().encode(texts.map((text) => `${text}\0`).join(""));
}

export async function spawnChild(
  native: NativeEngine,
  program: string,
  programArguments: readonly string[],
  options: SpawnOptions,
): Promise<Child> {
  const variables = Object.entries(options.environment ?? {});
  if (variables.some(([name]) => name.includes("=", 1))) throw invalid();
  const files = [options.stdin, options.stdout, options.stderr];
  const request = {
    path: program,
    second: options.directory ?? "",
    data: block(programArguments),
    environment: block(variables.map(([name, value]) => `${name}=${value}`)),
    files: files.map((file) => (file === undefined ? 0n : File.number(file))),
    flags: options.inheritEnvironment === true ? 1 : 0,
  };
  const done = await run(native, options.signal, () => native.file("spawn", request));
  const [number, pid] = pair(done.child);
  return new Child(native, number, Number(pid));
}
