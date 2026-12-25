/** Completion-based system calls. This binding is provisional. */

import { CharonError, invalid } from "./errors.ts";
import { type Completion, NativeEngine, type Refusal, type Started } from "./native.ts";

export { CharonError, type Effect } from "./errors.ts";

export interface EngineOptions {
  /** The most operations that run at once, and the most open files. 256 by default. */
  readonly capacity?: number;
  /** The number of threads for calls that block. 4 by default. */
  readonly workers?: number;
}

export interface OperationOptions {
  /**
   * Cancels the operation. The promise settles once that has ended: with the result if it ended
   * first, or with a `CharonError` whose `cause` is the reason of the signal.
   */
  readonly signal?: AbortSignal;
}

export interface TransferOptions extends OperationOptions {
  /**
   * Where in the file. Without it this uses the file's own position, which Windows refuses for a
   * file that has offsets.
   */
  readonly offset?: number;
}

/** How to open a file. Without any of these it is for reading. */
export interface OpenOptions {
  readonly read?: boolean;
  readonly write?: boolean;
  /** Create the file if it does not exist. Needs `write`. */
  readonly create?: boolean;
  /** Empty the file. Needs `write`. */
  readonly truncate?: boolean;
  /** Fail if the file exists. Needs `create`. */
  readonly exclusive?: boolean;
}

function whole(value: number, most: number): number {
  if (!Number.isInteger(value) || value < 0 || value > most) throw invalid();
  return value;
}

const U32 = 0xffff_ffff;

function position(offset: number | undefined): bigint | undefined {
  return offset === undefined ? undefined : BigInt(whole(offset, Number.MAX_SAFE_INTEGER));
}

function accepted(answer: bigint | Refusal): bigint {
  if (typeof answer !== "bigint") throw new CharonError(answer);
  return answer;
}

function cause(signal: AbortSignal | undefined): ErrorOptions {
  const reason: unknown = signal?.reason;
  return reason === undefined ? {} : { cause: reason };
}

async function run(
  native: NativeEngine,
  signal: AbortSignal | undefined,
  start: () => Started,
): Promise<Completion> {
  if (signal?.aborted === true) {
    throw new CharonError({ kind: "Canceled", osCode: 0 }, undefined, cause(signal));
  }
  const { operation, ended } = start();
  const cancel = (): void => {
    if (operation !== undefined) native.cancel(operation);
  };
  signal?.addEventListener("abort", cancel, { once: true });
  try {
    const completion = await ended;
    if (completion.refusal !== undefined) {
      const { refusal } = completion;
      throw new CharonError(refusal, completion, refusal.kind === "Canceled" ? cause(signal) : {});
    }
    return completion;
  } finally {
    signal?.removeEventListener("abort", cancel);
  }
}

/** An open file. Close it. The engine closes it at the latest. */
export class File implements AsyncDisposable {
  readonly #native: NativeEngine;
  readonly #number: bigint;

  /** @internal Use `Engine.open`. */
  constructor(native: NativeEngine, number: bigint) {
    this.#native = native;
    this.#number = number;
  }

  /** Reads up to `size` bytes. No bytes mean the end of the file. */
  async read(size: number, options: TransferOptions = {}): Promise<Uint8Array<ArrayBuffer>> {
    whole(size, U32);
    const offset = position(options.offset);
    const start = (): Started => this.#native.read(this.#number, offset, size);
    return (await run(this.#native, options.signal, start)).data ?? new Uint8Array();
  }

  /** Writes a copy of `data`. Returns the number of bytes written, maybe fewer. */
  async write(data: Uint8Array, options: TransferOptions = {}): Promise<number> {
    if (!(data instanceof Uint8Array)) throw invalid();
    const offset = position(options.offset);
    const start = (): Started => this.#native.write(this.#number, offset, data);
    return (await run(this.#native, options.signal, start)).transferred;
  }

  /** Closes the file. A `CharonError` with the code "Busy" means that an operation uses it. */
  async close(): Promise<void> {
    accepted(await this.#native.closeFile(this.#number));
  }

  /** Closes the file, unless that was done or the engine is closed. */
  async [Symbol.asyncDispose](): Promise<void> {
    const answer = await this.#native.closeFile(this.#number);
    if (typeof answer === "bigint" || answer.kind === "Closed" || answer.kind === "BadDescriptor") {
      return;
    }
    throw new CharonError(answer);
  }
}

/**
 * An engine on a thread of its own.
 *
 * Operations keep the process alive until they end, an idle engine does not.
 */
export class Engine implements AsyncDisposable {
  readonly #native: NativeEngine;

  constructor(options: EngineOptions = {}) {
    const capacity = whole(options.capacity ?? 256, U32);
    const workers = whole(options.workers ?? 4, U32);
    try {
      this.#native = new NativeEngine(capacity, workers);
    } catch (error) {
      const [kind = "Other", osCode] = (error instanceof Error ? error.message : "").split(" ");
      throw new CharonError({ kind, osCode: Number(osCode ?? 0) }, undefined, { cause: error });
    }
  }

  /** Whether this engine can run an operation of charon, such as "Read". */
  supports(operation: string): boolean {
    const answer = this.#native.supports(operation);
    if (answer === null) throw new CharonError({ kind: "NotFound", osCode: 0 });
    return answer;
  }

  /** Resolves after the time. */
  async sleep(milliseconds: number, options: OperationOptions = {}): Promise<void> {
    if (!(milliseconds >= 0)) throw invalid();
    await run(this.#native, options.signal, () => this.#native.sleep(milliseconds));
  }

  async open(path: string, options: OpenOptions = { read: true }): Promise<File> {
    const { read = false, write = false, create = false } = options;
    const { truncate = false, exclusive = false } = options;
    const answer = this.#native.open(path, read, write, create, truncate, exclusive);
    return new File(this.#native, accepted(await answer));
  }

  /** Cancels what runs, waits for that, and closes the files. A second call does nothing. */
  async close(): Promise<void> {
    accepted(await this.#native.close());
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }
}
