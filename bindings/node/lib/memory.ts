/** Reserved address space. */

import { File, numbered, type TransferOptions } from "./files.ts";
import type { Completion, FileArguments, NativeEngine } from "./native.ts";
import { accepted, type OperationOptions, position, run, U32, whole } from "./run.ts";

const ADVICE = {
  willNeed: 1,
  dontNeed: 2,
  cold: 3,
  pageOut: 4,
  populateRead: 5,
  populateWrite: 6,
  hugePages: 7,
  noHugePages: 8,
} as const;
const CURRENT_POSITION = 0xffff_ffff_ffff_ffffn;

/** After "dontNeed" a granule reads as zero. macOS and the BSDs have only "willNeed". */
export type MemoryAdvice = keyof typeof ADVICE;

export interface ReserveOptions {
  /**
   * The granules are for `Memory.map`. Only the system reads and writes them: `Memory.read` and
   * `write` refuse them.
   */
  readonly files?: boolean;
}

/**
 * Address space that `Engine.reserve` reserved, in granules of one size.
 *
 * A granule is a buffer that the engine keeps. While an operation uses it, others fail with "Busy".
 * The address space stays until the engine is closed.
 */
export class Memory {
  readonly #native: NativeEngine;
  readonly #number: bigint;

  /** @internal Use `Engine.reserve`. */
  constructor(native: NativeEngine, number: bigint) {
    this.#native = native;
    this.#number = number;
  }

  /**
   * Puts memory behind granules that have nothing behind them. It reads as zero. Except on Linux and
   * Windows this needs the quirk "lazyCommit".
   */
  async commit(first: number, count = 1, options: OperationOptions = {}): Promise<void> {
    await this.#run("commit", first, count, options);
  }

  /**
   * Takes the memory of granules away. Their bytes are lost. Except on Linux and Windows this needs
   * the quirk "decommitMayLoseGranules".
   */
  async decommit(first: number, count = 1, options: OperationOptions = {}): Promise<void> {
    await this.#run("decommit", first, count, options);
  }

  /**
   * Maps a file into granules that were reserved with `files`. What is read into them changes the
   * file, which is open to read and write. The offset is a multiple of the size of a page, and of
   * 65536 on Windows. Except on Linux and Windows this needs the quirk "mapMayLoseGranules".
   */
  async map(
    file: File,
    offset: number,
    first: number,
    count = 1,
    options: OperationOptions = {},
  ): Promise<void> {
    const from = { file: File.number(file), offset: position(offset) ?? 0n };
    await this.#run("map", first, count, options, from);
  }

  /** Takes a file out of granules. The quirk is that of `map`. */
  async unmap(first: number, count = 1, options: OperationOptions = {}): Promise<void> {
    await this.#run("unmap", first, count, options);
  }

  /** Tells the system how a granule will be used. */
  async advise(
    granule: number,
    advice: MemoryAdvice,
    options: OperationOptions = {},
  ): Promise<void> {
    await this.#run("advise_memory", granule, numbered(ADVICE, advice), options);
  }

  /** Copies bytes to the start of a granule that has memory. Returns how many. */
  async write(granule: number, data: Uint8Array, options: OperationOptions = {}): Promise<number> {
    return (await this.#run("write_memory", granule, 0, options, { data })).transferred;
  }

  /** Copies the first bytes of a granule that has memory. */
  async read(
    granule: number,
    size: number,
    options: OperationOptions = {},
  ): Promise<Uint8Array<ArrayBuffer>> {
    return (await this.#run("read_memory", granule, size, options)).data ?? new Uint8Array();
  }

  /**
   * Reads from a file into a granule, at most until the end of the granule. Returns the number of
   * bytes. 0 is the end of the file.
   */
  async readFile(granule: number, file: File, options: TransferOptions = {}): Promise<number> {
    return this.#move("read_to_memory", granule, 0, file, options);
  }

  /** Writes the first bytes of a granule to a file. Returns how many, maybe fewer. */
  async writeFile(
    granule: number,
    size: number,
    file: File,
    options: TransferOptions = {},
  ): Promise<number> {
    return this.#move("write_from_memory", granule, size, file, options);
  }

  async #move(
    name: string,
    granule: number,
    size: number,
    file: File,
    options: TransferOptions,
  ): Promise<number> {
    const offset = position(options.offset) ?? CURRENT_POSITION;
    const place = { file: File.number(file), offset };
    return (await this.#run(name, granule, size, options, place)).transferred;
  }

  async #run(
    name: string,
    granule: number,
    size: number,
    options: OperationOptions,
    more: FileArguments = {},
  ): Promise<Completion> {
    const request = {
      ...more,
      directory: this.#number,
      flags: whole(granule, U32),
      size: BigInt(whole(size, Number.MAX_SAFE_INTEGER)),
    };
    return run(this.#native, options.signal, () => this.#native.file(name, request));
  }
}

export function reserveMemory(
  native: NativeEngine,
  granule: number,
  count: number,
  options: ReserveOptions,
): Memory {
  const size = BigInt(whole(granule, Number.MAX_SAFE_INTEGER));
  const kind = options.files === true ? 1 : 0;
  return new Memory(native, accepted(native.reserve(size, whole(count, U32), kind)));
}
