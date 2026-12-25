/** Completion-based system calls. This binding is provisional. */

import { CharonError, invalid } from "./errors.ts";
import {
  type AttributeOptions,
  File,
  first,
  followFlags,
  getAttribute,
  type LinkOptions,
  type Location,
  metadata,
  type Metadata,
  openFlags,
  type OpenOptions,
  second,
  setAttribute,
} from "./files.ts";
import { NativeEngine, type Started } from "./native.ts";
import { accepted, act, type OperationOptions, run, U32, whole } from "./run.ts";

export { CharonError, type Effect } from "./errors.ts";
export {
  type Advice,
  type Allocation,
  type At,
  type AttributeOptions,
  type ByteRange,
  type File,
  type FileKind,
  type LinkOptions,
  type Location,
  type LockOptions,
  type Metadata,
  type OpenOptions,
  type RangeOptions,
  type SyncOptions,
  type SyncStep,
  type TransferOptions,
} from "./files.ts";
export type { OperationOptions } from "./run.ts";

export interface EngineOptions {
  /** The most operations that run at once, and the most open files. 256 by default. */
  readonly capacity?: number;
  /** The number of threads for calls that block. 4 by default. */
  readonly workers?: number;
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

  /** Opens a file. An aborted call leaves no file open. */
  async open(path: Location, options: OpenOptions = {}): Promise<File> {
    const request = { ...first(path), flags: openFlags(options) };
    const start = (): Started => this.#native.file("open", request);
    const { file } = await run(this.#native, options.signal, start);
    if (file === undefined) throw new CharonError({ kind: "Other", osCode: 0 });
    return new File(this.#native, file);
  }

  /** Reads the metadata of a file, or of a symbolic link itself. */
  async stat(path: Location, options: LinkOptions = {}): Promise<Metadata> {
    const request = { ...first(path), flags: followFlags(options) };
    const start = (): Started => this.#native.file("stat", request);
    return metadata((await run(this.#native, options.signal, start)).metadata);
  }

  async createDirectory(path: Location, options: OperationOptions = {}): Promise<void> {
    await act(this.#native, options.signal, "create_directory", first(path));
  }

  /** Removes a file, or a symbolic link itself. */
  async removeFile(path: Location, options: OperationOptions = {}): Promise<void> {
    await act(this.#native, options.signal, "remove_file", first(path));
  }

  /** Removes an empty directory. */
  async removeDirectory(path: Location, options: OperationOptions = {}): Promise<void> {
    await act(this.#native, options.signal, "remove_directory", first(path));
  }

  /** Renames a file or directory. It replaces a file that has the new name. */
  async rename(from: Location, to: Location, options: OperationOptions = {}): Promise<void> {
    await act(this.#native, options.signal, "rename", { ...first(from), ...second(to) });
  }

  /** Creates a symbolic link that says `target`. */
  async symlink(target: string, path: Location, options: OperationOptions = {}): Promise<void> {
    await act(this.#native, options.signal, "symlink", { ...first(path), second: target });
  }

  /** Gives a file another name. */
  async link(from: Location, to: Location, options: LinkOptions = {}): Promise<void> {
    const flags = followFlags(options);
    await act(this.#native, options.signal, "link", { ...first(from), ...second(to), flags });
  }

  /** Reads an extended attribute of up to `size` bytes. */
  async getAttribute(
    path: string,
    name: string,
    size: number,
    options: OperationOptions = {},
  ): Promise<Uint8Array<ArrayBuffer>> {
    return getAttribute(this.#native, { path }, name, size, options);
  }

  /** Writes a copy of `value` to an extended attribute. */
  async setAttribute(
    path: string,
    name: string,
    value: Uint8Array,
    options: AttributeOptions = {},
  ): Promise<void> {
    await setAttribute(this.#native, { path }, name, value, options);
  }

  /** Cancels what runs, waits for that, and closes the files. A second call does nothing. */
  async close(): Promise<void> {
    accepted(await this.#native.close());
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }
}
