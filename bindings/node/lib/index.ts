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
  Pipe,
  second,
  setAttribute,
} from "./files.ts";
import { Computing } from "./compute.ts";
import { type Memory, reserveMemory, type ReserveOptions } from "./memory.ts";
import { NativeEngine, type Started } from "./native.ts";
import { type Child, spawnChild, type SpawnOptions } from "./processes.ts";
import { accepted, act, type OperationOptions, run } from "./run.ts";
import { type EngineOptions, numbers } from "./settings.ts";
import {
  type Address,
  createSocket,
  type Family,
  lookUp,
  type ResolveOptions,
  Socket,
  type SocketOptions,
} from "./sockets.ts";

export { CharonError, type Effect } from "./errors.ts";
export {
  type Advice,
  type Alignment,
  type Allocation,
  type At,
  type AttributeOptions,
  type ByteRange,
  type CopyOptions,
  type File,
  type FileKind,
  type LinkOptions,
  type Location,
  type LockOptions,
  type Metadata,
  type OpenOptions,
  type Pipe,
  type RangeOptions,
  type Change,
  type LineEvent,
  type Readiness,
  type SerialQueue,
  type SerialSettings,
  type SmbusTransfer,
  type SyncOptions,
  type SyncStep,
  type TransferOptions,
} from "./files.ts";
export type {
  AssociatedOptions,
  Checksum,
  ChecksumOptions,
  Cipher,
  CompressOptions,
  Compression,
  DecompressOptions,
  DeriveOptions,
  Hash,
  HashOptions,
  KeyDerivation,
  KeyExchange,
  KeyOptions,
  Mac,
  SealOptions,
  SealSuite,
  SignatureScheme,
} from "./compute.ts";
export type { Memory, MemoryAdvice, ReserveOptions } from "./memory.ts";
export type { Child, Exit, Signal, SpawnOptions, WaitOptions } from "./processes.ts";
export type { OperationOptions } from "./run.ts";
export type { Backend, EngineOptions, Quirk } from "./settings.ts";
export type {
  Address,
  Datagram,
  Direction,
  Family,
  ReceivedFiles,
  ResolveOptions,
  Socket,
  SocketKind,
  SocketOptions,
  StreamOption,
} from "./sockets.ts";

function create(options: EngineOptions): NativeEngine {
  const settings = numbers(options);
  try {
    return new NativeEngine(settings);
  } catch (error) {
    const [kind = "Other", osCode] = (error instanceof Error ? error.message : "").split(" ");
    throw new CharonError({ kind, osCode: Number(osCode ?? 0) }, undefined, { cause: error });
  }
}

/**
 * An engine on a thread of its own.
 *
 * Operations keep the process alive until they end, an idle engine does not.
 */
export class Engine extends Computing implements AsyncDisposable {
  readonly #native: NativeEngine;

  constructor(options: EngineOptions = {}) {
    const native = create(options);
    super(native);
    this.#native = native;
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

  /**
   * Reserves address space for `count` granules of `granule` bytes. It takes no memory yet.
   *
   * `granule` is a power of two and at least a page of the system; on Windows at least 65536 for
   * files. An engine has at most 16 reservations.
   */
  reserve(granule: number, count: number, options: ReserveOptions = {}): Memory {
    return reserveMemory(this.#native, granule, count, options);
  }

  /** Creates a socket. An aborted call leaves no socket open. */
  async socket(family: Family, options: SocketOptions = {}): Promise<Socket> {
    return createSocket(this.#native, family, options);
  }

  /** Uses a file that is a socket, such as one that `receiveFiles` gave. Close one of them. */
  asSocket(file: File): Socket {
    return new Socket(this.#native, File.number(file));
  }

  /** Creates a pipe. An aborted call leaves no end open. */
  async pipe(options: OperationOptions = {}): Promise<Pipe> {
    const start = (): Started => this.#native.file("pipe", {});
    const { file, second: end } = await run(this.#native, options.signal, start);
    if (file === undefined || end === undefined) {
      throw new CharonError({ kind: "Other", osCode: 0 });
    }
    return new Pipe(new File(this.#native, file), new File(this.#native, end));
  }

  /**
   * Starts the program at a path, which is not looked up in `PATH`.
   *
   * The child gets only what is named here: without more, an empty environment and the null device.
   * The engine closes the three files here once the operation has started. Use `pipe` to talk to the
   * child. Closing the engine does not end it.
   *
   * An aborted call can still give the child if the program has started.
   */
  async spawn(
    program: string,
    programArguments: readonly string[] = [],
    options: SpawnOptions = {},
  ): Promise<Child> {
    return spawnChild(this.#native, program, programArguments, options);
  }

  /**
   * Finds up to 16 addresses of a host. Except on Windows it needs the quirk "dnsMayBlock": a lookup
   * that runs cannot be canceled.
   */
  async resolve(host: string, options: ResolveOptions = {}): Promise<Address[]> {
    return lookUp(this.#native, host, options);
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
