/** Files and paths. */

import { CharonError, invalid } from "./errors.ts";
import type { FileArguments, Metadata as Found, NativeEngine, Started } from "./native.ts";
import { accepted, act, chunks, type OperationOptions, position, run, U32, whole } from "./run.ts";

export interface TransferOptions extends OperationOptions {
  /**
   * Where in the file. Without it this uses the file's own position, which Windows refuses for a
   * file that has offsets.
   */
  readonly offset?: number;
}

/** How to open a file. Without `read` or `write` it is for reading. */
export interface OpenOptions extends OperationOptions {
  readonly read?: boolean;
  readonly write?: boolean;
  /** Create the file if it does not exist. Needs `write`. */
  readonly create?: boolean;
  /** Empty the file. Needs `write`. */
  readonly truncate?: boolean;
  /** Fail if the file exists. Needs `create`. */
  readonly exclusive?: boolean;
  /** Go around the system's cache, which demands aligned offsets and sizes. */
  readonly direct?: boolean;
  /** The file will be read from start to end. */
  readonly sequential?: boolean;
  /** The file will be read in no order. */
  readonly random?: boolean;
  /** Fail if the path leaves the file system where it starts. */
  readonly sameFileSystem?: boolean;
  /** Fail if the path goes through a link that the system makes up, such as those in /proc. */
  readonly noMagicLinks?: boolean;
  /** Fail if any part of the path is a symbolic link. */
  readonly noSymlinks?: boolean;
  /** Fail if the path leaves the directory where it starts. */
  readonly beneath?: boolean;
  /** Treat the directory where the path starts as the root directory. */
  readonly inRoot?: boolean;
}

/** A part of a file, from 0 and up to the end by default. */
export interface ByteRange {
  readonly offset?: number;
  /** 0 is up to the end. */
  readonly size?: number;
}

export interface RangeOptions extends ByteRange, OperationOptions {}

export interface SyncOptions extends OperationOptions {
  /** Metadata that reading the data does not need may stay behind. */
  readonly dataOnly?: boolean;
}

export interface LockOptions extends RangeOptions {
  /** Others may lock it in this mode too. */
  readonly shared?: boolean;
  /** If false, fail with "WouldBlock" if another holds the lock. True by default. */
  readonly wait?: boolean;
}

export interface AttributeOptions extends OperationOptions {
  /** Whether it may or must exist. It may by default. */
  readonly mode?: "set" | "create" | "replace";
}

export interface LinkOptions extends OperationOptions {
  /** Whether to use the target of a symbolic link, as by default, or the link itself. */
  readonly followSymlinks?: boolean;
}

export type SyncStep = keyof typeof STEPS;
export type Allocation = keyof typeof ALLOCATIONS;
export type Advice = keyof typeof ADVICE;
export type Readiness = keyof typeof READY;
export type LineEvent = keyof typeof LINE_EVENTS;
export type SerialQueue = keyof typeof QUEUES;
/** What can happen to a file or directory. "revoke" ends each watch. */
export type Change = keyof typeof CHANGES;
/** An SMBus transfer: only the address with a bit, or a byte or word with or without a command. */
export type SmbusTransfer = keyof typeof SMBUS;

export interface SerialSettings {
  /** Bits per second. */
  readonly baud: number;
  /** 5 to 8, and 8 if left out. */
  readonly dataBits?: number;
  readonly parity?: keyof typeof PARITIES;
  /** 1 or 2, and 1 if left out. */
  readonly stopBits?: number;
  /** The RTS and CTS lines, or the characters XON and XOFF. */
  readonly flow?: keyof typeof FLOWS;
}
export type FileKind = (typeof KINDS)[number];

/** What the system told about a file. What it did not tell is undefined. */
export interface Metadata {
  readonly kind: FileKind | undefined;
  readonly permissions: number | undefined;
  readonly size: number | undefined;
  readonly links: number | undefined;
  readonly inode: bigint | undefined;
  /** The last change of the content, in nanoseconds since 1970. */
  readonly modifiedNs: bigint | undefined;
}

// The numbers of the C API.
const MODES = {
  read: 1 << 0,
  write: 1 << 1,
  create: 1 << 2,
  truncate: 1 << 3,
  exclusive: 1 << 4,
  direct: 1 << 5,
  sequential: 1 << 6,
  random: 1 << 7,
  sameFileSystem: 1 << 8,
  noMagicLinks: 1 << 9,
  noSymlinks: 1 << 10,
  beneath: 1 << 11,
  inRoot: 1 << 12,
} as const;
const STEPS = { waitBefore: 1, write: 2, waitAfter: 4 } as const;
const ALLOCATIONS = { reserve: 0, reserveKeepSize: 1, punchHole: 2, zero: 3 } as const;
const ADVICE = {
  normal: 0,
  random: 1,
  sequential: 2,
  willNeed: 3,
  dontNeed: 4,
  noReuse: 5,
} as const;
const PARITIES = { none: 0, even: 1, odd: 2 } as const;
const FLOWS = { none: 0, hardware: 1, software: 2 } as const;
const QUEUES = { received: 1, unsent: 2 } as const;
const LINE_EVENTS = {
  input: 1 << 0,
  outputEmpty: 1 << 2,
  cts: 1 << 3,
  dsr: 1 << 4,
  carrier: 1 << 5,
  break: 1 << 6,
  error: 1 << 7,
  ring: 1 << 8,
} as const;
const CHANGES = {
  delete: 1 << 0,
  write: 1 << 1,
  extend: 1 << 2,
  attributes: 1 << 3,
  link: 1 << 4,
  rename: 1 << 5,
  revoke: 1 << 6,
} as const;
/** The argument of a command: a number, or memory that it gets a copy of. */
export type RawArgument = number | Uint8Array;

/** What a command gave. */
export interface RawResult {
  /** What it returned. */
  readonly value: number;
  /** Its memory afterwards, or nothing if it had none. */
  readonly memory: Uint8Array;
}

export interface RawOptions extends OperationOptions {
  /** What the command does with its memory, "readWrite" by default. */
  readonly use?: "read" | "write" | "readWrite";
}

const MEMORY_USE = { read: 2, write: 3, readWrite: 4 } as const;

/** The bits of a number of 32 bits. */
function bits(value: number): bigint {
  if (!Number.isInteger(value) || value < -0x8000_0000 || value > 0x7fff_ffff) throw invalid();
  return BigInt(value >>> 0);
}

const SMBUS = {
  quickRead: 0,
  quickWrite: 1,
  receiveByte: 2,
  sendByte: 3,
  readByte: 4,
  writeByte: 5,
  readWord: 6,
  writeWord: 7,
} as const;
const READY = { read: 1, priority: 2, write: 4, error: 8, hangUp: 16 } as const;
const ATTRIBUTE_MODES = { set: 0, create: 1, replace: 2 } as const;
const KINDS = [
  "file",
  "directory",
  "symlink",
  "fifo",
  "socket",
  "character device",
  "block device",
  "other",
] as const;

/** The flags of all these names. */
function all<Name extends string>(
  numbers: Readonly<Record<Name, number>>,
  names: readonly Name[],
): number {
  return names.reduce((flags, name) => flags | numbered(numbers, name), 0);
}

/** The number of a name, which JavaScript may have wrong. */
export function numbered<Name extends string>(
  numbers: Readonly<Record<Name, number>>,
  name: Name,
): number {
  if (!Object.hasOwn(numbers, name)) throw invalid();
  return numbers[name];
}

export function openFlags(options: OpenOptions): number {
  let flags = options.read === true || options.write !== true ? MODES.read : 0;
  const given: Readonly<Record<string, unknown>> = { ...options };
  for (const [name, flag] of Object.entries(MODES)) {
    if (given[name] === true) flags |= flag;
  }
  return flags;
}

/** A path that starts at an open directory. `File.at` makes it. */
export class At {
  readonly #directory: bigint;
  readonly path: string;

  /** @internal */
  constructor(directory: bigint, path: string) {
    this.#directory = directory;
    this.path = path;
  }

  /** @internal */
  static start(location: Location): bigint {
    return typeof location === "string" ? 0n : location.#directory;
  }
}

/** A path, which starts at the current directory if it is a relative string. */
export type Location = string | At;

export function first(location: Location): FileArguments {
  const path = typeof location === "string" ? location : location.path;
  return { file: At.start(location), path };
}

export function second(location: Location): FileArguments {
  const path = typeof location === "string" ? location : location.path;
  return { directory: At.start(location), second: path };
}

export function followFlags(options: LinkOptions): number {
  return options.followSymlinks === false ? 1 : 0;
}

export function metadata(found: Found | undefined): Metadata {
  if (found === undefined) throw new CharonError({ kind: "Other", osCode: 0 });
  const seconds = found.modifiedSeconds;
  return {
    kind: KINDS.find((kind) => kind === found.kind),
    permissions: found.permissions,
    size: found.size === undefined ? undefined : Number(found.size),
    links: found.links,
    inode: found.inode,
    modifiedNs:
      seconds === undefined
        ? undefined
        : BigInt(seconds) * 1_000_000_000n + BigInt(found.modifiedNanoseconds ?? 0),
  };
}

export async function getAttribute(
  native: NativeEngine,
  owner: FileArguments,
  name: string,
  size: number,
  options: OperationOptions,
): Promise<Uint8Array<ArrayBuffer>> {
  const request = { ...owner, second: name, size: BigInt(whole(size, U32)) };
  const start = (): Started => native.file("get_attribute", request);
  return (await run(native, options.signal, start)).data ?? new Uint8Array();
}

export async function setAttribute(
  native: NativeEngine,
  owner: FileArguments,
  name: string,
  value: Uint8Array,
  options: AttributeOptions,
): Promise<void> {
  if (!(value instanceof Uint8Array)) throw invalid();
  const flags = numbered(ATTRIBUTE_MODES, options.mode ?? "set");
  await act(native, options.signal, "set_attribute", {
    ...owner,
    second: name,
    data: value,
    flags,
  });
}

export interface CopyOptions extends TransferOptions {
  /** Where to read. Without it the source's own position is used. */
  readonly sourceOffset?: number;
}

/** What a file that was opened with "direct" needs. The library aligns the memory itself. */
export interface Alignment {
  /** Divides each offset. */
  readonly offset: number;
  /** Divides the size of each part. */
  readonly size: number;
  /** The most bytes of one operation. */
  readonly limit?: number;
}

/** An open file or directory. Close it. The engine closes it at the latest. */
export class File implements AsyncDisposable {
  readonly #native: NativeEngine;
  readonly #number: bigint;

  /** @internal Use `Engine.open`. */
  constructor(native: NativeEngine, number: bigint) {
    this.#native = native;
    this.#number = number;
  }

  /** @internal */
  static number(file: File): bigint {
    return file.#number;
  }

  /** Reads up to `size` bytes. No bytes mean the end of the file. */
  async read(size: number, options: TransferOptions = {}): Promise<Uint8Array<ArrayBuffer>> {
    whole(size, U32);
    const offset = position(options.offset);
    const start = (): Started => this.#native.read(this.#number, offset, size);
    return (await run(this.#native, options.signal, start)).data ?? new Uint8Array();
  }

  /**
   * Reads a pipe or a device with one operation until its end. It needs `streamBuffers`. Leaving the
   * loop early loses what has arrived.
   */
  readStream(
    options: OperationOptions = {},
  ): AsyncGenerator<Uint8Array<ArrayBuffer>, void, undefined> {
    return chunks(this.#native, options.signal, "read_stream", this.#number);
  }

  /** Writes a copy of `data`. Returns the number of bytes written, maybe fewer. */
  async write(data: Uint8Array, options: TransferOptions = {}): Promise<number> {
    if (!(data instanceof Uint8Array)) throw invalid();
    const offset = position(options.offset);
    const start = (): Started => this.#native.write(this.#number, offset, data);
    return (await run(this.#native, options.signal, start)).transferred;
  }

  /**
   * Reads into parts of these sizes, filled from first to last. There are 1 to 16 of them, none of
   * them 0. The parts after the end of the file are empty.
   */
  async readVectored(
    sizes: readonly number[],
    options: TransferOptions = {},
  ): Promise<Uint8Array<ArrayBuffer>[]> {
    const wanted = sizes.map((size) => whole(size, U32));
    const offset = position(options.offset);
    const start = (): Started => this.#native.readVectored(this.#number, offset, wanted);
    return (await run(this.#native, options.signal, start)).parts ?? [];
  }

  /**
   * Writes a copy of 1 to 16 parts, none of them empty, from first to last. Returns the number of
   * bytes written, maybe fewer.
   */
  async writeVectored(
    parts: readonly Uint8Array[],
    options: TransferOptions = {},
  ): Promise<number> {
    if (!parts.every((part) => part instanceof Uint8Array)) throw invalid();
    const offset = position(options.offset);
    const start = (): Started => this.#native.writeVectored(this.#number, offset, [...parts]);
    return (await run(this.#native, options.signal, start)).transferred;
  }

  /**
   * Copies up to `size` bytes from another file of the same engine inside the system. Returns how
   * many; 0 is the end of that file. Linux and FreeBSD only.
   */
  async copyRange(source: File, size: number, options: CopyOptions = {}): Promise<number> {
    if (source.#native !== this.#native) throw invalid();
    whole(size, U32);
    const from = position(options.sourceOffset);
    const to = position(options.offset);
    const start = (): Started =>
      this.#native.copyRange(source.#number, from, this.#number, to, size);
    return (await run(this.#native, options.signal, start)).transferred;
  }

  /**
   * Moves up to `size` bytes from another file of the same engine inside the system. Returns how
   * many; 0 is the end of the input. One of the two is a pipe, which has no offset. It waits while
   * the input is empty or the output is full. Linux only.
   */
  async splice(source: File, size: number, options: CopyOptions = {}): Promise<number> {
    if (source.#native !== this.#native) throw invalid();
    whole(size, U32);
    const from = position(options.sourceOffset);
    const to = position(options.offset);
    const start = (): Started => this.#native.splice(source.#number, from, this.#number, to, size);
    return (await run(this.#native, options.signal, start)).transferred;
  }

  /**
   * Moves up to `size` bytes from another file of the same engine, by the best way that the system
   * has. Each of the two is a file, a pipe, a stream socket or a device. If the system cannot move
   * the bytes itself, they go through a buffer of the engine, at most 16 KiB of them at a time. A
   * file needs an offset and must not be open for direct I/O. A pipe, a socket or a device has no
   * offset. Returns how many were moved; 0 is the end of the input. If it is canceled or fails,
   * bytes that it took from a pipe, a socket or a device can be lost.
   */
  async transfer(source: File, size: number, options: CopyOptions = {}): Promise<number> {
    if (source.#native !== this.#native) throw invalid();
    whole(size, U32);
    const from = position(options.sourceOffset);
    const to = position(options.offset);
    const start = (): Started =>
      this.#native.transfer(source.#number, from, this.#number, to, size);
    return (await run(this.#native, options.signal, start)).transferred;
  }

  /**
   * Copies up to `size` bytes from one pipe to this one. They stay in the first. Otherwise it is
   * like `splice`.
   */
  async tee(source: File, size: number, options: OperationOptions = {}): Promise<number> {
    if (source.#native !== this.#native) throw invalid();
    whole(size, U32);
    const start = (): Started => this.#native.tee(source.#number, this.#number, size);
    return (await run(this.#native, options.signal, start)).transferred;
  }

  /**
   * Waits until a socket, pipe or device is ready for one of these, and returns what holds. "error"
   * and "hangUp" are only in results.
   */
  async poll(
    interest: readonly Readiness[],
    options: OperationOptions = {},
  ): Promise<ReadonlySet<Readiness>> {
    return this.#wait("poll", READY, interest, options);
  }

  async #wait<Name extends string>(
    name: string,
    numbers: Readonly<Record<Name, number>>,
    wanted: readonly Name[],
    options: OperationOptions,
  ): Promise<ReadonlySet<Name>> {
    const file = this.#number;
    const start = (): Started => this.#native.file(name, { file, flags: all(numbers, wanted) });
    const { ready = 0 } = await run(this.#native, options.signal, start);
    const found = new Set<Name>();
    for (const one in numbers) if ((ready & numbers[one]) !== 0) found.add(one);
    return found;
  }

  /**
   * Waits for one of these changes of the file or directory, and returns what happened. Linux needs
   * io_uring, and illumos and Solaris need the quirk "watchMissesTruncation". Windows takes only a
   * directory, and only changes of its entries and attributes.
   */
  async watch(
    changes: readonly Change[],
    options: OperationOptions = {},
  ): Promise<ReadonlySet<Change>> {
    return this.#wait("watch", CHANGES, changes, options);
  }

  /** Waits for the work behind a `sync_file` of Linux, such as that of a GPU. */
  async waitFence(options: OperationOptions = {}): Promise<void> {
    await act(this.#native, options.signal, "fence_wait", { file: this.#number });
  }

  /** Waits until a client opens the pipe of this server end. Windows only. */
  async connectPipe(options: OperationOptions = {}): Promise<void> {
    await act(this.#native, options.signal, "pipe_connect", { file: this.#number });
  }

  /** Disconnects the client of this server end. What it did not read is lost. Windows only. */
  async disconnectPipe(options: OperationOptions = {}): Promise<void> {
    await act(this.#native, options.signal, "pipe_disconnect", { file: this.#number });
  }

  /**
   * Puts a serial line in raw mode with these settings. If the system does not take all of them, it
   * gets the old ones back.
   */
  async configureSerial(settings: SerialSettings, options: OperationOptions = {}): Promise<void> {
    const { baud, dataBits = 8, parity = "none", stopBits = 1, flow = "none" } = settings;
    await act(this.#native, options.signal, "serial_configure", {
      file: this.#number,
      offset: BigInt(whole(baud, U32)),
      data: Uint8Array.of(
        whole(dataBits, 8),
        numbered(PARITIES, parity),
        whole(stopBits, 2),
        numbered(FLOWS, flow),
      ),
    });
  }

  /** Discards bytes of a serial line that were not read, or not sent. */
  async discardSerial(
    queues: readonly SerialQueue[],
    options: OperationOptions = {},
  ): Promise<void> {
    const flags = all(QUEUES, queues);
    await act(this.#native, options.signal, "serial_discard", { file: this.#number, flags });
  }

  /** Refuses further opens of a serial line, or allows them again. */
  async setExclusive(exclusive: boolean, options: OperationOptions = {}): Promise<void> {
    const flags = exclusive ? 1 : 0;
    await act(this.#native, options.signal, "serial_exclusive", { file: this.#number, flags });
  }

  /** Waits until a serial line has sent everything. This needs the quirk "poolMayWait". */
  async drainSerial(options: OperationOptions = {}): Promise<void> {
    await act(this.#native, options.signal, "serial_drain", { file: this.#number });
  }

  /**
   * Waits for one of these events of a serial line, and returns what happened. Linux has "cts",
   * "dsr", "carrier" and "ring", and needs the quirk "poolMayWait". Windows has all, and other
   * systems none.
   */
  async waitSerial(
    events: readonly LineEvent[],
    options: OperationOptions = {},
  ): Promise<ReadonlySet<LineEvent>> {
    return this.#wait("serial_wait", LINE_EVENTS, events, options);
  }

  /** Asks an I2C adapter of Linux for its functions, the bits `I2C_FUNC_*`. */
  async i2cFunctions(options: OperationOptions = {}): Promise<number> {
    const start = (): Started => this.#native.file("i2c_functions", { file: this.#number });
    return (await run(this.#native, options.signal, start)).ready ?? 0;
  }

  /** Selects the device that later transfers go to, by its address from 0 to 127. */
  async selectI2c(address: number, options: OperationOptions = {}): Promise<void> {
    const offset = BigInt(whole(address, 127));
    await act(this.#native, options.signal, "i2c_select", { file: this.#number, offset });
  }

  /**
   * Runs an SMBus transfer with the selected device, and returns the byte or word that it read.
   * `command` and `value` are 0 for a transfer that has none.
   */
  async transferSmbus(
    transfer: SmbusTransfer,
    command = 0,
    value = 0,
    options: OperationOptions = {},
  ): Promise<number> {
    const request = {
      file: this.#number,
      flags: numbered(SMBUS, transfer),
      offset: BigInt(whole(command, 0xff)),
      size: BigInt(whole(value, 0xffff)),
    };
    const start = (): Started => this.#native.file("i2c_transfer", request);
    return (await run(this.#native, options.signal, start)).ready ?? 0;
  }

  /**
   * Runs an `fcntl(2)` command that charon knows, with a number or nothing, and gives its result. A
   * command that may wait needs the quirk "rawControlMayBlock". Windows has none.
   */
  async fcntl(command: number, value?: number, options: OperationOptions = {}): Promise<number> {
    return (await this.#raw("fcntl", bits(command), value, options)).value;
  }

  /**
   * Runs any `fcntl(2)` command with a number, a copy of memory, or nothing.
   *
   * The caller vouches that the command uses only that memory and as `use` tells, keeps no pointer,
   * and changes nothing that the engine relies on: `O_NONBLOCK`, close-on-exec, duplicates of the
   * descriptor, and signals to the process. Else the process may break. A command that charon does not
   * know needs a module built with `charon_hazmat`, and the quirk "rawControlMayBlock".
   */
  async unsafeFcntl(
    command: number,
    argument?: RawArgument,
    options: RawOptions = {},
  ): Promise<RawResult> {
    return this.#raw("unsafe_fcntl", bits(command), argument, options);
  }

  /**
   * Runs an `ioctl(2)` request, or a control code of Windows, which wants the use "write". The caller
   * vouches for it as for `unsafeFcntl`. It needs a module built with `charon_hazmat`, and the quirk
   * "rawControlMayBlock".
   */
  async unsafeIoctl(
    request: number,
    argument?: RawArgument,
    options: RawOptions = {},
  ): Promise<RawResult> {
    const number = BigInt(whole(request, Number.MAX_SAFE_INTEGER));
    return this.#raw("unsafe_ioctl", number, argument, options);
  }

  /**
   * Gives a command of io_uring to the driver of the file. `payload` has 16 or 80 bytes, and the driver
   * gets a copy of `data`. The caller vouches for it as for `unsafeFcntl`. It needs a module built with
   * `charon_hazmat`.
   */
  async unsafeUringCommand(
    command: number,
    payload: Uint8Array,
    data: Uint8Array = new Uint8Array(),
    options: OperationOptions = {},
  ): Promise<RawResult> {
    const offset = BigInt(whole(command, U32));
    const request = { file: this.#number, offset, payload, data };
    return this.#returned("unsafe_uring_command", request, options);
  }

  async #raw(
    name: string,
    offset: bigint,
    argument: RawArgument | undefined,
    options: RawOptions,
  ): Promise<RawResult> {
    let given: FileArguments = {};
    if (typeof argument === "number") {
      given = { flags: 1, size: bits(argument) };
    } else if (argument !== undefined) {
      given = { flags: numbered(MEMORY_USE, options.use ?? "readWrite"), data: argument };
    }
    return this.#returned(name, { file: this.#number, offset, ...given }, options);
  }

  async #returned(
    name: string,
    request: FileArguments,
    options: OperationOptions,
  ): Promise<RawResult> {
    const start = (): Started => this.#native.file(name, request);
    const { transferred, data } = await run(this.#native, options.signal, start);
    return { value: transferred | 0, memory: data ?? new Uint8Array() };
  }

  /** What direct I/O on the file needs. Undefined if it was opened without "direct". */
  directAlignment(): Alignment | undefined {
    const found = this.#native.directAlignment(this.#number);
    if (!Array.isArray(found)) throw new CharonError(found);
    const [offset, size, limit] = found;
    if (offset === 0n) return undefined;
    const alignment = { offset: Number(offset), size: Number(size) };
    return limit === 0n ? alignment : { ...alignment, limit: Number(limit) };
  }

  /** A path that starts at this directory. */
  at(path: string): At {
    return new At(this.#number, path);
  }

  /** Writes the file through to storage. */
  async sync(options: SyncOptions = {}): Promise<void> {
    const flags = options.dataOnly === true ? 1 : 0;
    await act(this.#native, options.signal, "sync", { file: this.#number, flags });
  }

  /**
   * Writes a range to storage. It covers no metadata, so the data may not survive a power failure.
   */
  async syncRange(
    range: ByteRange,
    steps: readonly SyncStep[],
    options: OperationOptions = {},
  ): Promise<void> {
    let flags = 0;
    for (const step of steps) flags |= numbered(STEPS, step);
    await act(this.#native, options.signal, "sync_range", { ...this.#range(range), flags });
  }

  /** Reserves, releases or zeroes the space of a range, whose size must not be 0. */
  async allocate(
    range: ByteRange,
    how: Allocation = "reserve",
    options: OperationOptions = {},
  ): Promise<void> {
    const flags = numbered(ALLOCATIONS, how);
    await act(this.#native, options.signal, "allocate", { ...this.#range(range), flags });
  }

  /** Sets the length. What is added reads as zeros. */
  async truncate(size: number, options: OperationOptions = {}): Promise<void> {
    await act(this.#native, options.signal, "truncate", this.#range({ size }));
  }

  /** Tells the system how a range will be used. */
  async advise(advice: Advice, options: RangeOptions = {}): Promise<void> {
    const flags = numbered(ADVICE, advice);
    await act(this.#native, options.signal, "advise", { ...this.#range(options), flags });
  }

  /** Locks a range, or the whole file without one, until `unlock` or until the file is closed. */
  async lock(options: LockOptions = {}): Promise<void> {
    const flags = (options.shared === true ? 1 : 0) | (options.wait === false ? 2 : 0);
    await act(this.#native, options.signal, "lock", { ...this.#range(options), flags });
  }

  /** Releases a lock, given as for `lock`. */
  async unlock(options: RangeOptions = {}): Promise<void> {
    await act(this.#native, options.signal, "unlock", this.#range(options));
  }

  /** Reads an extended attribute of up to `size` bytes. */
  async getAttribute(
    name: string,
    size: number,
    options: OperationOptions = {},
  ): Promise<Uint8Array<ArrayBuffer>> {
    return getAttribute(this.#native, { file: this.#number }, name, size, options);
  }

  /** Writes a copy of `value` to an extended attribute. */
  async setAttribute(
    name: string,
    value: Uint8Array,
    options: AttributeOptions = {},
  ): Promise<void> {
    await setAttribute(this.#native, { file: this.#number }, name, value, options);
  }

  #range(range: ByteRange): FileArguments {
    return {
      file: this.#number,
      offset: BigInt(whole(range.offset ?? 0, Number.MAX_SAFE_INTEGER)),
      size: BigInt(whole(range.size ?? 0, Number.MAX_SAFE_INTEGER)),
    };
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

/** The ends of a pipe. On Windows reading and writing them needs the quirk "poolMayWait". */
export class Pipe implements AsyncDisposable {
  readonly reader: File;
  readonly writer: File;

  /** @internal Use `Engine.pipe`. */
  constructor(reader: File, writer: File) {
    this.reader = reader;
    this.writer = writer;
  }

  /** Closes the ends that are still open. "Busy" means that an operation uses one. */
  async close(): Promise<void> {
    try {
      await this.reader[Symbol.asyncDispose]();
    } finally {
      await this.writer[Symbol.asyncDispose]();
    }
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }
}
