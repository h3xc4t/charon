/** The settings of an engine. */

import { invalid } from "./errors.ts";
import type { NativeSettings } from "./native.ts";
import { U32, whole } from "./run.ts";

/** What an engine may do that it refuses by default. docs/quirks.md of charon explains each. */
export type Quirk =
  | "leakUnreleasedZeroCopy"
  | "signalWaitMayBlock"
  | "consoleEndNotifyOnly"
  | "consoleInterruptMayNeverCome"
  | "dnsMayBlock"
  | "lazyCommit"
  | "mapMayLoseGranules"
  | "openMayModifyAtFdLimit"
  | "reserveMayAllocateAtSizeLimit"
  | "rawControlMayBlock"
  | "unixPathConnectMayBlock"
  | "recvHandlesLateCloexec"
  | "windowsSocketTransferMayLeak"
  | "decommitMayLoseGranules"
  | "clampRingEntries"
  | "copyZeroCopySend"
  | "copyAcrossFilesystems"
  | "poolMayWait"
  | "memAdviseRoundsOut"
  | "windowsDiscardMayKeepBytes"
  | "windowsPopulateMayFaultLater"
  | "watchMissesTruncation"
  | "alertableWaits"
  | "offloadMayBlock";

/** What an engine may use of what the system has. */
export type Backend =
  | "inline"
  | "linuxIoUring"
  | "linuxEpoll"
  | "linuxLibaio"
  | "winIoring"
  | "winRio"
  | "winIocp"
  | "winApc"
  | "darwinKqueue"
  | "darwinPosixAio"
  | "bsdKqueue"
  | "bsdKernelAio"
  | "solarisEventPorts"
  | "solarisDevpoll"
  | "redoxEvent"
  | "posixPoll"
  | "cpuBound"
  | "blockingPool";

export interface EngineOptions {
  /** The most operations that run at once, and the most open files. 256 by default. */
  readonly capacity?: number;
  /** The number of threads for calls that block. 4 by default. */
  readonly workers?: number;
  /** None by default. */
  readonly quirks?: readonly Quirk[];
  /** All by default. */
  readonly backends?: readonly Backend[];
  /** The submission entries of Linux io_uring. 256 by default. */
  readonly ringEntries?: number;
  /** The number of threads that the engine may add under load. */
  readonly elasticWorkers?: number;
  /** How long such a thread waits for work before it ends, in milliseconds. 10,000 by default. */
  readonly elasticIdleMs?: number;
  /** The longest wait at the end under `leakUnreleasedZeroCopy`, in milliseconds. 5,000 by default. */
  readonly releaseGraceMs?: number;
  /**
   * The buffers for `Socket.receiveStream` and `File.readStream`, a power of two up to 32768. By
   * default the engine has no such streams.
   */
  readonly streamBuffers?: number;
  /** The size of each. 4096 bytes by default. */
  readonly streamBufferSize?: number;
}

/** The names of the native module: `dnsMayBlock` is `dns_may_block` there. */
function names(given: readonly string[]): string[] {
  return given.map((name) => {
    if (typeof name !== "string" || name.includes("_")) throw invalid();
    return name.replaceAll(/[A-Z]/gu, (letter) => `_${letter.toLowerCase()}`);
  });
}

/** The native module takes the default for 0, so an explicit 0 must not get there. */
function positive(value: number): number {
  if (value === 0) throw invalid();
  return whole(value, U32);
}

export function numbers(options: EngineOptions): NativeSettings {
  return {
    capacity: positive(options.capacity ?? 256),
    workers: positive(options.workers ?? 4),
    quirks: names(options.quirks ?? []),
    backends: names(options.backends ?? []),
    ringEntries: positive(options.ringEntries ?? 256),
    elasticWorkers: whole(options.elasticWorkers ?? 0, U32),
    elasticIdleMs: positive(options.elasticIdleMs ?? 10_000),
    releaseGraceMs: positive(options.releaseGraceMs ?? 5_000),
    streamBuffers: whole(options.streamBuffers ?? 0, U32),
    streamBufferSize: positive(options.streamBufferSize ?? 4096),
  };
}
