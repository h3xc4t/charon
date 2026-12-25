// The only file that touches the native module. The types repeat ../src/lib.rs.

import { createRequire } from "node:module";

export interface Refusal {
  readonly kind: string;
  readonly osCode: number;
}

export interface Completion {
  readonly refusal?: Refusal;
  readonly effect: "none" | "partial" | "partialLoss" | "committed" | "uncertain";
  readonly transferred: number;
  readonly lost: number;
  readonly data?: Uint8Array<ArrayBuffer>;
}

export interface Started {
  readonly operation?: bigint;
  readonly ended: Promise<Completion>;
}

export interface NativeEngine {
  supports(name: string): boolean | null;
  read(file: bigint, offset: bigint | undefined, size: number): Started;
  write(file: bigint, offset: bigint | undefined, data: Uint8Array): Started;
  sleep(milliseconds: number): Started;
  cancel(operation: bigint): void;
  open(
    path: string,
    read: boolean,
    write: boolean,
    create: boolean,
    truncate: boolean,
    exclusive: boolean,
  ): Promise<bigint | Refusal>;
  closeFile(file: bigint): Promise<bigint | Refusal>;
  close(): Promise<bigint | Refusal>;
}

interface Module {
  readonly NativeEngine: new (capacity: number, workers: number) => NativeEngine;
}

// `lib` in the repository and `dist` in the package are both next to the module.
// eslint-disable-next-line @typescript-eslint/no-unsafe-assignment -- no type can come with it
const native: Module = createRequire(import.meta.url)("../charon.node");

export const { NativeEngine } = native;
