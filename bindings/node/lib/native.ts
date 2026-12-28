// The only file that touches the native module. The types repeat ../src/lib.rs.

import { createRequire } from "node:module";

import { system } from "./system.ts";

export interface Refusal {
  readonly kind: string;
  readonly osCode: number;
}

export interface Metadata {
  readonly kind?: string;
  readonly permissions?: number;
  readonly size?: bigint;
  readonly links?: number;
  readonly inode?: bigint;
  readonly modifiedSeconds?: number;
  readonly modifiedNanoseconds?: number;
}

export interface NativeSettings {
  readonly capacity: number;
  readonly workers: number;
  readonly quirks: string[];
  readonly backends: string[];
  readonly ringEntries: number;
  readonly elasticWorkers: number;
  readonly elasticIdleMs: number;
  readonly releaseGraceMs: number;
  readonly streamBuffers: number;
  readonly streamBufferSize: number;
}

export interface FileArguments {
  readonly file?: bigint;
  readonly directory?: bigint;
  readonly path?: string;
  readonly second?: string;
  readonly offset?: bigint;
  readonly size?: bigint;
  readonly flags?: number;
  readonly data?: Uint8Array;
  readonly files?: bigint[];
  readonly environment?: Uint8Array;
}

export interface ComputeArguments {
  readonly der?: boolean;
  readonly number?: bigint;
  readonly data?: Uint8Array;
  readonly key?: Uint8Array;
  readonly nonce?: Uint8Array;
  readonly associated?: Uint8Array;
  readonly info?: Uint8Array;
  readonly signature?: Uint8Array;
}

export interface Completion {
  readonly refusal?: Refusal;
  readonly effect: "none" | "partial" | "partialLoss" | "committed" | "uncertain";
  readonly transferred: number;
  readonly lost: number;
  readonly data?: Uint8Array<ArrayBuffer>;
  readonly parts?: Uint8Array<ArrayBuffer>[];
  readonly file?: bigint;
  readonly second?: bigint;
  readonly addresses?: NativeAddress[];
  readonly datagram?: NativeDatagram;
  readonly files?: bigint[];
  readonly ready?: number;
  readonly value?: bigint;
  readonly metadata?: Metadata;
  readonly child?: bigint[];
  readonly more: boolean;
}

export interface NativeAddress {
  readonly family: number;
  readonly port: number;
  readonly number: number;
  readonly text: string;
  readonly bytes: Uint8Array<ArrayBuffer>;
}

export interface NativeDatagram {
  readonly numbers: bigint[];
  readonly destination?: NativeAddress;
}

export interface Started {
  readonly operation?: bigint;
  readonly tag: bigint;
  readonly ended: Promise<Completion>;
}

export interface StartedStream {
  readonly operation: bigint;
  readonly tag: bigint;
}

export interface NativeEngine {
  supports(name: string): boolean | null;
  read(file: bigint, offset: bigint | undefined, size: number): Started;
  write(file: bigint, offset: bigint | undefined, data: Uint8Array): Started;
  readVectored(file: bigint, offset: bigint | undefined, sizes: number[]): Started;
  writeVectored(file: bigint, offset: bigint | undefined, parts: Uint8Array[]): Started;
  copyRange(
    from: bigint,
    fromOffset: bigint | undefined,
    to: bigint,
    toOffset: bigint | undefined,
    size: number,
  ): Started;
  splice(
    from: bigint,
    fromOffset: bigint | undefined,
    to: bigint,
    toOffset: bigint | undefined,
    size: number,
  ): Started;
  transfer(
    from: bigint,
    fromOffset: bigint | undefined,
    to: bigint,
    toOffset: bigint | undefined,
    size: number,
  ): Started;
  tee(from: bigint, to: bigint, size: number): Started;
  directAlignment(file: bigint): [bigint, bigint, bigint] | Refusal;
  reserve(granule: bigint, count: number, kind: number): bigint | Refusal;
  address(socket: bigint, peer: boolean): NativeAddress | Refusal;
  sleep(milliseconds: number): Started;
  pipeServer(name: string, read: boolean, write: boolean, first: boolean): bigint | Refusal;
  wordWait(word: NativeWord, expected: number): Started;
  wordWake(word: NativeWord, most: number): Started;
  stream(name: string, file: bigint, credit: number): StartedStream | Refusal;
  next(tag: bigint): Promise<Completion>;
  streamCredit(operation: bigint, items: number): void;
  cancel(operation: bigint): void;
  cancelTag(tag: bigint): void;
  deadline(milliseconds: number): Started;
  beginChain(): Refusal | null;
  endChain(count?: number): void;
  file(name: string, options: FileArguments): Started;
  compute(name: string, algorithm: number, input: ComputeArguments): Started;
  closeFile(file: bigint): Promise<bigint | Refusal>;
  signalChild(child: bigint, signal: number): Promise<bigint | Refusal>;
  close(): Promise<bigint | Refusal>;
}

export interface NativeWord {
  load(): number;
  store(value: number): void;
  add(number: number): number;
}

interface Module {
  readonly NativeWord: new (value: number) => NativeWord;
  readonly NativeEngine: new (settings: NativeSettings) => NativeEngine;
}

// `lib` in the repository and `dist` in the package are both next to the module.
// eslint-disable-next-line @typescript-eslint/no-unsafe-assignment -- no type can come with it
const native: Module = createRequire(import.meta.url)(`../native/${system}.node`);

export const { NativeEngine, NativeWord } = native;
