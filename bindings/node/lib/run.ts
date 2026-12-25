/** How an operation runs. */

import { CharonError, invalid } from "./errors.ts";
import type { Completion, FileArguments, NativeEngine, Refusal, Started } from "./native.ts";

export interface OperationOptions {
  /**
   * Cancels the operation. The promise settles once that has ended: with the result if it ended
   * first, or with a `CharonError` whose `cause` is the reason of the signal.
   */
  readonly signal?: AbortSignal;
}

export function whole(value: number, most: number): number {
  if (!Number.isInteger(value) || value < 0 || value > most) throw invalid();
  return value;
}

export const U32 = 0xffff_ffff;

export function position(offset: number | undefined): bigint | undefined {
  return offset === undefined ? undefined : BigInt(whole(offset, Number.MAX_SAFE_INTEGER));
}

export function accepted(answer: bigint | Refusal): bigint {
  if (typeof answer !== "bigint") throw new CharonError(answer);
  return answer;
}

export function cause(signal: AbortSignal | undefined): ErrorOptions {
  const reason: unknown = signal?.reason;
  return reason === undefined ? {} : { cause: reason };
}

export async function run(
  native: NativeEngine,
  signal: AbortSignal | undefined,
  start: () => Started,
): Promise<Completion> {
  if (signal?.aborted === true) {
    throw new CharonError({ kind: "Canceled", osCode: 0 }, undefined, cause(signal));
  }
  const { operation, tag, ended } = start();
  const cancel = (): void => {
    // An operation of a chain has no number yet when it is collected.
    if (operation === 0n) native.cancelTag(tag);
    else if (operation !== undefined) native.cancel(operation);
  };
  signal?.addEventListener("abort", cancel, { once: true });
  try {
    const completion = await ended;
    if (completion.refusal !== undefined) {
      // A canceled operation can still have opened its file, socket or pipe.
      if (completion.file !== undefined) await native.closeFile(completion.file);
      if (completion.second !== undefined) await native.closeFile(completion.second);
      const { refusal } = completion;
      throw new CharonError(refusal, completion, refusal.kind === "Canceled" ? cause(signal) : {});
    }
    return completion;
  } finally {
    signal?.removeEventListener("abort", cancel);
  }
}

/** Runs an operation on files that has no result. */
export async function act(
  native: NativeEngine,
  signal: AbortSignal | undefined,
  name: string,
  options: FileArguments,
): Promise<void> {
  await run(native, signal, () => native.file(name, options));
}

/** How many items wait for the loop before the engine stops a stream. */
const WINDOW = 16;

/**
 * Runs an operation with several completions. Leaving the loop ends it, and closes the sockets that
 * the loop did not get.
 */
export async function* stream(
  native: NativeEngine,
  signal: AbortSignal | undefined,
  name: string,
  file: bigint,
): AsyncGenerator<Completion, void, undefined> {
  if (signal?.aborted === true) {
    throw new CharonError({ kind: "Canceled", osCode: 0 }, undefined, cause(signal));
  }
  const started = native.stream(name, file, WINDOW);
  if ("kind" in started) throw new CharonError(started);
  const { operation, tag } = started;
  const cancel = (): void => {
    native.cancel(operation);
  };
  signal?.addEventListener("abort", cancel, { once: true });
  let running = true;
  try {
    for (let taken = 1; ; taken++) {
      const item = await native.next(tag);
      running = item.more;
      const { refusal } = item;
      if (refusal !== undefined) {
        // There was no memory for the rest of it.
        if (item.file !== undefined) await native.closeFile(item.file);
        throw new CharonError(refusal, item, refusal.kind === "Canceled" ? cause(signal) : {});
      }
      if (!running) return;
      yield item;
      if (taken === WINDOW / 2) {
        taken = 0;
        native.streamCredit(operation, WINDOW / 2);
      }
    }
  } finally {
    signal?.removeEventListener("abort", cancel);
    if (running) {
      cancel();
      for (let late = await native.next(tag); late.more; late = await native.next(tag)) {
        if (late.file !== undefined) await native.closeFile(late.file);
      }
    }
  }
}

/** Runs a stream that gives data. */
export async function* chunks(
  native: NativeEngine,
  signal: AbortSignal | undefined,
  name: string,
  file: bigint,
): AsyncGenerator<Uint8Array<ArrayBuffer>, void, undefined> {
  for await (const { data } of stream(native, signal, name, file)) yield data ?? new Uint8Array();
}
