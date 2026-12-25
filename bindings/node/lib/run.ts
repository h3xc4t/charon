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
  const { operation, ended } = start();
  const cancel = (): void => {
    if (operation !== undefined) native.cancel(operation);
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
