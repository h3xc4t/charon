import type { Completion, Refusal } from "./native.ts";

/** What an operation did although it did not complete. */
export type Effect = Completion["effect"];

/** A failure, with what the operation did before it. */
export class CharonError extends Error {
  override readonly name = "CharonError";
  /** The kind of failure, alike on every system, such as "NotFound", "Busy" or "Canceled". */
  readonly code: string;
  /** The code of the system, or 0. */
  readonly osCode: number;
  readonly effect: Effect;
  /** Bytes that moved before the failure. */
  readonly transferred: number;
  /** Bytes that are gone. */
  readonly lost: number;

  constructor(
    refusal: Refusal,
    done: Pick<Completion, "effect" | "transferred" | "lost"> = {
      effect: "none",
      transferred: 0,
      lost: 0,
    },
    options?: ErrorOptions,
  ) {
    const system = refusal.osCode === 0 ? "" : `, system code ${refusal.osCode}`;
    super(refusal.kind + system, options);
    this.code = refusal.kind;
    this.osCode = refusal.osCode;
    this.effect = done.effect;
    this.transferred = done.transferred;
    this.lost = done.lost;
  }
}

export function invalid(): CharonError {
  return new CharonError({ kind: "InvalidInput", osCode: 0 });
}
