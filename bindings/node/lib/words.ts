/** Words of memory that operations wait on. */

import { NativeWord } from "./native.ts";
import { U32, whole } from "./run.ts";

/** A number from 0 to 4294967295 that operations wait on. It belongs to no engine. */
export class Word {
  readonly #native: NativeWord;

  constructor(value: number) {
    this.#native = new NativeWord(whole(value, U32));
  }

  /** The number. Changing it wakes nobody: call `Engine.wakeWord` after it. */
  get value(): number {
    return this.#native.load();
  }

  set value(value: number) {
    this.#native.store(whole(value, U32));
  }

  /** Adds in one step, and returns what it was before. After the largest number comes 0. */
  add(number: number): number {
    return this.#native.add(whole(number, U32));
  }

  /** @internal */
  static native(word: Word): NativeWord {
    return word.#native;
  }
}
