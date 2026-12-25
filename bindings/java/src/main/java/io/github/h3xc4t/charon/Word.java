package io.github.h3xc4t.charon;

import io.github.h3xc4t.charon.internal.Native;

/**
 * A number of 32 bits that operations wait on. It belongs to no engine: any thread may use it, and
 * the operations of several engines may wait on it.
 */
public final class Word {
    final Native.Word word;

    /** Creates a word with this value. */
    public Word(int value) {
        word = checked(() -> new Native.Word(value));
    }

    private interface Call<T> {
        T run() throws Native.Refused;
    }

    private static <T> T checked(Call<T> call) {
        try {
            return call.run();
        } catch (Native.Refused refused) {
            throw Engine.failure(refused);
        }
    }

    /** The value. The caller sees all that another thread did before it stored that value. */
    public int get() {
        return checked(word::load);
    }

    /** Changes the value. This wakes nobody: call {@link Engine#wakeWord} after it. */
    public void set(int value) {
        try {
            word.store(value);
        } catch (Native.Refused refused) {
            throw Engine.failure(refused);
        }
    }

    /** Adds in one step, and gives what the value was before. */
    public int getAndAdd(int number) {
        return checked(() -> word.add(number));
    }
}
