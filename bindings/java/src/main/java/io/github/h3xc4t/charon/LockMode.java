package io.github.h3xc4t.charon;

/** How to lock a file. */
public enum LockMode {
    /** Others may lock it in this mode too. */
    SHARED(1),
    /** Fail with {@link ErrorKind#WOULD_BLOCK} if another holds the lock. */
    NO_WAIT(2);

    final int number;

    LockMode(int number) {
        this.number = number;
    }
}
