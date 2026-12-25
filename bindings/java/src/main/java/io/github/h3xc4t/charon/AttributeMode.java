package io.github.h3xc4t.charon;

/** Whether an extended attribute may or must exist. */
public enum AttributeMode {
    /** It may exist. */
    SET(0),
    /** It must not exist. */
    CREATE(1),
    /** It must exist. */
    REPLACE(2);

    final int number;

    AttributeMode(int number) {
        this.number = number;
    }
}
