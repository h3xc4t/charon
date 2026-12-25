package io.github.h3xc4t.charon;

/** The argument of a command that is called by its number. */
public final class RawArgument {
    /** No argument. */
    public static final RawArgument NONE = new RawArgument(0, 0, new byte[0]);

    /** One of {@code CHARON_ARGUMENT_*}. */
    final int kind;

    final int value;
    final byte[] memory;

    private RawArgument(int kind, int value, byte[] memory) {
        this.kind = kind;
        this.value = value;
        this.memory = memory;
    }

    /** A number. */
    public static RawArgument integer(int value) {
        return new RawArgument(1, value, new byte[0]);
    }

    /** The address of a copy of these bytes, which the command reads. */
    public static RawArgument read(byte[] memory) {
        return new RawArgument(2, 0, memory.clone());
    }

    /** The address of this many zero bytes, which the command writes. */
    public static RawArgument write(int length) {
        return new RawArgument(3, 0, new byte[length]);
    }

    /** The address of a copy of these bytes, which the command reads and writes. */
    public static RawArgument readWrite(byte[] memory) {
        return new RawArgument(4, 0, memory.clone());
    }
}
