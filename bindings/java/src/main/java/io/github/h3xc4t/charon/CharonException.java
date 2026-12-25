package io.github.h3xc4t.charon;

/** A failure, with what the operation did before it. */
public final class CharonException extends RuntimeException {
    private static final long serialVersionUID = 1L;

    private final ErrorKind kind;
    private final int osCode;
    private final Effect effect;
    private final int transferred;
    private final int lost;

    CharonException(ErrorKind kind, int osCode, Effect effect, int transferred, int lost) {
        super(osCode == 0 ? kind.name() : kind + ", system code " + osCode);
        this.kind = kind;
        this.osCode = osCode;
        this.effect = effect;
        this.transferred = transferred;
        this.lost = lost;
    }

    CharonException(ErrorKind kind, int osCode) {
        this(kind, osCode, Effect.NONE, 0, 0);
    }

    /** What failed. */
    public ErrorKind kind() {
        return kind;
    }

    /** The code of the system, or 0. */
    public int osCode() {
        return osCode;
    }

    /** What the operation did. */
    public Effect effect() {
        return effect;
    }

    /** Bytes that moved before the failure. */
    public int transferred() {
        return transferred;
    }

    /** Bytes that are gone. */
    public int lost() {
        return lost;
    }
}
