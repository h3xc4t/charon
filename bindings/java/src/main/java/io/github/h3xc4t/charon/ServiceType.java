package io.github.h3xc4t.charon;

/** The values of {@link StreamOption#SERVICE_TYPE}. */
public enum ServiceType {
    /** Ordinary traffic, the default. */
    BEST_EFFORT(0),
    /** Transfers that nobody waits for. */
    BACKGROUND(1),
    /** Call signalling. */
    SIGNALING(2),
    /** Video of a call. */
    INTERACTIVE_VIDEO(3),
    /** Voice of a call. */
    INTERACTIVE_VOICE(4),
    /** Audio and video that reacts to the user. */
    RESPONSIVE_MEDIA(5),
    /** Audio and video that is streamed ahead. */
    STREAMING_MEDIA(6),
    /** Operation and management of networks. */
    MANAGEMENT(7),
    /** Data that a user waits for. */
    RESPONSIVE_DATA(8);

    /** The value of the option. */
    public final long value;

    ServiceType(long value) {
        this.value = value;
    }
}
