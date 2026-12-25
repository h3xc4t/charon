package io.github.h3xc4t.charon;

/**
 * How a granule of {@link Memory} will be used. macOS and the BSDs have only {@link #WILL_NEED}.
 */
public enum MemoryAdvice {
    /** It will be used soon. */
    WILL_NEED(1),
    /** Its bytes are not needed. It then reads as zero. */
    DONT_NEED(2),
    /** Take its pages first when memory is short. */
    COLD(3),
    /** Move its pages out now. */
    PAGE_OUT(4),
    /** Make every page ready to read now. */
    POPULATE_READ(5),
    /** Make every page ready to write now. */
    POPULATE_WRITE(6),
    /** Use huge pages if possible. */
    HUGE_PAGES(7),
    /** Never use huge pages. */
    NO_HUGE_PAGES(8);

    final int number;

    MemoryAdvice(int number) {
        this.number = number;
    }
}
