package io.github.h3xc4t.charon;

/**
 * How a serial line sends and receives.
 *
 * @param baud bits per second
 * @param dataBits bits of a character, 5 to 8
 * @param parity the parity bit
 * @param stopBits 1 or 2
 * @param flow how the ends stop each other
 */
public record SerialSettings(
        int baud, int dataBits, Parity parity, int stopBits, FlowControl flow) {
    /** 8 data bits, no parity, 1 stop bit and no flow control. */
    public SerialSettings(int baud) {
        this(baud, 8, Parity.NONE, 1, FlowControl.NONE);
    }
}
