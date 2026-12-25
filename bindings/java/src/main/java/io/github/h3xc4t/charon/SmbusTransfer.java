package io.github.h3xc4t.charon;

/** A kind of transfer with an I2C device. */
public enum SmbusTransfer {
    /** Only the address, with the read bit. */
    QUICK_READ(0),
    /** Only the address, with the write bit. */
    QUICK_WRITE(1),
    /** Read a byte without a command. */
    RECEIVE_BYTE(2),
    /** Write a byte without a command. */
    SEND_BYTE(3),
    /** Read the byte at a command. */
    READ_BYTE(4),
    /** Write a byte at a command. */
    WRITE_BYTE(5),
    /** Read the word at a command. */
    READ_WORD(6),
    /** Write a word at a command. */
    WRITE_WORD(7);

    final int number;

    SmbusTransfer(int number) {
        this.number = number;
    }
}
