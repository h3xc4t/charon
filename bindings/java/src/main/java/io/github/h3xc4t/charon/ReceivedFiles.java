package io.github.h3xc4t.charon;

import java.util.List;

/**
 * What {@link Socket#receiveFiles} received.
 *
 * @param marker the byte that came with the files
 * @param files the open files. {@link OpenFile#socket} makes a socket of one.
 */
public record ReceivedFiles(byte marker, List<OpenFile> files) implements AutoCloseable {
    /** Copies the list. */
    public ReceivedFiles {
        files = List.copyOf(files);
    }

    /** Closes the files that are still open, as {@link OpenFile#close} does. */
    @Override
    public void close() {
        CharonException first = null;
        for (OpenFile file : files) {
            try {
                file.close();
            } catch (CharonException refused) {
                if (refused.kind() != ErrorKind.BAD_DESCRIPTOR && first == null) {
                    first = refused;
                }
            }
        }
        if (first != null) {
            throw first;
        }
    }
}
