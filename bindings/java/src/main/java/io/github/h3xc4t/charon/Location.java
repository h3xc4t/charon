package io.github.h3xc4t.charon;

import io.github.h3xc4t.charon.internal.Native;

import org.jspecify.annotations.Nullable;

import java.nio.file.Path;

/**
 * A path, which starts at an open directory or at the current one.
 *
 * @param directory the open directory, or null
 * @param path the path
 */
public record Location(@Nullable OpenFile directory, Path path) {
    /** A path that starts at the current directory if it is relative. */
    public static Location of(Path path) {
        return new Location(null, path);
    }

    Native.At at() {
        return new Native.At(directory == null ? 0 : directory.number, path.toString());
    }
}
