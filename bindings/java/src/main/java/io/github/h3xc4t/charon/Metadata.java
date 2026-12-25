package io.github.h3xc4t.charon;

import io.github.h3xc4t.charon.internal.Native;

import org.jspecify.annotations.Nullable;

import java.time.Instant;

/**
 * What the system told about a file. What it did not tell is null.
 *
 * @param kind what it is
 * @param permissions the permission bits
 * @param links the number of names
 * @param size the size in bytes
 * @param inode its number in the file system, without a sign
 * @param modified the last change of the content
 */
public record Metadata(
        @Nullable FileKind kind,
        @Nullable Integer permissions,
        @Nullable Integer links,
        @Nullable Long size,
        @Nullable Long inode,
        @Nullable Instant modified) {
    static Metadata of(Native.Completion completion) {
        Native.Found found = completion.metadata();
        return new Metadata(
                found.has(1) ? FileKind.of(found.kind()) : null,
                found.has(2) ? found.permissions() : null,
                found.has(8) ? found.links() : null,
                found.has(4) ? found.size() : null,
                found.has(16) ? found.inode() : null,
                found.has(32) ? Instant.ofEpochSecond(found.seconds(), found.nanoseconds()) : null);
    }
}
