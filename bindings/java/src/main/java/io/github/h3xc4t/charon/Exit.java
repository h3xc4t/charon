package io.github.h3xc4t.charon;

/**
 * How a child process ended.
 *
 * @param code the exit code, or 0 if a signal ended it
 * @param signal the system's number of the signal that ended it, or 0
 */
public record Exit(int code, int signal) {}
