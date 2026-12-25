package io.github.h3xc4t.charon;

import io.github.h3xc4t.charon.internal.Native;

import org.jspecify.annotations.Nullable;

import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * A program to start. The child gets only what is named here, unlike with {@link ProcessBuilder}.
 *
 * @param program its path, which is not looked up in {@code PATH}
 * @param arguments those after the name of the program itself
 * @param environment the variables of the child
 * @param inheritEnvironment gives the child the variables of this process too
 * @param directory where the child starts, for which the program's path must not be relative, or null
 *     for the directory of this process
 * @param input the standard input, or null for the null device. The engine closes the three files
 *     here once the operation has started.
 * @param output the standard output, or null
 * @param error the standard error, which may be the same file as {@code output}, or null
 */
public record Command(
        String program,
        List<String> arguments,
        Map<String, String> environment,
        boolean inheritEnvironment,
        @Nullable String directory,
        @Nullable OpenFile input,
        @Nullable OpenFile output,
        @Nullable OpenFile error) {
    /** Copies the lists. */
    public Command {
        arguments = List.copyOf(arguments);
        environment = Map.copyOf(environment);
    }

    /** A program with an empty environment and the null device. */
    public static Command of(String program, String... arguments) {
        return new Command(
                program, Arrays.asList(arguments), Map.of(), false, null, null, null, null);
    }

    /** The same with these variables, and those of this process if {@code inherit}. */
    public Command withEnvironment(Map<String, String> variables, boolean inherit) {
        return new Command(
                program, arguments, variables, inherit, directory, input, output, error);
    }

    /** The same in this directory. */
    public Command withDirectory(String start) {
        return new Command(
                program, arguments, environment, inheritEnvironment, start, input, output, error);
    }

    /** The same with these files, or null for the null device. */
    public Command withFiles(
            @Nullable OpenFile in, @Nullable OpenFile out, @Nullable OpenFile errors) {
        return new Command(
                program, arguments, environment, inheritEnvironment, directory, in, out, errors);
    }

    Native.Command numbers() {
        if (environment.keySet().stream().anyMatch(name -> name.indexOf('=', 1) >= 0)) {
            throw new CharonException(ErrorKind.INVALID_INPUT, 0);
        }
        long[] files =
                Stream.of(number(input), number(output), number(error))
                        .mapToLong(Long::longValue)
                        .toArray();
        return new Native.Command(
                program,
                block(arguments.stream()),
                block(
                        environment.entrySet().stream()
                                .map(entry -> entry.getKey() + "=" + entry.getValue())),
                inheritEnvironment,
                directory == null ? "" : directory,
                files);
    }

    private static long number(@Nullable OpenFile file) {
        return file == null ? 0 : file.number;
    }

    /** Each text with a zero character after it. */
    private static String block(Stream<String> texts) {
        return texts.map(
                        text -> {
                            if (text.indexOf('\0') >= 0) {
                                throw new CharonException(ErrorKind.INVALID_INPUT, 0);
                            }
                            return text + "\0";
                        })
                .collect(Collectors.joining());
    }
}
