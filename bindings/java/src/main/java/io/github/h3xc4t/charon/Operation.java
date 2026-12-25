package io.github.h3xc4t.charon;

import io.github.h3xc4t.charon.internal.Native;

import org.jspecify.annotations.Nullable;

import java.util.concurrent.CompletableFuture;
import java.util.function.Function;

/**
 * An accepted operation. It fails with a {@link CharonException}.
 *
 * <p>Dependent actions run on the thread that delivers all completions of the engine, unless they
 * are added with an {@code Async} method. An action that takes long or waits must be.
 *
 * @param <T> the result
 */
public final class Operation<T extends @Nullable Object> extends CompletableFuture<T> {
    private final Engine engine;
    private final Function<Native.Completion, T> result;
    private volatile long number;

    Operation(Engine engine, Function<Native.Completion, T> result) {
        this.engine = engine;
        this.result = result;
    }

    void started(long number) {
        this.number = number;
    }

    /**
     * Asks the engine to stop the operation. The result then tells what happened, because it may
     * have ended first. So this future is never in the state "cancelled".
     *
     * @return false
     */
    @Override
    public boolean cancel(boolean mayInterruptIfRunning) {
        if (!isDone()) {
            engine.cancel(number);
        }
        return false;
    }

    /** Closes a result that nobody takes. */
    private static void close(@Nullable Object result) {
        switch (result) {
            case OpenFile file -> file.close();
            case Socket socket -> socket.close();
            case Pipe pipe -> pipe.close();
            case null, default -> {}
        }
    }

    /** Takes the result out of the completion. The returned action hands it over. */
    Runnable finish(Native.Completion completion) {
        try {
            if (completion.outcome() == Native.COMPLETED) {
                T value = result.apply(completion);
                return () -> {
                    if (!complete(value)) {
                        // Someone completed this future first, such as a timeout.
                        close(value);
                    }
                };
            }
            if (completion.value() != 0) {
                // A canceled operation can still have opened its file, socket or pipe.
                new OpenFile(engine, completion.value()).close();
                if (completion.second() != 0) {
                    new OpenFile(engine, completion.second()).close();
                }
            }
            ErrorKind kind =
                    completion.outcome() == Native.CANCELED
                            ? ErrorKind.CANCELED
                            : ErrorKind.of(completion.kind());
            CharonException failure =
                    new CharonException(
                            kind,
                            completion.osCode(),
                            Effect.of(completion.effect()),
                            completion.transferred(),
                            completion.lost());
            return () -> {
                boolean _ = completeExceptionally(failure);
            };
        } catch (Throwable error) {
            // Such as no memory for the data. The other operations go on.
            return () -> {
                boolean _ = completeExceptionally(error);
            };
        }
    }
}
