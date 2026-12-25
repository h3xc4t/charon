package io.github.h3xc4t.charon;

import io.github.h3xc4t.charon.internal.Native;

import org.jspecify.annotations.Nullable;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Function;

/**
 * One operation that gives many items, in the order in which they arrived. Close it.
 *
 * <p>A program that takes no items stops the operation for a while, so few wait in memory.
 *
 * {@snippet :
 * try (ItemStream<Socket> connections = listener.acceptStream()) {
 *     for (Socket socket; (socket = connections.next().join()) != null; ) {
 *         serve(socket);
 *     }
 * }
 * }
 *
 * @param <T> the item
 */
public final class ItemStream<T> implements AutoCloseable {
    /** How many items wait before the engine stops the stream. */
    static final int WINDOW = 16;

    private final Engine engine;
    private final Function<Native.Completion, T> item;
    private final CompletableFuture<@Nullable Void> end = new CompletableFuture<>();
    private final ReentrantLock lock = new ReentrantLock();
    // While somebody waits there are no items.
    private final ArrayDeque<T> items = new ArrayDeque<>();
    private final ArrayDeque<CompletableFuture<@Nullable T>> waiting = new ArrayDeque<>();
    private long number;
    private boolean started;
    private int taken;
    private boolean closed;
    private boolean ended;
    // Why it ended, until somebody was told.
    private @Nullable Throwable failure;

    ItemStream(Engine engine, Function<Native.Completion, T> item) {
        this.engine = engine;
        this.item = item;
    }

    void started(long operation) {
        boolean broken;
        lock.lock();
        try {
            number = operation;
            started = true;
            broken = failure != null && !ended;
        } finally {
            lock.unlock();
        }
        if (broken) {
            engine.cancel(operation);
        }
    }

    /**
     * Takes an item. The future gives null at the end, and fails with a {@link CharonException} if
     * the stream failed, once.
     *
     * <p>An item goes to the oldest future that is not done. So a future that a timeout ended loses
     * no item. Dependent actions run as those of an {@link Operation} do.
     */
    public CompletableFuture<@Nullable T> next() {
        T found;
        long credit = 0;
        lock.lock();
        try {
            T first = items.poll();
            if (first == null) {
                CompletableFuture<@Nullable T> future = new CompletableFuture<>();
                if (!closed && !ended) {
                    waiting.addLast(future);
                } else {
                    finish(future);
                }
                return future;
            }
            found = first;
            credit = credit();
        } finally {
            lock.unlock();
        }
        grant(credit);
        return CompletableFuture.completedFuture(found);
    }

    /** Ends a future. The caller has the lock, so nothing may depend on the future yet. */
    private void finish(CompletableFuture<@Nullable T> future) {
        Throwable why = closed ? null : failure;
        failure = null;
        boolean _ = why == null ? future.complete(null) : future.completeExceptionally(why);
    }

    /** Notes that an item was taken. Returns the operation if it gets new credit, or else 0. */
    private long credit() {
        taken++;
        if (taken < WINDOW / 2 || !started) {
            return 0;
        }
        return number;
    }

    private void grant(long operation) {
        if (operation == 0) {
            return;
        }
        int count;
        lock.lock();
        try {
            count = taken;
            taken = 0;
        } finally {
            lock.unlock();
        }
        if (count == 0) {
            return;
        }
        try {
            engine.call(api -> api.streamCredit(operation, count));
        } catch (CharonException refused) {
            if (refused.kind() != ErrorKind.NOT_FOUND && refused.kind() != ErrorKind.CLOSED) {
                throw refused;
            }
            // It has ended, and needs none.
        }
    }

    /** Takes the item out of the completion. The returned action hands it over. */
    Runnable finish(Native.Completion completion) {
        if (!completion.more()) {
            CharonException why =
                    completion.outcome() == Native.COMPLETED ? null : Operation.failure(completion);
            return () -> end(why);
        }
        try {
            T found = item.apply(completion);
            return () -> give(found);
        } catch (Throwable error) {
            // Such as no memory for the data. The stream has lost an item, so it must end.
            return () -> fail(error);
        }
    }

    private void fail(Throwable error) {
        long operation;
        lock.lock();
        try {
            if (failure == null) {
                failure = error;
            }
            operation = started ? number : 0;
        } finally {
            lock.unlock();
        }
        if (operation != 0) {
            engine.cancel(operation);
        }
    }

    /** Hands an item over. Only the thread that delivers completions calls this. */
    private void give(T found) {
        while (true) {
            CompletableFuture<@Nullable T> future;
            lock.lock();
            try {
                future = closed ? null : waiting.poll();
                if (future == null && !closed) {
                    items.addLast(found);
                    return;
                }
            } finally {
                lock.unlock();
            }
            if (future == null) {
                Operation.close(found);
                return;
            }
            if (future.complete(found)) {
                long credit;
                lock.lock();
                try {
                    credit = credit();
                } finally {
                    lock.unlock();
                }
                grant(credit);
                return;
            }
        }
    }

    void end(@Nullable Throwable why) {
        List<CompletableFuture<@Nullable T>> left;
        Throwable told = null;
        lock.lock();
        try {
            ended = true;
            if (failure == null) {
                failure = why;
            }
            left = new ArrayList<>(waiting);
            waiting.clear();
            if (!left.isEmpty()) {
                told = failure;
                failure = null;
            }
        } finally {
            lock.unlock();
        }
        for (CompletableFuture<@Nullable T> future : left) {
            if (told == null) {
                boolean _ = future.complete(null);
            } else if (future.completeExceptionally(told)) {
                told = null;
            }
        }
        if (told != null) {
            // The futures had ended before.
            lock.lock();
            try {
                failure = told;
            } finally {
                lock.unlock();
            }
        }
        boolean _ = end.complete(null);
    }

    /**
     * Ends the operation, and closes sockets that nobody took. Futures that wait give null. The
     * returned future ends once nothing uses the file or socket any more.
     */
    public CompletableFuture<@Nullable Void> closeAsync() {
        List<T> dropped;
        List<CompletableFuture<@Nullable T>> left;
        boolean running;
        lock.lock();
        try {
            closed = true;
            running = !ended;
            dropped = new ArrayList<>(items);
            items.clear();
            left = new ArrayList<>(waiting);
            waiting.clear();
        } finally {
            lock.unlock();
        }
        if (running) {
            engine.cancel(number);
        }
        dropped.forEach(Operation::close);
        for (CompletableFuture<@Nullable T> future : left) {
            boolean _ = future.complete(null);
        }
        return end.copy();
    }

    /**
     * As {@link #closeAsync}, and waits for the end. On the thread that delivers completions it does
     * not wait.
     */
    @Override
    public void close() {
        CompletableFuture<@Nullable Void> ending = closeAsync();
        if (!engine.delivers()) {
            var _ = ending.join();
        }
    }
}
