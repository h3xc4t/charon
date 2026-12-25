package io.github.h3xc4t.charon;

/**
 * A child process that {@link Engine#spawn} started. Call {@link #await} or {@link #release} once
 * for each, or it stays a zombie on Unix.
 */
public final class Child {
    private final Engine engine;
    private final long number;
    private final long pid;

    Child(Engine engine, long number, long pid) {
        this.engine = engine;
        this.number = number;
        this.pid = pid;
    }

    /** Its number in the system. */
    public long pid() {
        return pid;
    }

    /**
     * Ends once the child has. While it runs, every other use of the child is refused with {@link
     * ErrorKind#BUSY}. Cancel it first, for example to end the child after some time.
     */
    public Operation<Exit> await() {
        return await(false);
    }

    /** As {@link #await}, but the child must still be waited for. */
    public Operation<Exit> observe() {
        return await(true);
    }

    private Operation<Exit> await(boolean observe) {
        return engine.run(
                (api, tag) -> api.waitChild(number, observe, tag),
                completion -> new Exit((int) completion.value(), (int) completion.second()));
    }

    /** Ends the child at once. It must still be waited for. */
    public void kill() {
        signal(Signal.KILL);
    }

    /** Sends a signal. The child must still be waited for. */
    public void signal(Signal signal) {
        engine.call(api -> api.signalChild(number, signal.number));
    }

    /** Forgets the child, which runs on. */
    public void release() {
        engine.call(api -> api.signalChild(number, 0));
    }

    /** Ends a child that nobody takes. */
    void end() {
        kill();
        Operation<Exit> _ = await();
    }
}
