package io.github.h3xc4t.charon.kotlin

import io.github.h3xc4t.charon.OpenFile
import io.github.h3xc4t.charon.Operation
import io.github.h3xc4t.charon.Socket
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import java.util.concurrent.CompletionException
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

/**
 * Waits for the operation without blocking a thread.
 *
 * Cancelling the coroutine cancels the operation, and this throws once that has ended. The
 * [CancellationException] then has the operation's [io.github.h3xc4t.charon.CharonException], which
 * tells what it did, among its suppressed exceptions. A result that came anyway is dropped, and a
 * file or socket is closed.
 */
public suspend fun <T> Operation<T>.await(): T =
    try {
        suspendCancellableCoroutine { waiter ->
            // `resume` does nothing for a waiter that is cancelled.
            onEnd({ waiter.resume(it) }, { waiter.resumeWithException(it) })
            waiter.invokeOnCancellation { val _ = cancel(true) }
        }
    } catch (cancelled: CancellationException) {
        val failure = withContext(NonCancellable) { failure() }
        if (failure != null) cancelled.addSuppressed(failure)
        throw cancelled
    }

/** Waits for an operation that has no result. */
@JvmName("awaitUnit")
public suspend fun Operation<Void?>.await() {
    val _ = this.await<Void?>()
}

/**
 * Waits for the end, whatever happens to the coroutine. Null if the operation succeeded. Nobody gets
 * its result, so a file or socket is closed.
 */
private suspend fun Operation<*>.failure(): Throwable? =
    suspendCancellableCoroutine { waiter ->
        onEnd(
            {
                when (it) {
                    is OpenFile -> it.close()
                    is Socket -> it.close()
                }
                waiter.resume(null)
            },
            { waiter.resume(it) },
        )
    }

private fun <T> Operation<T>.onEnd(
    succeeded: (T) -> Unit,
    failed: (Throwable) -> Unit,
) {
    val _ =
        whenComplete { value, error: Throwable? ->
            when (error) {
                null -> succeeded(value)
                is CompletionException -> failed(error.cause ?: error)
                else -> failed(error)
            }
        }
}
