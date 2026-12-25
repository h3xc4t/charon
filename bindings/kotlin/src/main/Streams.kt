package io.github.h3xc4t.charon.kotlin

import io.github.h3xc4t.charon.ItemStream
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import java.util.concurrent.CompletableFuture
import kotlin.coroutines.resumeWithException

/**
 * The items as a flow, to collect once. The end of the collection closes the stream, and returns once
 * nothing uses the file or socket any more.
 *
 * A socket belongs to the collector as soon as it gets it. An operator that drops items, or that
 * holds them in a buffer, must close them.
 */
public fun <T : Any> ItemStream<T>.consumeAsFlow(): Flow<T> =
    flow {
        try {
            while (true) emit(next().item() ?: break)
        } finally {
            withContext(NonCancellable) { val _ = closeAsync().item() }
        }
    }

/** Waits for an item. Nobody gets the item of a cancelled coroutine, so a socket is closed. */
private suspend fun <T : Any> CompletableFuture<T?>.item(): T? =
    suspendCancellableCoroutine { waiter ->
        onEnd(
            { waiter.resume(it) { _, late, _ -> (late as? AutoCloseable)?.close() } },
            { waiter.resumeWithException(it) },
        )
    }
