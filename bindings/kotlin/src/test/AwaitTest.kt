package io.github.h3xc4t.charon.kotlin

import io.github.h3xc4t.charon.CharonException
import io.github.h3xc4t.charon.Engine
import io.github.h3xc4t.charon.ErrorKind
import io.github.h3xc4t.charon.Location
import io.github.h3xc4t.charon.OpenMode
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.yield
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.Timeout
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Path
import java.time.Duration

private val HOUR = Duration.ofHours(1)

@Timeout(value = 30, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class AwaitTest {
    @Test
    fun files(
        @TempDir directory: Path,
    ) {
        Engine().use { engine ->
            runBlocking {
                val path = directory.resolve("file")
                engine.open(path, OpenMode.READ, OpenMode.WRITE, OpenMode.CREATE).use { file ->
                    assertEquals(3, file.write("one".encodeToByteArray(), 0).await())
                    val parts = (0L..2L).map { async { file.read(1, it).await() } }.awaitAll()
                    assertArrayEquals("one".encodeToByteArray(), parts.reduce(ByteArray::plus))
                }
                engine.open(path, OpenMode.READ).use { file ->
                    val refused = failureOf { file.write(ByteArray(1), 0).await() }
                    assertTrue(refused.osCode() != 0)
                }
            }
        }
    }

    private suspend fun failureOf(block: suspend () -> Any?): CharonException {
        try {
            val _ = block()
        } catch (failure: CharonException) {
            return failure
        }
        throw AssertionError("no failure")
    }

    @Test
    fun cancellationAtEachStage() {
        // One place, so that an operation that outlives its coroutine is noticed.
        Engine(Engine.Config(1, 1)).use { engine ->
            runBlocking(Dispatchers.Default) {
                repeat(300) { turn ->
                    val job = launch { engine.sleep(HOUR).await() }
                    if (turn % 3 == 1) yield()
                    if (turn % 3 == 2) delay(1)
                    job.cancelAndJoin()
                    engine.sleep(Duration.ZERO).await()
                }
            }
        }
    }

    @Test
    fun aCancelledOpenGivesItsPlaceBack(
        @TempDir directory: Path,
    ) {
        val place = Location.of(directory)
        Engine(Engine.Config(1, 1)).use { engine ->
            runBlocking(Dispatchers.Default) {
                repeat(300) { turn ->
                    val job =
                        launch {
                            val file = engine.openAt(place, OpenMode.READ).await()
                            file.close()
                        }
                    if (turn % 3 == 1) yield()
                    if (turn % 3 == 2) delay(1)
                    job.cancelAndJoin()
                    engine.openAt(place, OpenMode.READ).await().close()
                }
            }
        }
    }

    @Test
    fun cancellationTellsWhatTheOperationDid() {
        Engine().use { engine ->
            runBlocking {
                var seen: CancellationException? = null
                val job =
                    launch(start = CoroutineStart.UNDISPATCHED) {
                        try {
                            engine.sleep(HOUR).await()
                        } catch (cancelled: CancellationException) {
                            seen = cancelled
                            throw cancelled
                        }
                    }
                job.cancelAndJoin()
                val failure = seen?.suppressedExceptions?.single() as CharonException
                assertEquals(ErrorKind.CANCELED, failure.kind())
            }
        }
    }

    @Test
    fun timeout() {
        Engine().use { engine ->
            runBlocking { assertNull(withTimeoutOrNull(5) { engine.sleep(HOUR).await() }) }
        }
    }
}
