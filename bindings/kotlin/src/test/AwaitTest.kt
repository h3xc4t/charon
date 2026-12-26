package io.github.h3xc4t.charon.kotlin

import io.github.h3xc4t.charon.Address
import io.github.h3xc4t.charon.CharonException
import io.github.h3xc4t.charon.Direction
import io.github.h3xc4t.charon.Effect
import io.github.h3xc4t.charon.Engine
import io.github.h3xc4t.charon.ErrorKind
import io.github.h3xc4t.charon.Location
import io.github.h3xc4t.charon.OpenFile
import io.github.h3xc4t.charon.OpenMode
import io.github.h3xc4t.charon.Quirk
import io.github.h3xc4t.charon.SocketKind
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
import java.net.InetAddress
import java.nio.file.Files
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

    @Test
    fun aFailedTransferTellsWhatIsLost(
        @TempDir directory: Path,
    ) {
        val path = Files.createFile(directory.resolve("file"))
        Engine(Engine.Config().with(Quirk.POOL_MAY_WAIT)).use { engine ->
            runBlocking {
                engine.open(path, OpenMode.READ).use { file ->
                    engine.pipe().await().use { pipe ->
                        val gone = "gone".encodeToByteArray()
                        assertEquals(4, pipe.writer().write(gone).await())
                        val failure =
                            failureOf {
                                file
                                    .transfer(0, pipe.reader(), OpenFile.CURRENT_POSITION, 4)
                                    .await()
                            }
                        assertEquals(0, failure.transferred())
                        // A system that moves the bytes itself refuses before it takes them.
                        if (failure.effect() == Effect.NONE) {
                            assertEquals(0, failure.lost())
                            assertArrayEquals(gone, pipe.reader().read(9).await())
                        } else {
                            assertEquals(Effect.PARTIAL_LOSS, failure.effect())
                            assertEquals(4, failure.lost())
                        }
                    }
                }
            }
        }
    }

    @Test
    fun sockets() {
        Engine().use { engine ->
            runBlocking {
                val listener = engine.socket(Address.Family.IPV6, SocketKind.STREAM).await()
                listener.bind(Address.of(InetAddress.getByName("::1"), 0)).await()
                listener.listen(8).await()
                // A cancelled wait must not take the connection.
                val abandoned =
                    launch(start = CoroutineStart.UNDISPATCHED) {
                        val _ = listener.accept().await()
                    }
                abandoned.cancelAndJoin()
                val accepted = async { listener.accept().await() }
                val client = engine.socket(Address.Family.IPV6, SocketKind.STREAM).await()
                client.connect(listener.localAddress()).await()
                val server = accepted.await()
                val hello = "hello".encodeToByteArray()
                assertEquals(5, client.file().write(hello).await())
                assertArrayEquals(hello, server.receive(100).await())
                client.shutdown(Direction.SEND).await()
                assertEquals(0, server.receive(100).await().size)
                listOf(server, client, listener).forEach { it.close() }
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
    fun cancellationRacesWithTheEnd() {
        Engine(Engine.Config(1, 1)).use { engine ->
            runBlocking(Dispatchers.Default) {
                repeat(200) { turn ->
                    val job =
                        launch(start = CoroutineStart.UNDISPATCHED) {
                            engine.sleep(Duration.ofNanos(turn * 1000L)).await()
                        }
                    job.cancelAndJoin()
                    // Its place is free again.
                    engine.sleep(Duration.ZERO).await()
                }
            }
        }
    }

    @Test
    fun aCancelledPipeGivesItsPlacesBack() {
        Engine(Engine.Config(2, 1)).use { engine ->
            runBlocking(Dispatchers.Default) {
                repeat(300) { turn ->
                    val job = launch { engine.pipe().await().close() }
                    if (turn % 3 == 1) yield()
                    if (turn % 3 == 2) delay(1)
                    job.cancelAndJoin()
                    engine.pipe().await().close()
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
