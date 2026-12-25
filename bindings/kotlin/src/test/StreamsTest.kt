package io.github.h3xc4t.charon.kotlin

import io.github.h3xc4t.charon.Address
import io.github.h3xc4t.charon.Direction
import io.github.h3xc4t.charon.Engine
import io.github.h3xc4t.charon.Socket
import io.github.h3xc4t.charon.SocketKind
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.fold
import kotlinx.coroutines.flow.take
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.Timeout
import java.net.InetAddress
import java.net.InetSocketAddress

@Timeout(value = 30, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class StreamsTest {
    private suspend fun listen(engine: Engine): Socket {
        val listener = engine.socket(Address.Family.IPV4, SocketKind.STREAM).await()
        listener.bind(Address.Ip(InetSocketAddress(InetAddress.ofLiteral("127.0.0.1"), 0))).await()
        listener.listen(64).await()
        return listener
    }

    private suspend fun connect(
        engine: Engine,
        listener: Socket,
    ): Socket {
        val client = engine.socket(Address.Family.IPV4, SocketKind.STREAM).await()
        client.connect(listener.localAddress()).await()
        return client
    }

    @Test
    fun allItemsInOrder() {
        Engine(Engine.Config().withStreams(8, 1024)).use { engine ->
            runBlocking {
                val listener = listen(engine)
                val clients = List(40) { connect(engine, listener) }
                val servers =
                    listener
                        .acceptStream()
                        .consumeAsFlow()
                        .take(clients.size)
                        .toList()
                // Nothing uses it any more.
                listener.close()

                val sent = ByteArray(200_000) { (it % 251).toByte() }
                val name = clients[0].localAddress()
                val server = servers.first { it.peerAddress() == name }
                val writing =
                    launch {
                        var done = 0
                        while (done < sent.size) {
                            val rest = sent.copyOfRange(done, sent.size)
                            done += clients[0].file().write(rest).await()
                        }
                        clients[0].shutdown(Direction.SEND).await()
                    }
                val received =
                    server.receiveStream().consumeAsFlow().fold(ArrayList<Byte>()) { all, part ->
                        if (all.size % 5 == 0) delay(1)
                        all.apply { val _ = addAll(part.asList()) }
                    }
                writing.join()
                assertArrayEquals(sent, received.toByteArray())
            }
        }
    }

    @Test
    fun cancellationClosesAStream() {
        Engine().use { engine ->
            runBlocking {
                val listener = listen(engine)
                val collecting =
                    launch { listener.acceptStream().consumeAsFlow().collect { it.close() } }
                val client = connect(engine, listener)
                assertEquals(0, client.receive(1).await().size)
                collecting.cancelAndJoin()
                listener.close()
            }
        }
    }
}
