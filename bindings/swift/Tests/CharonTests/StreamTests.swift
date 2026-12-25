import Testing

@testable import Charon

@Suite(.timeLimit(.minutes(1))) struct StreamTests {
    private func listen(_ engine: Engine) async throws -> (Socket, SocketAddress) {
        let listener = try await engine.socket(.ipv4, .stream, .reuseAddress)
        try await listener.bind(to: .ipv4([127, 0, 0, 1], port: 0))
        try await listener.listen(backlog: 64)
        return (listener, try listener.localAddress())
    }

    private func connect(_ engine: Engine, _ address: SocketAddress) async throws -> Socket {
        let client = try await engine.socket(.ipv4, .stream)
        try await client.connect(to: address)
        return client
    }

    private func engine() throws -> Engine {
        var config = Config()
        config.streamBuffers = 8
        config.streamBufferSize = 1024
        return try Engine(config)
    }

    @Test func allItemsInOrder() async throws {
        let engine = try engine()
        let (listener, address) = try await listen(engine)
        // More than wait for the program.
        var clients: [Socket] = []
        for _ in 0..<40 { clients.append(try await connect(engine, address)) }
        var servers: [Socket] = []
        let connections = try listener.acceptStream()
        for try await server in connections {
            servers.append(server)
            if servers.count == clients.count { break }
        }
        await connections.end()
        #expect(try await connections.makeAsyncIterator().next() == nil)
        try await listener.close()

        let sent = (0..<200_000).map { UInt8(truncatingIfNeeded: $0 % 251) }
        let client = clients[0]
        let writing = Task {
            var rest = sent[...]
            while !rest.isEmpty { rest = rest.dropFirst(try await client.file.write(Array(rest))) }
            try await client.shutdown(.send)
        }
        // The connections are taken in any order.
        let name = try client.localAddress()
        let server = try #require(try servers.first { try $0.peerAddress() == name })
        var received: [UInt8] = []
        for try await part in try server.receiveStream() {
            received += part
            if received.count % 5 == 0 { try await Task.sleep(for: .milliseconds(1)) }
        }
        try await writing.value
        #expect(received == sent)
        await engine.close()
    }

    @Test func cancellationEndsAStream() async throws {
        let engine = try engine()
        let (reader, writer) = try await engine.pipe()
        #expect(try await writer.write(Array("pipe".utf8)) == 4)
        let parts = try reader.readStream()
        let reading = Task { () async -> ([[UInt8]], CharonError.Kind?) in
            var found: [[UInt8]] = []
            do throws(CharonError) {
                while let part = try await parts.makeAsyncIterator().next() { found.append(part) }
            } catch {
                return (found, error.kind)
            }
            return (found, nil)
        }
        try await Task.sleep(for: .milliseconds(20))
        reading.cancel()
        let (found, error) = await reading.value
        #expect(found == [Array("pipe".utf8)] && error == .canceled)
        try await reader.close()

        // The end of the engine ends a stream that somebody waits for.
        let (last, _) = try await engine.pipe()
        let rest = try last.readStream()
        let waiting = Task { try? await rest.makeAsyncIterator().next() }
        try await Task.sleep(for: .milliseconds(5))
        await engine.close()
        #expect(await waiting.value == nil)
    }

    @Test func connectionsThatNobodyTakesAreClosed() async throws {
        let engine = try Engine()
        let (listener, address) = try await listen(engine)
        var clients: [Socket] = []
        do {
            let dropped = try listener.acceptStream()
            for _ in 0..<4 { clients.append(try await connect(engine, address)) }
            try await Task.sleep(for: .milliseconds(20))
            _ = consume dropped
        }
        for client in clients { #expect(try await client.receive(1) == []) }
        do throws(CharonError) {
            _ = try listener.receiveStream()
            Issue.record("no error")
        } catch {
            #expect(error.kind == .invalidInput)
        }
        await engine.close()
    }
}
