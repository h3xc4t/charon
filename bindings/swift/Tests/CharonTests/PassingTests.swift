#if !os(Windows)
    import Foundation
    import Testing

    @testable import Charon

    @Suite(.timeLimit(.minutes(1)), .serialized) struct PassingTests {
        private func pair() async throws -> (Engine, Socket, Socket) {
            var config = Config()
            config.quirks = [.recvHandlesLateCloexec, .unixPathConnectMayBlock]
            let engine = try Engine(config)
            // A relative path, because the system limits its length.
            let path = "passing.socket"
            try? FileManager.default.removeItem(atPath: path)
            let listener = try await engine.socket(.unix, .stream)
            let client = try await engine.socket(.unix, .stream)
            try await listener.bind(to: .unix(path))
            try await listener.listen()
            try await client.connect(to: .unix(path))
            try FileManager.default.removeItem(atPath: path)
            return (engine, client, try await listener.accept())
        }

        @Test func filesAndSocketsArrive() async throws {
            let (engine, client, server) = try await pair()
            let (reader, writer) = try await engine.pipe()
            try await client.sendFiles([writer, client.file], marker: 200)
            try await writer.close()
            let received = try #require(try await server.receiveFiles())
            #expect(received.marker == 200 && received.files.count == 2)
            #expect(try await received.files[0].write(Array("hello".utf8)) == 5)
            #expect(try await reader.read(9) == Array("hello".utf8))
            try await received.files[0].close()
            #expect(try await reader.read(9) == [])
            try await Socket(received.files[1]).shutdown(.send)
            #expect(try await server.receiveFiles() == nil)
        }

        @Test func refusals() async throws {
            let (_, client, server) = try await pair()
            try await client.sendFiles([client.file, client.file])
            await #expect(throws: CharonError.self) { try await server.receiveFiles(upTo: 1) }
            await #expect(throws: CharonError.self) { try await client.sendFiles([]) }
            await #expect(throws: CharonError.self) { try await server.receiveFiles(upTo: 17) }
            let waiting = Task { try await server.receiveFiles() }
            waiting.cancel()
            await #expect(throws: (any Error).self) { try await waiting.value }
        }
    }
#endif
