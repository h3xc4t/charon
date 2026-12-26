import Foundation
import Testing

@testable import Charon

private func expect<T>(
    _ kind: CharonError.Kind, _ body: () async throws(CharonError) -> T,
    at place: SourceLocation = #_sourceLocation
) async {
    do throws(CharonError) {
        _ = try await body()
        Issue.record("no error", sourceLocation: place)
    } catch {
        #expect(error.kind == kind, sourceLocation: place)
    }
}

@Suite(.timeLimit(.minutes(1))) struct EngineTests {
    @Test func settings() async throws {
        var config = Config()
        config.quirks = [.dnsMayBlock, .poolMayWait]
        config.backends = [.linuxEpoll, .darwinKqueue, .bsdKqueue, .winIocp]
        config.ringEntries = 8
        config.elasticWorkers = 2
        config.elasticIdle = .nanoseconds(1)
        let engine = try Engine(config)
        // Only the workers and io_uring can open a file.
        await expect(.unsupported) { () async throws(CharonError) in try await engine.open(".") }
        await engine.close()
        config.elasticIdle = .seconds(-1)
        await expect(.invalidInput) { () throws(CharonError) in try Engine(config) }
    }

    @Test func files() async throws {
        let path = NSTemporaryDirectory() + "charon-swift-\(UUID().uuidString)"
        defer { try? FileManager.default.removeItem(atPath: path) }
        let engine = try Engine()
        #expect(try engine.supports("Read"))
        await expect(.notFound) { () throws(CharonError) in try engine.supports("read") }
        await expect(.notFound) { () async throws(CharonError) in try await engine.open(path) }
        let file = try await engine.open(path, [.read, .write, .create, .exclusive])
        #expect(try await file.write(Array("carried across".utf8), at: 0) == 14)
        #expect(try await file.read(100, at: 8) == Array("across".utf8))
        #expect(try await file.read(100, at: 1000) == [])
        #expect(try await file.write([], at: 0) == 0)
        await expect(.invalidInput) { () async throws(CharonError) in try await file.read(-1, at: 0)
        }
        try await file.close()
        await expect(.badDescriptor) { () async throws(CharonError) in try await file.read(1, at: 0)
        }
        await expect(.alreadyExists) { () async throws(CharonError) in
            try await engine.open(path, [.write, .create, .exclusive])
        }
        await expect(.invalidInput) { () async throws(CharonError) in try await engine.open("a\0b")
        }
        await engine.close()
    }

    @Test func vectored() async throws {
        let path = NSTemporaryDirectory() + "charon-swift-\(UUID().uuidString)"
        defer { try? FileManager.default.removeItem(atPath: path) }
        let engine = try Engine()
        let file = try await engine.open(path, [.read, .write, .create])
        #expect(try await file.writeVectored([Array("one".utf8), Array("two".utf8)], at: 0) == 6)
        let parts = try await file.readVectored([4, 9, 1], at: 0)
        #expect(parts == [Array("onet".utf8), Array("wo".utf8), []])
        for parts in [[], [[UInt8]](repeating: [1], count: 17), [[1], []]] {
            await expect(.invalidInput) { () async throws(CharonError) in
                try await file.writeVectored(parts, at: 0)
            }
        }
        #expect(try file.directAlignment() == nil)
        if try engine.supports("CopyFileRange") {
            #expect(try await file.copyRange(3, from: file, at: 0, to: 10) == 3)
        } else {
            await expect(.unsupported) { () async throws(CharonError) in
                try await file.copyRange(3, from: file, at: 0, to: 10)
            }
        }
        #expect(try await file.transfer(3, from: file, at: 0, to: 10) == 3)
        try await file.close()
        await expect(.badDescriptor) { () throws(CharonError) in try file.directAlignment() }
        await engine.close()
    }

    @Test func aFailedTransferTellsWhatIsLost() async throws {
        let path = NSTemporaryDirectory() + "charon-swift-\(UUID().uuidString)"
        defer { try? FileManager.default.removeItem(atPath: path) }
        var config = Config()
        config.quirks = .poolMayWait
        let engine = try Engine(config)
        try await engine.open(path, [.write, .create]).close()
        let file = try await engine.open(path, [.read])
        let (reader, writer) = try await engine.pipe()
        #expect(try await writer.write(Array("gone".utf8)) == 4)
        do throws(CharonError) {
            _ = try await file.transfer(4, from: reader, to: 0)
            Issue.record("no error")
        } catch {
            #expect(error.transferred == 0)
            // A system that moves the bytes itself refuses before it takes them.
            if error.effect == CharonError.Effect.none {
                #expect(error.lost == 0)
                #expect(try await reader.read(9) == Array("gone".utf8))
            } else {
                #expect(error.effect == .partialLoss && error.lost == 4)
            }
        }
        await engine.close()
    }

    @Test func sockets() async throws {
        let engine = try Engine()
        let listener = try await engine.socket(.ipv4, .stream, .reuseAddress)
        try await listener.bind(to: .ipv4([127, 0, 0, 1], port: 0))
        try await listener.listen()
        let address = try listener.localAddress()
        let client = try await engine.socket(.ipv4, .stream, [.noDelay, .keepAlive])
        await expect(.notConnected) { () throws(CharonError) in try client.peerAddress() }
        try await client.connect(to: address)
        let server = try await listener.accept()
        #expect(try server.peerAddress() == client.localAddress())

        let hello = Array("hello".utf8)
        let sent =
            try engine.supports("Send")
            ? try await client.send(hello) : try await client.file.write(hello)
        #expect(sent == 5)
        if try engine.supports("PollReady") {
            #expect(try await server.file.poll(for: .read).contains(.read))
        }
        #expect(try await server.receive(100) == hello)
        try await client.shutdown(.send)
        #expect(try await server.receive(100).isEmpty)

        let waiting = Task { try await listener.accept() }
        try await Task.sleep(for: .milliseconds(5))
        waiting.cancel()
        await #expect(throws: CharonError.self) { _ = try await waiting.value }

        let long = SocketAddress.unix(String(repeating: "a", count: 109))
        await expect(.invalidInput) { () async throws(CharonError) in
            try await client.connect(to: long)
        }
        await expect(.invalidInput) { () async throws(CharonError) in
            try await client.connect(to: .ipv4([1], port: 1))
        }
        try await client.close()
        try await server.close()
        try await listener.close()
        await engine.close()
    }

    @Test func zeroCopySends() async throws {
        var config = Config()
        config.quirks = [.copyZeroCopySend]
        let engine = try Engine(config)
        let socket = try await engine.socket(.ipv4, .datagram)
        try await socket.bind(to: .ipv4([127, 0, 0, 1], port: 0))
        let own = try socket.localAddress()
        let bytes = Array("hello".utf8)
        try await socket.sendZeroCopy(bytes, to: own)
        #expect(try await socket.receiveDatagram(9).data == bytes)
        try await socket.connect(to: own)
        try await socket.sendZeroCopy(bytes, to: nil)
        #expect(try await socket.receiveDatagram(9).data == bytes)
        #expect(try await socket.sendZeroCopy(bytes) == 5)
        #expect(try await socket.receiveDatagram(9).data == bytes)
    }

    @Test func datagramsNamesAndOptions() async throws {
        var config = Config()
        config.quirks = .dnsMayBlock
        let engine = try Engine(config)
        let found = try await engine.resolve("127.0.0.1", port: 7)
        #expect(found.first == .ipv4([127, 0, 0, 1], port: 7))
        await expect(.invalidInput) { () async throws(CharonError) in
            try await engine.resolve("a", family: .unix)
        }

        let stream = try await engine.socket(.ipv4)
        try await stream.set(.ttl, to: 9)
        try await stream.set(.receiveLow, to: 2)
        await expect(.invalidInput) { () async throws(CharonError) in
            try await stream.set(.congestion, to: "")
        }
        #if os(Linux)
            try await stream.set(.congestion, to: "cubic")
        #else
            await expect(.unsupported) { () async throws(CharonError) in
                try await stream.set(.tcpStack, to: "freebsd")
            }
        #endif
        try await stream.set(.linger, to: Socket.lingerOff)
        await expect(.invalidInput) { () async throws(CharonError) in
            try await stream.set(.ttl, to: 256)
        }

        let probes = Socket.Setting.number(.keepAliveCount, 4)
        try await engine.socket(.ipv4, settings: [probes, .number(.noDelay, 1)]).close()
        #if os(Linux)
            try await engine.socket(.ipv4, settings: [.name(.device, "lo")]).close()
        #else
            await expect(.unsupported) { () async throws(CharonError) in
                try await engine.socket(.ipv4, settings: [.name(.device, "lo")])
            }
        #endif
        let refused: [[Socket.Setting]] = [
            [probes, probes], [.number(.multicastTtl, 256)], [.name(.device, "")],
            [.multicastGroup(address: [10, 1, 2, 3])], [.multicastGroup(address: [])],
        ]
        for settings in refused {
            await expect(.invalidInput) { () async throws(CharonError) in
                try await engine.socket(.ipv4, settings: settings)
            }
        }
        let group = Socket.Setting.multicastGroup(address: [239, 1, 2, 3], interface: 0x7f00_0001)
        try await engine.socket(.ipv4, .datagram, settings: [group]).close()

        let reports: [Socket.Option] = [
            .reportHopLimit, .reportTrafficClass, .reportTimestamp, .reportDestination,
        ]
        let receiver = try await engine.socket(
            .ipv4, .datagram, settings: reports.map { .number($0, 1) })
        try await receiver.bind(to: .ipv4([127, 0, 0, 1], port: 0))
        var from: [Socket.Setting] = [.number(.ttl, 9)]
        #if os(Linux)
            from.append(.number(.transmitReports, 1))
        #endif
        let sender = try await engine.socket(.ipv4, .datagram, settings: from)
        var how = Socket.SendDetails()
        how.source = .ipv4([127, 0, 0, 1], port: 0)
        try await sender.send([1, 2, 3], to: receiver.localAddress(), how)
        let message = try await receiver.receiveDatagram(9)
        #expect(message.data == [1, 2, 3] && message.details.hopLimit == 9)
        #expect(message.details.trafficClass == 0 && message.details.segmentSize == 0)
        #expect(message.details.destination == how.source)
        #expect((message.details.timestamp ?? 0) > 1_700_000_000_000_000_000)
        #if os(Linux)
            let report = try await sender.receiveTransmitReport()
            #expect(report?.id == 0 && (report?.time ?? 0) > 1_700_000_000_000_000_000)
        #else
            await expect(.unsupported) { () async throws(CharonError) in
                try await sender.receiveTransmitReport()
            }
        #endif
        how = Socket.SendDetails()
        how.interface = 1
        await expect(.invalidInput) { [how] () async throws(CharonError) in
            try await sender.send([], to: nil, how)
        }
        try await receiver.close()
        try await sender.close()

        let socket = try await engine.socket(.ipv4, .datagram)
        try await socket.bind(to: .ipv4([127, 0, 0, 1], port: 0))
        let own = try socket.localAddress()
        try await socket.send(Array("hello".utf8), to: own)
        let cut = try await socket.receiveDatagram(2)
        #expect(cut.data == Array("he".utf8) && cut.sender == own && cut.isTruncated)
        #expect(cut.details.hopLimit == nil && cut.details.destination == nil)
        try await socket.connect(to: own)
        try await socket.send([], to: nil)
        #expect(try await socket.receiveDatagram(2).data.isEmpty)
        await engine.close()
    }

    @Test func pipes() async throws {
        var config = Config()
        config.capacity = 4
        config.quirks = .poolMayWait
        let engine = try Engine(config)
        // More often than there are places.
        for _ in 0..<100 {
            let task = Task { _ = try await engine.pipe() }
            task.cancel()
            _ = await task.result
        }
        let one = try await engine.pipe()
        let two = try await engine.pipe()
        await expect(.busy) { () async throws(CharonError) in _ = try await engine.pipe() }
        #expect(try await one.writer.write(Array("pipe".utf8)) == 4)
        if try engine.supports("Splice") {
            #expect(try await two.writer.tee(100, from: one.reader) == 4)
            #expect(try await two.writer.splice(100, from: one.reader) == 4)
            #expect(try await two.reader.read(100) == Array("pipepipe".utf8))
        } else {
            await expect(.unsupported) { () async throws(CharonError) in
                try await two.writer.tee(100, from: one.reader)
            }
            #expect(try await one.reader.read(100) == Array("pipe".utf8))
        }
        withExtendedLifetime((one, two)) {}
        await engine.close()
    }

    @Test func droppedFilesGiveTheirPlaceBack() async throws {
        let engine = try Engine(capacity: 1)
        for _ in 0..<10 { _ = try await engine.open(#filePath) }
        await engine.close()
    }

    @Test func cancellingATaskCancelsItsOperation() async throws {
        let engine = try Engine()
        for turn in 0..<200 {
            let task = Task { try await engine.sleep(for: .seconds(3600)) }
            // Before, during and after the submission.
            if turn % 2 == 0 { await Task.yield() }
            task.cancel()
            let result = await task.result
            #expect(throws: CharonError.self) { try result.get() }
        }
        // Nothing is left that holds a place.
        try await withThrowingTaskGroup(of: Void.self) { group in
            for _ in 0..<256 { group.addTask { try await engine.sleep(for: .zero) } }
            try await group.waitForAll()
        }
        await engine.close()
    }

    @Test func cancellingRacesWithTheEnd() async throws {
        let engine = try Engine(capacity: 1)
        for turn in 0..<200 {
            let task = Task { try await engine.sleep(for: .microseconds(turn)) }
            if turn % 2 == 0 { await Task.yield() }
            task.cancel()
            do {
                try await task.value
            } catch let error as CharonError {
                #expect(error.kind == .canceled)
            }
            // Its place is free again.
            try await engine.sleep(for: .zero)
        }
        await engine.close()
    }

    @Test func closingEndsWhatRuns() async throws {
        let engine = try Engine(capacity: 1)
        let task = Task { () async -> CharonError.Kind? in
            while true {
                do throws(CharonError) {
                    try await engine.sleep(for: .seconds(3600))
                    return nil
                } catch {
                    // The short sleeps below may fill the engine first.
                    if error.kind != .busy { return error.kind }
                }
            }
        }
        while (try? await engine.sleep(for: .zero)) != nil {}
        async let first: Void = engine.close()
        async let second: Void = engine.close()
        _ = await (first, second)
        #expect(await task.value == .canceled)
        await expect(.closed) { () async throws(CharonError) in try await engine.sleep(for: .zero) }
    }

    @Test func theLastReferenceEndsTheThread() async throws {
        var engine: Engine? = try Engine()
        let pending = try #require(engine?.pending)
        engine = nil
        await pending.waitForEnd()
    }

    @Test func durations() async throws {
        let engine = try Engine()
        try await engine.sleep(for: .seconds(-5))
        let start = ContinuousClock.now
        try await engine.sleep(for: .milliseconds(20))
        #expect(ContinuousClock.now - start >= .milliseconds(20))
        let long = Task { try await engine.sleep(for: .seconds(Int64.max)) }
        try await engine.sleep(for: .milliseconds(20))
        await engine.close()
        await #expect(throws: CharonError.self) { try await long.value }
    }

    @Test func everyKindOfTheHeaderHasAName() throws {
        let bindings = URL(filePath: #filePath).appending(path: "../../../..").standardized
        let header = try String(
            contentsOf: bindings.appending(path: "c/include/charon.h"), encoding: .utf8)
        let source = try String(
            contentsOf: bindings.appending(path: "swift/Sources/Charon/CharonError.swift"),
            encoding: .utf8)
        let rows = header.matches(of: /#define CHARON_ERROR_\w+ (\d+)/)
        #expect(rows.count > 20)
        for row in rows where row.1 != "0" {
            #expect(source.contains("Kind(rawValue: \(row.1))"))
        }
    }
}
