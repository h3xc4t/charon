import Charon
import Foundation
import Testing

private func withFile(_ body: (Engine, File) async throws -> Void) async throws {
    let path = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: path) }
    let engine = try Engine()
    let file = try await engine.open(path.path(), [.read, .write, .create])
    try await body(engine, file)
}

@Test(.timeLimit(.minutes(1))) func aChangeEndsAWatch() async throws {
    try await withFile { engine, file in
        guard try engine.supports("WatchVnode") else {
            await #expect(
                performing: { _ = try await file.watch(for: .write) },
                throws: { ($0 as? CharonError)?.kind == .unsupported })
            return
        }
        async let changes = file.watch(for: [.write, .delete])
        // The watch may start after some of the writes.
        let writer = Task {
            while !Task.isCancelled {
                _ = try await file.write(Array("new".utf8), at: 0)
                await Task.yield()
            }
        }
        #expect(try await changes == .write)
        writer.cancel()
        _ = await writer.result
    }
}

@Test(.timeLimit(.minutes(1))) func aFileIsNoDevice() async throws {
    try await withFile { _, file in
        await #expect(throws: CharonError.self) {
            try await file.configureSerial(SerialSettings(baud: 9600))
        }
        await #expect(throws: CharonError.self) {
            try await file.discardSerial([.received, .unsent])
        }
        await #expect(throws: CharonError.self) { try await file.setExclusive(true) }
        await #expect(throws: CharonError.self) { try await file.drainSerial() }
        await #expect(throws: CharonError.self) { _ = try await file.waitSerial(for: .cts) }
        await #expect(throws: CharonError.self) { try await file.waitFence() }
        await #expect(throws: CharonError.self) { _ = try await file.i2cFunctions() }
        await #expect(throws: CharonError.self) { try await file.selectI2c(8) }
        await #expect(throws: CharonError.self) {
            _ = try await file.transferSmbus(.readByte, command: 1)
        }
    }
}

@Test(.timeLimit(.minutes(1))) func wrongNumbersAreRefused() async throws {
    func isInvalid(_ error: any Error) -> Bool {
        (error as? CharonError)?.kind == .invalidInput
    }
    try await withFile { _, file in
        var settings = SerialSettings(baud: 9600)
        settings.dataBits = 4
        let odd = settings
        await #expect(performing: { try await file.configureSerial(odd) }, throws: isInvalid)
        await #expect(performing: { try await file.selectI2c(128) }, throws: isInvalid)
        await #expect(
            performing: { _ = try await file.transferSmbus(.sendByte, value: 256) },
            throws: isInvalid)
        await #expect(
            performing: { _ = try await file.transferSmbus(.readWord, command: 1, value: 1) },
            throws: isInvalid)
    }
}

private func fails(_ kind: CharonError.Kind) -> (any Error) -> Bool {
    { ($0 as? CharonError)?.kind == kind }
}

/// The library is built without `charon_hazmat`.
@Test(.timeLimit(.minutes(1))) func commandsRunByNumber() async throws {
    let getFlags: Int32 = 3
    try await withFile { _, file in
        #if os(Windows)
            await #expect(
                performing: { _ = try await file.fcntl(getFlags) }, throws: fails(.unsupported))
        #else
            let flags = try await file.fcntl(getFlags)
            #expect(flags & 3 == 2)
            let again = try await unsafe file.unsafeFcntl(getFlags)
            #expect(again.value == flags && again.memory.isEmpty)
            await #expect(
                performing: { _ = try await file.fcntl(getFlags, 1) }, throws: fails(.invalidInput))
        #endif
        // F_GETLK, and in struct flock the place of l_type with F_RDLCK, which becomes F_UNLCK.
        #if os(Linux)
            let (getLock, kind, shared): (Int32, Int, UInt8) = (5, 0, 0)
        #elseif os(macOS)
            let (getLock, kind, shared): (Int32, Int, UInt8) = (7, 20, 1)
        #endif
        #if os(Linux) || os(macOS)
            var lock = [UInt8](repeating: 0, count: 32)
            lock[kind] = shared
            let unlocked = try await unsafe file.unsafeFcntl(getLock, .readWrite(lock))
            #expect(unlocked.memory.count == 32 && unlocked.memory[kind] == 2)
        #endif
        for argument: RawArgument in [
            .none, .integer(1), .read([1, 2]), .write(count: 4), .readWrite([1, 2]),
        ] {
            await #expect(
                performing: { _ = try await unsafe file.unsafeIoctl(0, argument) },
                throws: fails(.unsupported))
        }
        let payload = [UInt8](repeating: 0, count: 16)
        await #expect(
            performing: {
                _ = try await unsafe file.unsafeUringCommand(0, payload: payload, data: [1])
            }, throws: fails(.unsupported))
        await #expect(
            performing: { _ = try await unsafe file.unsafeUringCommand(0, payload: [1]) },
            throws: fails(.invalidInput))
    }
}

#if os(Linux)
    @Test(.timeLimit(.minutes(1))) func aTerminalIsConfigured() async throws {
        var config = Config()
        config.quirks = .poolMayWait
        let engine = try Engine(config)
        let file = try await engine.open("/dev/ptmx", [.read, .write])
        var settings = SerialSettings(baud: 19200)
        settings.stopBits = 2
        settings.flow = .software
        try await file.configureSerial(settings)
        try await file.discardSerial([.received, .unsent])
        try await file.setExclusive(true)
        try await file.setExclusive(false)
        try await file.drainSerial()
    }
#endif
