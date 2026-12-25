import Charon
import Foundation
import Testing

/// Whether `body` throws `invalidInput`.
private func refused(_ body: () async throws(CharonError) -> Void) async -> Bool {
    do throws(CharonError) {
        try await body()
        return false
    } catch {
        return error.kind == .invalidInput
    }
}

@Test(.timeLimit(.minutes(1))) func granulesHoldMemoryAndFiles() async throws {
    let size = 65536
    var config = Config()
    config.quirks = [.lazyCommit, .decommitMayLoseGranules, .mapMayLoseGranules]
    let engine = try Engine(config)
    #expect(
        await refused { () async throws(CharonError) in _ = try engine.reserve(granule: 3, count: 1)
        })
    let memory = try engine.reserve(granule: size, count: 2)
    let data = Array("memory".utf8)
    #expect(await refused { () async throws(CharonError) in try await memory.write(data, to: 0) })
    try await memory.commit(0, count: 2)
    #expect(try await memory.write(data, to: 0) == 6)
    #expect(try await memory.read(8, from: 0) == data + [0, 0])
    try await memory.advise(0, .willNeed)

    let path = NSTemporaryDirectory() + "charon-swift-\(UUID().uuidString)"
    defer { try? FileManager.default.removeItem(atPath: path) }
    let file = try await engine.open(path, [.read, .write, .create])
    #expect(try await memory.write(6, of: 0, to: file, at: 0) == 6)
    #expect(try await memory.read(file, at: 0, to: 1) == 6)
    #expect(try await memory.read(6, from: 1) == data)

    try await file.truncate(to: UInt64(size))
    let mapped = try engine.reserve(granule: size, count: 1, files: true)
    try await mapped.map(file, at: 0, to: 0)
    #expect(await refused { () async throws(CharonError) in _ = try await mapped.read(6, from: 0) })
    #expect(try await mapped.write(6, of: 0, to: file, at: UInt64(size)) == 6)
    try await mapped.unmap(0)
    #expect(try await file.read(9, at: UInt64(size)) == data)
    try await file.close()

    try await memory.decommit(0, count: 2)
    #expect(await refused { () async throws(CharonError) in _ = try await memory.read(1, from: 0) })
    await engine.close()
}
