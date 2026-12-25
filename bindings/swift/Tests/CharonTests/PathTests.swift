import Charon
import Foundation
import Testing

/// The kind of the error that `body` throws, or nil.
private func kind(
    _ body: () async throws(CharonError) -> Void
) async -> CharonError.Kind? {
    do throws(CharonError) {
        try await body()
        return nil
    } catch {
        return error.kind
    }
}

@Suite(.timeLimit(.minutes(1))) struct PathTests {
    let base = NSTemporaryDirectory() + "charon-swift-\(UUID().uuidString)"

    @Test func pathsStartAtAnOpenDirectory() async throws {
        let engine = try Engine()
        try await engine.createDirectory(base)
        defer { try? FileManager.default.removeItem(atPath: base) }
        let top = try await engine.open(base)
        try await engine.createDirectory(top.at("d"))
        let file = try await engine.open(top.at("a"), [.write, .create, .exclusive])
        let again = await kind { () async throws(CharonError) in
            _ = try await engine.open(top.at("a"), [.write, .create, .exclusive])
        }
        #expect(again == .alreadyExists)
        let inFile = await kind { () async throws(CharonError) in
            try await engine.createDirectory(file.at("b"))
        }
        #expect(inFile == .notADirectory)

        try await file.truncate(to: 12)
        try await file.sync(dataOnly: true)
        try await file.sync()
        let found = try await engine.metadata(top.at("a"))
        #expect(found.size == 12 && found.kind == .file && found.modified != nil)
        try await file.close()
        let closed = await kind { () async throws(CharonError) in try await file.close() }
        #expect(closed == .badDescriptor)

        try await engine.rename(top.at("a"), to: top.at("b"))
        try await engine.link(top.at("b"), as: top.at("c"))
        try await engine.createSymlink(top.at("s"), to: "b")
        #expect(try await engine.metadata(top.at("s"), followSymlinks: false).kind == .symlink)
        for name in ["s", "b", "c"] { try await engine.removeFile(top.at(name)) }
        try await engine.removeDirectory(top.at("d"))
        let missing = await kind { () async throws(CharonError) in
            _ = try await engine.metadata(top.at("b"))
        }
        #expect(missing == .notFound)
        #expect(try FileManager.default.contentsOfDirectory(atPath: base) == [])
        await engine.close()
    }

    /// Not every system and file system has each operation.
    private func optional(_ body: () async throws(CharonError) -> Void) async -> Bool {
        let failure = await kind(body)
        #expect(failure == nil || failure == .unsupported)
        return failure == nil
    }

    @Test func locksAttributesAndSpace() async throws {
        defer { try? FileManager.default.removeItem(atPath: base) }
        let engine = try Engine()
        let one = try await engine.open(base, [.read, .write, .create])
        let two = try await engine.open(base, [.read, .write])
        try await one.lock(wait: false)
        let held = await kind { () async throws(CharonError) in
            try await two.lock(shared: true, wait: false)
        }
        #expect(held == .wouldBlock)
        try await one.unlock()
        try await two.lock(shared: true, wait: false)

        _ = await optional { () async throws(CharonError) in try await one.syncRange(.all, .write) }
        _ = await optional { () async throws(CharonError) in try await one.advise(.random) }
        _ = await optional { () async throws(CharonError) in
            try await one.allocate(ByteRange(count: 4096), .reserveKeepingSize)
        }
        let kept = await optional { () async throws(CharonError) in
            try await one.setAttribute("user.charon", [1, 2, 3])
        }
        if kept {
            #expect(try await one.attribute("user.charon", count: 16) == [1, 2, 3])
            #expect(try await engine.attribute("user.charon", of: base, count: 16) == [1, 2, 3])
            let twice = await kind { () async throws(CharonError) in
                try await engine.setAttribute("user.charon", [], of: base, .create)
            }
            #expect(twice == .alreadyExists)
        }
        await engine.close()
    }

    @Test func aCanceledOpenGivesItsPlaceBack() async throws {
        let engine = try Engine(capacity: 1)
        for turn in 0..<200 {
            let task = Task { try await engine.open("/") }
            if turn % 2 == 0 { await Task.yield() }
            task.cancel()
            _ = await task.result
        }
        try await engine.open("/").close()
        await engine.close()
    }
}
