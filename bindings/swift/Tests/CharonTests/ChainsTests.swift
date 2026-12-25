import Charon
import Foundation
import Testing

private func withFile(_ body: (Engine, File, String) async throws -> Void) async throws {
    let url = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: url) }
    let engine = try Engine()
    let file = try await engine.open(url.path(), [.read, .write, .create])
    try await body(engine, file, url.path())
}

private func fails(_ kind: CharonError.Kind, _ body: () async throws -> Void) async {
    do {
        try await body()
        Issue.record("nothing failed")
    } catch {
        #expect((error as? CharonError)?.kind == kind)
    }
}

private let no = Array("no".utf8)

@Test(.timeLimit(.minutes(1))) func aChainRunsInOrder() async throws {
    try await withFile { engine, file, _ in
        let (first, later, _, read) = try await engine.chain(
            { try await file.write(Array("first".utf8), at: 0) },
            { try await file.write(Array("later".utf8), at: 0) },
            { try await file.sync() },
            { try await file.read(10, at: 0) })
        #expect(first == 5 && later == 5)
        #expect(read == Array("later".utf8))
    }
}

@Test(.timeLimit(.minutes(1))) func aFailureEndsTheLaterSteps() async throws {
    try await withFile { engine, file, path in
        let reader = try await engine.open(path, [.read])
        do {
            _ = try await engine.chain(
                { try await reader.write(no, at: 0) }, { try await file.write(no, at: 0) })
            Issue.record("nothing failed")
        } catch let error as CharonError {
            #expect(error.kind != .canceled)
        }
        #expect(try await file.read(10, at: 0).isEmpty)
    }
}

@Test(.timeLimit(.minutes(1))) func aRefusedChainStartsNothing() async throws {
    struct Broken: Error {}
    try await withFile { engine, file, _ in
        await fails(.unsupported) {
            _ = try await engine.chain(
                { try await file.write(no, at: 0) }, { _ = try await engine.pipe() })
        }
        await fails(.invalidInput) {
            _ = try await engine.chain({ try await file.write(no, at: 0) }, {})
        }
        await #expect(throws: Broken.self) {
            _ = try await engine.chain(
                { try await file.write(no, at: 0) }, { throw Broken() },
                { try await file.write(no, at: 0) })
        }
        let content = try await file.read(10, at: 0)
        #expect(content.isEmpty)
        #expect(try await file.write(Array("yes".utf8), at: 0) == 3)
    }
}

@Test(.timeLimit(.minutes(1))) func cancellingTheTaskCancelsItsChain() async throws {
    try await withFile { engine, file, _ in
        let task = Task {
            _ = try await engine.chain(
                { try await engine.sleep(for: .seconds(3600)) },
                { try await file.write(no, at: 0) })
        }
        try await engine.sleep(for: .milliseconds(5))
        task.cancel()
        await fails(.canceled) { try await task.value }
        #expect(try await file.read(10, at: 0).isEmpty)
    }
}

@Test(.timeLimit(.minutes(1))) func aDeadlineBoundsOneOperation() async throws {
    let engine = try Engine()
    let kind: CharonError.Kind = try engine.supports("LinkTimeout") ? .canceled : .unsupported
    await fails(kind) {
        _ = try await engine.chain(
            { try await engine.sleep(for: .seconds(3600)) },
            { try await engine.deadline(after: .milliseconds(5)) })
    }
}
