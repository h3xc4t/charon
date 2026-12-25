import Charon
import Foundation
import Testing

/// The children are shells, because a test bundle is no program.
@Suite(.timeLimit(.minutes(1))) struct ProcessTests {
    @Test func aChildGetsItsCommand() async throws {
        let engine = try Engine()
        let input = try await engine.pipe()
        let output = try await engine.pipe()
        let script = #"cat; echo " $1 $2 $CHARON_TEST $PWD"; exit 7"#
        var command = Command("/bin/sh", ["-c", script, "sh", "", "two words"])
        command.environment = ["CHARON_TEST": "a=b", "PATH": "/usr/bin:/bin"]
        command.directory = "/usr"
        command.standardInput = input.reader
        command.standardOutput = output.writer
        command.standardError = output.writer
        let child = try await engine.spawn(command)
        #expect(child.processIdentifier != 0)
        #expect(await failure { try await input.reader.close() } == .badDescriptor)
        _ = try await input.writer.write(Array("hello".utf8))
        try await input.writer.close()
        var report: [UInt8] = []
        while case let part = try await output.reader.read(4096), !part.isEmpty { report += part }
        #expect(String(decoding: report, as: UTF8.self) == "hello  two words a=b /usr\n")
        #expect(try await child.wait(observe: true) == .code(7))
        #expect(try await child.wait() == .code(7))
        #expect(await failure { try child.kill() } == .badDescriptor)
    }

    @Test func aChildCanBeEndedAfterSomeTime() async throws {
        let engine = try Engine()
        let input = try await engine.pipe()
        var command = Command("/bin/cat")
        command.standardInput = input.reader
        let child = try await engine.spawn(command)
        let waiting = Task { try await child.wait() }
        try await engine.sleep(for: .milliseconds(10))
        #expect(await failure { try child.kill() } == .busy)
        waiting.cancel()
        #expect(await failure { _ = try (await waiting.result).get() } == .canceled)
        try child.kill()
        #expect(try await child.wait() == .signal(9))
        try await input.writer.close()
    }

    @Test func refusals() async throws {
        let engine = try Engine()
        #expect(
            await failure { _ = try await engine.spawn(Command("/no such program")) } == .notFound)
        var assigned = Command("/bin/cat")
        assigned.environment = ["a=b": ""]
        for command in [Command("/bin/cat", ["\0"]), assigned] {
            #expect(await failure { _ = try await engine.spawn(command) } == .invalidInput)
        }
        let input = try await engine.pipe()
        var command = Command("/bin/cat")
        command.standardInput = input.reader
        let child = try await engine.spawn(command)
        try child.signal(.terminate)
        #expect(try await child.wait() == .signal(15))
        try await input.writer.close()
    }
}

private func failure(_ body: () async throws -> Void) async -> CharonError.Kind? {
    do { try await body() } catch { return (error as? CharonError)?.kind }
    return nil
}
