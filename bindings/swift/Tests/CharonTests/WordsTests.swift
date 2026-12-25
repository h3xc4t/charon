import Charon
import Testing

@Test(.timeLimit(.minutes(1))) func aWakeEndsAWait() async throws {
    var config = Config()
    config.quirks = .poolMayWait
    let engine = try Engine(config)
    let word = try Word(7)
    #expect(word.add(1) == 7)
    #expect(word.value == 8)
    await #expect(
        performing: { try await engine.wait(for: word, while: 7) },
        throws: { ($0 as? CharonError)?.kind == .wouldBlock })
    let wait = Task { try await engine.wait(for: word, while: 8) }
    // The wait begins at some time.
    while try await engine.wake(word, most: 5) == 0 {}
    try await wait.value
    word.value = 9
    #expect(word.value == 9)
}

#if !os(Windows)
    @Test func otherSystemsHaveNoNamedPipes() throws {
        let engine = try Engine()
        #expect(
            performing: { try engine.pipeServer(#"\\.\pipe\charon-swift"#) },
            throws: { ($0 as? CharonError)?.kind == .unsupported })
    }
#endif
