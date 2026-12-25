/// A signal. For a child process Windows has only `kill`.
public enum Signal: UInt32, Sendable, CaseIterable {
    /// Ends a process at once.
    case kill = 1
    case hangup
    case interrupt
    case quit
    case terminate
    case user1
    case user2
    case pipe
    case alarm
    case virtualAlarm
    case profile
    case child
    case `continue`
    case terminalStop
    case terminalInput
    case terminalOutput
    case windowChange
    case urgent
    case io
    case cpuLimit
}

/// A program to start. The child gets only what is named here.
public struct Command: Sendable {
    /// A path, which is not looked up in `PATH`.
    public var program: String
    /// Those after the name of the program itself.
    public var arguments: [String]
    public var environment: [String: String] = [:]
    /// Give the child the variables of this process too.
    public var inheritEnvironment = false
    /// Where the child starts. The program's path must then not be relative. `nil` means the
    /// directory of this process.
    public var directory: String?
    /// `nil` means the null device. The engine closes these files here once the program starts.
    /// `Engine.pipe` makes some.
    public var standardInput: File?
    public var standardOutput: File?
    /// May be the same file as `standardOutput`.
    public var standardError: File?

    public init(_ program: String, _ arguments: [String] = []) {
        self.program = program
        self.arguments = arguments
    }
}

/// How a child process ended.
public enum Exit: Sendable, Equatable {
    case code(UInt32)
    /// The system's number of the signal that ended it.
    case signal(UInt32)
}

/// A child process. Call `wait` or `release` once for each, or it stays a zombie on Unix.
public final class Child: Sendable {
    let engine: Engine
    let number: UInt64
    /// Its number in the system.
    public let processIdentifier: UInt32

    init(_ engine: Engine, _ number: UInt64, _ processIdentifier: UInt32) {
        self.engine = engine
        self.number = number
        self.processIdentifier = processIdentifier
    }

    /// Returns once the child has ended. With `observe` it can be waited for again.
    ///
    /// While this runs, every other use of the child fails with `busy`. Cancel the task that waits
    /// first, for example to end the child after some time.
    public func wait(observe: Bool = false) async throws(CharonError) -> Exit {
        let ended = try await engine.run {
            [native = engine.native, number] tag throws(CharonError) in
            try native.waitChild(number, observe: observe, tag: tag)
        }
        return ended.second == 0
            ? .code(UInt32(truncatingIfNeeded: ended.value))
            : .signal(UInt32(truncatingIfNeeded: ended.second))
    }

    /// Ends the child at once. It must still be waited for.
    public func kill() throws(CharonError) {
        try signal(.kill)
    }

    public func signal(_ signal: Signal) throws(CharonError) {
        try engine.native.signalChild(number, signal.rawValue)
    }

    /// Forgets the child, which runs on.
    public func release() throws(CharonError) {
        try engine.native.releaseChild(number)
    }
}

extension Engine {
    /// Starts a program. The end of the engine does not end the child. If the task is canceled once
    /// the program runs, this still returns the child.
    public func spawn(_ command: Command) async throws(CharonError) -> Child {
        guard command.environment.keys.allSatisfy({ !$0.dropFirst().contains("=") }) else {
            throw CharonError(.invalidInput)
        }
        let arguments = try block(command.arguments)
        let environment = try block(command.environment.map { "\($0)=\($1)" })
        let ended = try await run { [native] tag throws(CharonError) in
            try native.spawn(command, arguments, environment, tag: tag)
        }
        return Child(self, ended.value, UInt32(truncatingIfNeeded: ended.second))
    }
}

/// Each text with a zero byte after it.
private func block(_ texts: [String]) throws(CharonError) -> [UInt8] {
    guard texts.allSatisfy({ !$0.utf8.contains(0) }) else { throw CharonError(.invalidInput) }
    return texts.flatMap { Array($0.utf8) + [0] }
}
