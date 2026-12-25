// Waits for signals to itself. It is no test, because the runner of those has threads that do not
// block the signals. `swift run SignalCheck` must print nothing and return 0.

import Charon
import Dispatch

try blockSignals([.terminate, .quit])

// The main thread waits here, because an asynchronous main would unblock the signals on Linux.
let done = DispatchSemaphore(value: 0)
Task.detached {
    do { try await check() } catch { fatalError("\(error)") }
    done.signal()
}
done.wait()

func check() async throws {
    var config = Config()
    config.quirks = .signalWaitMayBlock
    let engine = try Engine(config)
    let child = try await engine.spawn(Command("/bin/sh", ["-c", "kill -TERM $PPID"]))
    let came = try await engine.waitSignal([.quit, .terminate])
    precondition(came.signal == .standard(.terminate))
    precondition(came.origin.map { $0.sender == child.processIdentifier } ?? true)
    _ = try await child.wait()

    func refused(_ signals: [Signal], realTime: [UInt8] = []) async -> CharonError.Kind? {
        do { _ = try await engine.waitSignal(signals, realTime: realTime) } catch {
            return error.kind
        }
        return nil
    }
    let wrong: [([Signal], [UInt8])] = [([], []), ([.kill], []), ([], [200])]
    for (signals, realTime) in wrong {
        let kind = await refused(signals, realTime: realTime)
        precondition(kind == .invalidInput)
    }
    let waiting = Task { await refused([.quit]) }
    try await engine.sleep(for: .milliseconds(10))
    waiting.cancel()
    let kind = await waiting.value
    precondition(kind == .canceled)
}
