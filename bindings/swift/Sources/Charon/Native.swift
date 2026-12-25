// The only file that calls the C API.

import CCharon

/// How one operation ended, with its data copied.
struct Completion: Sendable {
    let tag: UInt64
    let outcome: UInt32
    let effect: UInt32
    let transferred: UInt32
    let lost: UInt32
    let kind: UInt32
    let osCode: Int32
    let data: [UInt8]
}

/// Owns an engine of the library, and frees it with the last reference.
///
/// Unchecked, because the pointer never changes and the library allows any thread to call each
/// function but `charon_engine_free`. That one runs in `deinit`, when no call can run.
@safe final class Native: @unchecked Sendable {
    private let raw: OpaquePointer

    init(capacity: UInt32, workers: UInt32) throws(CharonError) {
        guard charon_abi_version() == UInt32(CHARON_ABI_VERSION) else {
            throw CharonError(.unsupported)
        }
        var config = charon_config()
        config.size = UInt32(MemoryLayout<charon_config>.size)
        config.capacity = capacity
        config.workers = workers
        var made: OpaquePointer?
        try check(unsafe charon_engine_new(&config, &made))
        guard let made = unsafe made else { throw CharonError(.other) }
        unsafe raw = made
    }

    deinit {
        var raw: OpaquePointer? = unsafe raw
        unsafe charon_engine_free(&raw)
    }

    func shutdown() throws(CharonError) {
        try check(unsafe charon_engine_shutdown(raw))
    }

    func supports(_ name: String) throws(CharonError) -> Bool {
        var yes: UInt8 = 0
        let called = unsafe withText(name) { unsafe charon_engine_supports(raw, $0, $1, &yes) }
        try check(called)
        return yes != 0
    }

    func open(_ path: String, _ flags: UInt32) throws(CharonError) -> UInt64 {
        var file: UInt64 = 0
        let opened = unsafe withText(path) { unsafe charon_file_open(raw, $0, $1, flags, &file) }
        try check(opened)
        return file
    }

    func close(_ file: UInt64) throws(CharonError) {
        try check(unsafe charon_file_close(raw, file))
    }

    func read(_ file: UInt64, _ offset: UInt64, _ size: Int, tag: UInt64) throws(CharonError) -> UInt64 {
        var operation: UInt64 = 0
        try check(unsafe charon_read(raw, file, offset, size, tag, &operation))
        return operation
    }

    /// The library copies `data` before this returns.
    func write(_ file: UInt64, _ offset: UInt64, _ data: [UInt8], tag: UInt64) throws(CharonError) -> UInt64 {
        var operation: UInt64 = 0
        let started = data.withUnsafeBufferPointer {
            unsafe charon_write(raw, file, offset, $0.baseAddress, $0.count, tag, &operation)
        }
        try check(started)
        return operation
    }

    func sleep(_ nanoseconds: UInt64, tag: UInt64) throws(CharonError) -> UInt64 {
        var operation: UInt64 = 0
        try check(unsafe charon_sleep(raw, nanoseconds, tag, &operation))
        return operation
    }

    func cancel(_ operation: UInt64) throws(CharonError) {
        try check(unsafe charon_cancel(raw, operation))
    }

    /// Waits for the next completion. `closed` means that none comes any more.
    func wait() throws(CharonError) -> Completion {
        var taken = unsafe charon_completion()
        try check(unsafe charon_wait(raw, UInt64.max, &taken))
        defer { unsafe charon_completion_free(&taken) }
        return unsafe Completion(
            tag: taken.tag, outcome: taken.outcome, effect: taken.effect,
            transferred: taken.transferred, lost: taken.lost, kind: taken.error.kind,
            osCode: taken.error.os_code,
            data: Array(UnsafeBufferPointer(start: taken.data, count: taken.data_len)))
    }
}

/// The file's own position, instead of an offset.
let currentPosition = UInt64.max

func errorName(_ kind: UInt32) -> String {
    unsafe String(cString: charon_error_name(kind))
}

private func withText(
    _ text: String, _ call: (UnsafePointer<CChar>?, Int) -> charon_error
) -> charon_error {
    // The length is passed, so that a zero byte in the text is refused and does not end it.
    let bytes = text.utf8.map { CChar(bitPattern: $0) }
    return bytes.withUnsafeBufferPointer { unsafe call($0.baseAddress, $0.count) }
}

private func check(_ status: charon_error) throws(CharonError) {
    guard status.kind == 0 else {
        throw CharonError(CharonError.Kind(rawValue: status.kind), osCode: status.os_code)
    }
}
