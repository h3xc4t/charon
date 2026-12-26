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
    /// The operation is a stream that goes on.
    let more: Bool
    /// `value` is the number of a file or socket.
    let hasFile: Bool
    /// The number of an opened file, or 0.
    let value: UInt64
    /// The end of a pipe to write.
    let second: UInt64
    /// The numbers of files that a message brought. `value` is the byte that came with them.
    let files: [UInt64]
    /// Those that a lookup found, or the sender of a datagram.
    let addresses: [SocketAddress]
    /// What a socket reports of a datagram.
    let datagram: charon_datagram?
    let data: [UInt8]
    /// The parts of a vectored read.
    let parts: [[UInt8]]
    let metadata: Metadata?
    let signal: ReceivedSignal?
}

/// Owns a word of the library, and frees it with the last reference.
///
/// Unchecked, because the pointer never changes and the library allows any thread to call each
/// function but `charon_word_free`. That one runs in `deinit`, when no call can run.
@safe final class NativeWord: @unchecked Sendable {
    fileprivate let raw: OpaquePointer

    init(_ value: UInt32) throws(CharonError) {
        var made: OpaquePointer?
        try check(unsafe charon_word_new(value, &made))
        guard let made = unsafe made else { throw CharonError(.other) }
        unsafe raw = made
    }

    deinit {
        var raw: OpaquePointer? = unsafe raw
        unsafe charon_word_free(&raw)
    }

    func load() -> UInt32 {
        var value: UInt32 = 0
        _ = unsafe charon_word_load(raw, &value)
        return value
    }

    func store(_ value: UInt32) {
        _ = unsafe charon_word_store(raw, value)
    }

    func add(_ number: UInt32) -> UInt32 {
        var before: UInt32 = 0
        _ = unsafe charon_word_add(raw, number, &before)
        return before
    }
}

/// Owns an engine of the library, and frees it with the last reference.
///
/// Unchecked, because the pointer never changes and the library allows any thread to call each
/// function but `charon_engine_free`. That one runs in `deinit`, when no call can run.
@safe final class Native: @unchecked Sendable {
    /// The chain that takes the operation which this task is starting, instead of the engine.
    @TaskLocal static var chain: Native?

    private let own: OpaquePointer
    private var raw: OpaquePointer { unsafe Native.chain?.own ?? own }

    init(_ settings: Config) throws(CharonError) {
        guard charon_abi_version() == UInt32(CHARON_ABI_VERSION) else {
            throw CharonError(.unsupported)
        }
        var config = charon_config()
        config.size = UInt32(MemoryLayout<charon_config>.size)
        config.capacity = settings.capacity
        config.workers = settings.workers
        config.quirks = settings.quirks.rawValue
        config.backends = settings.backends.rawValue
        config.ring_entries = settings.ringEntries
        config.elastic_workers = settings.elasticWorkers
        config.elastic_idle_ms = try Config.milliseconds(settings.elasticIdle)
        config.release_grace_ms = try Config.milliseconds(settings.releaseGrace)
        config.stream_buffers = settings.streamBuffers
        config.stream_buffer_size = settings.streamBufferSize
        var made: OpaquePointer?
        try check(unsafe charon_engine_new(&config, &made))
        guard let made = unsafe made else { throw CharonError(.other) }
        unsafe own = made
    }

    /// Creates a chain, which takes operations like an engine, but starts none.
    init(chain _: Void) throws(CharonError) {
        var made: OpaquePointer?
        try check(unsafe charon_chain_new(&made))
        guard let made = unsafe made else { throw CharonError(.other) }
        unsafe own = made
    }

    deinit {
        var raw: OpaquePointer? = unsafe own
        unsafe charon_engine_free(&raw)
    }

    /// Starts the operations of a chain, which are this many, and returns their numbers.
    func submit(_ chain: Native, count: Int) throws(CharonError) -> [UInt64] {
        var numbers = [UInt64](repeating: 0, count: count)
        let submitted = numbers.withUnsafeMutableBufferPointer {
            unsafe charon_chain_submit(own, chain.own, $0.baseAddress, $0.count)
        }
        try check(submitted)
        return numbers
    }

    func deadline(_ nanoseconds: UInt64, tag: UInt64) throws(CharonError) -> UInt64 {
        try unsafe start { unsafe charon_deadline($0, nanoseconds, tag, $1) }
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

    func close(_ file: UInt64) throws(CharonError) {
        try check(unsafe charon_file_close(raw, file))
    }

    func read(_ file: UInt64, _ offset: UInt64, _ size: Int, tag: UInt64) throws(CharonError)
        -> UInt64
    {
        var operation: UInt64 = 0
        try check(unsafe charon_read(raw, file, offset, size, tag, &operation))
        return operation
    }

    /// The library copies `data` before this returns.
    func write(_ file: UInt64, _ offset: UInt64, _ data: [UInt8], tag: UInt64) throws(CharonError)
        -> UInt64
    {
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

    /// Starts an operation and returns its number.
    private func start(
        _ call: (OpaquePointer, UnsafeMutablePointer<UInt64>) -> charon_error
    ) throws(CharonError) -> UInt64 {
        var operation: UInt64 = 0
        try check(unsafe call(raw, &operation))
        return operation
    }

    func open(_ at: At, _ flags: UInt32, tag: UInt64) throws(CharonError) -> UInt64 {
        try unsafe start { raw, operation in
            unsafe withText(at.path) {
                unsafe charon_open(raw, at.number, $0, $1, flags, tag, operation)
            }
        }
    }

    func startClose(_ file: UInt64, tag: UInt64) throws(CharonError) -> UInt64 {
        try unsafe start { unsafe charon_close($0, file, tag, $1) }
    }

    func stat(_ at: At, _ flags: UInt32, tag: UInt64) throws(CharonError) -> UInt64 {
        try unsafe start { raw, operation in
            unsafe withText(at.path) {
                unsafe charon_stat(raw, at.number, $0, $1, flags, tag, operation)
            }
        }
    }

    func sync(_ file: UInt64, dataOnly: Bool, tag: UInt64) throws(CharonError) -> UInt64 {
        try unsafe start { unsafe charon_sync($0, file, dataOnly ? 1 : 0, tag, $1) }
    }

    func syncRange(
        _ file: UInt64, _ range: ByteRange, _ steps: UInt32, tag: UInt64
    ) throws(CharonError) -> UInt64 {
        try unsafe start {
            unsafe charon_sync_range($0, file, range.offset, range.count, steps, tag, $1)
        }
    }

    func allocate(
        _ file: UInt64, _ range: ByteRange, _ mode: UInt32, tag: UInt64
    ) throws(CharonError) -> UInt64 {
        try unsafe start {
            unsafe charon_allocate($0, file, range.offset, range.count, mode, tag, $1)
        }
    }

    func readVectored(
        _ file: UInt64, _ offset: UInt64, _ counts: [Int], tag: UInt64
    ) throws(CharonError) -> UInt64 {
        try unsafe start {
            unsafe charon_read_vectored($0, file, offset, counts, counts.count, tag, $1)
        }
    }

    /// The library copies `parts` before this returns.
    func writeVectored(
        _ file: UInt64, _ offset: UInt64, _ parts: [[UInt8]], tag: UInt64
    ) throws(CharonError) -> UInt64 {
        // One allocation has the bytes of all parts, so that their addresses stay valid.
        let bytes = Array(parts.joined())
        return try unsafe start { engine, operation in
            bytes.withUnsafeBufferPointer { bytes in
                var start = 0
                let list = unsafe parts.map { part in
                    defer { start += part.count }
                    return unsafe charon_part(
                        data: unsafe bytes.baseAddress.map { unsafe $0 + start }, len: part.count)
                }
                return unsafe charon_write_vectored(
                    engine, file, offset, list, list.count, tag, operation)
            }
        }
    }

    func copyRange(
        _ from: UInt64, _ fromOffset: UInt64, to: UInt64, _ toOffset: UInt64, _ count: UInt32,
        tag: UInt64
    ) throws(CharonError) -> UInt64 {
        try unsafe start {
            unsafe charon_copy_range($0, from, fromOffset, to, toOffset, count, tag, $1)
        }
    }

    func splice(
        _ from: UInt64, _ fromOffset: UInt64, to: UInt64, _ toOffset: UInt64, _ count: UInt32,
        tag: UInt64
    ) throws(CharonError) -> UInt64 {
        try unsafe start {
            unsafe charon_splice($0, from, fromOffset, to, toOffset, count, tag, $1)
        }
    }

    func transfer(
        _ from: UInt64, _ fromOffset: UInt64, to: UInt64, _ toOffset: UInt64, _ count: UInt32,
        tag: UInt64
    ) throws(CharonError) -> UInt64 {
        try unsafe start {
            unsafe charon_transfer($0, from, fromOffset, to, toOffset, count, tag, $1)
        }
    }

    func tee(
        _ from: UInt64, to: UInt64, _ count: UInt32, tag: UInt64
    ) throws(CharonError) -> UInt64 {
        try unsafe start { unsafe charon_tee($0, from, to, count, tag, $1) }
    }

    func pipe(tag: UInt64) throws(CharonError) -> UInt64 {
        try unsafe start { unsafe charon_pipe($0, tag, $1) }
    }

    func spawn(
        _ command: Command, _ arguments: [UInt8], _ environment: [UInt8], tag: UInt64
    ) throws(CharonError) -> UInt64 {
        let program = Array(command.program.utf8)
        let directory = Array((command.directory ?? "").utf8)
        return try unsafe start { engine, operation in
            unsafe withTexts(program, arguments, environment, directory) { texts in
                var raw = unsafe charon_command()
                unsafe (raw.program, raw.program_len) = texts[0]
                unsafe (raw.arguments, raw.arguments_len) = texts[1]
                unsafe (raw.environment, raw.environment_len) = texts[2]
                unsafe (raw.directory, raw.directory_len) = texts[3]
                unsafe raw.input = command.standardInput?.number ?? 0
                unsafe raw.output = command.standardOutput?.number ?? 0
                unsafe raw.error = command.standardError?.number ?? 0
                unsafe raw.flags =
                    command.inheritEnvironment ? UInt32(CHARON_SPAWN_INHERIT_ENVIRONMENT) : 0
                return unsafe charon_spawn(engine, &raw, tag, operation)
            }
        }
    }

    func waitSignal(_ signals: [UInt32], tag: UInt64) throws(CharonError) -> UInt64 {
        try unsafe start { engine, operation in
            signals.withUnsafeBufferPointer {
                unsafe charon_wait_signal(engine, $0.baseAddress, $0.count, tag, operation)
            }
        }
    }

    func waitChild(_ child: UInt64, observe: Bool, tag: UInt64) throws(CharonError) -> UInt64 {
        let flags = observe ? UInt32(CHARON_WAIT_OBSERVE) : 0
        return try unsafe start { unsafe charon_wait_child($0, child, flags, tag, $1) }
    }

    func signalChild(_ child: UInt64, _ signal: UInt32) throws(CharonError) {
        try check(unsafe charon_child_signal(raw, child, signal))
    }

    func pipeServer(_ name: String, _ flags: UInt32) throws(CharonError) -> UInt64 {
        var file: UInt64 = 0
        try check(
            unsafe withText(name) { unsafe charon_pipe_server(raw, $0, $1, flags, &file) })
        return file
    }

    func pipeConnect(_ file: UInt64, tag: UInt64) throws(CharonError) -> UInt64 {
        try unsafe start { unsafe charon_pipe_connect($0, file, tag, $1) }
    }

    func pipeDisconnect(_ file: UInt64, tag: UInt64) throws(CharonError) -> UInt64 {
        try unsafe start { unsafe charon_pipe_disconnect($0, file, tag, $1) }
    }

    func wordWait(
        _ word: NativeWord, _ expected: UInt32, tag: UInt64
    ) throws(CharonError) -> UInt64 {
        try unsafe start { unsafe charon_word_wait($0, word.raw, expected, tag, $1) }
    }

    func wordWake(_ word: NativeWord, _ most: UInt32, tag: UInt64) throws(CharonError) -> UInt64 {
        try unsafe start { unsafe charon_word_wake($0, word.raw, most, tag, $1) }
    }

    func reserve(_ granule: Int, _ count: UInt32, _ kind: Int32) throws(CharonError) -> UInt64 {
        var reservation: UInt64 = 0
        try check(unsafe charon_reserve(raw, granule, count, UInt32(kind), &reservation))
        return reservation
    }

    func commit(
        _ memory: UInt64, _ first: UInt32, _ count: UInt32, tag: UInt64
    ) throws(CharonError) -> UInt64 {
        try unsafe start { unsafe charon_commit($0, memory, first, count, tag, $1) }
    }

    func decommit(
        _ memory: UInt64, _ first: UInt32, _ count: UInt32, tag: UInt64
    ) throws(CharonError) -> UInt64 {
        try unsafe start { unsafe charon_decommit($0, memory, first, count, tag, $1) }
    }

    func map(
        _ memory: UInt64, _ first: UInt32, _ count: UInt32, _ file: UInt64, _ offset: UInt64,
        tag: UInt64
    ) throws(CharonError) -> UInt64 {
        try unsafe start { unsafe charon_map($0, memory, first, count, file, offset, tag, $1) }
    }

    func unmap(
        _ memory: UInt64, _ first: UInt32, _ count: UInt32, tag: UInt64
    ) throws(CharonError) -> UInt64 {
        try unsafe start { unsafe charon_unmap($0, memory, first, count, tag, $1) }
    }

    func adviseMemory(
        _ memory: UInt64, _ granule: UInt32, _ advice: UInt32, tag: UInt64
    ) throws(CharonError) -> UInt64 {
        try unsafe start { unsafe charon_advise_memory($0, memory, granule, advice, tag, $1) }
    }

    /// The library copies the input before this returns.
    func compute(
        _ function: ComputeFunction, _ input: ComputeInput, tag: UInt64
    ) throws(CharonError) -> UInt64 {
        let parts = [
            input.data, input.key, input.nonce, input.associated, input.info, input.signature,
        ]
        return try unsafe start { engine, operation in
            unsafe withParts(parts[...], []) { parts in
                var raw = unsafe charon_input()
                unsafe raw.algorithm = input.algorithm
                unsafe raw.key_format = input.der ? UInt32(CHARON_KEY_DER) : 0
                unsafe raw.number = input.number
                unsafe raw.data = parts[0]
                unsafe raw.key = parts[1]
                unsafe raw.nonce = parts[2]
                unsafe raw.associated = parts[3]
                unsafe raw.info = parts[4]
                unsafe raw.signature = parts[5]
                return unsafe function(engine, &raw, tag, operation)
            }
        }
    }

    func writeMemory(
        _ memory: UInt64, _ granule: UInt32, _ data: [UInt8], tag: UInt64
    ) throws(CharonError) -> UInt64 {
        try unsafe start { engine, operation in
            data.withUnsafeBufferPointer {
                unsafe charon_write_memory(
                    engine, memory, granule, $0.baseAddress, $0.count, tag, operation)
            }
        }
    }

    func readMemory(
        _ memory: UInt64, _ granule: UInt32, _ count: Int, tag: UInt64
    ) throws(CharonError) -> UInt64 {
        try unsafe start { unsafe charon_read_memory($0, memory, granule, count, tag, $1) }
    }

    func readToMemory(
        _ file: UInt64, _ offset: UInt64, _ memory: UInt64, _ granule: UInt32, tag: UInt64
    ) throws(CharonError) -> UInt64 {
        try unsafe start {
            unsafe charon_read_to_memory($0, file, offset, memory, granule, tag, $1)
        }
    }

    func writeFromMemory(
        _ file: UInt64, _ offset: UInt64, _ memory: UInt64, _ granule: UInt32, _ count: Int,
        tag: UInt64
    ) throws(CharonError) -> UInt64 {
        try unsafe start {
            unsafe charon_write_from_memory($0, file, offset, memory, granule, count, tag, $1)
        }
    }

    func releaseChild(_ child: UInt64) throws(CharonError) {
        try check(unsafe charon_child_release(raw, child))
    }

    func resolve(
        _ host: String, _ port: UInt16, _ family: UInt32, tag: UInt64
    ) throws(CharonError) -> UInt64 {
        let bytes = Array(host.utf8)
        return try unsafe start { engine, operation in
            bytes.withUnsafeBufferPointer {
                unsafe charon_resolve(
                    engine, $0.baseAddress, $0.count, UInt32(port), family, tag, operation)
            }
        }
    }

    /// The library copies `data` before this returns. Without an address it goes to the peer.
    func send(
        _ socket: UInt64, _ data: [UInt8], to address: SocketAddress?, tag: UInt64
    ) throws(CharonError) -> UInt64 {
        let record = try address.map { address throws(CharonError) in try Charon.record(of: address)
        }
        return try unsafe start { engine, operation in
            data.withUnsafeBufferPointer { data in
                guard var target = record else {
                    return unsafe charon_send_to(
                        engine, socket, data.baseAddress, data.count, nil, tag, operation)
                }
                return unsafe charon_send_to(
                    engine, socket, data.baseAddress, data.count, &target, tag, operation)
            }
        }
    }

    /// As `send(to:)`, without the copy of the kernel.
    func sendZeroCopy(
        _ socket: UInt64, _ data: [UInt8], to address: SocketAddress?, tag: UInt64
    ) throws(CharonError) -> UInt64 {
        let record = try address.map { address throws(CharonError) in try Charon.record(of: address)
        }
        return try unsafe start { engine, operation in
            data.withUnsafeBufferPointer { data in
                guard var target = record else {
                    return unsafe charon_send_to_zero_copy(
                        engine, socket, data.baseAddress, data.count, nil, tag, operation)
                }
                return unsafe charon_send_to_zero_copy(
                    engine, socket, data.baseAddress, data.count, &target, tag, operation)
            }
        }
    }

    /// As `send(to:)`, with details.
    func send(
        _ socket: UInt64, _ data: [UInt8], to address: SocketAddress?,
        _ details: Socket.SendDetails, tag: UInt64
    ) throws(CharonError) -> UInt64 {
        let record = try address.map { address throws(CharonError) in try Charon.record(of: address)
        }
        var how = charon_send_details()
        if let source = details.source { how.source = try Charon.record(of: source) }
        how.transmit_time = details.transmitTime
        how.flags = details.isZeroCopy ? UInt32(CHARON_SEND_ZERO_COPY) : 0
        how.segment_size = UInt32(details.segmentSize)
        how.network_interface = details.interface
        return try unsafe start { engine, operation in
            data.withUnsafeBufferPointer { data in
                guard var target = record else {
                    return unsafe charon_send_message(
                        engine, socket, data.baseAddress, data.count, nil, &how, tag, operation)
                }
                return unsafe charon_send_message(
                    engine, socket, data.baseAddress, data.count, &target, &how, tag, operation)
            }
        }
    }

    func receiveTransmitReport(_ socket: UInt64, tag: UInt64) throws(CharonError) -> UInt64 {
        try unsafe start { unsafe charon_receive_transmit_report($0, socket, tag, $1) }
    }

    func receiveFrom(_ socket: UInt64, _ count: Int, tag: UInt64) throws(CharonError) -> UInt64 {
        try unsafe start { unsafe charon_receive_from($0, socket, count, tag, $1) }
    }

    func sendFiles(
        _ socket: UInt64, _ marker: UInt8, _ files: [UInt64], tag: UInt64
    ) throws(CharonError) -> UInt64 {
        try unsafe start { engine, operation in
            files.withUnsafeBufferPointer {
                unsafe charon_send_files(
                    engine, socket, marker, $0.baseAddress, $0.count, tag, operation)
            }
        }
    }

    func receiveFiles(_ socket: UInt64, _ most: Int, tag: UInt64) throws(CharonError) -> UInt64 {
        try unsafe start { unsafe charon_receive_files($0, socket, most, tag, $1) }
    }

    func setOptionName(
        _ socket: UInt64, _ option: UInt32, _ name: String, tag: UInt64
    ) throws(CharonError) -> UInt64 {
        let bytes = Array(name.utf8)
        return try unsafe start { engine, operation in
            bytes.withUnsafeBufferPointer {
                unsafe charon_set_option_name(
                    engine, socket, option, $0.baseAddress, $0.count, tag, operation)
            }
        }
    }

    func setOption(
        _ socket: UInt64, _ option: UInt32, _ value: UInt64, tag: UInt64
    ) throws(CharonError) -> UInt64 {
        try unsafe start { unsafe charon_set_option($0, socket, option, value, tag, $1) }
    }

    /// All 0 for a file that is not open for direct I/O.
    func directAlignment(_ file: UInt64) throws(CharonError) -> charon_alignment {
        var alignment = charon_alignment()
        try check(unsafe charon_direct_alignment(raw, file, &alignment))
        return alignment
    }

    func truncate(_ file: UInt64, _ count: UInt64, tag: UInt64) throws(CharonError) -> UInt64 {
        try unsafe start { unsafe charon_truncate($0, file, count, tag, $1) }
    }

    func advise(
        _ file: UInt64, _ range: ByteRange, _ advice: UInt32, tag: UInt64
    ) throws(CharonError) -> UInt64 {
        try unsafe start {
            unsafe charon_advise($0, file, range.offset, range.count, advice, tag, $1)
        }
    }

    func createDirectory(_ at: At, tag: UInt64) throws(CharonError) -> UInt64 {
        try unsafe start { raw, operation in
            unsafe withText(at.path) {
                unsafe charon_create_directory(raw, at.number, $0, $1, tag, operation)
            }
        }
    }

    func remove(_ at: At, directory: Bool, tag: UInt64) throws(CharonError) -> UInt64 {
        try unsafe start { raw, operation in
            unsafe withText(at.path) {
                directory
                    ? unsafe charon_remove_directory(raw, at.number, $0, $1, tag, operation)
                    : unsafe charon_remove_file(raw, at.number, $0, $1, tag, operation)
            }
        }
    }

    func rename(_ old: At, _ new: At, tag: UInt64) throws(CharonError) -> UInt64 {
        try unsafe start { raw, operation in
            unsafe withText(old.path) { from, fromCount in
                unsafe withText(new.path) { to, toCount in
                    unsafe charon_rename(
                        raw, old.number, from, fromCount, new.number, to, toCount, tag, operation)
                }
            }
        }
    }

    func symlink(_ target: String, _ link: At, tag: UInt64) throws(CharonError) -> UInt64 {
        try unsafe start { raw, operation in
            unsafe withText(target) { target, targetCount in
                unsafe withText(link.path) {
                    unsafe charon_symlink(
                        raw, target, targetCount, link.number, $0, $1, tag, operation)
                }
            }
        }
    }

    func link(_ old: At, _ new: At, _ flags: UInt32, tag: UInt64) throws(CharonError) -> UInt64 {
        try unsafe start { raw, operation in
            unsafe withText(old.path) { from, fromCount in
                unsafe withText(new.path) { to, toCount in
                    unsafe charon_link(
                        raw, old.number, from, fromCount, new.number, to, toCount, flags, tag,
                        operation)
                }
            }
        }
    }

    /// The attribute is of `file`, or of the file at `path` if `file` is 0.
    func attribute(
        _ file: UInt64, _ path: String, _ name: String, _ count: Int, tag: UInt64
    ) throws(CharonError) -> UInt64 {
        try unsafe start { raw, operation in
            unsafe withText(path) { path, pathCount in
                unsafe withText(name) {
                    unsafe charon_get_attribute(
                        raw, file, path, pathCount, $0, $1, count, tag, operation)
                }
            }
        }
    }

    /// The library copies `value` before this returns.
    func setAttribute(
        _ file: UInt64, _ path: String, _ name: String, _ value: [UInt8], _ mode: UInt32,
        tag: UInt64
    ) throws(CharonError) -> UInt64 {
        try unsafe start { raw, operation in
            unsafe withText(path) { path, pathCount in
                unsafe withText(name) { name, nameCount in
                    value.withUnsafeBufferPointer {
                        unsafe charon_set_attribute(
                            raw, file, path, pathCount, name, nameCount, $0.baseAddress, $0.count,
                            mode, tag, operation)
                    }
                }
            }
        }
    }

    func lock(
        _ file: UInt64, _ range: ByteRange, _ flags: UInt32, tag: UInt64
    ) throws(CharonError) -> UInt64 {
        try unsafe start { unsafe charon_lock($0, file, range.offset, range.count, flags, tag, $1) }
    }

    func unlock(_ file: UInt64, _ range: ByteRange, tag: UInt64) throws(CharonError) -> UInt64 {
        try unsafe start { unsafe charon_unlock($0, file, range.offset, range.count, tag, $1) }
    }

    func socket(
        _ family: UInt32, _ kind: UInt32, _ flags: UInt32,
        _ options: [(option: UInt32, value: UInt64, bytes: [UInt8]?)], tag: UInt64
    ) throws(CharonError) -> UInt64 {
        if options.isEmpty {
            return try unsafe start { unsafe charon_socket($0, family, kind, flags, tag, $1) }
        }
        // One allocation has the bytes of all options, and one more so that it has an address.
        let bytes = Array(options.compactMap(\.bytes).joined()) + [0]
        return try unsafe start { engine, operation in
            bytes.withUnsafeBufferPointer { bytes in
                var start = 0
                let list = unsafe options.map { option in
                    let count = option.bytes?.count ?? 0
                    defer { start += count }
                    let name =
                        unsafe option.bytes == nil
                        ? nil : bytes.baseAddress.map { unsafe $0 + start }
                    return unsafe charon_socket_option(
                        option: option.option, value: option.value, bytes: name, len: count)
                }
                return unsafe charon_socket_with_options(
                    engine, family, kind, flags, list, list.count, tag, operation)
            }
        }
    }

    func bind(_ socket: UInt64, _ address: SocketAddress, tag: UInt64) throws(CharonError) -> UInt64
    {
        var record = try record(of: address)
        return try unsafe start { unsafe charon_bind($0, socket, &record, tag, $1) }
    }

    func listen(_ socket: UInt64, _ backlog: UInt32, tag: UInt64) throws(CharonError) -> UInt64 {
        try unsafe start { unsafe charon_listen($0, socket, backlog, tag, $1) }
    }

    func accept(_ socket: UInt64, tag: UInt64) throws(CharonError) -> UInt64 {
        try unsafe start { unsafe charon_accept($0, socket, tag, $1) }
    }

    func connect(
        _ socket: UInt64, _ address: SocketAddress, tag: UInt64
    ) throws(CharonError) -> UInt64 {
        var record = try record(of: address)
        return try unsafe start { unsafe charon_connect($0, socket, &record, tag, $1) }
    }

    func receive(_ socket: UInt64, _ count: Int, tag: UInt64) throws(CharonError) -> UInt64 {
        try unsafe start { unsafe charon_receive($0, socket, count, tag, $1) }
    }

    /// The library copies `data` before this returns.
    func send(_ socket: UInt64, _ data: [UInt8], tag: UInt64) throws(CharonError) -> UInt64 {
        try unsafe start { engine, operation in
            data.withUnsafeBufferPointer {
                unsafe charon_send(engine, socket, $0.baseAddress, $0.count, tag, operation)
            }
        }
    }

    /// As `send`, without the copy of the kernel.
    func sendZeroCopy(_ socket: UInt64, _ data: [UInt8], tag: UInt64) throws(CharonError) -> UInt64
    {
        try unsafe start { engine, operation in
            data.withUnsafeBufferPointer {
                unsafe charon_send_zero_copy(
                    engine, socket, $0.baseAddress, $0.count, tag, operation)
            }
        }
    }

    func shutdown(_ socket: UInt64, _ how: UInt32, tag: UInt64) throws(CharonError) -> UInt64 {
        try unsafe start { unsafe charon_shutdown($0, socket, how, tag, $1) }
    }

    func poll(_ file: UInt64, _ interest: UInt32, tag: UInt64) throws(CharonError) -> UInt64 {
        try unsafe start { unsafe charon_poll($0, file, interest, tag, $1) }
    }

    func watch(_ file: UInt64, _ changes: UInt32, tag: UInt64) throws(CharonError) -> UInt64 {
        try unsafe start { unsafe charon_watch($0, file, changes, tag, $1) }
    }

    func fenceWait(_ file: UInt64, tag: UInt64) throws(CharonError) -> UInt64 {
        try unsafe start { unsafe charon_fence_wait($0, file, tag, $1) }
    }

    func serialDiscard(_ file: UInt64, _ queues: UInt32, tag: UInt64) throws(CharonError) -> UInt64
    {
        try unsafe start { unsafe charon_serial_discard($0, file, queues, tag, $1) }
    }

    func serialExclusive(_ file: UInt64, _ exclusive: UInt32, tag: UInt64) throws(CharonError)
        -> UInt64
    {
        try unsafe start { unsafe charon_serial_exclusive($0, file, exclusive, tag, $1) }
    }

    func serialDrain(_ file: UInt64, tag: UInt64) throws(CharonError) -> UInt64 {
        try unsafe start { unsafe charon_serial_drain($0, file, tag, $1) }
    }

    func serialWait(_ file: UInt64, _ events: UInt32, tag: UInt64) throws(CharonError) -> UInt64 {
        try unsafe start { unsafe charon_serial_wait($0, file, events, tag, $1) }
    }

    func i2cFunctions(_ file: UInt64, tag: UInt64) throws(CharonError) -> UInt64 {
        try unsafe start { unsafe charon_i2c_functions($0, file, tag, $1) }
    }

    func i2cSelect(_ file: UInt64, _ address: UInt8, tag: UInt64) throws(CharonError) -> UInt64 {
        try unsafe start { unsafe charon_i2c_select($0, file, address, tag, $1) }
    }

    func i2cTransfer(
        _ file: UInt64, _ transfer: UInt32, _ command: UInt8, _ value: UInt16, tag: UInt64
    ) throws(CharonError) -> UInt64 {
        try unsafe start {
            unsafe charon_i2c_transfer($0, file, transfer, command, value, tag, $1)
        }
    }

    func fcntl(
        _ file: UInt64, _ command: Int32, _ value: Int32?, tag: UInt64
    ) throws(CharonError) -> UInt64 {
        try unsafe start { raw, operation in
            guard var value else {
                return unsafe charon_fcntl(raw, file, command, nil, tag, operation)
            }
            return unsafe charon_fcntl(raw, file, command, &value, tag, operation)
        }
    }

    /// The library copies the memory before this returns, as the next two do.
    func unsafeFcntl(
        _ file: UInt64, _ command: Int32, _ argument: RawArgument, tag: UInt64
    ) throws(CharonError) -> UInt64 {
        let (kind, value, memory) = argument.parts
        return try unsafe start { raw, operation in
            memory.withUnsafeBufferPointer {
                unsafe charon_unsafe_fcntl(
                    raw, file, command, kind, value, $0.baseAddress, $0.count, tag, operation)
            }
        }
    }

    func unsafeIoctl(
        _ file: UInt64, _ request: UInt64, _ argument: RawArgument, tag: UInt64
    ) throws(CharonError) -> UInt64 {
        let (kind, value, memory) = argument.parts
        return try unsafe start { raw, operation in
            memory.withUnsafeBufferPointer {
                unsafe charon_unsafe_ioctl(
                    raw, file, request, kind, value, $0.baseAddress, $0.count, tag, operation)
            }
        }
    }

    func unsafeUringCommand(
        _ file: UInt64, _ command: UInt32, _ payload: [UInt8], _ data: [UInt8], tag: UInt64
    ) throws(CharonError) -> UInt64 {
        try unsafe start { raw, operation in
            payload.withUnsafeBufferPointer { payload in
                data.withUnsafeBufferPointer {
                    unsafe charon_unsafe_uring_command(
                        raw, file, command, payload.baseAddress, payload.count, $0.baseAddress,
                        $0.count, tag, operation)
                }
            }
        }
    }

    func serialConfigure(
        _ file: UInt64, _ settings: SerialSettings, tag: UInt64
    ) throws(CharonError) -> UInt64 {
        var raw = charon_serial(
            baud: settings.baud, data_bits: settings.dataBits, parity: settings.parity.rawValue,
            stop_bits: settings.stopBits, flow: settings.flow.rawValue)
        return try unsafe start { unsafe charon_serial_configure($0, file, &raw, tag, $1) }
    }

    func address(_ socket: UInt64, peer: Bool) throws(CharonError) -> SocketAddress {
        var found = charon_address()
        try check(unsafe charon_socket_address(raw, socket, peer ? 1 : 0, &found))
        return try socketAddress(of: found)
    }

    func acceptStream(_ socket: UInt64, _ credit: UInt32, tag: UInt64) throws(CharonError) -> UInt64
    {
        try unsafe start { unsafe charon_accept_stream($0, socket, credit, tag, $1) }
    }

    func receiveStream(_ socket: UInt64, _ credit: UInt32, tag: UInt64) throws(CharonError)
        -> UInt64
    {
        try unsafe start { unsafe charon_receive_stream($0, socket, credit, tag, $1) }
    }

    func readStream(_ file: UInt64, _ credit: UInt32, tag: UInt64) throws(CharonError) -> UInt64 {
        try unsafe start { unsafe charon_read_stream($0, file, credit, tag, $1) }
    }

    func streamCredit(_ operation: UInt64, _ items: UInt32) throws(CharonError) {
        try check(unsafe charon_stream_credit(raw, operation, items))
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
            osCode: taken.error.os_code, more: taken.more != 0,
            hasFile: taken.carries == UInt32(CHARON_CARRIES_FILE), value: taken.value,
            second: taken.second,
            files: files(of: &taken), addresses: addresses(of: &taken),
            datagram: datagram(of: &taken),
            data: Array(UnsafeBufferPointer(start: taken.data, count: taken.data_len)),
            parts: parts(of: &taken), metadata: metadata(of: &taken),
            signal: signal(of: &taken))
    }
}

/// The file's own position, instead of an offset.
let currentPosition = UInt64.max

let multicastGroupOption = UInt32(CHARON_NAME_MULTICAST_GROUP)

func errorName(_ kind: UInt32) -> String {
    unsafe String(cString: charon_error_name(kind))
}

/// A function of the library that computes.
typealias ComputeFunction =
    @Sendable (
        OpaquePointer?, UnsafePointer<charon_input>?, UInt64, UnsafeMutablePointer<UInt64>?
    ) -> charon_error

/// The addresses and lengths of arrays, for one call. It makes no copies, which could hold keys.
private func withParts(
    _ rest: ArraySlice<[UInt8]>, _ found: [charon_part], call: ([charon_part]) -> charon_error
) -> charon_error {
    guard let next = rest.first else { return unsafe call(found) }
    return next.withUnsafeBufferPointer {
        let part = unsafe charon_part(data: $0.baseAddress, len: $0.count)
        return unsafe withParts(rest.dropFirst(), found + [part], call: call)
    }
}

/// The addresses and lengths of texts, for one call.
private func withTexts(
    _ texts: [UInt8]..., call: ([(UnsafePointer<CChar>?, Int)]) -> charon_error
) -> charon_error {
    // One block for all, so that one closure is enough.
    texts.flatMap(\.self).withUnsafeBytes { all in
        var start = 0
        return unsafe call(
            texts.map { text in
                defer { start += text.count }
                let place = unsafe all.baseAddress.map { unsafe $0 + start }
                return unsafe (place?.assumingMemoryBound(to: CChar.self), text.count)
            })
    }
}

private func record(of address: SocketAddress) throws(CharonError) -> charon_address {
    var record = charon_address()
    let bytes: [UInt8]
    switch address {
    case .unnamed: bytes = []
    case .ipv4(let ip, let port):
        guard ip.count == 4 else { throw CharonError(.invalidInput) }
        (record.family, record.port, bytes) = (UInt32(CHARON_ADDRESS_IPV4), UInt32(port), ip)
    case .ipv6(let ip, let port, let scope):
        guard ip.count == 16 else { throw CharonError(.invalidInput) }
        (record.family, record.port, bytes) = (UInt32(CHARON_ADDRESS_IPV6), UInt32(port), ip)
        record.number = scope
    case .unix(let path): (record.family, bytes) = (UInt32(CHARON_ADDRESS_UNIX), Array(path.utf8))
    case .unixAbstract(let name):
        (record.family, bytes) = (UInt32(CHARON_ADDRESS_UNIX_ABSTRACT), name)
    case .vsock(let cid, let port):
        (record.family, record.number, record.port) = (UInt32(CHARON_ADDRESS_VSOCK), cid, port)
        bytes = []
    }
    guard bytes.count <= MemoryLayout.size(ofValue: record.bytes) else {
        throw CharonError(.invalidInput)
    }
    record.len = UInt32(bytes.count)
    withUnsafeMutableBytes(of: &record.bytes) { unsafe $0.copyBytes(from: bytes) }
    return record
}

func socketAddress(of record: charon_address) throws(CharonError) -> SocketAddress {
    let all = withUnsafeBytes(of: record.bytes) { unsafe Array($0) }
    let port = UInt16(truncatingIfNeeded: record.port)
    switch Int32(bitPattern: record.family) {
    case CHARON_ADDRESS_UNNAMED: return .unnamed
    case CHARON_ADDRESS_IPV4: return .ipv4(Array(all.prefix(4)), port: port)
    case CHARON_ADDRESS_IPV6:
        return .ipv6(Array(all.prefix(16)), port: port, scope: record.number)
    case CHARON_ADDRESS_UNIX:
        let path = String(decoding: all.prefix(Int(record.len)), as: UTF8.self)
        // A path that is not UTF-8 would have changed.
        guard path.utf8.elementsEqual(all.prefix(Int(record.len))) else {
            throw CharonError(.unsupported)
        }
        return .unix(path)
    case CHARON_ADDRESS_UNIX_ABSTRACT: return .unixAbstract(Array(all.prefix(Int(record.len))))
    case CHARON_ADDRESS_VSOCK: return .vsock(cid: record.number, port: record.port)
    default: throw CharonError(.unsupported)
    }
}

private func addresses(of completion: inout charon_completion) -> [SocketAddress] {
    var found: [SocketAddress] = []
    var record = charon_address()
    while unsafe charon_completion_address(&completion, found.count, &record).kind == 0,
        let address = try? socketAddress(of: record)
    {
        found.append(address)
    }
    return found
}

extension Socket.DatagramDetails {
    init(_ datagram: charon_datagram?) {
        let found = datagram ?? charon_datagram()
        let known = { (what: UInt32) in found.known & what != 0 }
        timestamp = known(1) ? found.timestamp : nil
        hopLimit = known(2) ? found.hop_limit : nil
        trafficClass = known(4) ? found.traffic_class : nil
        destination = known(8) ? try? socketAddress(of: found.destination) : nil
        interface = found.network_interface
        segmentSize = found.segment_size
        isIncomplete = known(32)
        isUndivided = known(64)
    }
}

private func datagram(of completion: inout charon_completion) -> charon_datagram? {
    var found = charon_datagram()
    let status = unsafe charon_completion_datagram(&completion, &found)
    return status.kind == 0 ? found : nil
}

private func files(of completion: inout charon_completion) -> [UInt64] {
    var found: [UInt64] = []
    var number: UInt64 = 0
    while unsafe charon_completion_file(&completion, found.count, &number).kind == 0 {
        found.append(number)
    }
    return found
}

private func parts(of completion: inout charon_completion) -> [[UInt8]] {
    let count =
        unsafe completion.carries == UInt32(CHARON_CARRIES_PARTS) ? Int(completion.second) : 0
    return (0..<count).map { index in
        var size = 0
        let data = unsafe charon_completion_part(&completion, index, &size)
        return unsafe Array(UnsafeBufferPointer(start: data, count: size))
    }
}

private func signal(of completion: inout charon_completion) -> ReceivedSignal? {
    var found = charon_signal()
    guard unsafe charon_completion_signal(&completion, &found).kind == 0 else { return nil }
    let name = Signal(rawValue: found.signal).map(ReceivedSignal.Name.standard)
    return ReceivedSignal(
        signal: name ?? .realTime(UInt8(truncatingIfNeeded: found.signal - firstRealTimeSignal)),
        origin: found.known == 0
            ? nil
            : ReceivedSignal.Origin(
                code: found.code, sender: found.sender, senderUser: found.sender_user,
                value: found.value, pointer: found.pointer))
}

let firstRealTimeSignal = UInt32(CHARON_SIGNAL_REAL_TIME)

func blockSignals(numbers: [UInt32]) throws(CharonError) {
    try check(
        numbers.withUnsafeBufferPointer { unsafe charon_block_signals($0.baseAddress, $0.count) })
}

private func metadata(of completion: inout charon_completion) -> Metadata? {
    var found = charon_metadata()
    guard unsafe charon_completion_metadata(&completion, &found).kind == 0 else { return nil }
    func known<T>(_ field: Int32, _ value: T) -> T? {
        found.known & UInt32(field) != 0 ? value : nil
    }
    return Metadata(
        kind: known(CHARON_METADATA_KIND, Metadata.Kind(rawValue: found.kind) ?? .other),
        permissions: known(CHARON_METADATA_PERMISSIONS, found.permissions),
        size: known(CHARON_METADATA_SIZE, found.size),
        links: known(CHARON_METADATA_LINKS, found.links),
        inode: known(CHARON_METADATA_INODE, found.inode),
        modified: known(
            CHARON_METADATA_MODIFIED,
            Metadata.Time(
                seconds: found.modified_seconds, nanoseconds: found.modified_nanoseconds)))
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
