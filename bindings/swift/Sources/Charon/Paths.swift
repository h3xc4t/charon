/// Where a file is: a `String`, or a path that starts at an open directory.
public protocol Location: Sendable {
    var at: At { get }
}

/// A path that starts at an open directory, or at the current one.
public struct At: Location {
    let directory: File?
    let path: String

    public var at: At { self }

    /// The number of the directory, or 0.
    var number: UInt64 { directory?.number ?? 0 }
}

extension String: Location {
    public var at: At { At(directory: nil, path: self) }
}

/// What the system told about a file. What it did not tell is `nil`.
public struct Metadata: Hashable, Sendable {
    public enum Kind: UInt32, Sendable {
        case other = 0
        case file = 1
        case directory = 2
        case symlink = 3
        case fifo = 4
        case socket = 5
        case characterDevice = 6
        case blockDevice = 7
    }

    /// A time since 1970.
    public struct Time: Hashable, Sendable {
        public let seconds: Int64
        public let nanoseconds: UInt32
    }

    public let kind: Kind?
    public let permissions: UInt32?
    public let size: UInt64?
    public let links: UInt32?
    public let inode: UInt64?
    /// The last change of the content.
    public let modified: Time?
}

extension Engine {
    /// Opens a file. A canceled task opens nothing, or closes what it opened.
    public func open(
        _ path: some Location, _ options: OpenOptions = .read
    ) async throws(CharonError) -> File {
        let at = path.at
        return try await opened { [native] tag throws(CharonError) in
            try native.open(at, options.rawValue, tag: tag)
        }
    }

    /// Runs an operation that gives a file.
    func opened(
        _ submit: @Sendable (UInt64) throws(CharonError) -> UInt64
    ) async throws(CharonError) -> File {
        let ended = try await end(submit)
        // From here on the file closes with its last reference.
        let file = ended.value == 0 ? nil : File(self, ended.value)
        guard ended.outcome == Outcome.completed, let file else { throw CharonError(ended) }
        return file
    }

    /// Creates a pipe. The ends close with their last references. On Windows reading and writing them
    /// needs the quirk `poolMayWait`.
    public func pipe() async throws(CharonError) -> (reader: File, writer: File) {
        let ended = try await end { [native] tag throws(CharonError) in try native.pipe(tag: tag) }
        // From here on they close with their last references.
        let ends = ended.value == 0 ? nil : (File(self, ended.value), File(self, ended.second))
        guard ended.outcome == Outcome.completed, let ends else { throw CharonError(ended) }
        return ends
    }

    /// Finds up to 16 addresses of a host, of one family or of IPv4 and IPv6. Each gets the port.
    /// Except on Windows it needs the quirk `dnsMayBlock`: a lookup that runs cannot be canceled.
    public func resolve(
        _ host: String, port: UInt16 = 0, family: SocketAddress.Family? = nil
    ) async throws(CharonError) -> [SocketAddress] {
        let ended = try await run { [native] tag throws(CharonError) in
            try native.resolve(host, port, family?.rawValue ?? 0, tag: tag)
        }
        return ended.addresses
    }

    /// Reads the metadata of a file, or of a symbolic link itself.
    public func metadata(
        _ path: some Location, followSymlinks: Bool = true
    ) async throws(CharonError) -> Metadata {
        let at = path.at
        let ended = try await run { [native] tag throws(CharonError) in
            try native.stat(at, followSymlinks ? 0 : 1, tag: tag)
        }
        guard let metadata = ended.metadata else { throw CharonError(.other) }
        return metadata
    }

    public func createDirectory(_ path: some Location) async throws(CharonError) {
        let at = path.at
        _ = try await run { [native] tag throws(CharonError) in
            try native.createDirectory(at, tag: tag)
        }
    }

    /// Removes a file, or a symbolic link itself.
    public func removeFile(_ path: some Location) async throws(CharonError) {
        let at = path.at
        _ = try await run { [native] tag throws(CharonError) in
            try native.remove(at, directory: false, tag: tag)
        }
    }

    /// Removes an empty directory.
    public func removeDirectory(_ path: some Location) async throws(CharonError) {
        let at = path.at
        _ = try await run { [native] tag throws(CharonError) in
            try native.remove(at, directory: true, tag: tag)
        }
    }

    /// Renames a file or directory. It replaces a file that has the new name.
    public func rename(
        _ old: some Location, to new: some Location
    ) async throws(CharonError) {
        let (old, new) = (old.at, new.at)
        _ = try await run { [native] tag throws(CharonError) in
            try native.rename(old, new, tag: tag)
        }
    }

    /// Creates a symbolic link that says `target`.
    public func createSymlink(
        _ link: some Location, to target: String
    ) async throws(CharonError) {
        let link = link.at
        _ = try await run { [native] tag throws(CharonError) in
            try native.symlink(target, link, tag: tag)
        }
    }

    /// Gives a file another name.
    public func link(
        _ old: some Location, as new: some Location, followSymlinks: Bool = true
    ) async throws(CharonError) {
        let (old, new) = (old.at, new.at)
        _ = try await run { [native] tag throws(CharonError) in
            try native.link(old, new, followSymlinks ? 0 : 1, tag: tag)
        }
    }

    /// Reads an extended attribute of up to `count` bytes of the file at `path`.
    public func attribute(
        _ name: String, of path: String, count: Int
    ) async throws(CharonError) -> [UInt8] {
        guard count >= 0 else { throw CharonError(.invalidInput) }
        return try await run { [native] tag throws(CharonError) in
            try native.attribute(0, path, name, count, tag: tag)
        }.data
    }

    /// Writes an extended attribute of the file at `path`.
    public func setAttribute(
        _ name: String, _ value: [UInt8], of path: String, _ mode: AttributeMode = .set
    ) async throws(CharonError) {
        _ = try await run { [native] tag throws(CharonError) in
            try native.setAttribute(0, path, name, value, mode.rawValue, tag: tag)
        }
    }
}
