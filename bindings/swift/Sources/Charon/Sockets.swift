/// The address of a socket.
public enum SocketAddress: Hashable, Sendable {
    /// A Unix-domain socket without a name.
    case unnamed
    /// 4 bytes and a port.
    case ipv4([UInt8], port: UInt16)
    /// 16 bytes, a port, and the number of the interface of a link-local address.
    case ipv6([UInt8], port: UInt16, scope: UInt32 = 0)
    /// The path of a Unix-domain socket.
    case unix(String)
    /// A name without a file, on Linux.
    case unixAbstract([UInt8])
    /// A virtual machine, on Linux and macOS.
    case vsock(cid: UInt32, port: UInt32)

    /// What kind of address it is.
    public enum Family: UInt32, Sendable {
        case ipv4 = 1
        case ipv6
        case unix
        case unixAbstract
        case vsock
    }
}

/// Options of a new socket.
public struct SocketOptions: OptionSet, Sendable {
    public let rawValue: UInt32

    public init(rawValue: UInt32) {
        self.rawValue = rawValue
    }

    /// Sends small amounts at once.
    public static let noDelay = Self(rawValue: 1)
    public static let keepAlive = Self(rawValue: 2)
    public static let broadcast = Self(rawValue: 4)
    /// Allows binding to an address that old connections still use.
    public static let reuseAddress = Self(rawValue: 8)
    /// Lets several sockets listen on one port. Not with `reuseAddress`.
    public static let sharePort = Self(rawValue: 16)
    public static let ipv6Only = Self(rawValue: 32)
    /// Takes IPv4 on an IPv6 socket too. Not with `ipv6Only`.
    public static let dualStack = Self(rawValue: 64)
}

/// What a socket, pipe or device is ready for.
public struct Readiness: OptionSet, Sendable {
    public let rawValue: UInt32

    public init(rawValue: UInt32) {
        self.rawValue = rawValue
    }

    public static let read = Self(rawValue: 1)
    public static let priority = Self(rawValue: 2)
    public static let write = Self(rawValue: 4)
    /// Only in results.
    public static let error = Self(rawValue: 8)
    /// The other end hung up. Only in results.
    public static let hangUp = Self(rawValue: 16)
}

/// A socket. `file` reads, writes and closes it too, and it closes with its last reference.
public struct Socket: Sendable {
    public enum Kind: UInt32, Sendable {
        case stream = 1
        case datagram
        case sequenced
    }

    public enum Direction: UInt32, Sendable {
        case receive = 1
        case send
        case both
    }

    public let file: File

    /// Closes the socket. `busy` means that an operation still uses it.
    public func close() async throws(CharonError) {
        try await file.close()
    }

    /// Gives the socket its own address. Port 0 takes a free one, which `localAddress` tells.
    public func bind(to address: SocketAddress) async throws(CharonError) {
        try await file.run { native, number, tag throws(CharonError) in
            try native.bind(number, address, tag: tag)
        }
    }

    /// Lets the socket take connections, of which at most `backlog` wait. The socket must have no
    /// other operation, and takes none until this returns: `busy`.
    public func listen(backlog: UInt32 = 128) async throws(CharonError) {
        try await file.run { native, number, tag throws(CharonError) in
            try native.listen(number, backlog, tag: tag)
        }
    }

    /// Takes a connection.
    public func accept() async throws(CharonError) -> Socket {
        Socket(
            file: try await file.engine.opened { [file] tag throws(CharonError) in
                try file.engine.native.accept(file.number, tag: tag)
            })
    }

    /// Connects the socket. Close the socket after an error: its state is unknown. The path of a
    /// Unix-domain socket needs the quirk `unixPathConnectMayBlock`.
    public func connect(to address: SocketAddress) async throws(CharonError) {
        try await file.run { native, number, tag throws(CharonError) in
            try native.connect(number, address, tag: tag)
        }
    }

    /// Receives up to `count` bytes. None mean that the peer of a stream ended sending.
    public func receive(_ count: Int) async throws(CharonError) -> [UInt8] {
        guard count >= 0 else { throw CharonError(.invalidInput) }
        return try await file.run { native, number, tag throws(CharonError) in
            try native.receive(number, count, tag: tag)
        }.data
    }

    /// Sends bytes, and returns how many went out. macOS refuses it: use `file.write`.
    public func send(_ data: [UInt8]) async throws(CharonError) -> Int {
        let ended = try await file.run { native, number, tag throws(CharonError) in
            try native.send(number, data, tag: tag)
        }
        return Int(ended.transferred)
    }

    /// Ends one or both directions of the connection.
    public func shutdown(_ direction: Direction) async throws(CharonError) {
        try await file.run { native, number, tag throws(CharonError) in
            try native.shutdown(number, direction.rawValue, tag: tag)
        }
    }

    /// The address of the socket.
    public func localAddress() throws(CharonError) -> SocketAddress {
        try file.engine.native.address(file.number, peer: false)
    }

    /// The address of the peer. `notConnected` means that there is none.
    public func peerAddress() throws(CharonError) -> SocketAddress {
        try file.engine.native.address(file.number, peer: true)
    }
}

extension Engine {
    /// Creates a socket for addresses of a family.
    public func socket(
        _ family: SocketAddress.Family, _ kind: Socket.Kind = .stream, _ options: SocketOptions = []
    ) async throws(CharonError) -> Socket {
        Socket(
            file: try await opened { [native] tag throws(CharonError) in
                try native.socket(family.rawValue, kind.rawValue, options.rawValue, tag: tag)
            })
    }
}

extension File {
    /// Waits until a socket, pipe or device is ready for one of `interest`, and returns what holds.
    public func poll(for interest: Readiness) async throws(CharonError) -> Readiness {
        let ended = try await run { native, number, tag throws(CharonError) in
            try native.poll(number, interest.rawValue, tag: tag)
        }
        return Readiness(rawValue: UInt32(truncatingIfNeeded: ended.value))
    }
}
