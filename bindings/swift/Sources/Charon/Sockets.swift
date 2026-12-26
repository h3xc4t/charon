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

    /// Uses a file that is a socket, such as one that `receiveFiles` gave.
    public init(_ file: File) {
        self.file = file
    }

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
            try await file.engine.opened { [file] tag throws(CharonError) in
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

    /// As `send`, but the kernel reads the library's copy in place, and this returns once it has let
    /// go of that. It needs io_uring, or the quirk `copyZeroCopySend`, which allows an ordinary send.
    public func sendZeroCopy(_ data: [UInt8]) async throws(CharonError) -> Int {
        let ended = try await file.run { native, number, tag throws(CharonError) in
            try native.sendZeroCopy(number, data, tag: tag)
        }
        return Int(ended.transferred)
    }

    /// Sends one datagram to an IPv4 or IPv6 address, or to the peer of a connected socket.
    public func send(_ data: [UInt8], to address: SocketAddress?) async throws(CharonError) {
        try await file.run { native, number, tag throws(CharonError) in
            try native.send(number, data, to: address, tag: tag)
        }
    }

    /// As `send(_:to:)`, but without the copy of the kernel, as for `sendZeroCopy(_:)`.
    public func sendZeroCopy(_ data: [UInt8], to address: SocketAddress?) async throws(CharonError)
    {
        try await file.run { native, number, tag throws(CharonError) in
            try native.sendZeroCopy(number, data, to: address, tag: tag)
        }
    }

    /// How to send a datagram. A system without one of them refuses it.
    public struct SendDetails: Sendable, Hashable {
        /// The address of this machine to send from, with port 0. On FreeBSD the socket must be
        /// bound to a port of the unspecified address.
        public var source: SocketAddress?
        /// The index of the interface to use, or 0. For IPv4 not on FreeBSD.
        public var interface: UInt32 = 0
        /// Not 0 if the system cuts the data into datagrams of this size. Linux.
        public var segmentSize: UInt16 = 0
        /// When to send it, in nanoseconds of the clock that `Option.transmitClock` chose, or 0.
        /// Linux.
        public var transmitTime: UInt64 = 0
        /// Sends without the copy of the kernel, as for `sendZeroCopy(_:)`.
        public var isZeroCopy = false

        public init() {}
    }

    /// Sends one datagram with details.
    public func send(
        _ data: [UInt8], to address: SocketAddress?, _ details: SendDetails
    ) async throws(CharonError) {
        try await file.run { native, number, tag throws(CharonError) in
            try native.send(number, data, to: address, details, tag: tag)
        }
    }

    /// When a datagram was sent.
    public struct TransmitReport: Sendable, Hashable {
        public enum Stage: UInt32, Sendable {
            /// It entered the packet scheduler.
            case scheduled = 1
            /// The driver of the device got it.
            case sent = 2
            /// The peer acknowledged it. TCP.
            case acknowledged = 3
        }

        /// Counts the sends of the socket from 0 on.
        public let id: UInt32
        public let stage: Stage
        /// Nanoseconds since 1970.
        public let time: UInt64
    }

    /// Waits for the time at which a datagram was sent, which `Option.transmitReports` turns on. It
    /// returns nil for an error of the socket instead. Linux.
    public func receiveTransmitReport() async throws(CharonError) -> TransmitReport? {
        let ended = try await file.run { native, number, tag throws(CharonError) in
            try native.receiveTransmitReport(number, tag: tag)
        }
        guard let found = ended.datagram,
            let stage = TransmitReport.Stage(rawValue: found.transmit_stage)
        else { return nil }
        return TransmitReport(id: found.transmit_id, stage: stage, time: found.timestamp)
    }

    /// What a socket reports of a datagram, if its options turned it on.
    public struct DatagramDetails: Sendable, Hashable {
        /// When the system received it, in nanoseconds since 1970.
        public let timestamp: UInt64?
        /// The TTL of IPv4 or the hop limit of IPv6.
        public let hopLimit: UInt32?
        /// The type of service of IPv4 or the traffic class of IPv6.
        public let trafficClass: UInt32?
        /// The address to which it was sent, with port 0.
        public let destination: SocketAddress?
        /// The index of the interface where it arrived, or 0.
        public let interface: UInt32
        /// Not 0 if the data is several datagrams, each of this size but the last, which may be
        /// shorter.
        public let segmentSize: UInt32
        /// The system had more details than there was room for.
        public let isIncomplete: Bool
        /// It is lost where one datagram ends and the next one begins.
        public let isUndivided: Bool
    }

    public struct Datagram: Sendable, Hashable {
        public let data: [UInt8]
        /// The sender, if the system told.
        public let sender: SocketAddress?
        /// The datagram was longer. The rest is gone.
        public let isTruncated: Bool
        /// What else the socket reports.
        public let details: DatagramDetails
    }

    /// Receives up to `count` bytes, at least 1, of one datagram.
    public func receiveDatagram(_ count: Int) async throws(CharonError) -> Datagram {
        guard count >= 0 else { throw CharonError(.invalidInput) }
        let ended = try await file.run { native, number, tag throws(CharonError) in
            try native.receiveFrom(number, count, tag: tag)
        }
        return Datagram(
            data: ended.data, sender: ended.addresses.first, isTruncated: ended.value != 0,
            details: DatagramDetails(ended.datagram))
    }

    /// Sends copies of 1 to 16 open files and a byte over a connected Unix-domain socket. The files
    /// stay open here. Both sides then share the position of a file, and whether a socket or pipe
    /// waits. Windows refuses it.
    public func sendFiles(_ files: [File], marker: UInt8 = 0) async throws(CharonError) {
        try await file.run { native, number, tag throws(CharonError) in
            try native.sendFiles(number, marker, files.map(\.number), tag: tag)
        }
    }

    public struct ReceivedFiles: Sendable {
        /// The byte that came with them.
        public let marker: UInt8
        /// The files. `Socket.init` makes a socket of one.
        public let files: [File]
    }

    /// Receives one byte and up to `most` files that were sent with it, at most 16. It returns nil at
    /// the end of the connection.
    ///
    /// The engine needs room for `most` more files. If more of them come, all are closed:
    /// `limitReached`. macOS needs the quirk `recvHandlesLateCloexec`. Windows refuses it.
    public func receiveFiles(upTo most: Int = 16) async throws(CharonError) -> ReceivedFiles? {
        guard most >= 0 else { throw CharonError(.invalidInput) }
        let ended = try await file.run { native, number, tag throws(CharonError) in
            try native.receiveFiles(number, most, tag: tag)
        }
        // From here on they close with their last references.
        let files = ended.files.map { File(file.engine, $0) }
        guard ended.transferred != 0 else { return nil }
        return ReceivedFiles(marker: UInt8(truncatingIfNeeded: ended.value), files: files)
    }

    /// An option of an IPv4 or IPv6 stream socket.
    public enum Option: UInt32, Sendable {
        /// Send small amounts at once: 0 or 1.
        case noDelay = 1
        /// Probe an idle connection: 0 or 1.
        case keepAlive = 2
        /// 0 makes closing reset the connection, and `lingerOff` undoes that. Other values are
        /// refused.
        case linger = 3
        case receiveBuffer = 4
        case sendBuffer = 5
        /// The time to live of IPv4 packets.
        case ttl = 6
        /// The hop limit of IPv6 packets.
        case hopLimit = 7
        /// Of IPv4 packets.
        case typeOfService = 8
        /// Of IPv6 packets.
        case trafficClass = 9
        /// The unsent bytes below which the socket is ready to write. Linux and Apple systems.
        case notSentLow = 10
        /// The bytes that make the socket ready to read, at least 1. Not on Windows.
        case receiveLow = 11
        /// The largest segment in bytes, at least 1. Not on Windows. Apple systems want a connected
        /// socket.
        case maxSegment = 12
        /// The segments received before an acknowledgement. Windows, where version 11 takes only 1.
        case ackFrequency = 13
        /// Probe an idle connection: the milliseconds before the first probe, shifted left by 32
        /// bits, plus those between probes. Windows.
        case keepAliveTimes = 14
        /// The nanoseconds for which a receive polls the queue of the device. Linux.
        case busyPoll = 15
        /// Prefer polling to interrupts: 0 or 1. Linux.
        case preferBusyPoll = 16
        /// The packets of one poll. Linux.
        case busyPollBudget = 17
        /// The highest rate for sending in bytes per second, where 0xffffffff is no limit. Linux.
        case maxPacingRate = 18
        /// The mark for routing. Linux.
        case mark = 19
        /// The priority in queues. Linux.
        case priority = 20
        /// Acknowledge at once: 0 or 1. The system may turn it off again. Linux.
        case quickAck = 21
        /// The nanoseconds for which sent data may stay unacknowledged. 0 restores the default.
        /// Linux.
        case userTimeout = 22
        /// Retransmit thin streams at a constant interval: 0 or 1. Linux.
        case thinLinearTimeouts = 23
        /// Hold back partial segments: 0 or 1. 0 sends them. Linux.
        case cork = 24
        /// Hold back partial segments: 0 or 1. Apple systems.
        case noPush = 25
        /// The nanoseconds after which connecting fails, in whole seconds. 0 restores the default.
        /// Apple systems.
        case connectTimeout = 26
        /// What the traffic is for, a number of `ServiceType`. Apple systems.
        case serviceType = 27
        /// A number that the firewall can match. FreeBSD.
        case userCookie = 28
        /// The size of the buffer of a VM socket. Linux.
        case vsockBuffer = 29
        /// The smallest buffer of a VM socket. Linux.
        case vsockBufferMin = 30
        /// The largest buffer of a VM socket. Linux.
        case vsockBufferMax = 31
        /// The nanoseconds for which connecting a VM socket waits. 0 restores the default. Linux.
        case vsockConnectTimeout = 32
        // The rest is only for a new socket, as a `Setting`.
        /// The nanoseconds before the first probe of an idle connection, rounded up to a second. It
        /// turns probes on, as do the next two.
        case keepAliveIdle = 33
        /// The nanoseconds between probes, rounded up to a second.
        case keepAliveInterval = 34
        /// The probes without an answer that end a connection, at least 1.
        case keepAliveCount = 35
        /// Send data with the first packet of a connection: 0 or 1.
        case fastOpen = 36
        /// The bytes of each datagram that the system cuts a larger send into, from 1 to 65535.
        /// Linux.
        case segmentSize = 37
        /// Give this machine its own IPv4 multicast datagrams: 0 or 1.
        case multicastLoop = 38
        /// Give this machine its own IPv6 multicast datagrams: 0 or 1.
        case multicastLoopIpv6 = 39
        /// The TTL of IPv4 multicast datagrams, up to 255.
        case multicastTtl = 40
        /// The hop limit of IPv6 multicast datagrams, up to 255.
        case multicastHops = 41
        /// The interface that sends IPv4 multicast datagrams, as one of its addresses: 0x7f000001
        /// is 127.0.0.1.
        case multicastInterface = 42
        /// The interface that sends IPv6 multicast datagrams, as its index.
        case multicastInterfaceIpv6 = 43
        /// The nanoseconds for which a connection waits for data before it is accepted, rounded up
        /// to a second. Linux, FreeBSD and DragonFly, of which only Linux uses the time.
        case deferAccept = 44
        /// Allow binding to an address that this machine does not have: 0 or 1. Some Unix systems.
        case freeBind = 45
        /// Take connections for addresses of others: 0 or 1. Some Unix systems, with a privilege.
        case transparent = 46
        /// Use the timestamps of TCP: 0 or 1. Windows.
        case tcpTimestamps = 47
        /// The processor that handles the connection: its number, plus its group shifted left by 32
        /// bits, plus the NUMA node shifted left by 16 bits. Windows.
        case processor = 48
        /// End a connection attempt at the first ICMP error: 0 or 1. Windows.
        case failOnIcmpError = 49
        /// Take a random free port: 0 or 1. Windows and Apple systems.
        case randomPort = 50
        /// Take the local port as late as possible, so that connections can share it: 0 or 1.
        /// Windows.
        case reuseUnicastPort = 51
        /// Take free ports for each local address and not for all of them: 0 or 1. Windows.
        case portScalability = 52
        /// Prefer this socket, among those that share its port, for packets that this processor
        /// received. Linux.
        case incomingCpu = 53
        /// The routing table. FreeBSD.
        case routingTable = 54
        /// Use only the interface with this index. Apple systems.
        case boundInterface = 55
        /// Let other processes of the same user share the port: 0 or 1. Apple systems.
        case shareWithUser = 56
        /// Give several datagrams of one sender at once: 0 or 1. The segment size of the details
        /// then divides them. Linux.
        case coalesce = 57
        /// Report the TTL or the hop limit of each datagram: 0 or 1.
        case reportHopLimit = 58
        /// Report the type of service or the traffic class of each datagram: 0 or 1.
        case reportTrafficClass = 59
        /// Report when the system received each datagram: 0 or 1.
        case reportTimestamp = 60
        /// Report the address and the interface where each datagram arrived: 0 or 1. Unix systems.
        case reportDestination = 61
        /// Report when each datagram was sent: 0 or 1. Linux.
        case transmitReports = 62
        /// Take a time to send with each datagram: 1 for the time of day, 2 for the monotonic
        /// clock, 3 for the time since the start of the machine or 4 for TAI, plus 16 if it is the
        /// latest time, and 32 to report a missed one as an error of the socket. Linux.
        case transmitClock = 63
    }

    /// The values of `Option.serviceType`.
    public enum ServiceType: UInt64, Sendable {
        /// Ordinary traffic, the default.
        case bestEffort = 0
        /// Transfers that nobody waits for.
        case background = 1
        /// Call signalling.
        case signaling = 2
        /// Video of a call.
        case interactiveVideo = 3
        /// Voice of a call.
        case interactiveVoice = 4
        /// Audio and video that reacts to the user.
        case responsiveMedia = 5
        /// Audio and video that is streamed ahead.
        case streamingMedia = 6
        /// Operation and management of networks.
        case management = 7
        /// Data that a user waits for.
        case responsiveData = 8
    }

    /// An option whose value is a name.
    public enum NameOption: UInt32, Sendable {
        /// The algorithm for congestion control. Linux and FreeBSD.
        case congestion = 1
        /// The TCP stack. FreeBSD.
        case tcpStack = 2
        /// The name of the only network interface to use, up to 15 bytes. Linux, for a new socket
        /// only.
        case device = 3
    }

    /// An option of a new socket.
    public enum Setting: Sendable {
        case number(Option, UInt64)
        case name(NameOption, String)
        /// Joins a multicast group. `address` has 4 or 16 bytes. `interface` is 0 for one that the
        /// system takes, else for IPv4 an address of it as a number, 0x7f000001 for 127.0.0.1, and
        /// for IPv6 its index.
        case multicastGroup(address: [UInt8], interface: UInt32 = 0)

        var raw: (option: UInt32, value: UInt64, bytes: [UInt8]?) {
            switch self {
            case .number(let option, let value): (option.rawValue, value, nil)
            case .name(let option, let name): (option.rawValue, 0, Array(name.utf8))
            case .multicastGroup(let address, let interface):
                (multicastGroupOption, UInt64(interface), address)
            }
        }
    }

    /// The system sends what is left after closing.
    public static let lingerOff = UInt64.max

    public func set(_ option: NameOption, to name: String) async throws(CharonError) {
        try await file.run { native, number, tag throws(CharonError) in
            try native.setOptionName(number, option.rawValue, name, tag: tag)
        }
    }

    /// A system refuses an option that it does not have.
    public func set(_ option: Option, to value: UInt64) async throws(CharonError) {
        try await file.run { native, number, tag throws(CharonError) in
            try native.setOption(number, option.rawValue, value, tag: tag)
        }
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
    ///
    /// The settings, each of which may occur once, are set before anything else can use the socket. If
    /// one fails, there is no socket.
    public func socket(
        _ family: SocketAddress.Family, _ kind: Socket.Kind = .stream,
        _ options: SocketOptions = [],
        settings: [Socket.Setting] = []
    ) async throws(CharonError) -> Socket {
        Socket(
            try await opened { [native] tag throws(CharonError) in
                try native.socket(
                    family.rawValue, kind.rawValue, options.rawValue, settings.map(\.raw), tag: tag)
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
