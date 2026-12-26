// C++ interface to charon, over its C API. Needs C++23. Nothing here is compiled into a library, so
// there is no C++ ABI to match.
#ifndef CHARON_CHARON_HPP
#define CHARON_CHARON_HPP

#include <algorithm>
#include <array>
#include <bit>
#include <chrono>
#include <concepts>
#include <coroutine>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <exception>
#include <expected>
#include <functional>
#include <limits>
#include <memory>
#include <optional>
#include <ranges>
#include <span>
#include <string>
#include <string_view>
#include <tuple>
#include <type_traits>
#include <utility>
#include <variant>
#include <vector>

#include "charon.h"

namespace charon {
inline namespace v1 {

/// Why something failed. `kind` is one of CHARON_ERROR_*, `os_code` that of the system, or 0.
struct [[nodiscard]] Error {
    std::uint32_t kind;
    std::int32_t os_code;

    /// Such as "NotFound".
    [[nodiscard]] std::string_view name() const noexcept {
        return charon_error_name(kind);
    }
    [[nodiscard]] friend bool operator==(const Error &, const Error &) = default;
};

template <class T> using Result = std::expected<T, Error>;

/// A file of one engine. It is a number: closing the engine closes the file.
enum class File : std::uint64_t {};
/// An operation that an engine accepted.
enum class Operation : std::uint64_t {};
/// A value of the caller that comes back with the completion.
enum class Tag : std::uint64_t {};

/// How to open a file. Combine them with `|`.
enum class Open : std::uint32_t {
    read = CHARON_OPEN_READ,
    write = CHARON_OPEN_WRITE,
    create = CHARON_OPEN_CREATE,
    truncate = CHARON_OPEN_TRUNCATE,
    exclusive = CHARON_OPEN_EXCLUSIVE,
    // Only for Engine::open with a tag and Loop::open.
    direct = CHARON_OPEN_DIRECT,
    sequential = CHARON_OPEN_SEQUENTIAL,
    random = CHARON_OPEN_RANDOM,
    same_file_system = CHARON_OPEN_SAME_FILE_SYSTEM,
    no_magic_links = CHARON_OPEN_NO_MAGIC_LINKS,
    no_symlinks = CHARON_OPEN_NO_SYMLINKS,
    beneath = CHARON_OPEN_BENEATH,
    in_root = CHARON_OPEN_IN_ROOT,
};
/// Steps of Engine::sync_range. Combine them with `|`.
enum class SyncStep : std::uint32_t {
    wait_before = CHARON_SYNC_WAIT_BEFORE,
    write = CHARON_SYNC_WRITE,
    wait_after = CHARON_SYNC_WAIT_AFTER,
};
/// How to lock. Combine them with `|`.
enum class Lock : std::uint32_t {
    exclusive = 0,
    shared = CHARON_LOCK_SHARED,
    /// Fail with CHARON_ERROR_WOULD_BLOCK if another holds the lock.
    no_wait = CHARON_LOCK_NO_WAIT,
};
/// What an engine may do that it refuses by default. See CHARON_QUIRK_*. Combine them with `|`.
enum class Quirk : std::uint32_t {
    leak_unreleased_zero_copy = CHARON_QUIRK_LEAK_UNRELEASED_ZERO_COPY,
    signal_wait_may_block = CHARON_QUIRK_SIGNAL_WAIT_MAY_BLOCK,
    console_end_notify_only = CHARON_QUIRK_CONSOLE_END_NOTIFY_ONLY,
    console_interrupt_may_never_come = CHARON_QUIRK_CONSOLE_INTERRUPT_MAY_NEVER_COME,
    dns_may_block = CHARON_QUIRK_DNS_MAY_BLOCK,
    lazy_commit = CHARON_QUIRK_LAZY_COMMIT,
    map_may_lose_granules = CHARON_QUIRK_MAP_MAY_LOSE_GRANULES,
    open_may_modify_at_fd_limit = CHARON_QUIRK_OPEN_MAY_MODIFY_AT_FD_LIMIT,
    reserve_may_allocate_at_size_limit = CHARON_QUIRK_RESERVE_MAY_ALLOCATE_AT_SIZE_LIMIT,
    raw_control_may_block = CHARON_QUIRK_RAW_CONTROL_MAY_BLOCK,
    unix_path_connect_may_block = CHARON_QUIRK_UNIX_PATH_CONNECT_MAY_BLOCK,
    recv_handles_late_cloexec = CHARON_QUIRK_RECV_HANDLES_LATE_CLOEXEC,
    windows_socket_transfer_may_leak = CHARON_QUIRK_WINDOWS_SOCKET_TRANSFER_MAY_LEAK,
    decommit_may_lose_granules = CHARON_QUIRK_DECOMMIT_MAY_LOSE_GRANULES,
    clamp_ring_entries = CHARON_QUIRK_CLAMP_RING_ENTRIES,
    copy_zero_copy_send = CHARON_QUIRK_COPY_ZERO_COPY_SEND,
    copy_across_filesystems = CHARON_QUIRK_COPY_ACROSS_FILESYSTEMS,
    pool_may_wait = CHARON_QUIRK_POOL_MAY_WAIT,
    mem_advise_rounds_out = CHARON_QUIRK_MEM_ADVISE_ROUNDS_OUT,
    windows_discard_may_keep_bytes = CHARON_QUIRK_WINDOWS_DISCARD_MAY_KEEP_BYTES,
    windows_populate_may_fault_later = CHARON_QUIRK_WINDOWS_POPULATE_MAY_FAULT_LATER,
    watch_misses_truncation = CHARON_QUIRK_WATCH_MISSES_TRUNCATION,
    alertable_waits = CHARON_QUIRK_ALERTABLE_WAITS,
    offload_may_block = CHARON_QUIRK_OFFLOAD_MAY_BLOCK,
};
/// What an engine may use of what the system has. See CHARON_BACKEND_*. Combine them with `|`.
enum class Backend : std::uint32_t {
    inline_ = CHARON_BACKEND_INLINE,
    linux_io_uring = CHARON_BACKEND_LINUX_IO_URING,
    linux_epoll = CHARON_BACKEND_LINUX_EPOLL,
    linux_libaio = CHARON_BACKEND_LINUX_LIBAIO,
    win_ioring = CHARON_BACKEND_WIN_IORING,
    win_rio = CHARON_BACKEND_WIN_RIO,
    win_iocp = CHARON_BACKEND_WIN_IOCP,
    win_apc = CHARON_BACKEND_WIN_APC,
    darwin_kqueue = CHARON_BACKEND_DARWIN_KQUEUE,
    darwin_posix_aio = CHARON_BACKEND_DARWIN_POSIX_AIO,
    bsd_kqueue = CHARON_BACKEND_BSD_KQUEUE,
    bsd_kernel_aio = CHARON_BACKEND_BSD_KERNEL_AIO,
    solaris_event_ports = CHARON_BACKEND_SOLARIS_EVENT_PORTS,
    solaris_devpoll = CHARON_BACKEND_SOLARIS_DEVPOLL,
    redox_event = CHARON_BACKEND_REDOX_EVENT,
    posix_poll = CHARON_BACKEND_POSIX_POLL,
    cpu_bound = CHARON_BACKEND_CPU_BOUND,
    blocking_pool = CHARON_BACKEND_BLOCKING_POOL,
};
/// Whether to use the target of a symbolic link or the link itself.
enum class Links : std::uint32_t { follow = 0, no_follow = CHARON_NO_FOLLOW };
enum class Allocation : std::uint32_t {
    reserve = CHARON_ALLOCATE_RESERVE,
    keep_size = CHARON_ALLOCATE_KEEP_SIZE,
    punch_hole = CHARON_ALLOCATE_PUNCH_HOLE,
    zero = CHARON_ALLOCATE_ZERO,
};
enum class Advice : std::uint32_t {
    normal = CHARON_ADVICE_NORMAL,
    random = CHARON_ADVICE_RANDOM,
    sequential = CHARON_ADVICE_SEQUENTIAL,
    will_need = CHARON_ADVICE_WILL_NEED,
    dont_need = CHARON_ADVICE_DONT_NEED,
    no_reuse = CHARON_ADVICE_NO_REUSE,
};
enum class AttributeMode : std::uint32_t {
    set = CHARON_ATTRIBUTE_SET,
    create = CHARON_ATTRIBUTE_CREATE,
    replace = CHARON_ATTRIBUTE_REPLACE,
};
enum class FileKind : std::uint32_t {
    other = CHARON_KIND_OTHER,
    file = CHARON_KIND_FILE,
    directory = CHARON_KIND_DIRECTORY,
    symlink = CHARON_KIND_SYMLINK,
    fifo = CHARON_KIND_FIFO,
    socket = CHARON_KIND_SOCKET,
    character_device = CHARON_KIND_CHARACTER_DEVICE,
    block_device = CHARON_KIND_BLOCK_DEVICE,
};

/// The family of a socket address.
enum class Family : std::uint32_t {
    /// A Unix-domain socket without a name.
    unnamed = CHARON_ADDRESS_UNNAMED,
    ipv4 = CHARON_ADDRESS_IPV4,
    ipv6 = CHARON_ADDRESS_IPV6,
    unix_path = CHARON_ADDRESS_UNIX,
    /// Linux only.
    unix_abstract = CHARON_ADDRESS_UNIX_ABSTRACT,
    /// A virtual machine, on Linux and macOS.
    vsock = CHARON_ADDRESS_VSOCK,
};
enum class SocketKind : std::uint32_t {
    stream = CHARON_SOCKET_STREAM,
    datagram = CHARON_SOCKET_DATAGRAM,
    sequenced = CHARON_SOCKET_SEQUENCED,
};
/// Options of a new socket. Combine them with `|`.
enum class SocketOption : std::uint32_t {
    none = 0,
    no_delay = CHARON_SOCKET_NO_DELAY,
    keep_alive = CHARON_SOCKET_KEEP_ALIVE,
    broadcast = CHARON_SOCKET_BROADCAST,
    /// Allow binding to an address that old connections still use.
    reuse_address = CHARON_SOCKET_REUSE_ADDRESS,
    /// Let several sockets listen on one port. Not with `reuse_address`.
    share_port = CHARON_SOCKET_SHARE_PORT,
    ipv6_only = CHARON_SOCKET_IPV6_ONLY,
    /// Take IPv4 on an IPv6 socket too. Not with `ipv6_only`.
    dual_stack = CHARON_SOCKET_DUAL_STACK,
};
/// An option of a stream socket that has a number. Engine::set_option takes its value.
enum class StreamOption : std::uint32_t {
    /// Send small amounts at once: 0 or 1.
    no_delay = CHARON_OPTION_NO_DELAY,
    /// Probe an idle connection: 0 or 1.
    keep_alive = CHARON_OPTION_KEEP_ALIVE,
    /// 0 makes closing reset the connection, and `CHARON_LINGER_OFF` undoes that. Other values are
    /// refused.
    linger = CHARON_OPTION_LINGER,
    receive_buffer = CHARON_OPTION_RECEIVE_BUFFER,
    send_buffer = CHARON_OPTION_SEND_BUFFER,
    /// The time to live of IPv4 packets.
    ttl = CHARON_OPTION_TTL,
    /// The hop limit of IPv6 packets.
    hop_limit = CHARON_OPTION_HOP_LIMIT,
    /// Of IPv4 packets.
    type_of_service = CHARON_OPTION_TYPE_OF_SERVICE,
    /// Of IPv6 packets.
    traffic_class = CHARON_OPTION_TRAFFIC_CLASS,
    /// The unsent bytes below which the socket is ready to write. Linux and Apple systems.
    not_sent_low = CHARON_OPTION_NOT_SENT_LOW,
    /// The bytes that make the socket ready to read, at least 1. Not on Windows.
    receive_low = CHARON_OPTION_RECEIVE_LOW,
    /// The largest segment in bytes, at least 1. Not on Windows. Apple systems want a connected
    /// socket.
    max_segment = CHARON_OPTION_MAX_SEGMENT,
    /// The segments received before an acknowledgement. Windows, where version 11 takes only 1.
    ack_frequency = CHARON_OPTION_ACK_FREQUENCY,
    /// Probe an idle connection: the milliseconds before the first probe, shifted left by 32 bits,
    /// plus those between probes. Windows.
    keep_alive_times = CHARON_OPTION_KEEP_ALIVE_TIMES,
    /// The nanoseconds for which a receive polls the queue of the device. Linux.
    busy_poll = CHARON_OPTION_BUSY_POLL,
    /// Prefer polling to interrupts: 0 or 1. Linux.
    prefer_busy_poll = CHARON_OPTION_PREFER_BUSY_POLL,
    /// The packets of one poll. Linux.
    busy_poll_budget = CHARON_OPTION_BUSY_POLL_BUDGET,
    /// The highest rate for sending in bytes per second, where 0xffffffff is no limit. Linux.
    max_pacing_rate = CHARON_OPTION_MAX_PACING_RATE,
    /// The mark for routing. Linux.
    mark = CHARON_OPTION_MARK,
    /// The priority in queues. Linux.
    priority = CHARON_OPTION_PRIORITY,
    /// Acknowledge at once: 0 or 1. The system may turn it off again. Linux.
    quick_ack = CHARON_OPTION_QUICK_ACK,
    /// The nanoseconds for which sent data may stay unacknowledged. 0 restores the default. Linux.
    user_timeout = CHARON_OPTION_USER_TIMEOUT,
    /// Retransmit thin streams at a constant interval: 0 or 1. Linux.
    thin_linear_timeouts = CHARON_OPTION_THIN_LINEAR_TIMEOUTS,
    /// Hold back partial segments: 0 or 1. 0 sends them. Linux.
    cork = CHARON_OPTION_CORK,
    /// Hold back partial segments: 0 or 1. Apple systems.
    no_push = CHARON_OPTION_NO_PUSH,
    /// The nanoseconds after which connecting fails, in whole seconds. 0 restores the default.
    /// Apple systems.
    connect_timeout = CHARON_OPTION_CONNECT_TIMEOUT,
    /// What the traffic is for, a number of `ServiceType`. Apple systems.
    service_type = CHARON_OPTION_SERVICE_TYPE,
    /// A number that the firewall can match. FreeBSD.
    user_cookie = CHARON_OPTION_USER_COOKIE,
    /// The size of the buffer of a VM socket. Linux.
    vsock_buffer = CHARON_OPTION_VSOCK_BUFFER,
    /// The smallest buffer of a VM socket. Linux.
    vsock_buffer_min = CHARON_OPTION_VSOCK_BUFFER_MIN,
    /// The largest buffer of a VM socket. Linux.
    vsock_buffer_max = CHARON_OPTION_VSOCK_BUFFER_MAX,
    /// The nanoseconds for which connecting a VM socket waits. 0 restores the default. Linux.
    vsock_connect_timeout = CHARON_OPTION_VSOCK_CONNECT_TIMEOUT,
    // The rest is only for a new socket, as a SocketSetting.
    /// The nanoseconds before the first probe of an idle connection, rounded up to a second. It
    /// turns probes on, as do the next two.
    keep_alive_idle = CHARON_OPTION_KEEP_ALIVE_IDLE,
    /// The nanoseconds between probes, rounded up to a second.
    keep_alive_interval = CHARON_OPTION_KEEP_ALIVE_INTERVAL,
    /// The probes without an answer that end a connection, at least 1.
    keep_alive_count = CHARON_OPTION_KEEP_ALIVE_COUNT,
    /// Send data with the first packet of a connection: 0 or 1.
    fast_open = CHARON_OPTION_FAST_OPEN,
    /// The bytes of each datagram that the system cuts a larger send into, from 1 to 65535. Linux.
    segment_size = CHARON_OPTION_SEGMENT_SIZE,
    /// Give this machine its own IPv4 multicast datagrams: 0 or 1.
    multicast_loop = CHARON_OPTION_MULTICAST_LOOP,
    /// Give this machine its own IPv6 multicast datagrams: 0 or 1.
    multicast_loop_ipv6 = CHARON_OPTION_MULTICAST_LOOP_IPV6,
    /// The TTL of IPv4 multicast datagrams, up to 255.
    multicast_ttl = CHARON_OPTION_MULTICAST_TTL,
    /// The hop limit of IPv6 multicast datagrams, up to 255.
    multicast_hops = CHARON_OPTION_MULTICAST_HOPS,
    /// The interface that sends IPv4 multicast datagrams, as one of its addresses: 0x7f000001 is
    /// 127.0.0.1.
    multicast_interface = CHARON_OPTION_MULTICAST_INTERFACE,
    /// The interface that sends IPv6 multicast datagrams, as its index.
    multicast_interface_ipv6 = CHARON_OPTION_MULTICAST_INTERFACE_IPV6,
    /// The nanoseconds for which a connection waits for data before it is accepted, rounded up to a
    /// second. Linux, FreeBSD and DragonFly, of which only Linux uses the time.
    defer_accept = CHARON_OPTION_DEFER_ACCEPT,
    /// Allow binding to an address that this machine does not have: 0 or 1. Some Unix systems.
    free_bind = CHARON_OPTION_FREE_BIND,
    /// Take connections for addresses of others: 0 or 1. Some Unix systems, with a privilege.
    transparent = CHARON_OPTION_TRANSPARENT,
    /// Use the timestamps of TCP: 0 or 1. Windows.
    tcp_timestamps = CHARON_OPTION_TCP_TIMESTAMPS,
    /// The processor that handles the connection: its number, plus its group shifted left by 32
    /// bits, plus the NUMA node shifted left by 16 bits. Windows.
    processor = CHARON_OPTION_PROCESSOR,
    /// End a connection attempt at the first ICMP error: 0 or 1. Windows.
    fail_on_icmp_error = CHARON_OPTION_FAIL_ON_ICMP_ERROR,
    /// Take a random free port: 0 or 1. Windows and Apple systems.
    random_port = CHARON_OPTION_RANDOM_PORT,
    /// Take the local port as late as possible, so that connections can share it: 0 or 1. Windows.
    reuse_unicast_port = CHARON_OPTION_REUSE_UNICAST_PORT,
    /// Take free ports for each local address and not for all of them: 0 or 1. Windows.
    port_scalability = CHARON_OPTION_PORT_SCALABILITY,
    /// Prefer this socket, among those that share its port, for packets that this processor
    /// received. Linux.
    incoming_cpu = CHARON_OPTION_INCOMING_CPU,
    /// The routing table. FreeBSD.
    routing_table = CHARON_OPTION_ROUTING_TABLE,
    /// Use only the interface with this index. Apple systems.
    bound_interface = CHARON_OPTION_BOUND_INTERFACE,
    /// Let other processes of the same user share the port: 0 or 1. Apple systems.
    share_with_user = CHARON_OPTION_SHARE_WITH_USER,
    /// Give several datagrams of one sender at once: 0 or 1. The segment size of the details then
    /// divides them. Linux.
    coalesce = CHARON_OPTION_COALESCE,
    /// Report the TTL or the hop limit of each datagram: 0 or 1.
    report_hop_limit = CHARON_OPTION_REPORT_HOP_LIMIT,
    /// Report the type of service or the traffic class of each datagram: 0 or 1.
    report_traffic_class = CHARON_OPTION_REPORT_TRAFFIC_CLASS,
    /// Report when the system received each datagram: 0 or 1.
    report_timestamp = CHARON_OPTION_REPORT_TIMESTAMP,
    /// Report the address and the interface where each datagram arrived: 0 or 1. Unix systems.
    report_destination = CHARON_OPTION_REPORT_DESTINATION,
    /// Report when each datagram was sent: 0 or 1. Linux.
    transmit_reports = CHARON_OPTION_TRANSMIT_REPORTS,
    /// Take a time to send with each datagram: 1 for the time of day, 2 for the monotonic clock, 3
    /// for the time since the start of the machine or 4 for TAI, plus 16 if it is the latest time,
    /// and 32 to report a missed one as an error of the socket. Linux.
    transmit_clock = CHARON_OPTION_TRANSMIT_CLOCK,
};
/// The values of StreamOption::service_type.
enum class ServiceType : std::uint64_t {
    /// Ordinary traffic, the default.
    best_effort = CHARON_SERVICE_BEST_EFFORT,
    /// Transfers that nobody waits for.
    background = CHARON_SERVICE_BACKGROUND,
    /// Call signalling.
    signaling = CHARON_SERVICE_SIGNALING,
    /// Video of a call.
    interactive_video = CHARON_SERVICE_INTERACTIVE_VIDEO,
    /// Voice of a call.
    interactive_voice = CHARON_SERVICE_INTERACTIVE_VOICE,
    /// Audio and video that reacts to the user.
    responsive_media = CHARON_SERVICE_RESPONSIVE_MEDIA,
    /// Audio and video that is streamed ahead.
    streaming_media = CHARON_SERVICE_STREAMING_MEDIA,
    /// Operation and management of networks.
    management = CHARON_SERVICE_MANAGEMENT,
    /// Data that a user waits for.
    responsive_data = CHARON_SERVICE_RESPONSIVE_DATA,
};
/// An option of a stream socket that has a name. Engine::set_option_name takes it.
enum class NameOption : std::uint32_t {
    /// The algorithm for congestion control. Linux and FreeBSD.
    congestion = CHARON_NAME_CONGESTION,
    /// The TCP stack. FreeBSD.
    tcp_stack = CHARON_NAME_TCP_STACK,
    /// The name of the only network interface to use, up to 15 bytes. Linux, for a new socket only.
    device = CHARON_NAME_DEVICE,
};
/// An option of a new socket. It refers to its name, which must stay valid until Engine::socket has
/// returned.
class SocketSetting {
  public:
    SocketSetting(const StreamOption option, const std::uint64_t value) noexcept
        : raw_{std::to_underlying(option), value, nullptr, 0} {}
    SocketSetting(const NameOption option, const std::string_view name) noexcept
        : raw_{
              std::to_underlying(option),
              0,
              reinterpret_cast<const std::uint8_t *>(name.empty() ? "" : name.data()),
              name.size()} {}
    /// Join the multicast group with this address, IPv4 or IPv6. `interface` is 0 for one that the
    /// system takes, else for IPv4 an address of it as a number, 0x7f000001 for 127.0.0.1, and for
    /// IPv6 its index.
    [[nodiscard]] static SocketSetting multicast_group(
        const std::span<const std::uint8_t> address, const std::uint32_t interface) noexcept {
        return SocketSetting{
            {CHARON_NAME_MULTICAST_GROUP, interface, address.data(), address.size()}};
    }

  private:
    friend class Engine;
    explicit SocketSetting(const charon_socket_option raw) noexcept : raw_{raw} {}
    charon_socket_option raw_;
};
enum class Shutdown : std::uint32_t {
    receive = CHARON_SHUTDOWN_RECEIVE,
    send = CHARON_SHUTDOWN_SEND,
    both = CHARON_SHUTDOWN_BOTH,
};
/// What a socket, pipe or device is ready for. Combine them with `|`.
enum class Ready : std::uint32_t {
    read = CHARON_READY_READ,
    priority = CHARON_READY_PRIORITY,
    write = CHARON_READY_WRITE,
    /// Only in results.
    error = CHARON_READY_ERROR,
    /// The other end hung up. Only in results.
    hang_up = CHARON_READY_HANG_UP,
};

/// What can happen to a file or directory. Combine them with `|`. `revoke` ends each watch.
enum class Change : std::uint32_t {
    delete_ = CHARON_CHANGE_DELETE,
    write = CHARON_CHANGE_WRITE,
    extend = CHARON_CHANGE_EXTEND,
    attributes = CHARON_CHANGE_ATTRIBUTES,
    link = CHARON_CHANGE_LINK,
    rename = CHARON_CHANGE_RENAME,
    revoke = CHARON_CHANGE_REVOKE,
};
/// The parity bit of a serial line.
enum class Parity : std::uint32_t {
    none = CHARON_PARITY_NONE,
    even = CHARON_PARITY_EVEN,
    odd = CHARON_PARITY_ODD,
};
/// The RTS and CTS lines, or the characters XON and XOFF.
enum class FlowControl : std::uint32_t {
    none = CHARON_FLOW_NONE,
    hardware = CHARON_FLOW_HARDWARE,
    software = CHARON_FLOW_SOFTWARE,
};
/// Bytes of a serial line that were not read, or not sent. Combine them with `|`.
enum class SerialQueue : std::uint32_t {
    received = CHARON_SERIAL_RECEIVED,
    unsent = CHARON_SERIAL_UNSENT,
};
/// What can happen on a serial line. Combine them with `|`.
enum class LineEvent : std::uint32_t {
    input = CHARON_LINE_INPUT,
    output_empty = CHARON_LINE_OUTPUT_EMPTY,
    cts = CHARON_LINE_CTS,
    dsr = CHARON_LINE_DSR,
    carrier = CHARON_LINE_CARRIER,
    break_ = CHARON_LINE_BREAK,
    error = CHARON_LINE_ERROR,
    ring = CHARON_LINE_RING,
};
/// Only the address with a bit, or a byte or word with or without a command.
enum class SmbusTransfer : std::uint32_t {
    quick_read = CHARON_SMBUS_QUICK_READ,
    quick_write = CHARON_SMBUS_QUICK_WRITE,
    receive_byte = CHARON_SMBUS_RECEIVE_BYTE,
    send_byte = CHARON_SMBUS_SEND_BYTE,
    read_byte = CHARON_SMBUS_READ_BYTE,
    write_byte = CHARON_SMBUS_WRITE_BYTE,
    read_word = CHARON_SMBUS_READ_WORD,
    write_word = CHARON_SMBUS_WRITE_WORD,
};
/// What a command does with memory.
enum class MemoryUse : std::uint32_t {
    read = CHARON_ARGUMENT_READ,
    write = CHARON_ARGUMENT_WRITE,
    read_write = CHARON_ARGUMENT_READ_WRITE,
};
/// Memory for a command. It gets a copy, which Completion::bytes() has after the command.
struct RawMemory {
    std::span<const std::byte> bytes;
    MemoryUse use;
};
/// The argument of a command: none, a number, or the address of memory.
using RawArgument = std::variant<std::monostate, std::int32_t, RawMemory>;
/// How a serial line sends and receives.
struct SerialSettings {
    std::uint32_t baud;
    /// 5 to 8.
    std::uint32_t data_bits = 8;
    Parity parity = Parity::none;
    /// 1 or 2.
    std::uint32_t stop_bits = 1;
    FlowControl flow = FlowControl::none;
};

/// Where an offloaded function may run. A place that the engine does not have is refused.
enum class OffloadPlace : std::uint32_t {
    /// The workers of the engine, which needs Quirk::offload_may_block.
    local = CHARON_OFFLOAD_LOCAL,
    /// The threads of rayon's global pool, for functions that compute. Only in a library that was
    /// built with the feature `rayon`.
    rayon = CHARON_OFFLOAD_RAYON,
};

template <class T>
concept Flags =
    std::same_as<T, Open> || std::same_as<T, SyncStep> || std::same_as<T, Lock> ||
    std::same_as<T, Quirk> || std::same_as<T, Backend> || std::same_as<T, SocketOption> ||
    std::same_as<T, Ready> || std::same_as<T, Change> || std::same_as<T, SerialQueue> ||
    std::same_as<T, LineEvent> || std::same_as<T, OffloadPlace>;
template <Flags T> [[nodiscard]] constexpr T operator|(const T a, const T b) noexcept {
    return static_cast<T>(std::to_underlying(a) | std::to_underlying(b));
}

/// The address of a socket. The operation that takes it refuses a path or a name that is too long.
class Address {
  public:
    explicit constexpr Address(const charon_address &raw) noexcept : raw_{raw} {}
    [[nodiscard]] static constexpr Address
    ipv4(const std::array<std::uint8_t, 4> &ip, const std::uint16_t port) noexcept {
        return make(Family::ipv4, ip, 0, port);
    }
    /// `scope` is the number of the interface of a link-local address.
    [[nodiscard]] static constexpr Address ipv6(
        const std::array<std::uint8_t, 16> &ip,
        const std::uint16_t port,
        const std::uint32_t scope = 0) noexcept {
        return make(Family::ipv6, ip, 0, port, scope);
    }
    [[nodiscard]] static constexpr Address unix_path(const std::string_view path) noexcept {
        return make(Family::unix_path, path, path.size());
    }
    [[nodiscard]] static constexpr Address unix_abstract(const std::string_view name) noexcept {
        return make(Family::unix_abstract, name, name.size());
    }
    [[nodiscard]] static constexpr Address
    vsock(const std::uint32_t cid, const std::uint32_t port) noexcept {
        return make(Family::vsock, std::string_view{}, 0, port, cid);
    }

    [[nodiscard]] constexpr Family family() const noexcept {
        return Family{raw_.family};
    }
    [[nodiscard]] constexpr std::uint32_t port() const noexcept {
        return raw_.port;
    }
    /// The scope of an IPv6 address, or the context identifier of a virtual machine.
    [[nodiscard]] constexpr std::uint32_t number() const noexcept {
        return raw_.number;
    }
    /// The bytes of an IP address, a path or a name, valid as long as this object.
    [[nodiscard]] constexpr std::span<const std::uint8_t> bytes() const & noexcept {
        const std::size_t size = family() == Family::ipv4   ? 4
                                 : family() == Family::ipv6 ? 16
                                                            : raw_.len;
        return std::span{raw_.bytes}.first(std::min(size, std::size(raw_.bytes)));
    }
    void bytes() const && = delete;
    [[nodiscard]] constexpr const charon_address &raw() const noexcept {
        return raw_;
    }

  private:
    template <std::ranges::input_range T>
    [[nodiscard]] static constexpr Address make(
        const Family family,
        const T &bytes,
        const std::size_t length,
        const std::uint32_t port = 0,
        const std::uint32_t number = 0) noexcept {
        charon_address raw{};
        raw.family = std::to_underlying(family);
        raw.port = port;
        raw.number = number;
        // Longer than `bytes` is refused later.
        raw.len = static_cast<std::uint32_t>(std::min(length, std::size(raw.bytes) + 1));
        std::ranges::transform(
            bytes | std::views::take(std::size(raw.bytes)),
            std::ranges::begin(raw.bytes),
            [](const auto byte) { return static_cast<std::uint8_t>(byte); });
        return Address{raw};
    }

    charon_address raw_;
};

/// A path, which may start at an open directory. It is UTF-8 on Windows and any bytes elsewhere,
/// and it must live until the call that takes it returns, or its `co_await` starts.
class At {
  public:
    template <std::convertible_to<std::string_view> T>
    // NOLINTNEXTLINE(google-explicit-constructor): a plain path is the usual case.
    constexpr At(const T &path) noexcept : path_{path} {}
    constexpr At(const File directory, const std::string_view path) noexcept
        : directory_{directory}, path_{path} {}

    [[nodiscard]] constexpr std::uint64_t directory() const noexcept {
        return std::to_underlying(directory_);
    }
    [[nodiscard]] constexpr std::string_view path() const noexcept {
        return path_;
    }

  private:
    File directory_{};
    std::string_view path_;
};

/// A part of a file. A length of 0 means up to the end.
struct Range {
    std::uint64_t offset = 0;
    std::uint64_t length = 0;
};

/// What the system told about a file.
struct Metadata {
    std::optional<FileKind> kind;
    std::optional<std::uint32_t> permissions;
    std::optional<std::uint64_t> size;
    std::optional<std::uint32_t> links;
    std::optional<std::uint64_t> inode;
    /// The last change of the content.
    std::optional<std::chrono::sys_seconds> modified;
    std::uint32_t modified_nanoseconds = 0;
};

/// What an operation did although it did not complete.
enum class Effect : std::uint32_t {
    none = CHARON_EFFECT_NONE,
    partial = CHARON_EFFECT_PARTIAL,
    partial_loss = CHARON_EFFECT_PARTIAL_LOSS,
    committed = CHARON_EFFECT_COMMITTED,
    uncertain = CHARON_EFFECT_UNCERTAIN,
};

struct Completed {
    std::uint32_t transferred;
};
struct Canceled {
    Effect effect;
    std::uint32_t transferred;
    std::uint32_t lost;
};
struct Failed {
    Error error;
    Effect effect;
    std::uint32_t transferred;
    std::uint32_t lost;
};
using Outcome = std::variant<Completed, Canceled, Failed>;

/// What direct I/O on a file needs. The library aligns the memory itself.
struct Alignment {
    /// Offsets are multiples of this.
    std::uint64_t offset;
    /// The length of each part is a multiple of this.
    std::uint64_t length;
    /// The most bytes of one operation, or 0 for no limit.
    std::uint64_t max_length;
};

/// Address space that Engine::reserve reserved, in granules of one size. A granule is a buffer that
/// the engine keeps. While an operation uses it, others give CHARON_ERROR_BUSY.
enum class Reservation : std::uint64_t {};
/// What can be behind the granules of a reservation.
enum class Backing : std::uint32_t {
    memory = CHARON_RESERVE_MEMORY,
    /// Only the system reads and writes them: read_memory() and write_memory() refuse them.
    files = CHARON_RESERVE_FILES,
};
struct Granule {
    Reservation reservation{};
    std::uint32_t index = 0;
};
struct Granules {
    Reservation reservation{};
    std::uint32_t first = 0;
    std::uint32_t count = 1;
};
enum class MemoryAdvice : std::uint32_t {
    will_need = CHARON_MEMORY_WILL_NEED,
    /// The granule then reads as zero.
    dont_need = CHARON_MEMORY_DONT_NEED,
    cold = CHARON_MEMORY_COLD,
    page_out = CHARON_MEMORY_PAGE_OUT,
    populate_read = CHARON_MEMORY_POPULATE_READ,
    populate_write = CHARON_MEMORY_POPULATE_WRITE,
    huge_pages = CHARON_MEMORY_HUGE_PAGE,
    no_huge_pages = CHARON_MEMORY_NO_HUGE_PAGE,
};
/// A cipher that encrypts and authenticates.
enum class Cipher : std::uint32_t {
    /// AES-128-GCM.
    aes_128_gcm = CHARON_AES_128_GCM,
    /// AES-256-GCM.
    aes_256_gcm = CHARON_AES_256_GCM,
    /// ChaCha20-Poly1305.
    chacha20_poly1305 = CHARON_CHACHA20_POLY1305,
    /// XChaCha20-Poly1305, whose nonce has 24 bytes.
    xchacha20_poly1305 = CHARON_XCHACHA20_POLY1305,
    /// AES-128-GCM-SIV.
    aes_128_gcm_siv = CHARON_AES_128_GCM_SIV,
    /// AES-256-GCM-SIV.
    aes_256_gcm_siv = CHARON_AES_256_GCM_SIV,
};
/// A hash function.
enum class Hash : std::uint32_t {
    /// SHA-256.
    sha_256 = CHARON_SHA_256,
    /// SHA-384.
    sha_384 = CHARON_SHA_384,
    /// SHA-512.
    sha_512 = CHARON_SHA_512,
    /// SHA3-256.
    sha3_256 = CHARON_SHA3_256,
    /// SHA3-384.
    sha3_384 = CHARON_SHA3_384,
    /// SHA3-512.
    sha3_512 = CHARON_SHA3_512,
    /// BLAKE2b with 32 bytes.
    blake2b_256 = CHARON_BLAKE2B_256,
    /// BLAKE2b with 64 bytes.
    blake2b_512 = CHARON_BLAKE2B_512,
    /// BLAKE2s with 32 bytes.
    blake2s_256 = CHARON_BLAKE2S_256,
    /// BLAKE3 with 32 bytes.
    blake3 = CHARON_BLAKE3,
    /// BLAKE3 with 1 to 64 bytes, which `length` tells.
    blake3_xof = CHARON_BLAKE3_XOF,
    /// SHAKE128 with 1 to 64 bytes, which `length` tells.
    shake128 = CHARON_SHAKE128,
    /// SHAKE256 with 1 to 64 bytes, which `length` tells.
    shake256 = CHARON_SHAKE256,
};
/// A message authentication code.
enum class Mac : std::uint32_t {
    /// HMAC with SHA-256.
    hmac_sha_256 = CHARON_HMAC_SHA_256,
    /// HMAC with SHA-384.
    hmac_sha_384 = CHARON_HMAC_SHA_384,
    /// HMAC with SHA-512.
    hmac_sha_512 = CHARON_HMAC_SHA_512,
    /// HMAC with SHA3-256.
    hmac_sha3_256 = CHARON_HMAC_SHA3_256,
    /// HMAC with SHA3-512.
    hmac_sha3_512 = CHARON_HMAC_SHA3_512,
    /// BLAKE2b with a key of 1 to 64 bytes.
    blake2b_mac = CHARON_BLAKE2B_MAC,
    /// BLAKE2s with a key of 1 to 32 bytes.
    blake2s_mac = CHARON_BLAKE2S_MAC,
    /// BLAKE3 with a key of 32 bytes.
    blake3_keyed = CHARON_BLAKE3_KEYED,
};
/// A function that derives keys.
enum class KeyDerivation : std::uint32_t {
    /// HKDF with SHA-256.
    hkdf_sha_256 = CHARON_HKDF_SHA_256,
    /// HKDF with SHA-384.
    hkdf_sha_384 = CHARON_HKDF_SHA_384,
    /// HKDF with SHA-512.
    hkdf_sha_512 = CHARON_HKDF_SHA_512,
    /// BLAKE3 with a context in UTF-8 as `info`.
    blake3_derive_key = CHARON_BLAKE3_DERIVE_KEY,
};
/// A signature scheme.
enum class SignatureScheme : std::uint32_t {
    /// Ed25519.
    ed25519 = CHARON_ED25519,
    /// ECDSA on P-256 with SHA-256.
    ecdsa_p256_sha_256 = CHARON_ECDSA_P256_SHA_256,
    /// ECDSA on P-256 with SHA-384, only to verify.
    ecdsa_p256_sha_384 = CHARON_ECDSA_P256_SHA_384,
    /// ECDSA on P-384 with SHA-256, only to verify.
    ecdsa_p384_sha_256 = CHARON_ECDSA_P384_SHA_256,
    /// ECDSA on P-384 with SHA-384.
    ecdsa_p384_sha_384 = CHARON_ECDSA_P384_SHA_384,
    /// RSA-PSS with SHA-256.
    rsa_pss_sha_256 = CHARON_RSA_PSS_SHA_256,
    /// RSA-PSS with SHA-384.
    rsa_pss_sha_384 = CHARON_RSA_PSS_SHA_384,
    /// RSA-PSS with SHA-512.
    rsa_pss_sha_512 = CHARON_RSA_PSS_SHA_512,
    /// RSA of PKCS #1 1.5 with SHA-256, only to verify.
    rsa_pkcs1_sha_256 = CHARON_RSA_PKCS1_SHA_256,
    /// RSA of PKCS #1 1.5 with SHA-384, only to verify.
    rsa_pkcs1_sha_384 = CHARON_RSA_PKCS1_SHA_384,
    /// RSA of PKCS #1 1.5 with SHA-512, only to verify.
    rsa_pkcs1_sha_512 = CHARON_RSA_PKCS1_SHA_512,
};
/// A way to agree on a secret.
enum class KeyExchange : std::uint32_t {
    /// X25519.
    x25519 = CHARON_X25519,
    /// ECDH on P-256. The key of the other side is an uncompressed point.
    ecdh_p256 = CHARON_ECDH_P256,
    /// ECDH on P-384. The key of the other side is an uncompressed point.
    ecdh_p384 = CHARON_ECDH_P384,
    /// ML-KEM-768. The key is the seed of 64 bytes, and `data` the encapsulated secret.
    ml_kem_768 = CHARON_ML_KEM_768,
};
/// What seals data for the owner of a key: HPKE with a key exchange and a cipher.
enum class SealSuite : std::uint32_t {
    /// HPKE with X25519, HKDF-SHA256 and AES-128-GCM.
    x25519_aes_128_gcm = CHARON_HPKE_X25519_AES_128_GCM,
    /// HPKE with X25519, HKDF-SHA256 and ChaCha20-Poly1305.
    x25519_chacha20_poly1305 = CHARON_HPKE_X25519_CHACHA20_POLY1305,
    /// HPKE with P-256, HKDF-SHA256 and AES-128-GCM.
    p256_aes_128_gcm = CHARON_HPKE_P256_AES_128_GCM,
    /// HPKE with P-384, HKDF-SHA384 and AES-256-GCM.
    p384_aes_256_gcm = CHARON_HPKE_P384_AES_256_GCM,
    /// HPKE with ML-KEM-768, HKDF-SHA256 and AES-128-GCM.
    ml_kem_768_aes_128_gcm = CHARON_HPKE_ML_KEM_768_AES_128_GCM,
};
/// A compressed format.
enum class Compression : std::uint32_t {
    /// Zstandard.
    zstd = CHARON_ZSTD,
    /// LZ4 without a frame.
    lz4_block = CHARON_LZ4_BLOCK,
    /// LZ4 with a frame.
    lz4_frame = CHARON_LZ4_FRAME,
    /// DEFLATE without a header.
    deflate = CHARON_DEFLATE,
    /// gzip.
    gzip = CHARON_GZIP,
    /// zlib.
    zlib = CHARON_ZLIB,
    /// Brotli.
    brotli = CHARON_BROTLI,
};
/// A checksum.
enum class Checksum : std::uint32_t {
    /// CRC-32 of IEEE 802.3.
    crc32 = CHARON_CRC32,
    /// CRC-32C.
    crc32c = CHARON_CRC32C,
    /// Adler-32.
    adler32 = CHARON_ADLER32,
    /// xxHash64. It takes a seed.
    xxhash64 = CHARON_XXHASH64,
    /// XXH3 with 64 bits. It takes a seed.
    xxh3_64 = CHARON_XXH3_64,
};
/// A key for signatures.
struct Key {
    std::span<const std::byte> bytes;
    /// It is a DER record, PKCS #8 for a secret key and SPKI for a public one, and not as the
    /// scheme has it. RSA needs one.
    bool der = false;
};
/// What a sealed message is bound to. Both sides must give the same.
struct SealContext {
    /// At most 128 bytes.
    std::span<const std::byte> info;
    /// At most 64 bytes.
    std::span<const std::byte> associated;
};
/// A child process that Engine::spawn started.
enum class Child : std::uint64_t {};

struct Spawned {
    Child child;
    /// Its number in the system.
    std::uint32_t id;
};

/// How a child process ended.
struct Exit {
    /// The exit code, or 0 if a signal ended it.
    std::uint32_t code;
    /// The system's number of the signal that ended it, or 0.
    std::uint32_t signal;

    friend bool operator==(const Exit &, const Exit &) = default;
};

/// A signal. For a child process Windows, illumos and Solaris have only `kill`, which ends a
/// process at once.
enum class Signal : std::uint32_t {
    kill = CHARON_SIGNAL_KILL,
    hangup = CHARON_SIGNAL_HANGUP,
    interrupt = CHARON_SIGNAL_INTERRUPT,
    quit = CHARON_SIGNAL_QUIT,
    terminate = CHARON_SIGNAL_TERMINATE,
    user1 = CHARON_SIGNAL_USER1,
    user2 = CHARON_SIGNAL_USER2,
    pipe = CHARON_SIGNAL_PIPE,
    alarm = CHARON_SIGNAL_ALARM,
    virtual_alarm = CHARON_SIGNAL_VIRTUAL_ALARM,
    profile = CHARON_SIGNAL_PROFILE,
    child = CHARON_SIGNAL_CHILD,
    continue_ = CHARON_SIGNAL_CONTINUE,
    terminal_stop = CHARON_SIGNAL_TERMINAL_STOP,
    terminal_input = CHARON_SIGNAL_TERMINAL_INPUT,
    terminal_output = CHARON_SIGNAL_TERMINAL_OUTPUT,
    window_change = CHARON_SIGNAL_WINDOW_CHANGE,
    urgent = CHARON_SIGNAL_URGENT,
    io = CHARON_SIGNAL_IO,
    cpu_limit = CHARON_SIGNAL_CPU_LIMIT,
};

/// The real-time signal `offset`, from 0 to 63. Only for block_signals() and Engine::wait_signal().
[[nodiscard]] constexpr Signal real_time_signal(const std::uint8_t offset) noexcept {
    return Signal{CHARON_SIGNAL_REAL_TIME + std::uint32_t{offset}};
}

/// Whether a child can be waited for again.
enum class ChildWait : std::uint32_t { reap = 0, observe = CHARON_WAIT_OBSERVE };

/// A program to start. The child gets only what is named here.
class Command {
  public:
    /// The path of the program, which is not looked up in `PATH`.
    explicit Command(const std::string_view program) : program_{program} {}

    /// Add an argument after the program's own name.
    Command &argument(const std::string_view text) {
        return add(arguments_, text);
    }
    /// Give the child a variable. A later one replaces an earlier one.
    Command &variable(const std::string_view name, const std::string_view value) {
        // Windows has names that start with it.
        valid_ = valid_ && !name.empty() && !name.substr(1).contains('=');
        return add(environment_, std::string{name}.append("=").append(value));
    }
    /// Give the child the variables of this process too.
    Command &inherit_environment() {
        flags_ = CHARON_SPAWN_INHERIT_ENVIRONMENT;
        return *this;
    }
    /// Where the child starts, instead of the directory of this process. The program's path must
    /// then not be relative.
    Command &directory(const std::string_view path) {
        directory_ = path;
        return *this;
    }
    /// The standard files are the null device unless they are set. The engine closes them here once
    /// the operation has started. The output and the error may be one file.
    Command &input(const File file) {
        input_ = std::to_underlying(file);
        return *this;
    }
    Command &output(const File file) {
        output_ = std::to_underlying(file);
        return *this;
    }
    Command &error(const File file) {
        error_ = std::to_underlying(file);
        return *this;
    }

  private:
    friend class Engine;
    Command &add(std::string &block, const std::string_view text) {
        valid_ = valid_ && !text.contains('\0');
        block.append(text).push_back('\0');
        return *this;
    }

    std::string program_;
    std::string arguments_;
    std::string environment_;
    std::string directory_;
    std::uint64_t input_ = 0;
    std::uint64_t output_ = 0;
    std::uint64_t error_ = 0;
    std::uint32_t flags_ = 0;
    bool valid_ = true;
};

/// The two ends of a pipe.
struct Pipe {
    File reader;
    File writer;
};

/// How an operation ended. It owns the bytes that a read returned.
class [[nodiscard]] Completion {
  public:
    /// Takes over a record from `charon_wait`.
    explicit Completion(const charon_completion &raw) noexcept : raw_{raw} {}
    Completion(Completion &&other) noexcept : raw_{std::exchange(other.raw_, {})} {}
    Completion &operator=(Completion &&other) noexcept {
        std::swap(raw_, other.raw_);
        return *this;
    }
    Completion(const Completion &) = delete;
    Completion &operator=(const Completion &) = delete;
    ~Completion() {
        charon_completion_free(&raw_);
    }

    [[nodiscard]] Operation operation() const noexcept {
        return Operation{raw_.operation};
    }
    [[nodiscard]] Tag tag() const noexcept {
        return Tag{raw_.tag};
    }
    /// The result of an offloaded function.
    [[nodiscard]] std::uint64_t value() const noexcept {
        return raw_.value;
    }
    /// The operation is a stream that goes on and has more completions.
    [[nodiscard]] bool more() const noexcept {
        return raw_.more != 0;
    }
    /// What Engine::poll found.
    [[nodiscard]] Ready ready() const noexcept {
        return Ready{static_cast<std::uint32_t>(raw_.value)};
    }
    /// What Engine::watch saw.
    [[nodiscard]] Change changes() const noexcept {
        return Change{static_cast<std::uint32_t>(raw_.value)};
    }
    /// What Engine::wait_serial saw.
    [[nodiscard]] LineEvent line_events() const noexcept {
        return LineEvent{static_cast<std::uint32_t>(raw_.value)};
    }
    /// The file or socket that an open, socket or accept gave. A canceled one can have one too:
    /// close it.
    [[nodiscard]] std::optional<File> file() const noexcept {
        return has(CHARON_CARRIES_FILE) ? std::optional{File{raw_.value}} : std::nullopt;
    }
    /// The ends that a pipe gave. A canceled one can have them too: close both.
    [[nodiscard]] std::optional<Pipe> pipe() const noexcept {
        return has(CHARON_CARRIES_PIPE) ? std::optional{Pipe{File{raw_.value}, File{raw_.second}}}
                                        : std::nullopt;
    }
    /// The child that Engine::spawn started. One that did not complete started none.
    [[nodiscard]] std::optional<Spawned> child() const noexcept {
        return has(CHARON_CARRIES_CHILD)
                   ? std::optional{Spawned{
                         .child = Child{raw_.value}, .id = static_cast<std::uint32_t>(raw_.second)}}
                   : std::nullopt;
    }
    /// How the child of Engine::wait_child ended.
    [[nodiscard]] std::optional<Exit> exit() const noexcept {
        return has(CHARON_CARRIES_EXIT) ? std::optional{Exit{
                                              .code = static_cast<std::uint32_t>(raw_.value),
                                              .signal = static_cast<std::uint32_t>(raw_.second)}}
                                        : std::nullopt;
    }
    /// The signal that Engine::wait_signal took, and who sent it.
    [[nodiscard]] std::optional<charon_signal> signal() const noexcept {
        charon_signal signal{};
        const charon_error error = charon_completion_signal(&raw_, &signal);
        return error.kind == CHARON_ERROR_NONE ? std::optional{signal} : std::nullopt;
    }
    /// The byte that came with the files of Engine::receive_files, or nothing at the end of the
    /// connection.
    [[nodiscard]] std::optional<std::uint8_t> marker() const noexcept {
        return has(CHARON_CARRIES_FILES) && raw_.transferred != 0
                   ? std::optional{static_cast<std::uint8_t>(raw_.value)}
                   : std::nullopt;
    }
    /// The number of files that Engine::receive_files received.
    [[nodiscard]] std::size_t files() const noexcept {
        return has(CHARON_CARRIES_FILES) ? static_cast<std::size_t>(raw_.second) : 0;
    }
    /// A file that Engine::receive_files received. Close it. The error is CHARON_ERROR_NOT_FOUND if
    /// there is none.
    [[nodiscard]] Result<File> file(const std::size_t index) const noexcept {
        std::uint64_t file = 0;
        const charon_error error = charon_completion_file(&raw_, index, &file);
        if (error.kind != CHARON_ERROR_NONE) {
            return std::unexpected{Error{error.kind, error.os_code}};
        }
        return File{file};
    }
    /// Whether a datagram was longer than the room for it. The rest is gone.
    [[nodiscard]] bool truncated() const noexcept {
        return has(CHARON_CARRIES_DATAGRAM) && raw_.value != 0;
    }
    /// The number of addresses that Engine::resolve found, up to 16.
    [[nodiscard]] std::size_t addresses() const noexcept {
        return has(CHARON_CARRIES_ADDRESSES) ? static_cast<std::size_t>(raw_.second) : 0;
    }
    /// An address that Engine::resolve found, or as number 0 the sender of a datagram. The error is
    /// CHARON_ERROR_NOT_FOUND if there is none.
    [[nodiscard]] Result<Address> address(const std::size_t index) const noexcept {
        charon_address raw{};
        const charon_error error = charon_completion_address(&raw_, index, &raw);
        if (error.kind != CHARON_ERROR_NONE) {
            return std::unexpected{Error{error.kind, error.os_code}};
        }
        return Address{raw};
    }
    /// The details of a datagram, of which a socket reports what its options turned on. The bits of
    /// `known` tell what is there. The error is CHARON_ERROR_NOT_FOUND for another operation.
    [[nodiscard]] Result<charon_datagram> datagram() const noexcept {
        charon_datagram raw{};
        const charon_error error = charon_completion_datagram(&raw_, &raw);
        if (error.kind != CHARON_ERROR_NONE) {
            return std::unexpected{Error{error.kind, error.os_code}};
        }
        return raw;
    }
    /// What Engine::stat found, or CHARON_ERROR_INVALID_INPUT for another operation.
    [[nodiscard]] Result<Metadata> metadata() const noexcept {
        charon_metadata raw{};
        const charon_error error = charon_completion_metadata(&raw_, &raw);
        if (error.kind != CHARON_ERROR_NONE) {
            return std::unexpected{Error{error.kind, error.os_code}};
        }
        const auto known = [&raw](const std::uint32_t field, const auto value) {
            return (raw.known & field) != 0 ? std::optional{value} : std::nullopt;
        };
        return Metadata{
            .kind = known(CHARON_METADATA_KIND, FileKind{raw.kind}),
            .permissions = known(CHARON_METADATA_PERMISSIONS, raw.permissions),
            .size = known(CHARON_METADATA_SIZE, raw.size),
            .links = known(CHARON_METADATA_LINKS, raw.links),
            .inode = known(CHARON_METADATA_INODE, raw.inode),
            .modified = known(
                CHARON_METADATA_MODIFIED,
                std::chrono::sys_seconds{std::chrono::seconds{raw.modified_seconds}}),
            .modified_nanoseconds = raw.modified_nanoseconds,
        };
    }
    /// The bytes that a read returned, valid as long as this object.
    [[nodiscard]] std::span<const std::byte> bytes() const & noexcept {
        return std::as_bytes(std::span{raw_.data, raw_.data_len});
    }
    /// The number of parts of a vectored read, or 0.
    [[nodiscard]] std::size_t parts() const noexcept {
        return has(CHARON_CARRIES_PARTS) ? static_cast<std::size_t>(raw_.second) : 0;
    }
    /// A part of a vectored read, valid as long as this object. It is empty if the read did not
    /// reach it or if it does not exist.
    [[nodiscard]] std::span<const std::byte> part(const std::size_t index) const & noexcept {
        std::size_t size = 0;
        const std::uint8_t *const data = charon_completion_part(&raw_, index, &size);
        return std::as_bytes(std::span{data, size});
    }
    void part(std::size_t) const && = delete;
    void bytes() const && = delete;

    [[nodiscard]] Outcome outcome() const noexcept {
        const Effect effect{raw_.effect};
        if (raw_.outcome == CHARON_COMPLETED) {
            return Completed{raw_.transferred};
        }
        if (raw_.outcome == CHARON_CANCELED) {
            return Canceled{effect, raw_.transferred, raw_.lost};
        }
        return Failed{{raw_.error.kind, raw_.error.os_code}, effect, raw_.transferred, raw_.lost};
    }

  private:
    [[nodiscard]] bool has(const std::uint32_t what) const noexcept {
        return raw_.carries == what;
    }

    charon_completion raw_;
};

struct Config {
    /// The most operations and the most files. 0 means 256.
    std::uint32_t capacity = 0;
    /// Threads for calls that block. 0 means 4.
    std::uint32_t workers = 0;
    /// None by default.
    Quirk quirks{};
    /// All by default.
    Backend backends{};
    /// Submission entries of Linux io_uring. 0 means 256.
    std::uint32_t ring_entries = 0;
    /// Threads that the engine may add to its workers under load.
    std::uint32_t elastic_workers = 0;
    /// How long such a thread waits for work before it ends. 0 means 10 seconds.
    std::chrono::duration<std::uint32_t, std::milli> elastic_idle{};
    /// The longest wait at the end under Quirk::leak_unreleased_zero_copy. 0 means 5 seconds.
    std::chrono::duration<std::uint32_t, std::milli> release_grace{};
    /// Buffers for receive_stream() and read_stream(), a power of two up to 32768. 0 means that the
    /// engine has no such streams.
    std::uint32_t stream_buffers = 0;
    /// The size of each. 0 means 4096 bytes.
    std::uint32_t stream_buffer_size = 0;
};

namespace detail {
template <class F> struct Call;

[[nodiscard]] inline Result<void> check(const charon_error error) noexcept {
    if (error.kind == CHARON_ERROR_NONE) {
        return {};
    }
    return std::unexpected{Error{error.kind, error.os_code}};
}

[[nodiscard]] inline const std::uint8_t *octets(const std::span<const std::byte> data) noexcept {
    // `unsigned char` may alias any type.
    return static_cast<const std::uint8_t *>(static_cast<const void *>(data.data()));
}

[[nodiscard]] inline charon_part part(const std::span<const std::byte> data) noexcept {
    return {.data = octets(data), .len = data.size()};
}

/// The argument of a command, as the C functions take it.
struct Argument {
    std::uint32_t kind = CHARON_ARGUMENT_NONE;
    std::int32_t value = 0;
    std::span<const std::byte> bytes{};

    explicit Argument(const RawArgument &argument) noexcept {
        if (const auto *const number = std::get_if<std::int32_t>(&argument)) {
            kind = CHARON_ARGUMENT_INTEGER;
            value = *number;
        } else if (const auto *const memory = std::get_if<RawMemory>(&argument)) {
            kind = std::to_underlying(memory->use);
            bytes = memory->bytes;
        }
    }
};

/// `charon_input`, whose parts are empty unless they are named.
struct Input {
    std::uint32_t algorithm;
    bool der = false;
    std::uint64_t number = 0;
    std::span<const std::byte> data{};
    std::span<const std::byte> key{};
    std::span<const std::byte> nonce{};
    std::span<const std::byte> associated{};
    std::span<const std::byte> info{};
    std::span<const std::byte> signature{};
};

/// Nanoseconds: 0 for a negative time, and the largest number below CHARON_FOREVER for one that is
/// too long.
template <class Rep, class Period>
[[nodiscard]] constexpr std::uint64_t
nanoseconds(const std::chrono::duration<Rep, Period> time) noexcept {
    constexpr auto most = std::chrono::nanoseconds::max();
    if (time <= time.zero()) {
        return 0;
    }
    if (std::chrono::duration<double>{time} >= std::chrono::duration<double>{most}) {
        return static_cast<std::uint64_t>(most.count());
    }
    return static_cast<std::uint64_t>(std::chrono::ceil<std::chrono::nanoseconds>(time).count());
}
} // namespace detail

namespace detail {
/// The most signals of one call, which is more than there are.
inline constexpr std::size_t max_signals = 128;
/// The library refuses a size above that of the array before it reads the numbers.
[[nodiscard]] constexpr std::array<std::uint32_t, max_signals>
numbers(const std::span<const Signal> signals) noexcept {
    std::array<std::uint32_t, max_signals> numbers{};
    std::ranges::transform(
        signals | std::views::take(max_signals), numbers.begin(), [](const Signal signal) {
            return std::to_underlying(signal);
        });
    return numbers;
}
} // namespace detail

/// Keep signals for Engine::wait_signal, so that they no longer do what they usually do.
///
/// On Unix this blocks them on this thread and on those that it starts later. A signal still ends
/// the process if any other thread does not block it. So call this first in main(), before any
/// thread or engine starts. On Windows only `interrupt` (Ctrl-C), `quit` (Ctrl-Break), `hangup` and
/// `terminate` exist. The last two are only told: Windows ends the process anyway.
[[nodiscard]] inline Result<void> block_signals(const std::span<const Signal> signals) noexcept {
    return detail::check(charon_block_signals(detail::numbers(signals).data(), signals.size()));
}

/// A number of 32 bits that operations wait on. It belongs to no engine: any thread may use it. A
/// moved-from word must not be used.
class Word {
  public:
    [[nodiscard]] static Result<Word> create(const std::uint32_t value) noexcept {
        charon_word *word = nullptr;
        return detail::check(charon_word_new(value, &word)).transform([&] { return Word{word}; });
    }

    /// The number. The caller sees all that another thread did before it stored that number.
    [[nodiscard]] std::uint32_t load() const noexcept {
        std::uint32_t value = 0;
        static_cast<void>(charon_word_load(raw_.get(), &value));
        return value;
    }
    /// Change the number. This wakes nobody: call Engine::wake_word() after it.
    void store(const std::uint32_t value) const noexcept {
        static_cast<void>(charon_word_store(raw_.get(), value));
    }
    /// Add in one step, and return what the number was before. After the largest one comes 0.
    std::uint32_t add(const std::uint32_t number) const noexcept {
        std::uint32_t before = 0;
        static_cast<void>(charon_word_add(raw_.get(), number, &before));
        return before;
    }

  private:
    friend class Engine;
    struct Free {
        void operator()(charon_word *word) const noexcept {
            charon_word_free(&word);
        }
    };
    explicit Word(charon_word *const raw) noexcept : raw_{raw} {}

    std::unique_ptr<charon_word, Free> raw_;
};

/// An engine on a thread of its own. Any thread may use it, but not while it is moved or destroyed.
///
/// Destroying it cancels what runs, waits for that, and closes its files.
class [[nodiscard]] Engine {
  public:
    [[nodiscard]] static Result<Engine> start(const Config &config = {}) noexcept {
        if (charon_abi_version() != CHARON_ABI_VERSION) {
            return std::unexpected{Error{CHARON_ERROR_UNSUPPORTED, 0}};
        }
        const charon_config raw{
            .size = std::uint32_t{sizeof(charon_config)},
            .capacity = config.capacity,
            .workers = config.workers,
            .quirks = std::to_underlying(config.quirks),
            .backends = std::to_underlying(config.backends),
            .ring_entries = config.ring_entries,
            .elastic_workers = config.elastic_workers,
            .elastic_idle_ms = config.elastic_idle.count(),
            .release_grace_ms = config.release_grace.count(),
            .stream_buffers = config.stream_buffers,
            .stream_buffer_size = config.stream_buffer_size,
        };
        charon_engine *engine = nullptr;
        return detail::check(charon_engine_new(&raw, &engine)).transform([&] {
            return Engine{engine};
        });
    }

    /// Whether this engine can run an operation of charon, such as "Read".
    [[nodiscard]] Result<bool> supports(const std::string_view name) const noexcept {
        std::uint8_t yes = 0;
        return detail::check(charon_engine_supports(raw_.get(), name.data(), name.size(), &yes))
            .transform([&] { return yes != 0; });
    }

    /// Open a file. The path is UTF-8 on Windows and any bytes elsewhere.
    [[nodiscard]] Result<File> open(const std::string_view path, const Open how) const noexcept {
        std::uint64_t file = 0;
        const auto error =
            charon_file_open(raw_.get(), path.data(), path.size(), std::to_underlying(how), &file);
        return detail::check(error).transform([&] { return File{file}; });
    }
    /// Create a server end of the named pipe `name`, such as "\\\\.\\pipe\\name". `how` has
    /// Open::read, Open::write or both, and Open::exclusive to fail if the pipe exists. Each server
    /// end serves one client at a time. Clients of other computers are refused, but every user of
    /// this one can read. Windows only.
    [[nodiscard]] Result<File>
    pipe_server(const std::string_view name, const Open how) const noexcept {
        std::uint64_t file = 0;
        const auto error = charon_pipe_server(
            raw_.get(), name.data(), name.size(), std::to_underlying(how), &file);
        return detail::check(error).transform([&] { return File{file}; });
    }
    /// Close a file. CHARON_ERROR_BUSY means that an operation still uses it.
    [[nodiscard]] Result<void> close(const File file) const noexcept {
        return detail::check(charon_file_close(raw_.get(), std::to_underlying(file)));
    }

    /// Start to read. Without an offset it uses the file's own position, which Windows refuses for
    /// a file that has offsets.
    [[nodiscard]] Result<Operation> read(
        const File file,
        const std::optional<std::uint64_t> offset,
        const std::size_t length,
        const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_read(
                raw_.get(),
                std::to_underlying(file),
                offset.value_or(CHARON_CURRENT_POSITION),
                length,
                std::to_underlying(tag),
                operation);
        });
    }
    /// Start to write a copy of `data`.
    [[nodiscard]] Result<Operation> write(
        const File file,
        const std::optional<std::uint64_t> offset,
        const std::span<const std::byte> data,
        const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_write(
                raw_.get(),
                std::to_underlying(file),
                offset.value_or(CHARON_CURRENT_POSITION),
                detail::octets(data),
                data.size(),
                std::to_underlying(tag),
                operation);
        });
    }
    /// Start to read into parts, filled from first to last. `lengths` has the most bytes of each,
    /// none of them 0, for at most CHARON_MAX_PARTS. Completion::part() gives them.
    [[nodiscard]] Result<Operation> read_vectored(
        const File file,
        const std::optional<std::uint64_t> offset,
        const std::span<const std::size_t> lengths,
        const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_read_vectored(
                raw_.get(),
                std::to_underlying(file),
                offset.value_or(CHARON_CURRENT_POSITION),
                lengths.data(),
                lengths.size(),
                std::to_underlying(tag),
                operation);
        });
    }
    /// Start to write a copy of at most CHARON_MAX_PARTS parts, none of them empty, from first to
    /// last.
    [[nodiscard]] Result<Operation> write_vectored(
        const File file,
        const std::optional<std::uint64_t> offset,
        const std::span<const std::span<const std::byte>> parts,
        const Tag tag) const noexcept {
        std::array<charon_part, CHARON_MAX_PARTS> raw{};
        std::ranges::transform(
            parts | std::views::take(raw.size()),
            raw.begin(),
            [](const std::span<const std::byte> part) {
                return charon_part{detail::octets(part), part.size()};
            });
        return submit([&](std::uint64_t *const operation) {
            // The library refuses a size above that of `raw` before it reads the parts.
            return charon_write_vectored(
                raw_.get(),
                std::to_underlying(file),
                offset.value_or(CHARON_CURRENT_POSITION),
                raw.data(),
                parts.size(),
                std::to_underlying(tag),
                operation);
        });
    }
    /// Start to copy up to `length` bytes between two files inside the system. Linux and FreeBSD
    /// only.
    [[nodiscard]] Result<Operation> copy_range(
        const File from,
        const std::optional<std::uint64_t> from_offset,
        const File to,
        const std::optional<std::uint64_t> to_offset,
        const std::uint32_t length,
        const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_copy_range(
                raw_.get(),
                std::to_underlying(from),
                from_offset.value_or(CHARON_CURRENT_POSITION),
                std::to_underlying(to),
                to_offset.value_or(CHARON_CURRENT_POSITION),
                length,
                std::to_underlying(tag),
                operation);
        });
    }
    /// Start to create a pipe. Completion::pipe() then has its ends, which are closed like files.
    /// On Windows reading and writing them needs Quirk::pool_may_wait.
    [[nodiscard]] Result<Operation> pipe(const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_pipe(raw_.get(), std::to_underlying(tag), operation);
        });
    }
    /// Start to start a program. Completion::child() then has the child, which wait_child() or
    /// release() must end, or it stays a zombie on Unix. The end of the engine does not end it.
    [[nodiscard]] Result<Operation> spawn(const Command &command, const Tag tag) const noexcept {
        if (!command.valid_) {
            return std::unexpected{Error{CHARON_ERROR_INVALID_INPUT, 0}};
        }
        const charon_command raw{
            .program = command.program_.data(),
            .program_len = command.program_.size(),
            .arguments = command.arguments_.data(),
            .arguments_len = command.arguments_.size(),
            .environment = command.environment_.data(),
            .environment_len = command.environment_.size(),
            .directory = command.directory_.data(),
            .directory_len = command.directory_.size(),
            .input = command.input_,
            .output = command.output_,
            .error = command.error_,
            .flags = command.flags_};
        return submit([&](std::uint64_t *const operation) {
            return charon_spawn(raw_.get(), &raw, std::to_underlying(tag), operation);
        });
    }
    /// Start to wait for the end of a child, which Completion::exit() then tells. Meanwhile every
    /// other use of the child gives CHARON_ERROR_BUSY: cancel the wait first, for example to end
    /// the child after some time.
    [[nodiscard]] Result<Operation>
    wait_child(const Child child, const ChildWait how, const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_wait_child(
                raw_.get(),
                std::to_underlying(child),
                std::to_underlying(how),
                std::to_underlying(tag),
                operation);
        });
    }
    /// Start to wait for one of `signals`, and take it. Completion::signal() then tells which.
    /// block_signals() must have named them before the engine started.
    ///
    /// One wait takes one signal. A signal that came earlier is still there, but one that came
    /// several times counts once, except for a real-time signal. macOS needs
    /// Quirk::signal_wait_may_block. On Windows Signal::interrupt needs
    /// Quirk::console_interrupt_may_never_come, and Signal::hangup and Signal::terminate need
    /// Quirk::console_end_notify_only.
    [[nodiscard]] Result<Operation>
    wait_signal(const std::span<const Signal> signals, const Tag tag) const noexcept {
        const auto numbers = detail::numbers(signals);
        return submit([&](std::uint64_t *const operation) {
            return charon_wait_signal(
                raw_.get(), numbers.data(), signals.size(), std::to_underlying(tag), operation);
        });
    }
    /// Send a signal to a child. It must still be waited for.
    [[nodiscard]] Result<void> signal(const Child child, const Signal signal) const noexcept {
        return detail::check(
            charon_child_signal(raw_.get(), std::to_underlying(child), std::to_underlying(signal)));
    }
    /// Forget a child, which runs on.
    [[nodiscard]] Result<void> release(const Child child) const noexcept {
        return detail::check(charon_child_release(raw_.get(), std::to_underlying(child)));
    }
    /// Start to move up to `length` bytes inside the system. One of the two is a pipe, which takes
    /// no offset. It waits while the input is empty or the output is full. Linux only.
    [[nodiscard]] Result<Operation> splice(
        const File from,
        const std::optional<std::uint64_t> from_offset,
        const File to,
        const std::optional<std::uint64_t> to_offset,
        const std::uint32_t length,
        const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_splice(
                raw_.get(),
                std::to_underlying(from),
                from_offset.value_or(CHARON_CURRENT_POSITION),
                std::to_underlying(to),
                to_offset.value_or(CHARON_CURRENT_POSITION),
                length,
                std::to_underlying(tag),
                operation);
        });
    }
    /// Start to move up to `length` bytes from one file to another, by the best way that the system
    /// has. Each of the two is a file, a pipe, a stream socket or a device. If the system cannot
    /// move the bytes itself, they go through a buffer of the engine, at most 16 KiB of them at a
    /// time. A file needs an offset and must not be open for direct I/O. A pipe, a socket or a
    /// device has no offset. If it is canceled or fails, bytes that it took from a pipe, a socket
    /// or a device can be lost.
    [[nodiscard]] Result<Operation> transfer(
        const File from,
        const std::optional<std::uint64_t> from_offset,
        const File to,
        const std::optional<std::uint64_t> to_offset,
        const std::uint32_t length,
        const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_transfer(
                raw_.get(),
                std::to_underlying(from),
                from_offset.value_or(CHARON_CURRENT_POSITION),
                std::to_underlying(to),
                to_offset.value_or(CHARON_CURRENT_POSITION),
                length,
                std::to_underlying(tag),
                operation);
        });
    }
    /// Start to copy up to `length` bytes from one pipe to another. They stay in the first.
    /// Otherwise like splice().
    [[nodiscard]] Result<Operation>
    tee(const File from, const File to, const std::uint32_t length, const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_tee(
                raw_.get(),
                std::to_underlying(from),
                std::to_underlying(to),
                length,
                std::to_underlying(tag),
                operation);
        });
    }
    /// What the offsets and lengths of a file that was opened with Open::direct must be. None for
    /// another file.
    [[nodiscard]] Result<std::optional<Alignment>>
    direct_alignment(const File file) const noexcept {
        charon_alignment raw{};
        return detail::check(charon_direct_alignment(raw_.get(), std::to_underlying(file), &raw))
            .transform([&raw] {
                return raw.offset == 0 ? std::nullopt
                                       : std::optional{Alignment{raw.offset, raw.len, raw.max_len}};
            });
    }
    /// Start to create a socket. Completion::file() then has it, maybe also if it was canceled. It
    /// is closed like a file.
    [[nodiscard]] Result<Operation>
    socket(const Family family, const SocketKind kind, const SocketOption options, const Tag tag)
        const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_socket(
                raw_.get(),
                std::to_underlying(family),
                std::to_underlying(kind),
                std::to_underlying(options),
                std::to_underlying(tag),
                operation);
        });
    }
    /// Start to create a socket with settings, of which each may occur once. They are set before
    /// anything else can use the socket, and if one fails there is none.
    [[nodiscard]] Result<Operation> socket(
        const Family family,
        const SocketKind kind,
        const SocketOption options,
        const std::span<const SocketSetting> settings,
        const Tag tag) const {
        std::vector<charon_socket_option> raw;
        raw.reserve(settings.size());
        for (const SocketSetting &setting : settings) {
            raw.push_back(setting.raw_);
        }
        return submit([&](std::uint64_t *const operation) {
            return charon_socket_with_options(
                raw_.get(),
                std::to_underlying(family),
                std::to_underlying(kind),
                std::to_underlying(options),
                raw.data(),
                raw.size(),
                std::to_underlying(tag),
                operation);
        });
    }
    /// Start to give a socket its own address. Port 0 takes a free one, which address() tells.
    [[nodiscard]] Result<Operation>
    bind(const File socket, const Address &address, const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_bind(
                raw_.get(),
                std::to_underlying(socket),
                &address.raw(),
                std::to_underlying(tag),
                operation);
        });
    }
    /// Start to let a socket take connections, of which at most `backlog` wait. The socket must
    /// have no other operation, and takes none until this one is complete.
    [[nodiscard]] Result<Operation>
    listen(const File socket, const std::uint32_t backlog, const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_listen(
                raw_.get(),
                std::to_underlying(socket),
                backlog,
                std::to_underlying(tag),
                operation);
        });
    }
    /// Start to take a connection. Completion::file() then has its socket, maybe also if the
    /// operation was canceled.
    [[nodiscard]] Result<Operation> accept(const File socket, const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_accept(
                raw_.get(), std::to_underlying(socket), std::to_underlying(tag), operation);
        });
    }
    /// Start to take connections until the operation is canceled. Each completion with
    /// Completion::more() has a socket, also after cancel(): close it. The last has none. It fails
    /// with CHARON_ERROR_BUSY once no further file fits into the engine.
    ///
    /// The stream waits after `credit` such completions, which is at least 1, until
    /// stream_credit(). A few that had arrived can still come.
    [[nodiscard]] Result<Operation>
    accept_stream(const File socket, const std::uint32_t credit, const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_accept_stream(
                raw_.get(), std::to_underlying(socket), credit, std::to_underlying(tag), operation);
        });
    }
    /// Start to receive until the peer ends or the operation is canceled. It needs
    /// Config::stream_buffers. Each completion with Completion::more() has bytes, or one datagram.
    /// `credit` is that of accept_stream().
    [[nodiscard]] Result<Operation>
    receive_stream(const File socket, const std::uint32_t credit, const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_receive_stream(
                raw_.get(), std::to_underlying(socket), credit, std::to_underlying(tag), operation);
        });
    }
    /// Start to read a pipe or a device until its end, as receive_stream() does for a socket.
    [[nodiscard]] Result<Operation>
    read_stream(const File file, const std::uint32_t credit, const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_read_stream(
                raw_.get(), std::to_underlying(file), credit, std::to_underlying(tag), operation);
        });
    }
    /// Let a stream give `items` more completions. CHARON_ERROR_NOT_FOUND means that it has ended.
    [[nodiscard]] Result<void>
    stream_credit(const Operation operation, const std::uint32_t items) const noexcept {
        return detail::check(
            charon_stream_credit(raw_.get(), std::to_underlying(operation), items));
    }
    /// Start to connect a socket. Close the socket after a failure or a cancellation: its state is
    /// unknown. The path of a Unix-domain socket needs Quirk::unix_path_connect_may_block.
    [[nodiscard]] Result<Operation>
    connect(const File socket, const Address &address, const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_connect(
                raw_.get(),
                std::to_underlying(socket),
                &address.raw(),
                std::to_underlying(tag),
                operation);
        });
    }
    /// Start to receive up to `length` bytes. None mean that the peer of a stream ended sending.
    [[nodiscard]] Result<Operation>
    receive(const File socket, const std::size_t length, const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_receive(
                raw_.get(), std::to_underlying(socket), length, std::to_underlying(tag), operation);
        });
    }
    /// Start to send a copy of `data`. Fewer bytes may be sent. macOS refuses it: use write().
    [[nodiscard]] Result<Operation>
    send(const File socket, const std::span<const std::byte> data, const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_send(
                raw_.get(),
                std::to_underlying(socket),
                detail::octets(data),
                data.size(),
                std::to_underlying(tag),
                operation);
        });
    }
    /// As send(), but the kernel reads the library's copy in place. The completion comes once the
    /// kernel has let go of it. This needs io_uring, or Quirk::copy_zero_copy_send, which allows an
    /// ordinary send.
    [[nodiscard]] Result<Operation> send_zero_copy(
        const File socket, const std::span<const std::byte> data, const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_send_zero_copy(
                raw_.get(),
                std::to_underlying(socket),
                detail::octets(data),
                data.size(),
                std::to_underlying(tag),
                operation);
        });
    }
    /// Start to send a copy of one datagram to an address, or to the peer of a connected socket.
    [[nodiscard]] Result<Operation> send_to(
        const File socket,
        const std::span<const std::byte> data,
        const std::optional<Address> &to,
        const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_send_to(
                raw_.get(),
                std::to_underlying(socket),
                detail::octets(data),
                data.size(),
                to ? &to->raw() : nullptr,
                std::to_underlying(tag),
                operation);
        });
    }
    /// As send_to(), but without the copy of the kernel, as for send_zero_copy().
    [[nodiscard]] Result<Operation> send_to_zero_copy(
        const File socket,
        const std::span<const std::byte> data,
        const std::optional<Address> &to,
        const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_send_to_zero_copy(
                raw_.get(),
                std::to_underlying(socket),
                detail::octets(data),
                data.size(),
                to ? &to->raw() : nullptr,
                std::to_underlying(tag),
                operation);
        });
    }
    /// As send_to(), with details: a source, an interface, a time, or a size into which the system
    /// cuts the data. Set the others to 0.
    [[nodiscard]] Result<Operation> send_message(
        const File socket,
        const std::span<const std::byte> data,
        const std::optional<Address> &to,
        const charon_send_details &details,
        const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_send_message(
                raw_.get(),
                std::to_underlying(socket),
                detail::octets(data),
                data.size(),
                to ? &to->raw() : nullptr,
                &details,
                std::to_underlying(tag),
                operation);
        });
    }
    /// Start to wait for the time at which a datagram was sent, which
    /// StreamOption::transmit_reports turns on. Completion::datagram() has it. Linux.
    [[nodiscard]] Result<Operation>
    receive_transmit_report(const File socket, const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_receive_transmit_report(
                raw_.get(), std::to_underlying(socket), std::to_underlying(tag), operation);
        });
    }
    /// Start to receive one datagram of up to `length` bytes, which is not 0. Completion::address()
    /// gives its sender, Completion::datagram() its details, and Completion::truncated() tells
    /// whether it was longer.
    [[nodiscard]] Result<Operation>
    receive_from(const File socket, const std::size_t length, const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_receive_from(
                raw_.get(), std::to_underlying(socket), length, std::to_underlying(tag), operation);
        });
    }
    /// Start to send copies of 1 to 16 open files and a byte over a connected Unix-domain socket.
    /// The files stay open here. Both sides then share the position of a file, and whether a socket
    /// or pipe waits. Windows refuses it.
    [[nodiscard]] Result<Operation> send_files(
        const File socket,
        const std::uint8_t marker,
        const std::span<const File> files,
        const Tag tag) const noexcept {
        std::array<std::uint64_t, CHARON_MAX_PARTS> numbers{};
        std::ranges::transform(
            files.first(std::min(files.size(), numbers.size())),
            numbers.begin(),
            [](const File file) { return std::to_underlying(file); });
        return submit([&](std::uint64_t *const operation) {
            // It refuses more files than fit here.
            return charon_send_files(
                raw_.get(),
                std::to_underlying(socket),
                marker,
                numbers.data(),
                files.size(),
                std::to_underlying(tag),
                operation);
        });
    }
    /// Start to receive one byte and up to `most` files that were sent with it, at most 16.
    /// Completion::marker() and Completion::file() give them. The engine needs room for `most` more
    /// files. If more of them come, all are closed: CHARON_ERROR_LIMIT_REACHED. macOS and Solaris
    /// need Quirk::recv_handles_late_cloexec. Windows refuses it.
    [[nodiscard]] Result<Operation>
    receive_files(const File socket, const std::size_t most, const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_receive_files(
                raw_.get(), std::to_underlying(socket), most, std::to_underlying(tag), operation);
        });
    }
    /// Start to change an option of a stream socket. One that this system does not have is
    /// Unsupported.
    [[nodiscard]] Result<Operation> set_option(
        const File socket,
        const StreamOption option,
        const std::uint64_t value,
        const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_set_option(
                raw_.get(),
                std::to_underlying(socket),
                std::to_underlying(option),
                value,
                std::to_underlying(tag),
                operation);
        });
    }
    /// Start to change an option of an IPv4 or IPv6 stream socket whose value is a name.
    [[nodiscard]] Result<Operation> set_option_name(
        const File socket,
        const NameOption option,
        const std::string_view name,
        const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_set_option_name(
                raw_.get(),
                std::to_underlying(socket),
                std::to_underlying(option),
                detail::octets(std::as_bytes(std::span{name})),
                name.size(),
                std::to_underlying(tag),
                operation);
        });
    }
    /// Start to find the addresses of a host, of one family or both, for Completion::address().
    /// Each gets the port. Except on Windows this needs Quirk::dns_may_block.
    [[nodiscard]] Result<Operation> resolve(
        const std::string_view host,
        const std::uint16_t port,
        const std::optional<Family> family,
        const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_resolve(
                raw_.get(),
                detail::octets(std::as_bytes(std::span{host})),
                host.size(),
                port,
                family ? std::to_underlying(*family) : 0,
                std::to_underlying(tag),
                operation);
        });
    }
    /// Start to end one or both directions of a connection.
    [[nodiscard]] Result<Operation>
    shutdown(const File socket, const Shutdown how, const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_shutdown(
                raw_.get(),
                std::to_underlying(socket),
                std::to_underlying(how),
                std::to_underlying(tag),
                operation);
        });
    }
    /// Start to wait until a socket, pipe or device is ready. Completion::ready() then tells for
    /// what.
    [[nodiscard]] Result<Operation>
    poll(const File file, const Ready interest, const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_poll(
                raw_.get(),
                std::to_underlying(file),
                std::to_underlying(interest),
                std::to_underlying(tag),
                operation);
        });
    }
    /// Start to wait for one of these changes of a file or directory. Completion::changes() then
    /// tells what happened. Linux needs io_uring, and illumos and Solaris need
    /// Quirk::watch_misses_truncation. Windows takes only a directory, and only changes of its
    /// entries and attributes.
    [[nodiscard]] Result<Operation>
    watch(const File file, const Change changes, const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_watch(
                raw_.get(),
                std::to_underlying(file),
                std::to_underlying(changes),
                std::to_underlying(tag),
                operation);
        });
    }
    /// Start to wait for the work behind a `sync_file` of Linux, such as that of a GPU.
    [[nodiscard]] Result<Operation> wait_fence(const File file, const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_fence_wait(
                raw_.get(), std::to_underlying(file), std::to_underlying(tag), operation);
        });
    }
    /// Start to wait until a client opens the pipe of a server end. A client that came before ends
    /// the wait at once. Windows only.
    [[nodiscard]] Result<Operation> connect_pipe(const File server, const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_pipe_connect(
                raw_.get(), std::to_underlying(server), std::to_underlying(tag), operation);
        });
    }
    /// Start to disconnect the client of a server end, which can then wait for another. What the
    /// client did not read is lost. Windows only.
    [[nodiscard]] Result<Operation>
    disconnect_pipe(const File server, const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_pipe_disconnect(
                raw_.get(), std::to_underlying(server), std::to_underlying(tag), operation);
        });
    }
    /// Start to wait until wake_word() wakes the operation. It fails with
    /// CHARON_ERROR_WOULD_BLOCK if the word is not `expected`, so a change just before is not
    /// missed. Load the word again afterwards.
    ///
    /// Without io_uring this needs Quirk::pool_may_wait. Then each wait occupies a worker, a
    /// cancellation cannot end it once it runs, and the end of the engine waits until it is woken.
    [[nodiscard]] Result<Operation>
    wait_word(const Word &word, const std::uint32_t expected, const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_word_wait(
                raw_.get(), word.raw_.get(), expected, std::to_underlying(tag), operation);
        });
    }
    /// Start to wake up to `most` waits for the word, the oldest first. Completion::value() is how
    /// many it woke.
    [[nodiscard]] Result<Operation>
    wake_word(const Word &word, const std::uint32_t most, const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_word_wake(
                raw_.get(), word.raw_.get(), most, std::to_underlying(tag), operation);
        });
    }
    /// Start to put a serial line in raw mode with these settings. If the system does not take
    /// all of them, it gets the old ones back.
    [[nodiscard]] Result<Operation> configure_serial(
        const File file, const SerialSettings &settings, const Tag tag) const noexcept {
        const charon_serial raw{
            .baud = settings.baud,
            .data_bits = settings.data_bits,
            .parity = std::to_underlying(settings.parity),
            .stop_bits = settings.stop_bits,
            .flow = std::to_underlying(settings.flow)};
        return submit([&](std::uint64_t *const operation) {
            return charon_serial_configure(
                raw_.get(), std::to_underlying(file), &raw, std::to_underlying(tag), operation);
        });
    }
    /// Start to discard bytes of a serial line that were not read, or not sent.
    [[nodiscard]] Result<Operation>
    discard_serial(const File file, const SerialQueue queues, const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_serial_discard(
                raw_.get(),
                std::to_underlying(file),
                std::to_underlying(queues),
                std::to_underlying(tag),
                operation);
        });
    }
    /// Start to refuse further opens of a serial line, or to allow them again.
    [[nodiscard]] Result<Operation>
    set_exclusive(const File file, const bool exclusive, const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_serial_exclusive(
                raw_.get(),
                std::to_underlying(file),
                exclusive ? 1U : 0U,
                std::to_underlying(tag),
                operation);
        });
    }
    /// Start to wait until a serial line has sent everything. This needs Quirk::pool_may_wait.
    [[nodiscard]] Result<Operation> drain_serial(const File file, const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_serial_drain(
                raw_.get(), std::to_underlying(file), std::to_underlying(tag), operation);
        });
    }
    /// Start to wait for one of these events of a serial line. Completion::line_events() then
    /// tells what happened. Linux has only cts, dsr, carrier and ring, and needs
    /// Quirk::pool_may_wait. Windows has all, and other systems none.
    [[nodiscard]] Result<Operation>
    wait_serial(const File file, const LineEvent events, const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_serial_wait(
                raw_.get(),
                std::to_underlying(file),
                std::to_underlying(events),
                std::to_underlying(tag),
                operation);
        });
    }
    /// Start to ask an I2C adapter of Linux for its functions. Completion::value() has the bits
    /// I2C_FUNC_*.
    [[nodiscard]] Result<Operation> i2c_functions(const File file, const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_i2c_functions(
                raw_.get(), std::to_underlying(file), std::to_underlying(tag), operation);
        });
    }
    /// Start to select the device that later transfers go to, by its address from 0 to 127.
    [[nodiscard]] Result<Operation>
    select_i2c(const File file, const std::uint8_t address, const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_i2c_select(
                raw_.get(), std::to_underlying(file), address, std::to_underlying(tag), operation);
        });
    }
    /// Start an SMBus transfer with the selected device. Completion::value() is the byte or word
    /// that it read. `command` and `value` are 0 for a transfer that has none.
    [[nodiscard]] Result<Operation> transfer_smbus(
        const File file,
        const SmbusTransfer transfer,
        const std::uint8_t command,
        const std::uint16_t value,
        const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_i2c_transfer(
                raw_.get(),
                std::to_underlying(file),
                std::to_underlying(transfer),
                command,
                value,
                std::to_underlying(tag),
                operation);
        });
    }
    /// Start an `fcntl(2)` command that charon knows, with a number or nothing. Completed has what
    /// it returned, as the bits of an `std::int32_t`. A command that may wait needs
    /// Quirk::raw_control_may_block. Windows has none.
    [[nodiscard]] Result<Operation> fcntl(
        const File file,
        const int command,
        const std::optional<std::int32_t> value,
        const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_fcntl(
                raw_.get(),
                std::to_underlying(file),
                command,
                value ? &*value : nullptr,
                std::to_underlying(tag),
                operation);
        });
    }
    /// Start any `fcntl(2)` command, for which the caller vouches: it uses only its memory, keeps
    /// no pointer, and changes nothing that the engine relies on, as charon_unsafe_fcntl() tells.
    /// One that charon does not know needs a library built with `charon_hazmat`.
    [[nodiscard]] Result<Operation>
    unsafe_fcntl(const File file, const int command, const RawArgument &argument, const Tag tag)
        const noexcept {
        return submit([&](std::uint64_t *const operation) {
            const detail::Argument raw{argument};
            return charon_unsafe_fcntl(
                raw_.get(),
                std::to_underlying(file),
                command,
                raw.kind,
                raw.value,
                detail::octets(raw.bytes),
                raw.bytes.size(),
                std::to_underlying(tag),
                operation);
        });
    }
    /// Start an `ioctl(2)` request, for which the caller vouches as for unsafe_fcntl(). It needs a
    /// library built with `charon_hazmat`, and Quirk::raw_control_may_block.
    [[nodiscard]] Result<Operation> unsafe_ioctl(
        const File file,
        const std::uint64_t request,
        const RawArgument &argument,
        const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            const detail::Argument raw{argument};
            return charon_unsafe_ioctl(
                raw_.get(),
                std::to_underlying(file),
                request,
                raw.kind,
                raw.value,
                detail::octets(raw.bytes),
                raw.bytes.size(),
                std::to_underlying(tag),
                operation);
        });
    }
    /// Start a command of io_uring to the driver of a file, for which the caller vouches as for
    /// unsafe_fcntl(). `payload` has 16 or 80 bytes, and the driver gets a copy of `data`. It needs
    /// a library built with `charon_hazmat`.
    [[nodiscard]] Result<Operation> unsafe_uring_command(
        const File file,
        const std::uint32_t command,
        const std::span<const std::byte> payload,
        const std::span<const std::byte> data,
        const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_unsafe_uring_command(
                raw_.get(),
                std::to_underlying(file),
                command,
                detail::octets(payload),
                payload.size(),
                detail::octets(data),
                data.size(),
                std::to_underlying(tag),
                operation);
        });
    }
    /// The address of a socket.
    [[nodiscard]] Result<Address> address(const File socket) const noexcept {
        return address(socket, 0);
    }
    /// The address of the peer of a socket.
    [[nodiscard]] Result<Address> peer_address(const File socket) const noexcept {
        return address(socket, 1);
    }
    /// Start to open a file. Completion::file() then has it, maybe also if it was canceled.
    [[nodiscard]] Result<Operation>
    open(const At at, const Open how, const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_open(
                raw_.get(),
                at.directory(),
                at.path().data(),
                at.path().size(),
                std::to_underlying(how),
                std::to_underlying(tag),
                operation);
        });
    }
    /// Start to close a file, and learn of errors that the system reports only then.
    [[nodiscard]] Result<Operation> close(const File file, const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_close(
                raw_.get(), std::to_underlying(file), std::to_underlying(tag), operation);
        });
    }
    /// Start to read what Completion::metadata() then gives.
    [[nodiscard]] Result<Operation>
    stat(const At at, const Links links, const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_stat(
                raw_.get(),
                at.directory(),
                at.path().data(),
                at.path().size(),
                std::to_underlying(links),
                std::to_underlying(tag),
                operation);
        });
    }
    /// Start to write a file through to storage.
    [[nodiscard]] Result<Operation> sync(const File file, const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_sync(
                raw_.get(), std::to_underlying(file), 0U, std::to_underlying(tag), operation);
        });
    }
    /// As sync, but metadata that reading the data does not need may stay behind.
    [[nodiscard]] Result<Operation> sync_data(const File file, const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_sync(
                raw_.get(), std::to_underlying(file), 1U, std::to_underlying(tag), operation);
        });
    }
    /// Start to write a range to storage. It covers no metadata, so the data may not survive a
    /// power failure.
    [[nodiscard]] Result<Operation> sync_range(
        const File file, const Range range, const SyncStep steps, const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_sync_range(
                raw_.get(),
                std::to_underlying(file),
                range.offset,
                range.length,
                std::to_underlying(steps),
                std::to_underlying(tag),
                operation);
        });
    }
    /// Start to reserve, release or zero the space of a range, whose length must not be 0.
    [[nodiscard]] Result<Operation> allocate(
        const File file, const Range range, const Allocation how, const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_allocate(
                raw_.get(),
                std::to_underlying(file),
                range.offset,
                range.length,
                std::to_underlying(how),
                std::to_underlying(tag),
                operation);
        });
    }
    /// Start to set the length. What is added reads as zeros.
    [[nodiscard]] Result<Operation>
    truncate(const File file, const std::uint64_t length, const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_truncate(
                raw_.get(), std::to_underlying(file), length, std::to_underlying(tag), operation);
        });
    }
    /// Reserve address space for `count` granules of `granule_length` bytes, which is a power of
    /// two and at least a page of the system; on Windows at least 65536 for files. Nothing is
    /// behind them yet. The address space stays until the engine is gone.
    [[nodiscard]] Result<Reservation> reserve(
        const std::size_t granule_length,
        const std::uint32_t count,
        const Backing backing) const noexcept {
        std::uint64_t reservation = 0;
        const auto error = charon_reserve(
            raw_.get(), granule_length, count, std::to_underlying(backing), &reservation);
        return detail::check(error).transform([&] { return Reservation{reservation}; });
    }
    /// Start to put memory behind granules that have nothing behind them. It reads as zero. Except
    /// on Linux and Windows this needs Quirk::lazy_commit.
    [[nodiscard]] Result<Operation> commit(const Granules granules, const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_commit(
                raw_.get(),
                std::to_underlying(granules.reservation),
                granules.first,
                granules.count,
                std::to_underlying(tag),
                operation);
        });
    }
    /// Start to take the memory of granules away. Their bytes are lost. Except on Linux and Windows
    /// this needs Quirk::decommit_may_lose_granules.
    [[nodiscard]] Result<Operation>
    decommit(const Granules granules, const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_decommit(
                raw_.get(),
                std::to_underlying(granules.reservation),
                granules.first,
                granules.count,
                std::to_underlying(tag),
                operation);
        });
    }
    /// Start to map a file into granules of Backing::files. What is read into them changes the
    /// file, which is open to read and write. The offset is a multiple of the size of a page, and
    /// of 65536 on Windows. Except on Linux and Windows this needs Quirk::map_may_lose_granules.
    [[nodiscard]] Result<Operation>
    map(const Granules granules,
        const File file,
        const std::uint64_t offset,
        const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_map(
                raw_.get(),
                std::to_underlying(granules.reservation),
                granules.first,
                granules.count,
                std::to_underlying(file),
                offset,
                std::to_underlying(tag),
                operation);
        });
    }
    /// Start to take a file out of granules. The quirk is that of map().
    [[nodiscard]] Result<Operation> unmap(const Granules granules, const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_unmap(
                raw_.get(),
                std::to_underlying(granules.reservation),
                granules.first,
                granules.count,
                std::to_underlying(tag),
                operation);
        });
    }
    /// Start to tell the system how a granule will be used. macOS and the BSDs have only
    /// MemoryAdvice::will_need.
    [[nodiscard]] Result<Operation>
    advise_memory(const Granule granule, const MemoryAdvice advice, const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_advise_memory(
                raw_.get(),
                std::to_underlying(granule.reservation),
                granule.index,
                std::to_underlying(advice),
                std::to_underlying(tag),
                operation);
        });
    }
    /// Start to copy `data` to the start of a granule that has memory.
    [[nodiscard]] Result<Operation> write_memory(
        const Granule granule,
        const std::span<const std::byte> data,
        const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_write_memory(
                raw_.get(),
                std::to_underlying(granule.reservation),
                granule.index,
                detail::octets(data),
                data.size(),
                std::to_underlying(tag),
                operation);
        });
    }
    /// Start to copy the first `length` bytes of a granule that has memory.
    [[nodiscard]] Result<Operation>
    read_memory(const Granule granule, const std::size_t length, const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_read_memory(
                raw_.get(),
                std::to_underlying(granule.reservation),
                granule.index,
                length,
                std::to_underlying(tag),
                operation);
        });
    }
    /// Start to read from a file into a granule, at most until the end of the granule. The offset
    /// is that of read().
    [[nodiscard]] Result<Operation> read_to_memory(
        const File file,
        const std::optional<std::uint64_t> offset,
        const Granule granule,
        const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_read_to_memory(
                raw_.get(),
                std::to_underlying(file),
                offset.value_or(CHARON_CURRENT_POSITION),
                std::to_underlying(granule.reservation),
                granule.index,
                std::to_underlying(tag),
                operation);
        });
    }
    /// Start to write the first `length` bytes of a granule to a file. The offset is that of
    /// write().
    [[nodiscard]] Result<Operation> write_from_memory(
        const File file,
        const std::optional<std::uint64_t> offset,
        const Granule granule,
        const std::size_t length,
        const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_write_from_memory(
                raw_.get(),
                std::to_underlying(file),
                offset.value_or(CHARON_CURRENT_POSITION),
                std::to_underlying(granule.reservation),
                granule.index,
                length,
                std::to_underlying(tag),
                operation);
        });
    }
    /// Start to tell the system how a range will be used.
    [[nodiscard]] Result<Operation>
    advise(const File file, const Range range, const Advice advice, const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_advise(
                raw_.get(),
                std::to_underlying(file),
                range.offset,
                range.length,
                std::to_underlying(advice),
                std::to_underlying(tag),
                operation);
        });
    }
    /// Start to encrypt `data`. The result is 16 bytes longer. Never use a nonce twice with one
    /// key. `associated`, at most 64 bytes, is only protected.
    [[nodiscard]] Result<Operation> encrypt(
        const Cipher cipher,
        const std::span<const std::byte> key,
        const std::span<const std::byte> nonce,
        const std::span<const std::byte> data,
        const std::span<const std::byte> associated,
        const Tag tag) const noexcept {
        return compute(
            charon_encrypt,
            {
                .algorithm = std::to_underlying(cipher),
                .data = data,
                .key = key,
                .nonce = nonce,
                .associated = associated,
            },
            tag);
    }
    /// Start to decrypt what encrypt() gave. If anything was changed, it fails and gives nothing.
    [[nodiscard]] Result<Operation> decrypt(
        const Cipher cipher,
        const std::span<const std::byte> key,
        const std::span<const std::byte> nonce,
        const std::span<const std::byte> data,
        const std::span<const std::byte> associated,
        const Tag tag) const noexcept {
        return compute(
            charon_decrypt,
            {
                .algorithm = std::to_underlying(cipher),
                .data = data,
                .key = key,
                .nonce = nonce,
                .associated = associated,
            },
            tag);
    }
    /// Start to compute a digest. `length` is only for the hashes that have a choice.
    [[nodiscard]] Result<Operation> hash(
        const Hash hash,
        const std::span<const std::byte> data,
        const std::size_t length,
        const Tag tag) const noexcept {
        return compute(
            charon_hash,
            {
                .algorithm = std::to_underlying(hash),
                .number = length,
                .data = data,
            },
            tag);
    }
    /// Start to compute a tag. Compare tags in constant time.
    [[nodiscard]] Result<Operation>
    mac(const Mac mac,
        const std::span<const std::byte> key,
        const std::span<const std::byte> data,
        const Tag tag) const noexcept {
        return compute(
            charon_mac,
            {
                .algorithm = std::to_underlying(mac),
                .data = data,
                .key = key,
            },
            tag);
    }
    /// Start to derive `length` bytes, at most 1024. The salt has at most 64 bytes and `info` 128.
    [[nodiscard]] Result<Operation> derive_key(
        const KeyDerivation function,
        const std::span<const std::byte> key,
        const std::span<const std::byte> salt,
        const std::span<const std::byte> info,
        const std::size_t length,
        const Tag tag) const noexcept {
        return compute(
            charon_derive_key,
            {
                .algorithm = std::to_underlying(function),
                .number = length,
                .key = key,
                .nonce = salt,
                .info = info,
            },
            tag);
    }
    /// Start to sign `data` with a secret key. ECDSA signatures are in DER.
    [[nodiscard]] Result<Operation> sign(
        const SignatureScheme scheme,
        const Key key,
        const std::span<const std::byte> data,
        const Tag tag) const noexcept {
        return compute(
            charon_sign,
            {
                .algorithm = std::to_underlying(scheme),
                .der = key.der,
                .data = data,
                .key = key.bytes,
            },
            tag);
    }
    /// Start to verify a signature with a public key. It fails if that is wrong.
    [[nodiscard]] Result<Operation> verify(
        const SignatureScheme scheme,
        const Key key,
        const std::span<const std::byte> data,
        const std::span<const std::byte> signature,
        const Tag tag) const noexcept {
        return compute(
            charon_verify,
            {
                .algorithm = std::to_underlying(scheme),
                .der = key.der,
                .data = data,
                .key = key.bytes,
                .signature = signature,
            },
            tag);
    }
    /// Start to agree on a secret from the own secret key and the public key of the other side.
    /// Derive keys from it.
    [[nodiscard]] Result<Operation> exchange_key(
        const KeyExchange exchange,
        const std::span<const std::byte> secret,
        const std::span<const std::byte> peer,
        const Tag tag) const noexcept {
        return compute(
            charon_exchange_key,
            {
                .algorithm = std::to_underlying(exchange),
                .data = peer,
                .key = secret,
            },
            tag);
    }
    /// Start to encrypt `data` for the owner of a public key.
    [[nodiscard]] Result<Operation> seal(
        const SealSuite suite,
        const std::span<const std::byte> public_key,
        const std::span<const std::byte> data,
        const SealContext &context,
        const Tag tag) const noexcept {
        return compute(
            charon_seal,
            {
                .algorithm = std::to_underlying(suite),
                .data = data,
                .key = public_key,
                .associated = context.associated,
                .info = context.info,
            },
            tag);
    }
    /// Start to decrypt what seal() gave. If anything was changed, it fails and gives nothing.
    [[nodiscard]] Result<Operation> unseal(
        const SealSuite suite,
        const std::span<const std::byte> secret_key,
        const std::span<const std::byte> data,
        const SealContext &context,
        const Tag tag) const noexcept {
        return compute(
            charon_unseal,
            {
                .algorithm = std::to_underlying(suite),
                .data = data,
                .key = secret_key,
                .associated = context.associated,
                .info = context.info,
            },
            tag);
    }
    /// Start to compress `data`. The level 0 is the usual one.
    [[nodiscard]] Result<Operation> compress(
        const Compression format,
        const std::span<const std::byte> data,
        const std::uint8_t level,
        const Tag tag) const noexcept {
        return compute(
            charon_compress,
            {
                .algorithm = std::to_underlying(format),
                .number = level,
                .data = data,
            },
            tag);
    }
    /// Start to decompress `data`. It fails if the result is longer than `most`, which is at most
    /// 64 MiB. 0 means 16 MiB and 100 times the input.
    [[nodiscard]] Result<Operation> decompress(
        const Compression format,
        const std::span<const std::byte> data,
        const std::size_t most,
        const Tag tag) const noexcept {
        return compute(
            charon_decompress,
            {
                .algorithm = std::to_underlying(format),
                .number = most,
                .data = data,
            },
            tag);
    }
    /// Start to compute a checksum, which Completion::value() then gives. It protects from
    /// accidents, not from attackers.
    [[nodiscard]] Result<Operation> checksum(
        const Checksum checksum,
        const std::span<const std::byte> data,
        const std::uint64_t seed,
        const Tag tag) const noexcept {
        return compute(
            charon_checksum,
            {
                .algorithm = std::to_underlying(checksum),
                .number = seed,
                .data = data,
            },
            tag);
    }
    /// Start to create a directory.
    [[nodiscard]] Result<Operation> create_directory(const At at, const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_create_directory(
                raw_.get(),
                at.directory(),
                at.path().data(),
                at.path().size(),
                std::to_underlying(tag),
                operation);
        });
    }
    /// Start to remove a file, or a symbolic link itself.
    [[nodiscard]] Result<Operation> remove_file(const At at, const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_remove_file(
                raw_.get(),
                at.directory(),
                at.path().data(),
                at.path().size(),
                std::to_underlying(tag),
                operation);
        });
    }
    /// Start to remove an empty directory.
    [[nodiscard]] Result<Operation> remove_directory(const At at, const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_remove_directory(
                raw_.get(),
                at.directory(),
                at.path().data(),
                at.path().size(),
                std::to_underlying(tag),
                operation);
        });
    }
    /// Start to rename a file or directory. It replaces a file that has the new name.
    [[nodiscard]] Result<Operation>
    rename(const At from, const At to, const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_rename(
                raw_.get(),
                from.directory(),
                from.path().data(),
                from.path().size(),
                to.directory(),
                to.path().data(),
                to.path().size(),
                std::to_underlying(tag),
                operation);
        });
    }
    /// Start to create a symbolic link that says `target`.
    [[nodiscard]] Result<Operation>
    symlink(const std::string_view target, const At at, const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_symlink(
                raw_.get(),
                target.data(),
                target.size(),
                at.directory(),
                at.path().data(),
                at.path().size(),
                std::to_underlying(tag),
                operation);
        });
    }
    /// Start to give a file another name.
    [[nodiscard]] Result<Operation>
    link(const At from, const At to, const Links links, const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_link(
                raw_.get(),
                from.directory(),
                from.path().data(),
                from.path().size(),
                to.directory(),
                to.path().data(),
                to.path().size(),
                std::to_underlying(links),
                std::to_underlying(tag),
                operation);
        });
    }
    /// Start to read an extended attribute of up to `length` bytes.
    [[nodiscard]] Result<Operation> get_attribute(
        const File file,
        const std::string_view name,
        const std::size_t length,
        const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_get_attribute(
                raw_.get(),
                std::to_underlying(file),
                nullptr,
                0,
                name.data(),
                name.size(),
                length,
                std::to_underlying(tag),
                operation);
        });
    }
    /// Start to write a copy of `value` to an extended attribute.
    [[nodiscard]] Result<Operation> set_attribute(
        const File file,
        const std::string_view name,
        const std::span<const std::byte> value,
        const AttributeMode mode,
        const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_set_attribute(
                raw_.get(),
                std::to_underlying(file),
                nullptr,
                0,
                name.data(),
                name.size(),
                detail::octets(value),
                value.size(),
                std::to_underlying(mode),
                std::to_underlying(tag),
                operation);
        });
    }
    /// Start to read an extended attribute of up to `length` bytes.
    [[nodiscard]] Result<Operation> get_attribute(
        const std::string_view path,
        const std::string_view name,
        const std::size_t length,
        const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_get_attribute(
                raw_.get(),
                0,
                path.data(),
                path.size(),
                name.data(),
                name.size(),
                length,
                std::to_underlying(tag),
                operation);
        });
    }
    /// Start to write a copy of `value` to an extended attribute.
    [[nodiscard]] Result<Operation> set_attribute(
        const std::string_view path,
        const std::string_view name,
        const std::span<const std::byte> value,
        const AttributeMode mode,
        const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_set_attribute(
                raw_.get(),
                0,
                path.data(),
                path.size(),
                name.data(),
                name.size(),
                detail::octets(value),
                value.size(),
                std::to_underlying(mode),
                std::to_underlying(tag),
                operation);
        });
    }
    /// Start to lock a range. The lock ends with `unlock` or when the file is closed.
    [[nodiscard]] Result<Operation>
    lock(const File file, const Range range, const Lock how, const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_lock(
                raw_.get(),
                std::to_underlying(file),
                range.offset,
                range.length,
                std::to_underlying(how),
                std::to_underlying(tag),
                operation);
        });
    }
    /// Start to release a lock, given as for `lock`.
    [[nodiscard]] Result<Operation>
    unlock(const File file, const Range range, const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_unlock(
                raw_.get(),
                std::to_underlying(file),
                range.offset,
                range.length,
                std::to_underlying(tag),
                operation);
        });
    }
    /// Start a timer.
    template <class Rep, class Period>
    [[nodiscard]] Result<Operation>
    sleep(const std::chrono::duration<Rep, Period> time, const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_sleep(
                raw_.get(), detail::nanoseconds(time), std::to_underlying(tag), operation);
        });
    }
    /// Call `function(context)` on another thread. `context` must live until the completion, and no
    /// exception may leave `function`. Loop::offload has neither duty.
    [[nodiscard]] Result<Operation> offload(
        const charon_function function,
        void *const context,
        const Tag tag,
        const OffloadPlace places = OffloadPlace::local) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_offload(
                raw_.get(),
                std::to_underlying(places),
                function,
                context,
                std::to_underlying(tag),
                operation);
        });
    }
    /// Call every function on another thread and wait until all have returned, so they can use what
    /// is on this stack. The error is that of the first one that was not called. The first
    /// exception of a function leaves this call, once all have ended.
    ///
    /// Do not call it on the thread of a Loop, which it blocks, or from an offloaded function,
    /// whose worker it can need.
    template <std::invocable... F>
        requires(sizeof...(F) > 0 && (std::is_void_v<std::invoke_result_t<F &>> && ...))
    [[nodiscard]] Result<void> scoped_offload(const OffloadPlace places, F &&...functions) const {
        std::tuple<detail::Call<std::reference_wrapper<std::remove_reference_t<F>>>...> calls{
            detail::Call<std::reference_wrapper<std::remove_reference_t<F>>>{
                std::ref(functions), std::nullopt}...};
        return std::apply(
            [&](auto &...call) -> Result<void> {
                std::array records{charon_call{
                    .function = &std::remove_reference_t<decltype(call)>::run,
                    .context = &call,
                    .result = 0,
                    .error = {}}...};
                const auto ended = detail::check(charon_scoped_offload(
                    raw_.get(), std::to_underlying(places), records.data(), records.size()));
                const auto rethrow = [](const auto &result) {
                    if (result && !*result) {
                        std::rethrow_exception(result->error());
                    }
                };
                (rethrow(call.result), ...);
                return ended;
            },
            calls);
    }
    /// Ask to stop an operation. Its completion still comes.
    [[nodiscard]] Result<void> cancel(const Operation operation) const noexcept {
        return detail::check(charon_cancel(raw_.get(), std::to_underlying(operation)));
    }
    /// As cancel(), for every operation with this tag. Streams go on.
    [[nodiscard]] Result<void> cancel_tag(const Tag tag) const noexcept {
        return detail::check(charon_cancel_tag(raw_.get(), std::to_underlying(tag)));
    }

    /// Create a chain, which collects operations that then run one after another. The functions
    /// that start an operation take their data and the tag, and give Operation{0}. Every other
    /// function fails with CHARON_ERROR_INVALID_INPUT. Loop::chain() does all of this.
    [[nodiscard]] static Result<Engine> chain() noexcept {
        charon_engine *raw = nullptr;
        return detail::check(charon_chain_new(&raw)).transform([&raw] { return Engine{raw}; });
    }
    /// Start the operations of a chain, and give a number for each. `operations` has room for
    /// exactly as many, at most 64. Each starts once the one before it has completed in full. If
    /// one fails, is canceled or moves less than asked, the later ones end as canceled, without
    /// effect.
    ///
    /// Either all are accepted, or none is and nothing starts. The chain is empty after both. It
    /// refuses with CHARON_ERROR_UNSUPPORTED what opens, closes or passes a file, streams, child
    /// processes, signals, computing, read_vectored(), offload(), addresses of Unix sockets, and on
    /// Windows what has a path.
    [[nodiscard]] Result<void>
    submit_chain(const Engine &chain, const std::span<Operation> operations) const noexcept {
        std::array<std::uint64_t, 64> numbers{};
        if (operations.size() > numbers.size()) {
            return std::unexpected{Error{CHARON_ERROR_INVALID_INPUT, 0}};
        }
        return detail::check(charon_chain_submit(
                                 raw_.get(), chain.raw_.get(), numbers.data(), operations.size()))
            .transform([&] {
                std::ranges::transform(
                    std::span{numbers}.first(operations.size()),
                    operations.begin(),
                    [](const std::uint64_t number) { return Operation{number}; });
            });
    }
    /// Bound the operation before it in a chain of these two: cancel it unless it ends within the
    /// time. This one completes if the time ran out, and is canceled if not. Only io_uring can do
    /// this, and not for some operations, such as sync() and stat().
    template <class Rep, class Period>
    [[nodiscard]] Result<Operation>
    deadline(const std::chrono::duration<Rep, Period> time, const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_deadline(
                raw_.get(), detail::nanoseconds(time), std::to_underlying(tag), operation);
        });
    }

    /// Take the next completion, however long it takes.
    [[nodiscard]] Result<Completion> wait() const noexcept {
        return take(CHARON_FOREVER);
    }
    /// Take the next completion, or fail with CHARON_ERROR_TIMED_OUT after `limit`.
    template <class Rep, class Period>
    [[nodiscard]] Result<Completion>
    wait(const std::chrono::duration<Rep, Period> limit) const noexcept {
        return take(detail::nanoseconds(limit));
    }

    /// Accept nothing more and cancel what runs. `wait` still gives every completion, and then
    /// CHARON_ERROR_CLOSED.
    [[nodiscard]] Result<void> shutdown() const noexcept {
        return detail::check(charon_engine_shutdown(raw_.get()));
    }

  private:
    struct Free {
        void operator()(charon_engine *engine) const noexcept {
            charon_engine_free(&engine);
        }
    };
    explicit Engine(charon_engine *const raw) noexcept : raw_{raw} {}

    template <class Start>
    [[nodiscard]] static Result<Operation> submit(const Start &start) noexcept {
        std::uint64_t operation = 0;
        return detail::check(start(&operation)).transform([&] { return Operation{operation}; });
    }
    [[nodiscard]] Result<Operation> compute(
        decltype(charon_hash) &start, const detail::Input &input, const Tag tag) const noexcept {
        const charon_input raw{
            .algorithm = input.algorithm,
            .key_format = input.der ? std::uint32_t{CHARON_KEY_DER} : 0U,
            .number = input.number,
            .data = detail::part(input.data),
            .key = detail::part(input.key),
            .nonce = detail::part(input.nonce),
            .associated = detail::part(input.associated),
            .info = detail::part(input.info),
            .signature = detail::part(input.signature)};
        return submit([&](std::uint64_t *const operation) {
            return start(raw_.get(), &raw, std::to_underlying(tag), operation);
        });
    }
    [[nodiscard]] Result<Address>
    address(const File socket, const std::uint32_t peer) const noexcept {
        charon_address raw{};
        return detail::check(
                   charon_socket_address(raw_.get(), std::to_underlying(socket), peer, &raw))
            .transform([&raw] { return Address{raw}; });
    }
    [[nodiscard]] Result<Completion> take(const std::uint64_t limit) const noexcept {
        charon_completion raw{};
        return detail::check(charon_wait(raw_.get(), limit, &raw)).transform([&] {
            return Completion{raw};
        });
    }

    std::unique_ptr<charon_engine, Free> raw_;
};
static_assert(!std::is_copy_constructible_v<Engine>);
static_assert(std::is_nothrow_move_constructible_v<Engine>);

class Loop;

namespace detail {

/// The address in a tag. A template, because the cast does nothing where both have 64 bits.
template <class T> [[nodiscard]] constexpr std::uintptr_t address(const T tag) noexcept {
    return static_cast<std::uintptr_t>(tag);
}
/// What a stream gave and its coroutine has not taken.
struct Items {
    std::deque<Completion> waiting;
    /// The loop, and its engine, may go first.
    std::weak_ptr<const Engine> engine;
    std::uint32_t taken = 0;
    bool abandoned = false;
};

/// What an awaited operation and its completion share. The loop's thread alone uses it.
struct State {
    std::coroutine_handle<> waiting;
    std::optional<Completion> completion;
    std::optional<Operation> running;
    std::shared_ptr<void> context;
    bool opens = false;
    bool pipes = false;
    const Engine *engine = nullptr;
    /// Only for a stream.
    std::unique_ptr<Items> items;
    /// Only in a chain: how many of its operations have not ended.
    std::shared_ptr<std::size_t> left;
};

/// An offloaded callable and what came of it.
template <class F> struct Call {
    using Value = std::invoke_result_t<F>;
    F function;
    std::optional<std::expected<Value, std::exception_ptr>> result;

    static std::uint64_t run(void *const context) noexcept {
        auto &call = *static_cast<Call *>(context);
        try {
            if constexpr (std::is_void_v<Value>) {
                std::invoke(std::move(call.function));
                call.result.emplace();
            } else {
                call.result.emplace(std::invoke(std::move(call.function)));
            }
        } catch (...) {
            call.result.emplace(std::unexpect, std::current_exception());
        }
        return 0;
    }
};
} // namespace detail

/// An operation to `co_await`, once and at once, on the thread of its Loop. It starts when awaited
/// and gives a Result<Completion>.
///
/// Destroying the suspended coroutine cancels the operation. The engine keeps the operation's
/// buffers until it has ended.
template <class Start> class [[nodiscard]] Awaitable {
  public:
    Awaitable(const Engine &engine, Start start) : engine_{&engine}, start_{std::move(start)} {}
    Awaitable(Awaitable &&) = delete;
    Awaitable &operator=(Awaitable &&) = delete;
    Awaitable(const Awaitable &) = delete;
    Awaitable &operator=(const Awaitable &) = delete;
    ~Awaitable() {
        if (!state_) {
            return;
        }
        state_->waiting = nullptr;
        if (state_->running && state_->engine != nullptr) {
            // It may have ended, and then there is nothing to cancel.
            static_cast<void>(state_->engine->cancel(*state_->running));
        }
    }

    [[nodiscard]] static bool await_ready() noexcept {
        return false;
    }
    [[nodiscard]] bool await_suspend(const std::coroutine_handle<> waiting) {
        auto reference = prepare(waiting);
        const Tag tag{std::bit_cast<std::uintptr_t>(reference.get())};
        const Result<Operation> started = start_(*engine_, *state_, tag);
        if (!started) {
            refused_ = started.error();
            return false;
        }
        state_->running = *started;
        static_cast<void>(reference.release());
        return true;
    }
    [[nodiscard]] Result<Completion> await_resume() noexcept {
        if (refused_) {
            return std::unexpected{*refused_};
        }
        return std::move(*state_->completion);
    }

  private:
    template <class... Starts> friend class Chain;

    /// The reference that the completion's tag will own.
    [[nodiscard]] std::unique_ptr<std::shared_ptr<detail::State>>
    prepare(const std::coroutine_handle<> waiting) {
        state_ = std::make_shared<detail::State>();
        state_->waiting = waiting;
        state_->engine = engine_;
        return std::make_unique<std::shared_ptr<detail::State>>(state_);
    }

    const Engine *engine_;
    Start start_;
    std::shared_ptr<detail::State> state_;
    std::optional<Error> refused_;
};

/// Operations to `co_await` at once, which run one after another. See Loop::chain().
template <class... Starts> class [[nodiscard]] Chain {
  public:
    Chain(const Engine &engine, Awaitable<Starts> &...steps) : engine_{&engine}, steps_{steps...} {}

    [[nodiscard]] static bool await_ready() noexcept {
        return false;
    }
    [[nodiscard]] bool await_suspend(const std::coroutine_handle<> waiting) {
        const Result<void> started = start(waiting, std::index_sequence_for<Starts...>{});
        if (!started) {
            std::apply([&](auto &...step) { ((step.refused_ = started.error()), ...); }, steps_);
        }
        return started.has_value();
    }
    [[nodiscard]] auto await_resume() noexcept {
        return std::apply([](auto &...step) { return std::tuple{step.await_resume()...}; }, steps_);
    }

  private:
    static constexpr std::size_t count = sizeof...(Starts);

    template <std::size_t... Index>
    [[nodiscard]] Result<void>
    start(const std::coroutine_handle<> waiting, const std::index_sequence<Index...>) {
        const Result<Engine> chain = Engine::chain();
        if (!chain) {
            return std::unexpected{chain.error()};
        }
        const auto left = std::make_shared<std::size_t>(count);
        std::array references{std::get<Index>(steps_).prepare(waiting)...};
        Result<void> collected{};
        const auto collect = [&](auto &step, const auto &reference) {
            step.state_->left = left;
            const Tag tag{std::bit_cast<std::uintptr_t>(reference.get())};
            const Result<Operation> one = step.start_(*chain, *step.state_, tag);
            if (!one) {
                collected = std::unexpected{one.error()};
            }
            return one.has_value();
        };
        static_cast<void>((collect(std::get<Index>(steps_), references[Index]) && ...));
        std::array<Operation, count> operations{};
        const Result<void> started =
            collected.and_then([&] { return engine_->submit_chain(*chain, operations); });
        if (started) {
            ((std::get<Index>(steps_).state_->running = operations[Index]), ...);
            (static_cast<void>(references[Index].release()), ...);
        }
        return started;
    }

    const Engine *engine_;
    std::tuple<Awaitable<Starts> &...> steps_;
};

/// An operation of a Loop with several completions, for one coroutine at a time.
///
/// Destroying it ends the operation. Items that nobody took are then lost, and sockets among them
/// are closed.
class [[nodiscard]] Stream {
  public:
    Stream(Stream &&) noexcept = default;
    Stream &operator=(Stream &&) = delete;
    Stream(const Stream &) = delete;
    Stream &operator=(const Stream &) = delete;
    ~Stream() {
        if (!state_) {
            return;
        }
        auto &items = *state_->items;
        items.abandoned = true;
        if (const auto engine = items.engine.lock()) {
            for (const Completion &item : items.waiting) {
                if (const auto file = item.file()) {
                    static_cast<void>(engine->close(*file));
                }
            }
        }
        items.waiting.clear();
        cancel();
    }

    /// `co_await` the next completion. The last one has no Completion::more(), and its outcome says
    /// how the stream ended. After it this gives CHARON_ERROR_CLOSED.
    [[nodiscard]] auto next() const {
        return Next{state_};
    }

    /// Ask to end it. What has arrived still comes, and then the last completion.
    void cancel() const noexcept {
        const auto engine = state_->items->engine.lock();
        if (engine && state_->running) {
            static_cast<void>(engine->cancel(*state_->running));
        }
    }

  private:
    friend class Loop;
    /// How many items wait for the coroutine before the engine stops the stream.
    static constexpr std::uint32_t window = 16;

    class [[nodiscard]] Next {
      public:
        explicit Next(std::shared_ptr<detail::State> state) noexcept : state_{std::move(state)} {}
        Next(Next &&) = delete;
        Next &operator=(Next &&) = delete;
        Next(const Next &) = delete;
        Next &operator=(const Next &) = delete;
        ~Next() {
            state_->waiting = nullptr;
        }

        [[nodiscard]] bool await_ready() const noexcept {
            return !state_->items->waiting.empty() || !state_->running;
        }
        void await_suspend(const std::coroutine_handle<> waiting) const noexcept {
            state_->waiting = waiting;
        }
        [[nodiscard]] Result<Completion> await_resume() const noexcept {
            auto &items = *state_->items;
            if (items.waiting.empty()) {
                return std::unexpected{Error{CHARON_ERROR_CLOSED, 0}};
            }
            Completion item = std::move(items.waiting.front());
            items.waiting.pop_front();
            if (++items.taken == window / 2) {
                items.taken = 0;
                const auto engine = items.engine.lock();
                if (engine && state_->running) {
                    // It may have ended, and then it needs none.
                    static_cast<void>(engine->stream_credit(*state_->running, window / 2));
                }
            }
            return item;
        }

      private:
        std::shared_ptr<detail::State> state_;
    };

    explicit Stream(std::shared_ptr<detail::State> state) noexcept : state_{std::move(state)} {}

    std::shared_ptr<detail::State> state_;
};

/// Runs coroutines on the thread that calls run_once(). Use it, and destroy the coroutines that
/// wait on it, on that thread only.
///
/// Destroying the loop cancels what runs and waits for that. A coroutine that still waits is never
/// resumed; whoever owns it destroys it.
class [[nodiscard]] Loop {
  public:
    explicit Loop(Engine engine) : engine_{std::make_shared<Engine>(std::move(engine))} {}
    Loop(Loop &&) noexcept = default;
    Loop &operator=(Loop &&) = delete;
    Loop(const Loop &) = delete;
    Loop &operator=(const Loop &) = delete;
    ~Loop() {
        if (!engine_ || !engine_->shutdown()) {
            return;
        }
        // An error ends this too. What the engine then still has is not released.
        while (const Result<Completion> completion = engine_->wait()) {
            const auto state = claim(*completion);
            state->running.reset();
            state->engine = nullptr;
        }
    }

    /// For what does not complete through this loop, such as `open` without a tag. Do not call
    /// its `wait` and do not submit to it.
    [[nodiscard]] const Engine &engine() const & noexcept {
        return *engine_;
    }

    /// Wait for one completion and resume the coroutine that waits for it. False after `limit`.
    template <class Rep, class Period>
    [[nodiscard]] Result<bool> run_once(const std::chrono::duration<Rep, Period> limit) {
        Result<Completion> completion = engine_->wait(limit);
        if (!completion) {
            if (completion.error().kind == CHARON_ERROR_TIMED_OUT) {
                return false;
            }
            return std::unexpected{completion.error()};
        }
        const auto state = claim(*completion);
        if (!completion->more()) {
            state->running.reset();
        }
        if (state->items) {
            give(*state, std::move(*completion));
            return true;
        }
        state->completion = std::move(*completion);
        if (state->left && --*state->left != 0) {
            // The last one resumes the coroutine.
            return true;
        }
        if (const auto waiting = std::exchange(state->waiting, nullptr)) {
            waiting.resume();
        } else if (state->pipes && state->completion) {
            if (const auto ends = state->completion->pipe()) {
                static_cast<void>(engine_->close(ends->reader));
                static_cast<void>(engine_->close(ends->writer));
            }
        } else if (const auto spawned = state->completion->child()) {
            end(spawned->child);
        } else if (state->opens && state->completion) {
            // Nobody is left who could close the file.
            if (const auto file = state->completion->file()) {
                static_cast<void>(engine_->close(*file));
            }
            for (std::size_t index = 0; index < state->completion->files(); ++index) {
                static_cast<void>(engine_->close(*state->completion->file(index)));
            }
        }
        return true;
    }

    /// `co_await` any operation of Engine, except `open`, `socket`, `accept`, `receive_files`,
    /// `pipe`, `spawn`, `offload` and the streams, which have their own:
    /// `loop.run([=](auto &engine, auto tag) { return engine.sync(file, tag); })`.
    template <std::invocable<const Engine &, Tag> F> [[nodiscard]] auto run(F submit) const {
        return awaitable(
            [submit = std::move(submit)](const Engine &engine, detail::State &, const Tag tag) {
                return std::invoke(submit, engine, tag);
            });
    }
    /// The completion has the file. If the coroutine is destroyed first, the loop closes it.
    [[nodiscard]] auto open(const At at, const Open how) const {
        return awaitable([=](const Engine &engine, detail::State &state, const Tag tag) {
            state.opens = true;
            return engine.open(at, how, tag);
        });
    }
    /// As for open().
    [[nodiscard]] auto socket(
        const Family family,
        const SocketKind kind,
        const SocketOption options = SocketOption::none) const {
        return awaitable([=](const Engine &engine, detail::State &state, const Tag tag) {
            state.opens = true;
            return engine.socket(family, kind, options, tag);
        });
    }
    /// As for open(). The settings must stay valid until the co_await starts the operation.
    [[nodiscard]] auto socket(
        const Family family,
        const SocketKind kind,
        const SocketOption options,
        const std::span<const SocketSetting> settings) const {
        return awaitable([=](const Engine &engine, detail::State &state, const Tag tag) {
            state.opens = true;
            return engine.socket(family, kind, options, settings, tag);
        });
    }
    /// As for open().
    [[nodiscard]] auto accept(const File socket) const {
        return awaitable([=](const Engine &engine, detail::State &state, const Tag tag) {
            state.opens = true;
            return engine.accept(socket, tag);
        });
    }
    /// The completion has the files. If the coroutine is destroyed first, the loop closes them.
    [[nodiscard]] auto receive_files(const File socket, const std::size_t most) const {
        return awaitable([=](const Engine &engine, detail::State &state, const Tag tag) {
            state.opens = true;
            return engine.receive_files(socket, most, tag);
        });
    }
    /// Take connections with one operation. Each completion with Completion::more() has a socket.
    [[nodiscard]] Result<Stream> accept_stream(const File socket) const {
        return stream([=](const Engine &engine, const Tag tag) {
            return engine.accept_stream(socket, Stream::window, tag);
        });
    }
    /// Receive with one operation until the peer ends. It needs Config::stream_buffers.
    [[nodiscard]] Result<Stream> receive_stream(const File socket) const {
        return stream([=](const Engine &engine, const Tag tag) {
            return engine.receive_stream(socket, Stream::window, tag);
        });
    }
    /// Read a pipe or a device until its end, as receive_stream() does for a socket.
    [[nodiscard]] Result<Stream> read_stream(const File file) const {
        return stream([=](const Engine &engine, const Tag tag) {
            return engine.read_stream(file, Stream::window, tag);
        });
    }
    /// The completion has both ends. If the coroutine is destroyed first, the loop closes them.
    [[nodiscard]] auto pipe() const {
        return awaitable([](const Engine &engine, detail::State &state, const Tag tag) {
            state.pipes = true;
            return engine.pipe(tag);
        });
    }
    /// The completion has the child. If the coroutine is destroyed first, the loop ends the child.
    [[nodiscard]] auto spawn(Command command) const {
        return awaitable(
            [command = std::move(command)](const Engine &engine, detail::State &, const Tag tag) {
                return engine.spawn(command, tag);
            });
    }
    [[nodiscard]] auto read(
        const File file,
        const std::optional<std::uint64_t> offset,
        const std::size_t length) const {
        return awaitable([=](const Engine &engine, detail::State &, const Tag tag) {
            return engine.read(file, offset, length, tag);
        });
    }
    /// `data` must live until the operation is awaited, which copies it.
    [[nodiscard]] auto write(
        const File file,
        const std::optional<std::uint64_t> offset,
        const std::span<const std::byte> data) const {
        return awaitable([=](const Engine &engine, detail::State &, const Tag tag) {
            return engine.write(file, offset, data, tag);
        });
    }
    template <class Rep, class Period>
    [[nodiscard]] auto sleep(const std::chrono::duration<Rep, Period> time) const {
        return awaitable([=](const Engine &engine, detail::State &, const Tag tag) {
            return engine.sleep(time, tag);
        });
    }

    /// `co_await` these operations of this loop, which run one after another, and get a tuple of
    /// their results:
    ///
    ///     auto [written, synced] = co_await loop.chain(
    ///         loop.write(file, 0, data),
    ///         loop.run([=](auto &engine, auto tag) { return engine.sync(file, tag); }));
    ///
    /// Engine::submit_chain() tells how they depend on each other, and what cannot be in a chain.
    /// If the engine refuses one, nothing starts and each has the error. run() with
    /// Engine::deadline() as the second of two bounds the first.
    template <class... Starts>
        requires(sizeof...(Starts) > 0 && sizeof...(Starts) <= 64)
    [[nodiscard]] auto chain(Awaitable<Starts> &&...steps) const {
        return Chain<Starts...>{*engine_, steps...};
    }

    /// Call `function` on a worker and give its result, or an error if it never ran. An exception
    /// that it throws leaves the `co_await`. It may use only what is safe on another thread and
    /// what lives until it returns, also after its coroutine is destroyed.
    template <class F>
    [[nodiscard]] auto offload(F function, const OffloadPlace places = OffloadPlace::local) const {
        using Call = detail::Call<F>;
        auto call = std::make_shared<Call>(std::move(function), std::nullopt);
        auto start = [call, places](const Engine &engine, detail::State &state, const Tag tag) {
            state.context = call;
            return engine.offload(&Call::run, call.get(), tag, places);
        };
        return Offload<F, decltype(start)>{*engine_, std::move(start), std::move(call)};
    }

  private:
    template <class F, class Start> class [[nodiscard]] Offload {
      public:
        Offload(const Engine &engine, Start start, std::shared_ptr<detail::Call<F>> call)
            : inner_{engine, std::move(start)}, call_{std::move(call)} {}
        [[nodiscard]] static bool await_ready() noexcept {
            return false;
        }
        [[nodiscard]] bool await_suspend(const std::coroutine_handle<> waiting) {
            return inner_.await_suspend(waiting);
        }
        [[nodiscard]] Result<typename detail::Call<F>::Value> await_resume() {
            const Result<Completion> completion = inner_.await_resume();
            if (!completion) {
                return std::unexpected{completion.error()};
            }
            if (!call_->result) {
                return std::unexpected{Error{CHARON_ERROR_CANCELED, 0}};
            }
            auto &result = *call_->result;
            if (!result) {
                std::rethrow_exception(result.error());
            }
            if constexpr (std::is_void_v<typename detail::Call<F>::Value>) {
                return {};
            } else {
                return std::move(*result);
            }
        }

      private:
        Awaitable<Start> inner_;
        std::shared_ptr<detail::Call<F>> call_;
    };

    template <class Start> [[nodiscard]] Awaitable<Start> awaitable(Start start) const {
        return Awaitable<Start>{*engine_, std::move(start)};
    }
    template <class Start> [[nodiscard]] Result<Stream> stream(const Start &start) const {
        auto state = std::make_shared<detail::State>();
        state->items = std::make_unique<detail::Items>();
        state->items->engine = engine_;
        // The tag of the completions owns one reference, until the last of them.
        auto reference = std::make_unique<std::shared_ptr<detail::State>>(state);
        const Tag tag{std::bit_cast<std::uintptr_t>(reference.get())};
        const Result<Operation> started = start(*engine_, tag);
        if (!started) {
            return std::unexpected{started.error()};
        }
        state->running = *started;
        static_cast<void>(reference.release());
        return Stream{std::move(state)};
    }
    /// End a child that nobody has, and take its exit code.
    void end(const Child child) const {
        static_cast<void>(engine_->signal(child, Signal::kill));
        auto reference =
            std::make_unique<std::shared_ptr<detail::State>>(std::make_shared<detail::State>());
        const Tag tag{std::bit_cast<std::uintptr_t>(reference.get())};
        if (engine_->wait_child(child, ChildWait::reap, tag)) {
            static_cast<void>(reference.release());
        }
    }
    void give(detail::State &state, Completion item) const {
        if (state.items->abandoned) {
            // Nobody is left who could close the socket.
            if (const auto file = item.file()) {
                static_cast<void>(engine_->close(*file));
            }
            return;
        }
        state.items->waiting.push_back(std::move(item));
        if (const auto waiting = std::exchange(state.waiting, nullptr)) {
            waiting.resume();
        }
    }
    /// The state that a completion's tag owns. The last completion gives up the tag's reference.
    [[nodiscard]] static std::shared_ptr<detail::State> claim(const Completion &completion) {
        using Reference = std::shared_ptr<detail::State>;
        const auto address = detail::address(std::to_underlying(completion.tag()));
        std::unique_ptr<Reference> reference{std::bit_cast<Reference *>(address)};
        auto state = *reference;
        if (completion.more()) {
            static_cast<void>(reference.release());
        }
        return state;
    }

    // Its address stays when the loop moves, because operations refer to it.
    std::shared_ptr<Engine> engine_;
};

} // namespace v1
} // namespace charon

#endif
