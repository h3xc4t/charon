# frozen_string_literal: true

require 'ipaddr'

module Charon
  # The values of the option :service_type.
  module ServiceType
    BEST_EFFORT = 0
    BACKGROUND = 1
    SIGNALING = 2
    INTERACTIVE_VIDEO = 3
    INTERACTIVE_VOICE = 4
    RESPONSIVE_MEDIA = 5
    STREAMING_MEDIA = 6
    MANAGEMENT = 7
    RESPONSIVE_DATA = 8
  end

  # An IPv4 or IPv6 address as text, and a port. The scope is the number of the interface of a
  # link-local IPv6 address, or 0.
  IPAddress = Data.define(:ip, :port, :scope)
  class IPAddress
    # @dynamic ip, port, scope

    def initialize(ip:, port:, scope: 0)
      super
    end

    def numbers
      raise Error, :invalid_input if ip.include?('/') || ip.include?('%')

      parsed = IPAddr.new(ip)
      [parsed.ipv4? ? :ipv4 : :ipv6, port, scope, parsed.hton]
    rescue IPAddr::Error
      raise Error, :invalid_input
    end
  end

  # The path of a Unix-domain socket.
  UnixAddress = Data.define(:path)
  class UnixAddress
    # @dynamic path

    def numbers
      [:unix, 0, 0, path.to_s]
    end
  end

  # A name without a file, on Linux, and without the zero byte before it.
  UnixAbstractAddress = Data.define(:name)
  class UnixAbstractAddress
    # @dynamic name

    def numbers
      [:unix_abstract, 0, 0, name]
    end
  end

  # A virtual machine, on Linux and macOS, by its context identifier.
  VsockAddress = Data.define(:cid, :port)
  class VsockAddress
    # @dynamic cid, port

    def numbers
      [:vsock, port, cid, '']
    end
  end

  # A datagram that was received. The sender is nil if the system did not tell. If it was `truncated`,
  # the datagram was longer, and the rest is gone.
  # `details` is a `DatagramDetails`.
  Datagram = Data.define(:data, :sender, :truncated, :details)

  # What a socket reports of a datagram, if its settings turned it on, or else nil: the `timestamp` of
  # its arrival in nanoseconds since 1970, the `hop_limit` or TTL, the `traffic_class` or type of
  # service, and the `destination` to which it was sent, with port 0. The `interface` is the index of
  # the one where it arrived, or 0. If the `segment_size` is not 0, the data is several datagrams, each
  # of this size but the last, which may be shorter. If it is `incomplete`, the system had more details
  # than there was room for. If it is `undivided`, it is lost where one datagram ends and the next one
  # begins.
  DatagramDetails = Data.define(:timestamp, :hop_limit, :traffic_class, :destination, :interface,
                                :segment_size, :incomplete, :undivided)
  class DatagramDetails
    # @dynamic timestamp, hop_limit, traffic_class, destination, interface, segment_size, incomplete
    # @dynamic undivided

    # @api private
    def self.from(raw)
      (time, known, hops, traffic, segment, interface), destination = raw
      new(timestamp: known.anybits?(1) ? time : nil, hop_limit: known.anybits?(2) ? hops : nil,
          traffic_class: known.anybits?(4) ? traffic : nil,
          destination: destination && Addresses.from(destination), interface: interface,
          segment_size: segment, incomplete: known.anybits?(32), undivided: known.anybits?(64))
    end
  end

  # When a datagram was sent: the `id` counts the sends of the socket from 0 on, the `stage` is
  # :scheduled for the packet scheduler, :sent for the driver of the device or :acknowledged for the
  # peer of TCP, and the `time` is in nanoseconds since 1970.
  TransmitReport = Data.define(:id, :stage, :time)

  # Open files that came over a Unix-domain socket, and the byte that came with them. Close the files.
  # `File#socket` makes a socket of one.
  ReceivedFiles = Data.define(:marker, :files)

  # Makes addresses from what the native module tells.
  # @api private
  module Addresses
    def self.from(raw)
      family, port, number, bytes = raw
      case Numbers::FAMILY.key(family)
      when :ipv4, :ipv6 then IPAddress.new(ip: IPAddr.new_ntoh(bytes).to_s, port: port, scope: number)
      when :unix then UnixAddress.new(path: bytes.force_encoding('filesystem'))
      when :unix_abstract then UnixAbstractAddress.new(name: bytes)
      when :vsock then VsockAddress.new(cid: number, port: port)
      end
    end
  end
  private_constant :Addresses

  # A socket. Close it. The engine closes it at the latest.
  class Socket
    # The socket as a file, which reads, writes, polls and closes it too.
    attr_reader :file # @dynamic file

    def initialize(engine, number)
      @engine = engine
      @file = File.new(engine, number)
    end

    # Gives the socket its own address. Port 0 takes a free one, which `local_address` tells.
    def bind(address)
      with_address('bind', address)
    end

    # Lets the socket take connections, of which at most `backlog` wait. The socket must have no
    # other operation, and takes none until this one has ended: :busy.
    def listen(backlog = 128)
      run('listen', size: backlog)
    end

    # Takes a connection, which is the value. If the operation is canceled, none stays open.
    def accept
      run('accept') { |number, *| Socket.new(@engine, Integer(number)) }
    end

    # Takes connections with one operation and yields each, which the block then owns. Leaving the
    # block ends the operation and closes the connections that it did not get. The error :busy means
    # that no further file fits into the engine. Without a block it returns an Enumerator.
    def accept_stream
      return enum_for(:accept_stream) unless block_given?

      @engine.stream('accept_stream', @file.number) do |number, _|
        yield Socket.new(@engine, Integer(number))
      end
    end

    # Receives with one operation until the peer ends, and yields the bytes, or one datagram, each
    # time. It needs the setting `stream_buffers`. Leaving the block early loses what has arrived.
    # Without a block it returns an Enumerator.
    def receive_stream
      return enum_for(:receive_stream) unless block_given?

      @engine.stream('receive_stream', @file.number) { |_, data| yield data || ''.b }
    end

    # Connects the socket. Close the socket after a failure: its state is unknown. A `UnixAddress`
    # needs the quirk :unix_path_connect_may_block.
    def connect(address)
      with_address('connect', address)
    end

    # Receives up to `size` bytes. An empty string means that the peer of a stream ended sending.
    def receive(size)
      run('receive', size: size) { |_, _, data| data || ''.b }
    end

    # Sends a copy of `data`. The value is the number of bytes, maybe fewer. macOS refuses it: use
    # `file.write` there.
    def send_data(data)
      run('send', data: data) { |_, transferred, _| transferred }
    end

    # As `send_data`, but the kernel reads the library's copy in place, and the operation ends once it
    # has let go of that. It needs io_uring, or the quirk :copy_zero_copy_send, which allows an
    # ordinary send.
    def send_zero_copy(data)
      run('send_zero_copy', data: data) { |_, transferred, _| transferred }
    end

    # Sends a copy of `data` as one datagram to an `IPAddress`, or without one to the peer of a
    # connected socket.
    def send_to(data, address = nil)
      send_datagram('send_to', data, address)
    end

    # As `send_to`, but without the copy of the kernel, as for `send_zero_copy`.
    def send_to_zero_copy(data, address = nil)
      send_datagram('send_to_zero_copy', data, address)
    end

    # As `send_to`, with details, of which a system refuses those that it does not have:
    # - source: The IP address of this machine to send from, as text. On FreeBSD the socket must be
    #   bound to a port of the unspecified address.
    # - interface: The index of the interface to use. For IPv4 not on FreeBSD.
    # - segment_size: The system cuts the data into datagrams of this size. Linux.
    # - transmit_time: When to send it, in nanoseconds of the clock of the setting :transmit_clock.
    #   Linux.
    # - zero_copy: Send without the copy of the kernel, as for `send_zero_copy`.
    def send_message(data, address = nil, source: '', interface: 0, segment_size: 0, transmit_time: 0, # rubocop:disable Metrics/ParameterLists
                     zero_copy: false)
      family, port, number, bytes = address ? address.numbers : [nil, 0, 0, '']
      details = [interface, segment_size, zero_copy ? 1 : 0, transmit_time]
      valid = [port, number].all?(0..0xffff_ffff) && details.all?(0..0xffff_ffff_ffff_ffff)
      raise Error, :invalid_input unless valid

      flags = family ? Numbers.of(Numbers::FAMILY, family) : 0
      @engine.start(->(*) {}) do |native, tag|
        native.send_message(@file.number, [flags, port, number, bytes], data, source, details, tag)
      end
    end

    # Waits for the time at which a datagram was sent, which the setting :transmit_reports turns on. The
    # value is a `TransmitReport`, or nil for an error of the socket instead. Linux.
    def receive_transmit_report
      run('receive_transmit_report') do |_, _, (_, _, _, details)|
        numbers = details.first
        # @type var stages: Hash[Integer, transmit_stage]
        stages = { 1 => :scheduled, 2 => :sent, 3 => :acknowledged }
        stage = stages[numbers[7]]
        stage && TransmitReport.new(id: numbers[6], stage: stage, time: numbers[0])
      end
    end

    # Receives up to `size` bytes, at least 1, of one datagram. The value is a `Datagram`.
    def receive_from(size)
      run('receive_from', size: size) do |_, _, (data, truncated, sender, details)|
        Datagram.new(data: data, sender: sender && Addresses.from(sender), truncated: truncated,
                     details: DatagramDetails.from(details))
      end
    end

    # Sends copies of 1 to 16 open files and a byte over a connected Unix-domain socket. The files stay
    # open here. Both sides then share the position of a file, and whether a socket or pipe waits.
    def send_files(files, marker = 0)
      raise Error, :invalid_input unless (0..255).cover?(marker)

      numbers = files.map(&:number)
      @engine.start(->(*) {}) { |native, tag| native.send_files(@file.number, marker, numbers, tag) }
    end

    # Receives one byte and up to `most` files that were sent with it, at most 16. The value is a
    # `ReceivedFiles`, or nil at the end of the connection. The engine needs room for `most` more files.
    # If more of them come, all are closed: :limit_reached. macOS and Solaris need the quirk
    # :recv_handles_late_cloexec.
    def receive_files(most = 16)
      run('receive_files', size: most) do |_, _, (marker, files)|
        marker && ReceivedFiles.new(marker: marker, files: files.map { |number| File.new(@engine, number) })
      end
    end

    # Sets an option of an IPv4 or IPv6 stream socket to a name: :congestion on Linux and FreeBSD, or
    # :tcp_stack on FreeBSD.
    def set_option_name(option, name)
      flags = Numbers.of(Numbers::NAME_OPTION, option)
      @engine.run('set_option_name', [@file.number, name], numbers: [0, 0, flags])
    end

    # Sets an option of a stream socket: :no_delay or :keep_alive to 0 or 1, or
    # :receive_buffer, :send_buffer, :ttl, :hop_limit, :type_of_service or :traffic_class. :linger with
    # 0 makes closing reset the connection, and nil undoes that. A system refuses an option that it
    # does not have:
    #
    # - :not_sent_low is the unsent bytes below which the socket is ready to write. Linux and
    #   Apple systems.
    # - :receive_low is the bytes that make the socket ready to read, at least 1. Not on Windows.
    # - :max_segment is the largest segment in bytes, at least 1. Not on Windows. Apple systems
    #   want a connected socket.
    # - :ack_frequency is the segments received before an acknowledgement. Windows, where version 11 takes only 1.
    # - :keep_alive_times is probe an idle connection: the milliseconds before the first probe,
    #   shifted left by 32 bits, plus those between probes. Windows.
    # - :busy_poll is the nanoseconds for which a receive polls the queue of the device. Linux.
    # - :prefer_busy_poll is prefer polling to interrupts: 0 or 1. Linux.
    # - :busy_poll_budget is the packets of one poll. Linux.
    # - :max_pacing_rate is the highest rate for sending in bytes per second, where 0xffffffff is
    #   no limit. Linux.
    # - :mark is the mark for routing. Linux.
    # - :priority is the priority in queues. Linux.
    # - :quick_ack is acknowledge at once: 0 or 1. The system may turn it off again. Linux.
    # - :user_timeout is the nanoseconds for which sent data may stay unacknowledged. 0 restores
    #   the default. Linux.
    # - :thin_linear_timeouts is retransmit thin streams at a constant interval: 0 or 1. Linux.
    # - :cork is hold back partial segments: 0 or 1. 0 sends them. Linux.
    # - :no_push is hold back partial segments: 0 or 1. Apple systems.
    # - :connect_timeout is the nanoseconds after which connecting fails, in whole seconds. 0
    #   restores the default. Apple systems.
    # - :service_type is what the traffic is for, a number of ServiceType. Apple systems.
    # - :user_cookie is a number that the firewall can match. FreeBSD.
    # - :vsock_buffer is the size of the buffer of a VM socket. Linux.
    # - :vsock_buffer_min is the smallest buffer of a VM socket. Linux.
    # - :vsock_buffer_max is the largest buffer of a VM socket. Linux.
    # - :vsock_connect_timeout is the nanoseconds for which connecting a VM socket waits. 0
    #   restores the default. Linux.
    def set_option(option, value)
      size = value || Numbers::LINGER_OFF
      raise Error, :invalid_input unless (0..Numbers::LINGER_OFF).cover?(size)

      flags = Numbers.of(Numbers::STREAM_OPTION, option)
      @engine.run('set_option', [@file.number, ''], numbers: [0, size, flags])
    end

    # Ends a direction of the connection: :receive, :send or :both.
    def shutdown(direction)
      run('shutdown', flags: Numbers.of(Numbers::SHUTDOWN, direction))
    end

    # The address of the socket, or nil for a Unix-domain socket without a name.
    def local_address
      address(false)
    end

    # The address of the peer. The error :not_connected means that there is none.
    def peer_address
      address(true)
    end

    # Closes the socket. The error :busy means that an operation still uses it.
    def close
      @file.close
    end

    private

    def send_datagram(name, data, address)
      family, port, number, bytes = address ? address.numbers : [nil, 0, 0, '']
      raise Error, :invalid_input unless [port, number].all? { |given| (0..0xffff_ffff).cover?(given) }

      flags = family ? Numbers.of(Numbers::FAMILY, family) : 0
      @engine.run(name, [@file.number, ''], [0, data], numbers: [port, number, flags], data: bytes)
    end

    def with_address(name, address)
      family, port, number, bytes = address.numbers
      run(name, offset: port, size: number, flags: Numbers.of(Numbers::FAMILY, family), data: bytes)
    end

    def address(peer)
      Addresses.from(@engine.address(@file.number, peer))
    end

    def run(name, offset: 0, size: 0, flags: 0, data: '', &result)
      limit = 0..0xffff_ffff
      raise Error, :invalid_input unless limit.cover?(offset) && limit.cover?(size)

      @engine.run(name, [@file.number, ''], numbers: [offset, size, flags], data: data, &result || ->(*) {})
    end
  end

  # Sockets of an engine.
  class Engine
    # Finds up to 16 addresses of a host, of the family :ipv4 or :ipv6 or of both. Each gets the port.
    # It needs the quirk :dns_may_block: a lookup that runs cannot be canceled.
    def resolve(host, port = 0, family: nil)
      raise Error, :invalid_input unless (0..0xffff_ffff).cover?(port)

      flags = family ? Numbers.of(Numbers::FAMILY, family) : 0
      run('resolve', [0, host], numbers: [port, 0, flags]) do |_, _, found|
        found.map { |raw| Addresses.from(raw) }
      end
    end

    # Creates a socket, which is the value. The families are :ipv4, :ipv6, :unix, :unix_abstract and
    # :vsock, the kinds :stream, :datagram and :sequenced, and the options :no_delay, :keep_alive,
    # :broadcast, :reuse_address or :share_port, and :ipv6_only or :dual_stack.
    #
    # `settings` has the options that `set_option` and `set_option_name` describe, and more that only a
    # new socket takes. They are set before anything else can use the socket, and if one fails there is
    # none. Times are in nanoseconds.
    #
    # - :keep_alive_idle: The nanoseconds before the first probe of an idle connection, rounded up
    #   to a second. It turns probes on, as do the next two.
    # - :keep_alive_interval: The nanoseconds between probes, rounded up to a second.
    # - :keep_alive_count: The probes without an answer that end a connection, at least 1.
    # - :fast_open: Send data with the first packet of a connection: 0 or 1.
    # - :segment_size: The bytes of each datagram that the system cuts a larger send into, from 1 to
    #   65535. Linux.
    # - :multicast_loop: Give this machine its own IPv4 multicast datagrams: 0 or 1.
    # - :multicast_loop_ipv6: Give this machine its own IPv6 multicast datagrams: 0 or 1.
    # - :multicast_ttl: The TTL of IPv4 multicast datagrams, up to 255.
    # - :multicast_hops: The hop limit of IPv6 multicast datagrams, up to 255.
    # - :multicast_interface: The interface that sends IPv4 multicast datagrams, as one of its
    #   addresses: 0x7f000001 is 127.0.0.1.
    # - :multicast_interface_ipv6: The interface that sends IPv6 multicast datagrams, as its index.
    # - :defer_accept: The nanoseconds for which a connection waits for data before it is accepted,
    #   rounded up to a second. Linux, FreeBSD and DragonFly, of which only Linux uses the time.
    # - :free_bind: Allow binding to an address that this machine does not have: 0 or 1. Some Unix
    #   systems.
    # - :transparent: Take connections for addresses of others: 0 or 1. Some Unix systems, with a
    #   privilege.
    # - :tcp_timestamps: Use the timestamps of TCP: 0 or 1. Windows.
    # - :processor: The processor that handles the connection: its number, plus its group shifted
    #   left by 32 bits, plus the NUMA node shifted left by 16 bits. Windows.
    # - :fail_on_icmp_error: End a connection attempt at the first ICMP error: 0 or 1. Windows.
    # - :random_port: Take a random free port: 0 or 1. Windows and Apple systems.
    # - :reuse_unicast_port: Take the local port as late as possible, so that connections can share
    #   it: 0 or 1. Windows.
    # - :port_scalability: Take free ports for each local address and not for all of them: 0 or 1.
    #   Windows.
    # - :incoming_cpu: Prefer this socket, among those that share its port, for packets that this
    #   processor received. Linux.
    # - :routing_table: The routing table. FreeBSD.
    # - :bound_interface: Use only the interface with this index. Apple systems.
    # - :share_with_user: Let other processes of the same user share the port: 0 or 1. Apple
    #   systems.
    # - :coalesce: Give several datagrams of one sender at once: 0 or 1. The segment size of the
    #   details then divides them. Linux.
    # - :report_hop_limit: Report the TTL or the hop limit of each datagram: 0 or 1.
    # - :report_traffic_class: Report the type of service or the traffic class of each datagram: 0
    #   or 1.
    # - :report_timestamp: Report when the system received each datagram: 0 or 1.
    # - :report_destination: Report the address and the interface where each datagram arrived: 0 or
    #   1. Unix systems.
    # - :transmit_reports: Report when each datagram was sent: 0 or 1. Linux.
    # - :transmit_clock: Take a time to send with each datagram: 1 for the time of day, 2 for the
    #   monotonic clock, 3 for the time since the start of the machine or 4 for TAI, plus 16 if it
    #   is the latest time, and 32 to report a missed one as an error of the socket. Linux.
    # - :device: The name of the only network interface to use, up to 15 bytes. Linux.
    #
    # `group` is a multicast group to join, an IPAddr, and an interface: 0 for one that the system takes,
    # else for IPv4 an address of it as a number, and for IPv6 its index.
    def socket(family, kind = :stream, *options, settings: {}, group: nil)
      numbers = [Numbers.of(Numbers::FAMILY, family), Numbers.of(Numbers::SOCKET, kind),
                 Numbers.flags(Numbers::SOCKET_OPTION, options)] #: numbers
      data = settings.map { |option, value| Numbers.setting(option, value) }
      data << Numbers.packed(4, group.last, group.first.to_s) if group
      run('socket', [0, ''], numbers: numbers, data: data.join.b) do |number, *|
        Socket.new(self, Integer(number))
      end
    end
  end
end
