# frozen_string_literal: true

require 'ipaddr'

module Charon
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

    def with_address(name, address)
      family, port, number, bytes = address.numbers
      run(name, offset: port, size: number, flags: Numbers.of(Numbers::FAMILY, family), data: bytes)
    end

    def address(peer)
      family, port, number, bytes = @engine.address(@file.number, peer)
      case Numbers::FAMILY.key(family)
      when :ipv4, :ipv6 then IPAddress.new(ip: IPAddr.new_ntoh(bytes).to_s, port: port, scope: number)
      when :unix then UnixAddress.new(path: bytes.force_encoding('filesystem'))
      when :unix_abstract then UnixAbstractAddress.new(name: bytes)
      when :vsock then VsockAddress.new(cid: number, port: port)
      end
    end

    def run(name, offset: 0, size: 0, flags: 0, data: '', &result)
      limit = 0..0xffff_ffff
      raise Error, :invalid_input unless limit.cover?(offset) && limit.cover?(size)

      @engine.run(name, [@file.number, ''], numbers: [offset, size, flags], data: data, &result || ->(*) {})
    end
  end

  # Sockets of an engine.
  class Engine
    # Creates a socket, which is the value. The families are :ipv4, :ipv6, :unix, :unix_abstract and
    # :vsock, the kinds :stream, :datagram and :sequenced, and the options :no_delay, :keep_alive,
    # :broadcast, :reuse_address or :share_port, and :ipv6_only or :dual_stack.
    def socket(family, kind = :stream, *options)
      numbers = [Numbers.of(Numbers::FAMILY, family), Numbers.of(Numbers::SOCKET, kind),
                 Numbers.flags(Numbers::SOCKET_OPTION, options)] #: numbers
      run('socket', [0, ''], numbers: numbers) { |number, *| Socket.new(self, Integer(number)) }
    end
  end
end
