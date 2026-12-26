# frozen_string_literal: true

require 'minitest/autorun'
require 'tmpdir'
require_relative '../lib/charon'

class SocketsTest < Minitest::Test
  HOME = Charon::IPAddress.new('::1', 0)

  def assert_kind(kind, &)
    assert_equal kind, assert_raises(Charon::Error, &).kind
  end

  def pair(engine, family, address)
    listener = engine.socket(family).value
    listener.bind(address).value
    listener.listen(8).value
    client = engine.socket(family).value
    client.connect(listener.local_address).value
    [listener, client, listener.accept.value]
  end

  def exchange(engine, client, server)
    sent = engine.supports?('Send') ? client.send_data('hello') : client.file.write('hello')
    assert_equal 5, sent.value
    assert_includes server.file.poll(:read).value, :read if engine.supports?('PollReady')
    assert_equal 'hello', server.receive(100).value
    client.shutdown(:send).value
    assert_empty server.receive(100).value
  end

  def test_ip
    Charon::Engine.open do |engine|
      listener, client, server = pair(engine, :ipv6, HOME)
      assert_equal '::1', listener.local_address.ip
      assert_equal client.local_address, server.peer_address
      exchange(engine, client, server)

      waiting = listener.accept
      waiting.cancel
      assert_kind(:canceled) { waiting.value }
      [server, client, listener].each(&:close)
    end
  end

  def test_unix
    Dir.mktmpdir do |base|
      Charon::Engine.open(quirks: [:unix_path_connect_may_block]) do |engine|
        address = Charon::UnixAddress.new("#{base}/s")
        listener, client, server = pair(engine, :unix, address)
        assert_equal address, listener.local_address
        assert_nil client.local_address
        exchange(engine, client, server)
      end
    end
  end

  def test_datagrams_names_and_options
    Charon::Engine.open(quirks: [:dns_may_block]) do |engine|
      found = engine.resolve('127.0.0.1').value.first
      assert_equal Charon::IPAddress.new('127.0.0.1', 0), found
      stream = engine.socket(:ipv4).value
      stream.set_option(:ttl, 9).value
      stream.set_option(:receive_low, 2).value
      assert_kind(:invalid_input) { stream.set_option_name(:congestion, '').value }
      if RUBY_PLATFORM.include?('linux')
        stream.set_option_name(:congestion, 'cubic').value
      else
        assert_kind(:unsupported) { stream.set_option_name(:tcp_stack, 'freebsd').value }
      end
      engine.socket(:ipv4, settings: { no_delay: 1, keep_alive_count: 4 }).value.close
      if RUBY_PLATFORM.include?('linux')
        engine.socket(:ipv4, settings: { device: 'lo' }).value.close
      else
        assert_kind(:unsupported) { engine.socket(:ipv4, settings: { device: 'lo' }).value }
      end
      [{ multicast_ttl: 256 }, { device: '' }, { no_delay: -1 }].each do |wrong|
        assert_kind(:invalid_input) { engine.socket(:ipv4, settings: wrong).value }
      end
      assert_kind(:invalid_input) { engine.socket(:ipv4, group: [IPAddr.new('10.1.2.3'), 0]).value }
      engine.socket(:ipv4, :datagram, group: [IPAddr.new('239.1.2.3'), 0x7f000001]).value.close
      stream.set_option(:linger, nil).value
      assert_kind(:invalid_input) { stream.set_option(:ttl, 256).value }

      socket = engine.socket(:ipv4, :datagram).value
      socket.bind(found).value
      own = socket.local_address
      socket.send_to('hello', own).value
      assert_equal Charon::Datagram.new(data: 'he', sender: own, truncated: true), socket.receive_from(2).value
      socket.connect(own).value
      socket.send_to('').value
      assert_empty socket.receive_from(2).value.data
    end
  end

  def test_zero_copy_sends
    Charon::Engine.open(quirks: [:copy_zero_copy_send]) do |engine|
      socket = engine.socket(:ipv4, :datagram).value
      socket.bind(Charon::IPAddress.new('127.0.0.1', 0)).value
      own = socket.local_address
      socket.send_to_zero_copy('to', own).value
      assert_equal 'to', socket.receive_from(9).value.data
      socket.connect(own).value
      socket.send_to_zero_copy('peer').value
      assert_equal 'peer', socket.receive_from(9).value.data
      assert_equal 5, socket.send_zero_copy('hello').value
      assert_equal 'hello', socket.receive_from(9).value.data
    end
  end

  def test_refusals
    Charon::Engine.open do |engine|
      socket = engine.socket(:ipv6, :stream, :reuse_address, :ipv6_only).value
      assert_kind(:not_connected) { socket.peer_address }
      assert_kind(:invalid_input) { engine.socket(:ipv5) }
      assert_kind(:invalid_input) { socket.shutdown(:neither) }
      [Charon::IPAddress.new('::1/64', 1), Charon::IPAddress.new('one', 1), Charon::IPAddress.new('::1', 65_536),
       Charon::VsockAddress.new(-1, 0), Charon::UnixAddress.new('a' * 109)].each do |address|
        assert_kind(:invalid_input) { socket.connect(address) }
      end
    end
  end
end
