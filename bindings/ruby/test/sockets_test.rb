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
