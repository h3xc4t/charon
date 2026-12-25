# frozen_string_literal: true

require 'minitest/autorun'
require 'timeout'
require_relative '../lib/charon'

class StreamsTest < Minitest::Test
  HOME = Charon::IPAddress.new('127.0.0.1', 0)

  def assert_kind(kind, &)
    assert_equal kind, assert_raises(Charon::Error, &).kind
  end

  def listen(engine)
    listener = engine.socket(:ipv4).value
    listener.bind(HOME).value
    listener.listen(64).value
    listener
  end

  def connect(engine, listener, count)
    Array.new(count) do
      engine.socket(:ipv4).value.tap { |client| client.connect(listener.local_address).value }
    end
  end

  def write_all(socket, data)
    data = data.byteslice(socket.file.write(data).value..) until data.empty?
    socket.shutdown(:send).value
  end

  def test_all_items_in_order
    Charon::Engine.open(stream_buffers: 8, stream_buffer_size: 1024) do |engine|
      listener = listen(engine)
      # More than wait for the block.
      clients = connect(engine, listener, 40)
      servers = listener.accept_stream.first(40)
      # Nothing uses it any more.
      listener.close

      own = clients.first.local_address
      server = servers.find { |socket| socket.peer_address == own }
      sent = Array.new(200_000) { |index| index % 251 }.pack('C*')
      writing = Thread.new { write_all(clients.first, sent) }
      got = ''.b
      server.receive_stream do |data|
        got << data
        sleep 0.001 if (got.size % 5).zero?
      end
      writing.join
      assert_equal sent, got
    end
  end

  def test_the_end_of_a_thread_or_engine_ends_them
    engine = Charon::Engine.new(stream_buffers: 8)
    pipe = engine.pipe.value
    pipe.writer.write('pipe').value
    found = []
    assert_raises(Timeout::Error) do
      Timeout.timeout(0.1) { pipe.reader.read_stream { |data| found << data } }
    end
    assert_equal ['pipe'], found

    waiting = Thread.new { pipe.reader.read_stream { flunk } }
    Thread.pass until waiting.stop?
    waiting.kill.join
    waiting = Thread.new { assert_kind(:canceled) { pipe.reader.read_stream { flunk } } }
    Thread.pass until waiting.stop?
    engine.close
    waiting.join
    assert_kind(:closed) { pipe.reader.read_stream { flunk } }
  end

  def test_leaving_the_block_closes_what_arrived
    Charon::Engine.open do |engine|
      listener = listen(engine)
      clients = connect(engine, listener, 4)
      listener.accept_stream do |server|
        server.close
        # The others arrive.
        sleep 0.02
        break
      end
      assert_kind(:invalid_input) { listener.receive_stream { flunk } }
      listener.close
      clients.each { |client| assert_empty client.receive(1).value }
    end
  end
end
