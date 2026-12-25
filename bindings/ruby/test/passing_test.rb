# frozen_string_literal: true

require 'fileutils'
require 'minitest/autorun'
require 'timeout'
require_relative '../lib/charon'

class PassingTest < Minitest::Test
  # A relative path, because the system limits its length.
  ADDRESS = Charon::UnixAddress.new('passing.socket')
  QUIRKS = %i[recv_handles_late_cloexec unix_path_connect_may_block].freeze

  def assert_kind(kind, &)
    assert_equal kind, assert_raises(Charon::Error, &).kind
  end

  def with_pair
    Charon::Engine.open(quirks: QUIRKS) do |engine|
      FileUtils.rm_f(ADDRESS.path)
      listener = engine.socket(:unix).value
      client = engine.socket(:unix).value
      listener.bind(ADDRESS).value
      listener.listen.value
      client.connect(ADDRESS).value
      FileUtils.rm(ADDRESS.path)
      yield engine, client, listener.accept.value
    end
  end

  def test_files_and_sockets_arrive
    with_pair do |engine, client, server|
      pipe = engine.pipe.value
      client.send_files([pipe.writer, client.file], 200).value
      pipe.writer.close
      received = server.receive_files.value
      assert_equal 200, received.marker
      writer, copy = received.files
      assert_equal 5, writer.write('hello').value
      assert_equal 'hello', pipe.reader.read(9).value
      copy.socket.tap { |socket| socket.shutdown(:send).value }.close
      assert_empty server.receive(9).value
      writer.close
      assert_empty pipe.reader.read(9).value
      assert_nil server.receive_files.value
    end
  end

  def test_refusals
    with_pair do |_, client, server|
      client.send_files([client.file] * 2).value
      assert_kind(:limit_reached) { server.receive_files(1).value }
      assert_kind(:invalid_input) { client.send_files([]) }
      assert_kind(:invalid_input) { client.send_files([client.file], 256) }
      assert_kind(:invalid_input) { server.receive_files(17) }
    end
  end

  def test_files_that_nobody_takes_are_closed
    with_pair do |engine, client, server|
      pipe = engine.pipe.value
      receiving = server.receive_files
      waiting = Thread.new { receiving.value }
      Thread.pass until waiting.stop?
      waiting.kill.join
      client.send_files([pipe.writer]).value
      pipe.writer.close
      # If the receive was canceled first, the message goes with the socket.
      Timeout.timeout(20) { receiving.wait }
      server.close
      assert_empty pipe.reader.read(1).value
    end
  end
end
