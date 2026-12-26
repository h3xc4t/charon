# frozen_string_literal: true

require 'async'
require 'minitest/autorun'
require 'open3'
require 'rbconfig'
require 'tmpdir'
require_relative '../lib/charon'

class EngineTest < Minitest::Test
  HOUR = 3600
  LIMIT = 20

  def assert_kind(kind, &)
    error = assert_raises(Charon::Error, &)
    assert_equal kind, error.kind
    error
  end

  def test_files
    Dir.mktmpdir do |directory|
      path = File.join(directory, 'file')
      Charon::Engine.open do |engine|
        assert engine.supports?('Read')
        assert_kind(:not_found) { engine.supports?('read') }
        refute_equal 0, assert_kind(:not_found) { engine.open(path) }.os_code
        assert_kind(:invalid_input) { engine.open(path, :append) }
        file = engine.open(path, :read, :write, :create, :exclusive)
        input = +'carried across'
        written = file.write(input, offset: 0)
        # The binding has copied it.
        input.clear
        assert_equal 14, written.value
        read = file.read(100, offset: 8).value
        assert_equal 'across', read
        assert_equal Encoding::BINARY, read.encoding
        assert_equal '', file.read(100, offset: 1000).value
        assert_equal 0, file.write('', offset: 0).value
        file.close
        assert_kind(:bad_descriptor) { file.close }
        assert_kind(:bad_descriptor) { file.read(1, offset: 0) }
        assert_equal 'carried', engine.open(path) { |again| again.read(7, offset: 0).value }
      end
    end
  end

  def test_a_cancel_races_with_the_end
    Charon::Engine.open(capacity: 1) do |engine|
      200.times do |turn|
        sleeping = engine.sleep(turn / 1_000_000.0)
        sleeping.cancel
        begin
          sleeping.value
        rescue Charon::Error => e
          assert_equal :canceled, e.kind
        end
        # Its place is free again.
        engine.sleep(0).value
      end
    end
  end

  def test_cancel_and_limits
    Charon::Engine.open(capacity: 1) do |engine|
      long = engine.sleep(HOUR)
      assert_kind(:busy) { engine.sleep(0) }
      refute long.wait(0.01)
      long.cancel
      assert_equal :none, assert_kind(:canceled) { long.value }.effect
      long.cancel
      assert_kind(:invalid_input) { engine.sleep(-1) }
      assert_kind(:invalid_input) { engine.sleep(Float::NAN) }
    end
    assert_kind(:invalid_input) { Charon::Engine.new(capacity: 0) }
  end

  def test_settings
    backends = %i[linux_epoll darwin_kqueue bsd_kqueue win_iocp]
    Charon::Engine.open(quirks: %i[dns_may_block pool_may_wait], backends: backends, ring_entries: 8,
                        elastic_workers: 2, elastic_idle: 0.001, release_grace: 1) do |engine|
      # Only the workers and io_uring can open a file.
      assert_kind(:unsupported) { engine.open('.') }
    end
    assert_kind(:invalid_input) { Charon::Engine.new(quirks: [:none]) }
    assert_kind(:invalid_input) { Charon::Engine.new(backends: [:none]) }
    assert_kind(:invalid_input) { Charon::Engine.new(elastic_idle: -1) }
    assert_raises(ArgumentError) { Charon::Engine.new(size: 1) }
  end

  def test_the_end_of_a_waiting_thread_cancels
    Charon::Engine.open(capacity: 1) do |engine|
      long = engine.sleep(HOUR)
      waiting = Thread.new { long.value }
      Thread.pass until waiting.stop?
      waiting.kill.join
      assert long.wait(LIMIT)
      engine.sleep(0).value
    end
  end

  def test_close_ends_what_runs
    engine = Charon::Engine.new
    long = engine.sleep(Float::INFINITY)
    Array.new(4) { Thread.new { engine.close } }.each(&:join)
    assert_kind(:canceled) { long.value }
    assert_kind(:closed) { engine.sleep(0) }
    assert_kind(:closed) { engine.open(__FILE__) }
  end

  def test_other_threads_run_while_one_waits
    Charon::Engine.open do |engine|
      threads = Array.new(8) { Thread.new { Array.new(100) { engine.sleep(0.0001).value } } }
      threads.each(&:join)
      long = engine.sleep(HOUR)
      waiter = Thread.new { long.wait }
      count = 0
      count += 1 while count < 100_000
      long.cancel
      assert waiter.join(LIMIT)
    end
  end

  def test_a_wait_suspends_only_its_fiber
    Charon::Engine.open do |engine|
      order = []
      Sync do |task|
        slow = task.async { engine.sleep(0.05).value.then { order << :slow } }
        fast = task.async { engine.sleep(0.01).value.then { order << :fast } }
        [slow, fast].each(&:wait)
        long = engine.sleep(HOUR)
        waiting = task.async { long.value }
        waiting.stop
        assert_kind(:canceled) { long.value }
        engine.open(__FILE__) { |file| refute_empty file.read(1, offset: 0).value }
      end
      assert_equal %i[fast slow], order
    end
  end

  def test_garbage_collection
    Charon::Engine.open do |engine|
      GC.stress = true
      begin
        3.times { engine.sleep(0).value }
        engine.open(__FILE__) { |file| assert_equal 10, file.read(10, offset: 0).value.size }
      ensure
        GC.stress = false
      end
    end
    # An engine that nobody closed ends with the program, or with the garbage.
    20.times { Charon::Engine.new.sleep(HOUR) }
    GC.start
  end

  def test_a_program_may_end_while_an_operation_runs
    library = File.expand_path('../lib/charon', __dir__)
    program = "require #{library.dump}; Charon::Engine.new.sleep(3600); print 'end'"
    output, status = Open3.capture2e(RbConfig.ruby, '-w', '-e', program)
    assert_equal ['end', true], [output, status.success?]
  end
end
