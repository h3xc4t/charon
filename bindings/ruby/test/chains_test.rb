# frozen_string_literal: true

require 'minitest/autorun'
require 'tmpdir'
require_relative '../lib/charon'

class ChainsTest < Minitest::Test
  def with_file
    Dir.mktmpdir do |directory|
      path = File.join(directory, 'file')
      Charon::Engine.open do |engine|
        file = engine.open(path, :read, :write, :create)
        yield engine, file, path
        file.close
      end
    end
  end

  def assert_fails(kind, &)
    assert_equal kind, assert_raises(Charon::Error, &).kind
  end

  def test_a_chain_runs_in_order
    with_file do |engine, file|
      first, later, synced, read = engine.chain do
        [file.write('first', offset: 0), file.write('later', offset: 0), file.sync, file.read(10, offset: 0)]
      end
      assert_equal 'later', read.value
      assert_equal [5, 5], [first.value, later.value]
      assert_nil synced.value
    end
  end

  def test_a_failure_ends_the_later_operations
    with_file do |engine, file, path|
      reader = engine.open(path, :read)
      refused, later = engine.chain { [reader.write('no', offset: 0), file.write('no', offset: 0)] }
      refute_equal :canceled, assert_raises(Charon::Error) { refused.value }.kind
      assert_fails(:canceled) { later.value }
      assert_empty File.binread(path)
      reader.close
    end
  end

  def test_a_refused_chain_starts_nothing
    with_file do |engine, file, path|
      write = nil
      refused = lambda do
        write = file.write('no', offset: 0)
        engine.pipe
      end
      assert_fails(:unsupported) { engine.chain(&refused) }
      assert_fails(:unsupported) { write.value }
      broken = lambda do
        write = file.write('no', offset: 0)
        raise KeyError
      end
      assert_raises(KeyError) { engine.chain(&broken) }
      assert_fails(:canceled) { write.value }
      assert_empty File.binread(path)
      assert_equal 3, file.write('yes', offset: 0).value
    end
  end

  def test_an_operation_of_a_chain_can_be_canceled
    with_file do |engine, file|
      sleep, write = engine.chain { [engine.sleep(3600), file.write('no', offset: 0)] }
      sleep.cancel
      assert_fails(:canceled) { sleep.value }
      assert_fails(:canceled) { write.value }
    end
  end

  def test_a_deadline_bounds_one_operation
    Charon::Engine.open do |engine|
      start = -> { engine.chain { [engine.sleep(3600), engine.deadline(0.005)] } }
      next assert_fails(:unsupported, &start) unless engine.supports?('LinkTimeout')

      sleep, deadline = start.call
      assert_nil deadline.value
      assert_fails(:canceled) { sleep.value }
    end
  end
end
