# frozen_string_literal: true

require 'minitest/autorun'
require 'rbconfig'
require 'timeout'
require_relative '../lib/charon'

# Each child is this Ruby.
class ProcessesTest < Minitest::Test
  REPORT = 'p ARGV, ENV.fetch("CHARON_TEST"), Dir.pwd, $stdin.read; exit 7'

  def assert_kind(kind, &)
    assert_equal kind, assert_raises(Charon::Error, &).kind
  end

  def with_engine(&)
    Timeout.timeout(20) { Charon::Engine.open(&) }
  end

  def sleeper(engine, reader)
    engine.spawn(RbConfig.ruby, '-e', '$stdin.read', inherit_environment: true, stdin: reader)
  end

  def test_a_child_gets_what_it_is_given
    with_engine do |engine|
      to = engine.pipe.value
      back = engine.pipe.value
      directory = File.realpath(Dir.pwd)
      child = engine.spawn(RbConfig.ruby, '-e', REPORT, '', 'two words',
                           environment: { 'CHARON_TEST' => 'a=b' }, inherit_environment: true,
                           directory: directory, stdin: to.reader, stdout: back.writer,
                           stderr: back.writer).value
      refute_equal Process.pid, child.pid
      assert_kind(:bad_descriptor) { to.reader.close }
      to.writer.write('hello').value
      to.writer.close
      report = +''
      until (part = back.reader.read(4096).value).empty?
        report << part
      end
      expected = [['', 'two words'], 'a=b', directory, 'hello'].map(&:inspect)
      assert_equal expected, report.lines(chomp: true)
      assert_equal Charon::Exit.new(code: 7, signal: nil), child.wait(observe: true).value
      assert_equal Charon::Exit.new(code: 7, signal: nil), child.wait.value
      assert_kind(:bad_descriptor) { child.kill }
    end
  end

  def test_a_child_can_be_ended_after_some_time
    with_engine do |engine|
      child = sleeper(engine, engine.pipe.value.reader).value
      waiting = child.wait
      refute waiting.wait(0.01)
      assert_kind(:busy) { child.kill }
      waiting.cancel
      child.kill
      assert_kind(:canceled) { waiting.value }
      assert_equal Charon::Exit.new(code: nil, signal: 9), child.wait.value
    end
  end

  def test_a_child_that_nobody_takes_is_ended
    with_engine do |engine|
      pipe = engine.pipe.value
      spawning = sleeper(engine, pipe.reader)
      # What the end of a waiting thread does.
      spawning.send(:abandon)
      error = assert_raises(Charon::Error) { loop { pipe.writer.write('x').value } }
      assert_equal :broken_pipe, error.kind
    end
  end

  def test_refusals
    with_engine do |engine|
      missing = File.join(Dir.pwd, 'no such program')
      assert_kind(:not_found) { engine.spawn(missing).value }
      assert_kind(:invalid_input) { engine.spawn(missing, "\0") }
      assert_kind(:invalid_input) { engine.spawn(missing, environment: { 'a=b' => '' }) }
      assert_raises(ArgumentError) { engine.spawn(missing, input: nil) }
      child = sleeper(engine, engine.pipe.value.reader).value
      child.signal(:terminate)
      assert_equal 15, child.wait.value.signal
    end
  end
end
