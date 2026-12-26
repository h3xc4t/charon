# frozen_string_literal: true

require 'fileutils'
require 'minitest/autorun'
require 'pathname'
require 'tmpdir'
require_relative '../lib/charon'

class FilesTest < Minitest::Test
  FRESH = %i[write create exclusive].freeze

  def assert_kind(kind, &)
    assert_equal kind, assert_raises(Charon::Error, &).kind
  end

  # Not every system and file system has each operation.
  def optional
    yield.value
    true
  rescue Charon::Error => e
    assert_equal :unsupported, e.kind
    false
  end

  def test_vectored
    Dir.mktmpdir do |base|
      Charon::Engine.open do |engine|
        file = engine.open("#{base}/file", :read, :write, :create)
        assert_equal 6, file.write_vectored('one', 'two', offset: 0).value
        assert_equal ['onet', 'wo', ''], file.read_vectored(4, 9, 1, offset: 0).value
        assert_kind(:invalid_input) { file.write_vectored(*(['x'] * 17), offset: 0).value }
        assert_kind(:invalid_input) { file.read_vectored(offset: 0).value }

        assert_nil file.direct_alignment
        copied = optional do
          file.copy_range(file, 3, source_offset: 0, offset: 10).tap { |copy| assert_equal 3, copy.value }
        end
        assert_equal engine.supports?('CopyFileRange'), copied
        assert_equal 3, file.transfer(file, 3, source_offset: 0, offset: 10).value
        assert_kind(:invalid_input) { file.transfer(file, 3).value }
        file.close
        assert_kind(:bad_descriptor) { file.direct_alignment }
      end
    end
  end

  def test_a_failed_transfer_tells_what_is_lost
    Dir.mktmpdir do |directory|
      path = File.join(directory, 'file')
      FileUtils.touch(path)
      Charon::Engine.open(quirks: [:pool_may_wait]) do |engine|
        file = engine.open(path, :read)
        pipe = engine.pipe.value
        assert_equal 4, pipe.writer.write('gone').value
        error = assert_raises(Charon::Error) { file.transfer(pipe.reader, 4, offset: 0).value }
        assert_equal 0, error.transferred
        # A system that moves the bytes itself refuses before it takes them.
        if error.effect == :none
          assert_equal 0, error.lost
          assert_equal 'gone', pipe.reader.read(9).value
        else
          assert_equal [:partial_loss, 4], [error.effect, error.lost]
        end
      end
    end
  end

  def test_paths_start_at_an_open_directory
    Dir.mktmpdir do |base|
      Charon::Engine.open do |engine|
        engine.open(Pathname(base)) do |top|
          engine.create_directory(top.at('d')).value
          engine.open(top.at('a'), *FRESH) do |file|
            assert_kind(:already_exists) { engine.open(top.at('a'), *FRESH) }
            assert_kind(:not_a_directory) { engine.create_directory(file.at('b')).value }
            assert_kind(:invalid_input) { engine.open(top.at('a'), :rea) }
            file.truncate(12).value
            assert_kind(:invalid_input) { file.truncate(-1) }
            file.sync(data_only: true).value
            file.sync.value
          end
          found = engine.metadata(top.at('a')).value
          assert_equal [12, :file], [found.size, found.kind]
          assert_in_delta Time.now, found.modified, 60

          engine.rename(top.at('a'), top.at('b')).value
          engine.link(top.at('b'), top.at('c')).value
          engine.symlink('b', top.at('s')).value
          assert_equal :symlink, engine.metadata(top.at('s'), follow: false).value.kind
          %w[s b c].each { |name| engine.remove_file(top.at(name)).value }
          engine.remove_directory(top.at('d')).value
          assert_kind(:not_found) { engine.metadata(top.at('b')).value }
        end
      end
      assert_empty Dir.children(base)
    end
  end

  def test_locks_attributes_and_space
    Dir.mktmpdir do |base|
      path = File.join(base, 'file')
      Charon::Engine.open do |engine|
        one = engine.open(path, :read, :write, :create)
        two = engine.open(path, :read, :write)
        one.lock(wait: false).value
        assert_kind(:would_block) { two.lock(shared: true, wait: false).value }
        one.unlock.value
        two.lock(shared: true, wait: false).value

        optional { one.sync_range(:write) }
        optional { one.advise(:random) }
        optional { one.allocate(0, 4096, :reserve_keep_size) }
        if optional { one.set_attribute('user.charon', "a\0b") }
          assert_equal "a\0b", one.attribute('user.charon', 16).value
          assert_equal "a\0b", engine.attribute(path, 'user.charon', 16).value
          assert_kind(:already_exists) do
            engine.set_attribute(path, 'user.charon', '', mode: :create).value
          end
        end
      end
    end
  end

  # Closing the ends of a canceled pipe takes a moment.
  def pipe(engine)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 20
    begin
      engine.pipe.value
    rescue Charon::Error => e
      raise unless e.kind == :busy && Process.clock_gettime(Process::CLOCK_MONOTONIC) < deadline

      retry
    end
  end

  def test_pipes
    Charon::Engine.open(capacity: 4) do |engine|
      200.times do
        making = engine.pipe
        making.cancel
        making.value.close
      rescue Charon::Error => e
        raise unless %i[busy canceled].include?(e.kind)
      end
      one = pipe(engine)
      two = pipe(engine)
      assert_equal :busy, assert_raises(Charon::Error) { engine.pipe }.kind
      assert_equal 4, one.writer.write('pipe').value
      if engine.supports?('Splice')
        assert_equal 4, two.writer.tee(one.reader, 100).value
        assert_equal 4, two.writer.splice(one.reader, 100).value
        assert_equal 'pipepipe', two.reader.read(100).value
      else
        assert_equal :unsupported, assert_raises(Charon::Error) { two.writer.tee(one.reader, 100).value }.kind
        assert_equal 'pipe', one.reader.read(100).value
      end
      # Closing the pipe passes over this end.
      one.writer.close
      [one, two].each(&:close)
    end
  end

  def test_an_interrupted_open_gives_its_place_back
    Charon::Engine.open(capacity: 1) do |engine|
      200.times do |turn|
        opening = Thread.new do
          engine.open('.', &:number)
        rescue Charon::Error => e
          # The file of the turn before may still be closing.
          raise unless e.kind == :busy
        end
        Thread.pass if turn.even?
        opening.kill.join
      end
      # One that leaked would hold the place for ever.
      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 20
      begin
        engine.open('.').close
      rescue Charon::Error => e
        # The last file may close a moment later.
        raise unless e.kind == :busy && Process.clock_gettime(Process::CLOCK_MONOTONIC) < deadline

        retry
      end
    end
  end
end
