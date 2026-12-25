# frozen_string_literal: true

require 'minitest/autorun'
require 'tmpdir'
require_relative '../lib/charon'

class DevicesTest < Minitest::Test
  def with_file
    Dir.mktmpdir do |base|
      Charon::Engine.open do |engine|
        engine.open("#{base}/file", :read, :write, :create) { |file| yield engine, file }
      end
    end
  end

  def assert_refused(kind = nil, &)
    error = assert_raises(Charon::Error, &)
    assert_equal kind, error.kind if kind
  end

  def test_a_change_ends_a_watch
    with_file do |engine, file|
      if engine.supports?('WatchVnode')
        watch = file.watch(:write, :delete)
        file.write('new', offset: 0).value
        assert_equal [:write], watch.value
      else
        assert_refused(:unsupported) { file.watch(:write).value }
      end
    end
  end

  def test_a_file_is_no_serial_line
    with_file do |_, file|
      assert_refused { file.configure_serial(9600).value }
      assert_refused { file.discard_serial(:received, :unsent).value }
      assert_refused { file.make_exclusive.value }
      assert_refused { file.drain_serial.value }
      assert_refused { file.wait_serial(:cts).value }
      assert_refused { file.wait_fence.value }
      assert_refused(:invalid_input) { file.configure_serial(9600, data_bits: 4).value }
    end
  end

  def test_a_file_is_no_adapter
    with_file do |_, file|
      assert_refused { file.i2c_functions.value }
      assert_refused { file.select_i2c(8).value }
      assert_refused { file.transfer_smbus(:read_byte, 1).value }
      assert_refused(:invalid_input) { file.select_i2c(128).value }
      assert_refused(:invalid_input) { file.transfer_smbus(:send_byte, 0, 256).value }
      assert_refused(:invalid_input) { file.transfer_smbus(:read_word, 1, 1).value }
    end
  end

  # F_GETLK, and in struct flock the place of l_type with F_RDLCK, which becomes F_UNLCK.
  def test_a_command_changes_its_memory
    skip 'other systems have other numbers' unless RUBY_PLATFORM.match?(/linux|darwin/)
    get_lock, kind, shared = RUBY_PLATFORM.include?('linux') ? [5, 0, 0] : [7, 20, 1]
    lock = "\0".b * 32
    lock.setbyte(kind, shared)
    with_file do |_, file|
      memory = file.unsafe_fcntl(get_lock, lock).value.memory
      assert_equal [32, 2], [memory.bytesize, memory.getbyte(kind)]
    end
  end

  # The module is built without `charon_hazmat`.
  def test_commands_run_by_number
    get_flags = 3
    with_file do |_, file|
      flags = file.fcntl(get_flags).value
      assert_equal 2, flags & 3
      assert_equal Charon::RawResult.new(value: flags, memory: ''), file.unsafe_fcntl(get_flags).value
      assert_refused(:invalid_input) { file.fcntl(get_flags, 1).value }
      assert_refused(:invalid_input) { file.fcntl(0x8000_0000).value }
      [nil, -1, 'new'].each { |argument| assert_refused(:unsupported) { file.unsafe_ioctl(0, argument).value } }
      assert_refused(:unsupported) { file.unsafe_uring_command(0, "\0" * 16, 'new').value }
      assert_refused(:invalid_input) { file.unsafe_uring_command(0, 'short').value }
    end
  end

  def test_a_terminal_is_configured
    skip 'other systems refuse the controlling end' unless RUBY_PLATFORM.include?('linux')
    Charon::Engine.open(quirks: [:pool_may_wait]) do |engine|
      engine.open('/dev/ptmx', :read, :write) do |file|
        file.configure_serial(19_200, stop_bits: 2, flow: :software).value
        file.discard_serial(:received, :unsent).value
        file.make_exclusive.value
        file.make_exclusive(exclusive: false).value
        file.drain_serial.value
      end
    end
  end
end
