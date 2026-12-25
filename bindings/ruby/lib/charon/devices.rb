# frozen_string_literal: true

module Charon
  # What a file has if it is a device, and changes of a file.
  class File
    # Waits for :delete, :write, :extend, :attributes, :link or :rename of the file or directory.
    # The value is an array of what happened. :revoke always ends it. Linux needs io_uring, and
    # illumos and Solaris need the quirk :watch_misses_truncation. Windows takes only a directory,
    # and only changes of its entries and attributes.
    def watch(*changes)
      wait('watch', Numbers::CHANGE, changes)
    end

    # Waits for the work behind a `sync_file` of Linux, such as that of a GPU.
    def wait_fence
      run('fence_wait')
    end

    # Waits until a client opens the pipe of this server end. Windows only.
    def connect_pipe
      run('pipe_connect')
    end

    # Disconnects the client of this server end. What it did not read is lost. Windows only.
    def disconnect_pipe
      run('pipe_disconnect')
    end

    # Puts a serial line in raw mode with these settings. The parity is :none, :even or :odd, and the
    # flow control :none, :hardware or :software. If the system does not take all of them, it gets the
    # old ones back.
    def configure_serial(baud, data_bits: 8, parity: :none, stop_bits: 1, flow: :none)
      bytes = [data_bits, Numbers.of(Numbers::PARITY, parity), stop_bits, Numbers.of(Numbers::FLOW, flow)]
      raise Error, :invalid_input unless baud.positive? && bytes.all?(0..8)

      @engine.run('serial_configure', [@number, ''], numbers: [baud, 0, 0], data: bytes.pack('C4'))
    end

    # Discards bytes of a serial line that were not read, :received, or not sent, :unsent.
    def discard_serial(*queues)
      run('serial_discard', flags: Numbers.flags(Numbers::SERIAL_QUEUE, queues))
    end

    # Refuses further opens of a serial line, or allows them again.
    def make_exclusive(exclusive: true)
      run('serial_exclusive', flags: exclusive ? 1 : 0)
    end

    # Waits until a serial line has sent everything. This needs the quirk :pool_may_wait.
    def drain_serial
      run('serial_drain')
    end

    # Waits for an event of a serial line. The value is an array of what happened. Linux has :cts,
    # :dsr, :carrier and :ring, and needs the quirk :pool_may_wait. Windows also has :input,
    # :output_empty, :break and :error, and other systems have none.
    def wait_serial(*events)
      wait('serial_wait', Numbers::LINE_EVENT, events)
    end

    # Asks an I2C adapter of Linux for its functions, the bits `I2C_FUNC_*`.
    def i2c_functions
      @engine.run('i2c_functions', [@number, '']) { |_, _, answer| answer }
    end

    # Selects the device that later transfers go to, by its address from 0 to 127.
    def select_i2c(address)
      run('i2c_select', address)
    end

    # Runs an SMBus transfer with the selected device: :quick_read, :quick_write, :receive_byte,
    # :send_byte, :read_byte, :write_byte, :read_word or :write_word. The value is what it read. The
    # command and the value to write are 0 for a transfer that has none.
    def transfer_smbus(transfer, command = 0, value = 0)
      raise Error, :invalid_input if command.negative? || value.negative?

      numbers = [command, value, Numbers.of(Numbers::SMBUS, transfer)] #: [Integer, Integer, Integer]
      @engine.run('i2c_transfer', [@number, ''], numbers: numbers) { |_, _, answer| answer }
    end

    private

    def wait(name, numbers, wanted)
      flags = Numbers.flags(numbers, wanted)
      @engine.run(name, [@number, ''], numbers: [0, 0, flags]) do |_, _, found|
        names = numbers.filter_map { |one, flag| one if found.anybits?(flag) }
        names #: Array[untyped]
      end
    end
  end
end
