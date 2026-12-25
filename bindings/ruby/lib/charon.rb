# frozen_string_literal: true

require_relative 'charon/error'
require_relative 'charon/native'
require_relative 'charon/operation'
require_relative 'charon/pending'

# Completion-based system calls. This binding is provisional.
module Charon
  # An open file. Close it. The engine closes it at the latest.
  class File
    def initialize(engine, number)
      @engine = engine
      @number = number
    end

    # Reads up to `size` bytes, from the file's own position if there is no offset. The value is a
    # binary string, and an empty one at the end of the file.
    def read(size, offset: nil)
      @engine.start(->(_, _, data) { data || ''.b }) do |native, tag|
        native.read(@number, offset, size, tag)
      end
    end

    # Writes a copy of `data`. The value is the number of bytes written, maybe fewer.
    def write(data, offset: nil)
      @engine.start(->(_, transferred, _) { transferred }) do |native, tag|
        native.write(@number, offset, data, tag)
      end
    end

    # Closes the file. The error :busy means that an operation still uses it.
    def close
      @engine.start(->(*) {}) { |native, tag| native.close_file(@number, tag) }.value
    end
  end

  # An engine on a thread of its own. Any thread may use it. It does not survive a fork.
  class Engine
    MODES = { read: 1, write: 2, create: 4, truncate: 8, exclusive: 16 }.freeze #: Hash[mode, Integer]
    private_constant :MODES

    # Yields an engine and closes it afterwards.
    def self.open(capacity: 256, workers: 4)
      engine = new(capacity: capacity, workers: workers)
      begin
        yield engine
      ensure
        engine.close
      end
    end

    # `capacity` is the most operations that run at once, and the most open files. `workers` is the
    # number of threads for calls that block.
    def initialize(capacity: 256, workers: 4)
      native, kind, os_code = Native.start(capacity, workers)
      raise Error.new(Error.kind(kind || 'Other'), os_code: os_code) unless native

      @native = native
      @pending = Pending.new
      pipe = IO.for_fd(@native.take_pipe, 'rb')
      @delivery = Thread.new(@pending, @native) { |pending, native| pending.deliver(native, pipe) }
      @delivery.name = 'charon'
      @delivery.report_on_exception = true
    end

    # Whether this engine can run an operation of charon, such as "Read".
    def supports?(operation)
      answer = @native.supports(operation)
      raise Error, :not_found if answer.nil?

      answer
    end

    # Ends after the time.
    def sleep(seconds)
      raise Error, :invalid_input unless seconds >= 0

      start(->(*) {}) { |native, tag| native.sleep(seconds.to_f, tag) }
    end

    # Opens a file and waits for that. The modes are :read, :write, :create, :truncate and
    # :exclusive. With a block, yields the file, closes it and returns what the block does.
    def open(path, *modes, &)
      flags = flags(modes.empty? ? [:read] : modes)
      opened = start(->(number, *) { File.new(self, Integer(number)) }) do |native, tag|
        native.open(path.to_s, flags, tag)
      end
      return opened.value unless block_given?

      closing(opened.value, &)
    end

    # Cancels what runs, waits for that, and closes the files. A second call does nothing.
    def close
      @native.shutdown
      @delivery.join
      nil
    end

    # Starts an operation. For `File`.
    # @api private
    def start(result, &call)
      Operation.new(@native, @pending, result) { |tag| call.call(@native, tag) }
    end

    private

    def flags(modes)
      modes.sum { |mode| MODES.fetch(mode) { raise Error, :invalid_input } }
    end

    def closing(file)
      yield file
    ensure
      file.close
    end
  end
end
