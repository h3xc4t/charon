# frozen_string_literal: true

module Charon
  # A path that starts at an open directory. `File#at` makes it.
  At = Data.define(:directory, :path)

  # What a file that was opened with :direct needs. The library aligns the memory itself. `offset`
  # divides each offset, `size` the size of each part, and `limit` is the most bytes of one operation
  # or nil.
  Alignment = Data.define(:offset, :size, :limit)

  # An open file or directory. Close it. The engine closes it at the latest.
  #
  # A range is an `offset` and a `size`, where 0 means up to the end.
  class File
    # The engine, and the number of the file there.
    # @api private
    attr_reader :engine, :number # @dynamic engine, number

    def initialize(engine, number)
      @engine = engine
      @number = number
    end

    # Uses the file as a socket, if it is one, such as one that `receive_files` gave. Close one of them.
    def socket
      Socket.new(@engine, @number)
    end

    # A path that starts at this directory.
    def at(path)
      At.new(directory: self, path: path)
    end

    # Reads up to `size` bytes, from the file's own position if there is no offset. The value is a
    # binary string, and an empty one at the end of the file.
    def read(size, offset: nil)
      @engine.start(->(_, _, data) { data || ''.b }) do |native, tag|
        native.read(@number, offset, size, tag)
      end
    end

    # Reads a pipe or a device with one operation until its end, and yields each piece. It needs the
    # setting `stream_buffers`. Leaving the block early loses what has arrived. Without a block it
    # returns an Enumerator.
    def read_stream
      return enum_for(:read_stream) unless block_given?

      @engine.stream('read_stream', @number) { |_, data| yield data || ''.b }
    end

    # Writes a copy of `data`. The value is the number of bytes written, maybe fewer.
    def write(data, offset: nil)
      @engine.start(->(_, transferred, _) { transferred }) do |native, tag|
        native.write(@number, offset, data, tag)
      end
    end

    # Reads into parts of these sizes, filled from first to last. There are 1 to 16 of them, none of
    # them 0. The parts after the end of the file are empty.
    def read_vectored(*sizes, offset: nil)
      @engine.start(->(_, _, parts) { parts || [] }) do |native, tag|
        native.read_vectored(@number, offset, sizes, tag)
      end
    end

    # Writes a copy of 1 to 16 parts, none of them empty, from first to last. The value is the number
    # of bytes written, maybe fewer.
    def write_vectored(*parts, offset: nil)
      @engine.start(->(_, transferred, _) { transferred }) do |native, tag|
        native.write_vectored(@number, offset, parts, tag)
      end
    end

    # Copies up to `size` bytes from another file of the same engine inside the system. The value is
    # how many; 0 is the end of that file. Linux and FreeBSD only.
    def copy_range(source, size, source_offset: nil, offset: nil)
      raise Error, :invalid_input unless source.engine.equal?(@engine)

      @engine.start(->(_, transferred, _) { transferred }) do |native, tag|
        native.copy_range([source.number, source_offset], [@number, offset], size, tag)
      end
    end

    # Moves up to `size` bytes from another file of the same engine inside the system. The value is
    # how many; 0 is the end of the input. One of the two is a pipe, which has no offset. It waits
    # while the input is empty or the output is full. Linux only.
    def splice(source, size, source_offset: nil, offset: nil)
      raise Error, :invalid_input unless source.engine.equal?(@engine)

      @engine.start(->(_, transferred, _) { transferred }) do |native, tag|
        native.splice([source.number, source_offset], [@number, offset], size, tag)
      end
    end

    # Moves up to `size` bytes from another file of the same engine, by the best way that the system
    # has. Each of the two is a file, a pipe, a stream socket or a device. If the system cannot move
    # the bytes itself, they go through a buffer of the engine, at most 16 KiB of them at a time. A
    # file needs an offset and must not be open for direct I/O. A pipe, a socket or a device has no
    # offset. The value is how many were moved; 0 is the end of the input. If it is canceled or
    # fails, bytes that it took from a pipe, a socket or a device can be lost.
    def transfer(source, size, source_offset: nil, offset: nil)
      raise Error, :invalid_input unless source.engine.equal?(@engine)

      @engine.start(->(_, transferred, _) { transferred }) do |native, tag|
        native.transfer([source.number, source_offset], [@number, offset], size, tag)
      end
    end

    # Copies up to `size` bytes from one pipe to this one. They stay in the first. Otherwise it is
    # like `splice`.
    def tee(source, size)
      raise Error, :invalid_input unless source.engine.equal?(@engine)

      @engine.start(->(_, transferred, _) { transferred }) do |native, tag|
        native.tee(source.number, @number, size, tag)
      end
    end

    # Waits until a socket, pipe or device is ready for :read, :priority or :write. The value is an
    # array of what holds, which may also have :error and :hang_up.
    def poll(*interest)
      flags = Numbers.flags(Numbers::READY, interest)
      @engine.run('poll', [@number, ''], numbers: [0, 0, flags]) do |_, _, ready|
        names = Numbers::READY.filter_map { |name, flag| name if ready.anybits?(flag) }
        names #: Array[untyped]
      end
    end

    # What direct I/O on the file needs, or nil if it was opened without :direct.
    def direct_alignment
      offset, size, limit = @engine.direct_alignment(@number)
      Alignment.new(offset: offset, size: size, limit: limit.zero? ? nil : limit) if offset.positive?
    end

    # Writes the file through to storage. With `data_only`, metadata that reading the data does not
    # need may stay behind.
    def sync(data_only: false)
      run('sync', flags: data_only ? 1 : 0)
    end

    # Writes a range to storage. The steps are :wait_before, :write and :wait_after. It covers no
    # metadata, so the data may not survive a power failure.
    def sync_range(*steps, offset: 0, size: 0)
      run('sync_range', offset, size, flags: Numbers.flags(Numbers::SYNC, steps))
    end

    # Changes the space of a range, whose size must not be 0: :reserve, :reserve_keep_size,
    # :punch_hole or :zero.
    def allocate(offset, size, how = :reserve)
      run('allocate', offset, size, flags: Numbers.of(Numbers::ALLOCATE, how))
    end

    # Sets the length. What is added reads as zeros.
    def truncate(size)
      run('truncate', 0, size)
    end

    # Tells the system how a range will be used: :normal, :random, :sequential, :will_need,
    # :dont_need or :no_reuse.
    def advise(advice, offset: 0, size: 0)
      run('advise', offset, size, flags: Numbers.of(Numbers::ADVICE, advice))
    end

    # Locks a range, or the whole file without one, until `unlock` or until the file is closed. With
    # `wait: false` it fails with :would_block if another holds the lock.
    def lock(offset: 0, size: 0, shared: false, wait: true)
      run('lock', offset, size, flags: (shared ? 1 : 0) | (wait ? 0 : 2))
    end

    # Releases a lock, given as for `lock`.
    def unlock(offset: 0, size: 0)
      run('unlock', offset, size)
    end

    # Reads an extended attribute of up to `size` bytes.
    def attribute(name, size)
      @engine.attribute_of([@number, ''], name, size)
    end

    # Writes an extended attribute. The mode is :set, :create or :replace.
    def set_attribute(name, value, mode: :set)
      @engine.set_attribute_of([@number, ''], name, value, mode)
    end

    # Closes the file. The error :busy means that an operation still uses it.
    def close
      @engine.start(->(*) {}) { |native, tag| native.close_file(@number, tag) }.value
    end

    private

    def run(name, offset = 0, size = 0, flags: 0)
      raise Error, :invalid_input if offset.negative? || size.negative?

      @engine.run(name, [@number, ''], numbers: [offset, size, flags])
    end
  end

  # The ends of a pipe: `reader` and `writer`, which are files.
  Pipe = Data.define(:reader, :writer)
  class Pipe
    # @dynamic reader, writer

    # Closes the ends that are still open. The error :busy means that an operation uses one.
    def close
      close_end(reader)
    ensure
      close_end(writer)
    end

    private

    def close_end(file)
      file.close
    rescue Error => e
      raise unless e.kind == :bad_descriptor
    end
  end
end
