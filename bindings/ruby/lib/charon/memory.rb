# frozen_string_literal: true

module Charon
  # Address space that `Engine#reserve` reserved, in granules of one size.
  #
  # A granule is a buffer that the engine keeps. While an operation uses it, others raise an error of
  # the kind :busy. The address space stays until the engine is closed.
  class Memory
    CURRENT_POSITION = 0xffff_ffff_ffff_ffff
    private_constant :CURRENT_POSITION

    def initialize(engine, number)
      @engine = engine
      @number = number
    end

    # Puts memory behind granules that have nothing behind them. It reads as zero. Except on Linux and
    # Windows this needs the quirk :lazy_commit.
    def commit(first, count = 1)
      run('commit', first, count)
    end

    # Takes the memory of granules away. Their bytes are lost. Except on Linux and Windows this needs
    # the quirk :decommit_may_lose_granules.
    def decommit(first, count = 1)
      run('decommit', first, count)
    end

    # Maps a file into granules that were reserved with `files`. What is read into them changes the
    # file, which is open to read and write. The offset is a multiple of the size of a page, and of
    # 65536 on Windows. Except on Linux and Windows this needs the quirk :map_may_lose_granules.
    def map(file, offset, first, count = 1)
      run('map', first, count, from: [file.number, offset])
    end

    # Takes a file out of granules. The quirk is that of `map`.
    def unmap(first, count = 1)
      run('unmap', first, count)
    end

    # Tells the system how a granule will be used: :will_need, :dont_need, after which it reads as
    # zero, :cold, :page_out, :populate_read, :populate_write, :huge_pages or :no_huge_pages. macOS and
    # the BSDs have only :will_need.
    def advise(granule, advice)
      run('advise_memory', granule, Numbers.of(Numbers::MEMORY_ADVICE, advice))
    end

    # Copies a string to the start of a granule that has memory. The value is the number of bytes.
    def write(granule, data)
      run('write_memory', granule, data: data) { |_, count| count }
    end

    # Copies the first bytes of a granule that has memory.
    def read(granule, size)
      run('read_memory', granule, size) { |_, _, data| data || '' }
    end

    # Reads from a file into a granule, at most until the end of the granule. The value is the number
    # of bytes. 0 is the end of the file.
    def read_file(granule, file, offset: nil)
      run('read_to_memory', granule, from: [file.number, offset || CURRENT_POSITION]) { |_, count| count }
    end

    # Writes the first bytes of a granule to a file. The value is how many, maybe fewer.
    def write_file(granule, size, file, offset: nil)
      run('write_from_memory', granule, size, from: [file.number, offset || CURRENT_POSITION]) { |_, count| count }
    end

    private

    def run(name, granule, size = 0, from: [0, 0], data: '', &result)
      file, offset = from
      raise Error, :invalid_input if [granule, size, offset].any?(&:negative?) || granule > 0xffff_ffff

      @engine.run(name, [file, ''], [@number, ''], numbers: [offset, size, granule], data: data, &result || ->(*) {})
    end
  end

  class Engine
    # Reserves address space for `count` granules of `granule` bytes. It takes no memory yet. The value
    # is a `Memory`.
    #
    # `granule` is a power of two and at least a page of the system; on Windows at least 65536 for
    # files. With `files` the granules are for `Memory#map`, and only the system reads and writes them:
    # `Memory#read` and `write` refuse them. An engine has at most 16 reservations.
    def reserve(granule, count, files: false)
      raise Error, :invalid_input if granule.negative? || !(0..0xffff_ffff).cover?(count)

      number, kind, os_code = @native.reserve(granule, count, files ? 1 : 0)
      raise Error.new(Error.kind(kind), os_code: os_code) if kind

      Memory.new(self, Integer(number))
    end
  end
end
