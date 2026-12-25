# frozen_string_literal: true

module Charon
  # An accepted operation with several completions, for one `each`.
  class Stream
    # How many items wait for the block before the engine stops the stream.
    WINDOW = 16

    # Yields the tag to start it. The block returns what the native module answers.
    def initialize(native, pending, &start)
      @native = native
      @abandoned = false
      @items = Thread::Queue.new
      # Nothing goes into it. The end wakes who waits.
      @ended = Thread::Queue.new
      # Before the start, because the first item may come before it returns.
      tag = pending.add(self)
      @number, kind, os_code = start.call(tag)
      return unless kind

      pending.remove(tag)
      raise Error.new(Error.kind(kind), os_code: os_code)
    end

    # Yields the number of the file and the data of each item. However the block is left, the
    # operation has ended afterwards, and the files that the block did not get are closed.
    def each
      taken = 0
      while (item = take)
        yield item[1], item[7]
        taken += 1
        @native.credit(@number, WINDOW / 2) if (taken % (WINDOW / 2)).zero?
      end
    ensure
      abandon
    end

    # For the thread that delivers.
    def finish(completion)
      @items << completion
      discard if @abandoned
      @ended.close unless completion[8]
    end

    private

    # The next item, or nil at the end.
    def take
      item = @items.pop #: completion
      return (item if item[8]) unless item[2]

      raise failure(item)
    end

    def failure(item)
      _, _, kind, os_code, effect, transferred, lost = item
      Error.new(Error.kind(kind || 'Other'), os_code: os_code, effect: effect.to_sym,
                                             transferred: transferred, lost: lost)
    end

    # From here on each item is discarded, here or by the thread that delivers.
    def abandon
      @abandoned = true
      @native.cancel(@number) unless @ended.closed?
      discard
      @ended.pop
    end

    def discard
      loop do
        file = @items.pop(true)[1]
        @native.close_file(file, 0) if file
      end
    rescue ThreadError
      # Nothing is left.
    end
  end
  private_constant :Stream
end
