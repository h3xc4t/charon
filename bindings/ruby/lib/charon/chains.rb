# frozen_string_literal: true

module Charon
  # Operations of an engine that run one after another.
  class Engine
    # Runs the operations that the block starts one after another, and returns what the block does.
    #
    #   _, synced = engine.chain { [file.write('text', offset: 0), file.sync] }
    #   synced.value
    #
    # They start when the block ends, so do not wait for one inside it. Each starts once the one
    # before it has completed in full. If one fails, is canceled or moves less than asked, the later
    # ones fail with :canceled and have no effect. If the engine refuses one, this raises and nothing
    # starts.
    #
    # A chain has up to 64 operations on open files, sockets, devices, memory and words, or on paths.
    # What opens, closes or passes a file cannot be in it, nor streams, processes and computing.
    def chain(&)
      _, kind, os_code = @native.begin_chain
      raise Error.new(Error.kind(kind), os_code: os_code) if kind

      collect(&)
    end

    # Cancels the operation before it in a chain of two, unless that ends within the time.
    #
    # This one completes if the time ran out, and fails with :canceled if not. Only io_uring can do
    # this, and not for each operation: `File#sync` is one that it refuses.
    def deadline(seconds)
      raise Error, :invalid_input unless seconds >= 0

      start(->(*) {}) { |native, tag| native.deadline(seconds.to_f, tag) }
    end

    private

    def collect
      ended = false
      begin
        result = yield
        ended = true
        submit_chain
        result
      ensure
        @pending.refuse(@native.end_chain(false)[0], 'Canceled', 0) unless ended
      end
    end

    def submit_chain
      tags, kind, os_code = @native.end_chain(true)
      return unless kind

      @pending.refuse(tags, kind, os_code)
      raise Error.new(Error.kind(kind), os_code: os_code)
    end
  end
end
