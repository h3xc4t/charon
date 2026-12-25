# frozen_string_literal: true

module Charon
  # The operations of an engine on a `Word`, and the servers of named pipes.
  #
  # A `Word` is a number from 0 to 4294967295 that operations wait on, made by `Word.new(number)`. It
  # belongs to no engine. `value` reads it, `value=` changes it, and `add` adds in one step and returns
  # what it was before. They wake nobody: call `wake_word` after them.
  class Engine
    # Waits until `wake_word` wakes the operation. Look at the word again afterwards. It fails with
    # :would_block if the word is not `expected`, so a change just before is not missed.
    #
    # Without io_uring this needs the quirk :pool_may_wait. Then each wait occupies a worker, a
    # cancellation cannot end it once it runs, and `close` waits until it is woken.
    def wait_word(word, expected)
      start(->(*) {}) { |native, tag| native.word_wait(word, expected, tag) }
    end

    # Wakes up to `most` waits for the word, the oldest first. The value is how many it woke.
    def wake_word(word, most = 1)
      start(->(_, _, woken) { woken }) { |native, tag| native.word_wake(word, most, tag) }
    end

    # Creates a server end of the named pipe `name`, such as `\\.\pipe\name`. Windows only.
    #
    # The modes are :read, :write and :exclusive, which fails if the pipe exists. By default it reads
    # and writes. Each server end serves one client at a time: `File#connect_pipe` waits for one, and
    # `File#disconnect_pipe` ends it. Clients of other computers are refused, but every user of this
    # one can read.
    def pipe_server(name, *modes)
      both = !modes.intersect?(%i[read write])
      number, kind, os_code = @native.pipe_server(name, both || modes.include?(:read), both || modes.include?(:write),
                                                  modes.include?(:exclusive))
      raise Error.new(Error.kind(kind), os_code: os_code) if kind

      File.new(self, Integer(number))
    end
  end
end
