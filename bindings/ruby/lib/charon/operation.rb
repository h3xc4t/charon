# frozen_string_literal: true

module Charon
  # An accepted operation.
  #
  # Waiting suspends the fiber if the thread has a Fiber::Scheduler, and the thread otherwise.
  class Operation
    # Yields the tag to start it. The block returns what the native module answers.
    def initialize(native, pending, result, &start)
      @native = native
      @result = result
      # Nothing goes into it. Its end wakes everyone who waits.
      @ended = Thread::Queue.new
      # Before the start, because the completion may come before it returns.
      tag = pending.add(self)
      @number, kind, os_code = start.call(tag)
      return unless kind

      pending.remove(tag)
      raise Error.new(Error.kind(kind), os_code: os_code)
    end

    def done?
      @ended.closed?
    end

    # Asks the engine to stop it. The value then tells what happened, because it may have ended
    # first.
    def cancel
      @native.cancel(@number) unless done?
    end

    # Waits up to `timeout` seconds, or without end. Returns whether it has ended.
    def wait(timeout = nil) # rubocop:disable Naming/PredicateMethod -- it does more than ask
      @ended.pop(timeout: timeout)
      done?
    end

    # Waits for the end and returns the result, or raises what went wrong. If something else ends
    # the wait, such as Thread#kill or the stop of a fiber, that cancels the operation.
    def value
      begin
        wait
      ensure
        # This does nothing unless the wait was cut short.
        cancel
      end
      _, file, kind, os_code, effect, transferred, lost, data = @completion
      return @result.call(file, transferred, data) unless kind

      raise Error.new(Error.kind(kind), os_code: os_code, effect: effect.to_sym,
                                        transferred: transferred, lost: lost)
    end

    # For the thread that delivers.
    def finish(completion)
      @completion = completion
      @ended.close
    end
  end
end
