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
      @abandoned = false
      # Nothing goes into it. Its end wakes everyone who waits.
      @ended = Thread::Queue.new
      # Before the start, because the completion may come before it returns.
      @tag = pending.add(self)
      # The number is 0 in a chain, whose operations get theirs later.
      @number, kind, os_code = start.call(@tag)
      return unless kind

      pending.remove(@tag)
      raise Error.new(Error.kind(kind), os_code: os_code)
    end

    def done?
      @ended.closed?
    end

    # Asks the engine to stop it. The value then tells what happened, because it may have ended
    # first.
    def cancel
      return if done?

      @number == 0 ? @native.cancel_tag(@tag) : @native.cancel(@number) # rubocop:disable Style/NumericPredicate -- or nil
    end

    # Waits up to `timeout` seconds, or without end. Returns whether it has ended.
    def wait(timeout = nil) # rubocop:disable Naming/PredicateMethod -- it does more than ask
      @ended.pop(timeout: timeout)
      done?
    end

    # Waits for the end and returns the result, or raises what went wrong. If something else ends
    # the wait, such as Thread#kill or the stop of a fiber, that cancels the operation.
    def value
      waited = false
      begin
        waited = wait
      ensure
        abandon unless waited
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
      discard if completion[2] || @abandoned
    end

    private

    # Nobody takes the value.
    def abandon
      @abandoned = true
      cancel
      # It may have ended just now.
      discard if done?
    end

    # Closes the files that it gave, and ends the child. A second time does nothing.
    def discard
      file = @completion[1]
      data = @completion[7]
      return end_child(data[1]) if data.is_a?(Array) && data[0] == 'child'

      files = file ? [file, data].grep(Integer) : received(data)
      files.each { |number| @native.close_file(number, 0) }
    end

    def end_child(number)
      @native.signal_child(number, 1)
      @native.file('wait_child', [number, ''], [0, ''], [0, 0, 0], '', 0)
    end

    # The files of a message, if that is what the data is.
    def received(data)
      return [] unless data.is_a?(Array) && data.size == 2 && data[0].is_a?(Integer)

      data[1]
    end
  end
end
