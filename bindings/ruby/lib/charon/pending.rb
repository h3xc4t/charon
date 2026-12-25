# frozen_string_literal: true

module Charon
  # The operations and streams of one engine that have not ended, by tag.
  class Pending
    def initialize
      @lock = Mutex.new
      @next = 0
      @operations = {} #: Hash[Integer, Operation[untyped] | Stream]
    end

    def add(operation)
      @lock.synchronize do
        @next += 1
        @operations[@next] = operation
        @next
      end
    end

    def remove(tag)
      @lock.synchronize { @operations.delete(tag) }
    end

    # Ends operations of a chain that did not start.
    def refuse(tags, kind, os_code)
      tags.each { |tag| remove(tag)&.finish([tag, nil, kind, os_code, 'none', 0, 0, nil, false]) }
    end

    # Whose completion it is. After the last one it is forgotten.
    def owner(completion)
      tag = completion[0]
      return remove(tag) unless completion[8]

      @lock.synchronize { @operations[tag] }
    end

    # Passes completions on until the engine has ended. This is all that its thread does.
    def deliver(native, pipe)
      while pipe.read(1)
        while (completion = native.take)
          owner(completion)&.finish(completion)
        end
      end
      pipe.close
      left = @lock.synchronize { @operations.values.tap { @operations = {} } }
      # Nothing is left here, unless the engine broke.
      left.each { |operation| operation.finish([0, nil, 'Closed', 0, 'uncertain', 0, 0, nil, false]) }
    end
  end
  private_constant :Pending
end
