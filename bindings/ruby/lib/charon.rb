# frozen_string_literal: true

require_relative 'charon/error'
require_relative 'charon/native'
require_relative 'charon/numbers'
require_relative 'charon/file'
require_relative 'charon/operation'
require_relative 'charon/paths'
require_relative 'charon/pending'
require_relative 'charon/settings'
require_relative 'charon/socket'

# Completion-based system calls. This binding is provisional.
module Charon
  # An engine on a thread of its own. Any thread may use it. It does not survive a fork.
  class Engine
    # Yields an engine and closes it afterwards.
    def self.open(**settings) # steep:ignore DifferentMethodParameterKind
      engine = new(**settings)
      begin
        yield engine
      ensure
        engine.close
      end
    end

    # The settings are `capacity`, `workers`, `quirks`, `backends`, `ring_entries`,
    # `elastic_workers`, `elastic_idle` and `release_grace`. lib/charon/settings.rb tells about each.
    def initialize(**settings) # steep:ignore DifferentMethodParameterKind
      native, kind, os_code = Settings.start(settings)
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

    # Cancels what runs, waits for that, and closes the files. A second call does nothing.
    def close
      @native.shutdown
      @delivery.join
      nil
    end

    # The numbers of `File#direct_alignment`.
    # @api private
    def direct_alignment(file)
      found, kind, os_code = @native.direct_alignment(file)
      found || raise(Error.new(Error.kind(kind || 'Other'), os_code: os_code))
    end

    # The numbers of the address of a socket.
    # @api private
    def address(socket, peer)
      found, kind, os_code = @native.address(socket, peer)
      found || raise(Error.new(Error.kind(kind || 'Other'), os_code: os_code))
    end

    # Starts an operation. For `File`.
    # @api private
    def start(result, &call)
      Operation.new(@native, @pending, result) { |tag| call.call(@native, tag) }
    end
  end
end
