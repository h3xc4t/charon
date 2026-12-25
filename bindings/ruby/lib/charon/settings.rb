# frozen_string_literal: true

module Charon
  # The settings that `Engine.new` takes. The times are in seconds.
  #
  # - `capacity`: the most operations that run at once, and the most open files
  # - `workers`: the number of threads for calls that block
  # - `quirks`: what the engine may do that it refuses by default, such as :dns_may_block.
  #   docs/quirks.md of charon explains each
  # - `backends`: what the engine may use of what the system has, such as :linux_epoll, or none
  #   for all
  # - `ring_entries`: the submission entries of Linux io_uring
  # - `elastic_workers`: the number of threads that the engine may add under load
  # - `elastic_idle`: how long such a thread waits for work before it ends
  # - `release_grace`: the longest wait of `close` under :leak_unreleased_zero_copy
  # - `stream_buffers`: the buffers for `Socket#receive_stream` and `File#read_stream`, a power of
  #   two up to 32768. By default the engine has no such streams
  # - `stream_buffer_size`: the size of each, 4096 bytes by default
  module Settings
    NAMES = %i[capacity workers quirks backends ring_entries elastic_workers elastic_idle
               release_grace stream_buffers stream_buffer_size].freeze #: Array[Symbol]

    # Starts an engine of the native module, where 0 is the default.
    def self.start(settings)
      check(settings)
      counts = %i[capacity workers ring_entries stream_buffer_size].map { |name| positive(settings[name]) }
      times = %i[elastic_idle release_grace].map { |name| milliseconds(settings[name]) }
      extra = %i[elastic_workers stream_buffers].map { |name| settings.fetch(name, 0) }
      Native.start(counts, extra, times, names(settings[:quirks]), names(settings[:backends]))
    end

    def self.check(settings)
      unknown = settings.keys - NAMES
      raise ArgumentError, "unknown settings: #{unknown.join(', ')}" unless unknown.empty?
    end

    def self.names(given)
      (given || []).map(&:to_s)
    end

    # The native module takes the default for 0, so an explicit 0 must not get there.
    def self.positive(number)
      raise Error, :invalid_input if number&.zero?

      number || 0
    end

    def self.milliseconds(seconds)
      return 0 if seconds.nil?
      raise Error, :invalid_input if seconds.negative?

      [(seconds * 1000).ceil, 1].max
    end
  end
  private_constant :Settings
end
