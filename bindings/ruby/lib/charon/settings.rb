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
  module Settings
    NAMES = %i[capacity workers quirks backends ring_entries elastic_workers elastic_idle
               release_grace].freeze #: Array[Symbol]

    # Starts an engine of the native module, where 0 is the default.
    def self.start(settings)
      check(settings.keys - NAMES)
      counts = %i[capacity workers ring_entries].map { |name| positive(settings[name]) }
      times = %i[elastic_idle release_grace].map { |name| milliseconds(settings[name]) }
      quirks = settings.fetch(:quirks, []).map(&:to_s)
      backends = settings.fetch(:backends, []).map(&:to_s)
      Native.start([*counts, settings.fetch(:elastic_workers, 0)], times, quirks, backends)
    end

    def self.check(unknown)
      raise ArgumentError, "unknown settings: #{unknown.join(', ')}" unless unknown.empty?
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
