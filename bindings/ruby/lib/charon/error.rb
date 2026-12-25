# frozen_string_literal: true

module Charon
  # A failure, with what the operation did before it.
  class Error < StandardError
    # @dynamic kind, os_code, effect, transferred, lost

    # What failed, alike on every system, such as :not_found, :busy, :canceled or :closed.
    attr_reader :kind
    # The code of the system, or 0.
    attr_reader :os_code
    # What the operation did: :none, :partial, :partial_loss, :committed or :uncertain.
    attr_reader :effect
    # Bytes that moved before the failure.
    attr_reader :transferred
    # Bytes that are gone.
    attr_reader :lost

    def initialize(kind, os_code: 0, effect: :none, transferred: 0, lost: 0)
      super(os_code.zero? ? kind.to_s : "#{kind}, system code #{os_code}")
      @kind = kind
      @os_code = os_code
      @effect = effect
      @transferred = transferred
      @lost = lost
    end

    # The kind for a name of charon, such as "NotFound".
    def self.kind(name)
      name.gsub(/(?<!\A)([A-Z])/, '_\1').downcase.to_sym
    end
  end
end
