# frozen_string_literal: true

module Charon
  # How a child process ended: its exit code, or the system's number of the signal that ended it. The
  # other one is nil.
  Exit = Data.define(:code, :signal)

  # A child process. Call `wait` or `release` once for each, or it stays a zombie.
  class Child
    # Its number in the system.
    attr_reader :pid # @dynamic pid

    def initialize(engine, number, pid)
      @engine = engine
      @number = number
      @pid = pid
    end

    # Waits until the child ends. The value is an `Exit`. With `observe` the child can be waited for
    # again.
    #
    # While the wait runs, everything else here raises an error of the kind :busy. Cancel the wait
    # first, for example to end the child after some time.
    def wait(observe: false)
      @engine.run('wait_child', [@number, ''], numbers: [0, 0, observe ? 1 : 0]) do |_, _, ended|
        _, code, signal = ended
        signal.zero? ? Exit.new(code: code, signal: nil) : Exit.new(code: nil, signal: signal)
      end
    end

    # Ends the child at once. It must still be waited for.
    def kill
      signal(:kill)
    end

    # Sends a signal, such as :terminate or :hangup.
    def signal(signal)
      @engine.signal_child(@number, Numbers.of(Numbers::SIGNAL, signal))
    end

    # Forgets the child, which runs on.
    def release
      @engine.signal_child(@number, 0)
    end
  end

  class Engine
    # Starts the program at a path, which is not looked up in PATH. The value is a `Child`.
    #
    # The child gets only what is named here: without more, an empty environment and the null device.
    # The options are `environment`, a hash, `inherit_environment`, `directory`, and `stdin`, `stdout`
    # and `stderr`, open files, of which the last two may be one. The engine closes them here once the
    # operation has started. Use `pipe` to talk to the child.
    #
    # Closing the engine does not end the child. If something ends the wait for the value, no child
    # stays.
    def spawn(program, *arguments, environment: {}, inherit_environment: false, **options)
      directory, *files = options_of(options)
      texts = [block(arguments), block(variables(environment))]
      flags = inherit_environment ? 1 : 0
      start(->(_, _, child) { Child.new(self, child[1], child[2]) }) do |native, tag|
        native.spawn(program.to_s, directory.to_s, texts, files.map { it&.number || 0 }, flags, tag)
      end
    end

    # @api private
    def signal_child(child, signal)
      _, kind, os_code = @native.signal_child(child, signal)
      raise Error.new(Error.kind(kind), os_code: os_code) if kind
    end

    private

    # The directory and the three files.
    def options_of(options)
      names = %i[directory stdin stdout stderr]
      raise ArgumentError, 'unknown option' unless (options.keys - names).empty?

      options.values_at(*names)
    end

    def variables(environment)
      raise Error, :invalid_input if environment.keys.any? { |name| name.index('=', 1) }

      environment.map { |name, value| "#{name}=#{value}" }
    end

    # Each text with a zero byte after it.
    def block(texts)
      texts = texts.map { |text| text.to_s.b }
      raise Error, :invalid_input if texts.any? { |text| text.include?("\0") }

      texts.map { |text| "#{text}\0" }.join
    end
  end
end
