# Ruby binding

A provisional binding of charon for Ruby 3.4 and later on Linux and macOS. It is not published, and
it may change. It covers files, paths, sockets, pipes, streams, processes, timers and
cancellation, like the [C API](../c/README.md).

Start with the [quickstart](../../docs/quickstart/ruby.md).

```ruby
Charon::Engine.open do |engine|
  engine.open('notes.txt') { |file| puts file.read(4096, offset: 0).value }
  engine.sleep(1).value
end
```

- Each call starts an operation at once. `value` waits for it, `wait(seconds)` waits up to a limit,
  and `cancel` asks the engine to stop it.
- Waiting suspends only the fiber if the thread has a `Fiber::Scheduler`, such as that of `async`.
  If something else ends the wait, such as `Thread#kill`, that cancels the operation.
- Failures are `Charon::Error`, with a `kind` such as `:not_found`, the system's code, and what the
  operation did before it failed.
- `listener.accept_stream { |socket| ... }` takes connections with one operation. `receive_stream` and
  `read_stream` give data the same way. A slow block stops the stream for a while. Leaving the block
  ends the operation and closes the sockets that it did not get.
- `socket.send_files` and `receive_files` pass open files to another process over a Unix-domain
  socket. `file.socket` makes a socket of such a file.
- `engine.spawn` starts a program with only the environment and files that it is given, unlike
  `Process.spawn`. The value of `child.wait` has its exit code or signal.
- `engine.encrypt`, `digest`, `sign`, `seal`, `compress`, `checksum` and their like compute on the
  workers of the engine. The library wipes its copies of keys and plain text, but not Ruby's.
- A file can also be a device: `file.configure_serial` and `drain_serial` are for serial lines, `transfer_smbus` for the
  I2C adapters of Linux, and `wait_fence` for the fences of a GPU. `watch` tells of changes to a
  file or directory.
- `file.fcntl` runs the `fcntl` commands that charon knows. `unsafe_fcntl`, `unsafe_ioctl` and
  `unsafe_uring_command` take any command and memory, and the caller vouches for what it does.
  Except for known `fcntl` commands they need a module built with `--cfg charon_hazmat`.
- A `Word` is a number that operations wait on: `wait_word` waits until `wake_word` wakes it.
  Without io_uring a wait occupies a worker, and only a wake ends it. `pipe_server` creates a server
  end of a named pipe of Windows.
- `engine.chain { … }` runs the operations that the block starts one after another. Each starts once
  the one before it has completed in full, and a failure cancels the later ones. `deadline` as the
  second of two bounds the first, only with io_uring.
- `engine.reserve` reserves address space whose granules get memory or files behind them. The engine
  reads files into them and writes them out without a copy in Ruby.
- Reads and writes copy. No call holds the lock of the VM while it waits for the system.
  `send_zero_copy` saves only the copy of the kernel.
- Close each engine. One that is not closed stays until the program ends.
- There is no `offload`, because Ruby code cannot run on the engine's workers.

The native module links to the engine host of `../c` in Rust. Its only unsafe code
starts the commands for which the caller vouches. The
build needs libclang. The gem is not published yet, and Windows is not supported.

```sh
bundle install
ruby build.rb
bundle exec ruby -w test/engine_test.rb
bundle exec ruby -w test/files_test.rb
bundle exec ruby -w test/sockets_test.rb
bundle exec ruby -w test/streams_test.rb
bundle exec ruby -w test/passing_test.rb
bundle exec ruby -w test/processes_test.rb
bundle exec ruby -w test/memory_test.rb
bundle exec ruby -w test/compute_test.rb
bundle exec ruby -w test/devices_test.rb
bundle exec ruby -w test/words_test.rb
bundle exec ruby -w test/chains_test.rb
bundle exec rubocop
bundle exec steep check
```
