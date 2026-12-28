# Ruby quickstart

Needs Ruby 3.4 or later, on macOS or Linux. The gem is
[`charon-io`](https://rubygems.org/gems/charon-io) and is required as `charon`.
Its installation compiles charon, which needs Rust 1.100 and libclang:

```sh
gem install charon-io
```

Put this in `hello.rb`:

```ruby
require 'charon'

Charon::Engine.open do |engine|
  engine.open('notes.txt', :read, :write, :create, :truncate) do |file|
    file.write("hello from charon\n", offset: 0).value
    print file.read(64, offset: 0).value
  end

  # A canceled operation still tells how it ended.
  nap = engine.sleep(60)
  nap.cancel unless nap.wait(0.1)
  begin
    nap.value
  rescue Charon::Error => e
    raise unless e.kind == :canceled

    puts 'canceled after 100 ms'
  end
end
```

```sh
ruby hello.rb
```

Next: the [Ruby binding](../../bindings/ruby/README.md).
