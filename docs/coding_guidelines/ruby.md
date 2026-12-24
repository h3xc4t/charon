# Ruby guidelines

Write for 4.0 and keep 3.4 working. Both are used about equally. Ruby checks nothing before it runs, so types live in RBS files that Steep checks in CI. Read this with the [shared rules](README.md).

## 1. Enforcement

| Level | Use |
|---|---|
| Types | RBS signatures checked by Steep, `Data` classes |
| Compile-time evaluation | None. Check constants when the file loads |
| Lint | RuboCop, `ruby -w` |
| Proof | None |
| Test | Minitest or RSpec |
| Debug assertion | None |
| Runtime error | A typed exception |

Nothing reports an ignored result. Raise on failure instead of returning a status.

## 2. Project baseline

```yaml
AllCops:
  TargetRubyVersion: 3.4
  NewCops: enable
Style/Documentation:
  Enabled: false
```

```ruby
D = Steep::Diagnostic

target :lib do
  signature "sig"
  check "lib"
  configure_code_diagnostics(D::Ruby.all_error)
end
```

Start each file with `# frozen_string_literal: true`. A `rubocop:disable` names one rule and has a reason. Sorbet is an alternative to Steep. Use one of them: Steep fits a gem better, because RBS ships with Ruby.

## 3. Types and state

```ruby
# frozen_string_literal: true

module Charon
  U64_MAX = 0xffff_ffff_ffff_ffff

  FileOffset = Data.define(:bytes) do
    # @implements FileOffset

    def initialize(bytes:)
      raise RangeError, "offset #{bytes} is outside the u64 range" unless bytes.between?(0, U64_MAX)

      super
    end
  end

  ByteCount = Data.define(:bytes)
  Completed = Data.define(:transferred)
  Cancelled = Data.define(:partial)
  Failed = Data.define(:raw_os_error)

  def self.transferred(outcome)
    case outcome
    when Completed then outcome.transferred
    when Cancelled then outcome.partial
    when Failed then ByteCount.new(bytes: 0)
    end
  end

  def self.read_end(offset, length)
    FileOffset.new(bytes: offset.bytes + length.bytes)
  end
end
```

```ruby
module Charon
  U64_MAX: Integer

  class FileOffset < Data
    attr_reader bytes: Integer
    def self.new: (bytes: Integer) -> instance
    def initialize: (bytes: Integer) -> void
  end

  class ByteCount < Data
    attr_reader bytes: Integer
    def self.new: (bytes: Integer) -> instance
  end

  class Completed < Data
    attr_reader transferred: ByteCount
    def self.new: (transferred: ByteCount) -> instance
  end

  class Cancelled < Data
    attr_reader partial: ByteCount
    def self.new: (partial: ByteCount) -> instance
  end

  class Failed < Data
    attr_reader raw_os_error: Integer
    def self.new: (raw_os_error: Integer) -> instance
  end

  type outcome = Completed | Cancelled | Failed

  def self.transferred: (outcome outcome) -> ByteCount
  def self.read_end: (FileOffset offset, ByteCount length) -> FileOffset
end
```

- `Data` objects are frozen and compare by value.
- `# @implements` tells Steep which class the block defines.
- Omit `else` in a `case` over a union. Steep then sees `nil` for a missing case and reports it.
- Keep the open or closed state in the object, and raise on use after close.

## 4. Compile-time evaluation

Check tables while the file loads and raise there. Freeze every constant, deeply with `Ractor.make_shareable`.

## 5. Failures

Derive all errors from one `Charon::Error < StandardError`, with the raw OS code as an attribute. Never rescue `Exception`.

## 6. Control flow

Offer block forms that close in `ensure`. Use guard clauses. Do not `return` from `ensure`: it hides the error.

## 7. Arithmetic

`Integer` never overflows, so check the range before each native call.

## 8. Allocation and ownership

A string can change while an operation runs. Copy the input into engine memory. A finalizer may only report a leak.

## 9. Data layout and dispatch

Use `case ... in` for behavior and a frozen `Hash` with `fetch` for data.

## 10. Concurrency

Release the global VM lock around waits. Suspend the fiber through `Fiber::Scheduler`. Do not use `Timeout.timeout`: it can raise at any line. Declare the extension safe for Ractors only after a test.

## 11. Wire formats

Use `unpack` with an explicit byte order, such as `N` or `L<`. Check `bytesize` first. Force binary encoding.

## 12. Unsafe boundaries

The native extension is the only unsafe part. It marks each Ruby object that it keeps. A Ruby exception is a `longjmp`: it must not cross Rust frames. Do not use `eval` or `Marshal.load`.

## 13. Dependencies

Ship no runtime gems. Commit the lock file for development.

## 14. Public APIs

Ship the `sig` directory in the gem. Hide helpers with `private_constant`. Use keyword arguments for options.

## 15. Verification

Run tests with `-w` on 3.4 and 4.0. Run the extension under `GC.stress`.

## 16. Numerical contracts

Accept seconds as `Numeric`, as the standard library does. Convert to integer nanoseconds and round up.

## 17. Numerical libraries

None is needed.

## 18. Traits

`Data` gives equality and a hash. Undefine `dup`, `clone` and `_dump` on owners.

## Older versions

The example runs unchanged on 3.4. `Data` needs 3.2.
