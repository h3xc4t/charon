# Swift quickstart

Needs Swift 6.4, on macOS 15 or later or on Linux.
In an empty directory, put this in `Package.swift`:

```swift
// swift-tools-version: 6.2
import PackageDescription

let package = Package(
    name: "hello",
    platforms: [.macOS(.v15)],
    dependencies: [.package(url: "https://github.com/h3xc4t/charon", from: "0.1.0")],
    targets: [
        .executableTarget(
            name: "hello", dependencies: [.product(name: "Charon", package: "charon")])
    ]
)
```

And this in `Sources/hello/main.swift`:

```swift
import Charon

let engine = try Engine()
let file = try await engine.open("notes.txt", [.read, .write, .create, .truncate])
_ = try await file.write(Array("hello from charon\n".utf8), at: 0)
print(String(decoding: try await file.read(64, at: 0), as: UTF8.self), terminator: "")
try await file.close()

// Cancelling a task cancels its operation.
let nap = Task { try await engine.sleep(for: .seconds(60)) }
try await engine.sleep(for: .milliseconds(100))
nap.cancel()
do {
    try await nap.value
} catch let error as CharonError where error.kind == .canceled {
    print("canceled after 100 ms")
}
await engine.close()
```

The program links to the C library of the
[release](https://github.com/h3xc4t/charon/releases):

```sh
SYSTEM=linux-x64   # or another of the release, such as linux-musl-arm64 or darwin-arm64
mkdir native
curl -fsSL https://github.com/h3xc4t/charon/releases/download/v0.1.0/charon-c-0.1.0-$SYSTEM.tar.gz |
  tar xz -C native --strip-components 1
LIB=$PWD/native/lib
swift run -Xlinker "-L$LIB" -Xlinker -rpath -Xlinker "$LIB"
```

On Linux, Swift 6.4 may stop with `Could not parse output of` `ld`. Add
`--build-system native` to the command then.

Next: the [Swift binding](../../bindings/swift/README.md).
