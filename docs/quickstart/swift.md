# Swift quickstart

Needs Swift 6.4, on macOS 15 or later or on Linux.
[Build the native libraries](README.md#build-the-packages); SwiftPM takes the
sources from the checkout. In an empty directory, put this in `Package.swift`:

```swift
// swift-tools-version: 6.2
import Foundation
import PackageDescription

let checkout = ProcessInfo.processInfo.environment["CHARON"]!
let package = Package(
    name: "hello",
    platforms: [.macOS(.v15)],
    dependencies: [.package(name: "charon", path: checkout)],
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

```sh
LIB=$(dirname "$CHARON"/bindings/target/natives/*/libcharon_c.a)
swift run -Xlinker "-L$LIB" -Xlinker -rpath -Xlinker "$LIB"
```

On Linux, Swift 6.4 may stop with `Could not parse output of` `ld`. Add
`--build-system native` to the command then.

Next: the [Swift binding](../../bindings/swift/README.md).
