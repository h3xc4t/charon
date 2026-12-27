// swift-tools-version: 6.4
// The Swift binding, in bindings/swift. SwiftPM reads a manifest only at the top of a repository.
import PackageDescription

let root = "bindings/swift/"
let strict: [SwiftSetting] = [
    .treatAllWarnings(as: .error),
    .strictMemorySafety(),
]
// SwiftPM refuses these flags in what a package offers, so only the programs of a checkout have
// them. Another package names the directory of the library in its own build.
let library = "\(Context.packageDirectory)/bindings/c/target/release"
let checkout: [LinkerSetting] = [
    .unsafeFlags(["-L\(library)"]),
    .unsafeFlags(
        ["-Xlinker", "-rpath", "-Xlinker", library], .when(platforms: [.macOS, .linux])),
]

let package = Package(
    name: "charon",
    platforms: [.macOS(.v15)],
    products: [.library(name: "Charon", targets: ["Charon"])],
    targets: [
        .systemLibrary(name: "CCharon", path: root + "Sources/CCharon"),
        .target(
            name: "Charon", dependencies: ["CCharon"], path: root + "Sources/Charon",
            swiftSettings: strict),
        .executableTarget(
            name: "SignalCheck", dependencies: ["Charon"], path: root + "Tests/SignalCheck",
            swiftSettings: strict, linkerSettings: checkout),
        .testTarget(
            name: "CharonTests", dependencies: ["Charon"], path: root + "Tests/CharonTests",
            swiftSettings: strict, linkerSettings: checkout),
    ],
    swiftLanguageModes: [.v6]
)
