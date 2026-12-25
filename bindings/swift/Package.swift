// swift-tools-version: 6.2
import PackageDescription

let library = "\(Context.packageDirectory)/../c/target/release"
let strict: [SwiftSetting] = [
    .treatAllWarnings(as: .error),
    .strictMemorySafety(),
]

let package = Package(
    name: "charon",
    platforms: [.macOS(.v15)],
    products: [.library(name: "Charon", targets: ["Charon"])],
    targets: [
        .systemLibrary(name: "CCharon"),
        .target(
            name: "Charon",
            dependencies: ["CCharon"],
            swiftSettings: strict,
            linkerSettings: [
                .unsafeFlags(["-L\(library)"]),
                .unsafeFlags(
                    ["-Xlinker", "-rpath", "-Xlinker", library], .when(platforms: [.macOS, .linux])),
            ]
        ),
        .executableTarget(
            name: "SignalCheck", dependencies: ["Charon"], path: "Tests/SignalCheck",
            swiftSettings: strict),
        .testTarget(name: "CharonTests", dependencies: ["Charon"], swiftSettings: strict),
    ],
    swiftLanguageModes: [.v6]
)
