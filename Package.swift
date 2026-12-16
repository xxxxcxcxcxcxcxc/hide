// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "Hide",
    platforms: [.macOS(.v14)],
    targets: [
        .executableTarget(name: "Hide", resources: [.process("Resources")]),
        .testTarget(name: "HideTests", dependencies: ["Hide"])
    ]
)
