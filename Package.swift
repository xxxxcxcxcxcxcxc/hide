// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "Hide",
    platforms: [.macOS(.v14)],
    dependencies: [.package(url: "https://github.com/jpsim/Yams.git", exact: "6.3.0")],
    targets: [
        .target(name: "HideTunnelLab"),
        .executableTarget(name: "Hide", dependencies: [.product(name: "Yams", package: "Yams")], resources: [.process("Resources")]),
        .testTarget(name: "HideTests", dependencies: ["Hide", "HideTunnelLab"])
    ]
)
