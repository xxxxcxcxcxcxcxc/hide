// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "Hide",
    platforms: [.macOS(.v14)],
    dependencies: [.package(url: "https://github.com/jpsim/Yams.git", exact: "6.3.0")],
    targets: [
        .target(name: "HideTunnelLab"),
        .target(name: "HideDarwin"),
        .target(name: "HideEngine", dependencies: ["HideDarwin"]),
        .executableTarget(name: "HideTUNWorker", dependencies: ["HideEngine"]),
        .executableTarget(name: "Hide", dependencies: ["HideEngine", .product(name: "Yams", package: "Yams")], resources: [.process("Resources")]),
        .testTarget(name: "HideTests", dependencies: ["Hide", "HideTunnelLab", "HideEngine"])
    ]
)
