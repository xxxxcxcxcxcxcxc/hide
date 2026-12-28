// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "Hide",
    defaultLocalization: "en",
    platforms: [.macOS(.v14)],
    dependencies: [.package(url: "https://github.com/jpsim/Yams.git", exact: "6.3.0")],
    targets: [
        .target(name: "HideTunnelLab"),
        .target(name: "HideDarwin"),
        .target(name: "HideGeo", exclude: ["LICENSE", "NOTICE", "README.md"],
                publicHeadersPath: "include", cSettings: [.define("PACKAGE_VERSION", to: "\"1.13.3\"")]),
        .target(name: "HideEngine", dependencies: ["HideDarwin"]),
        .executableTarget(name: "HideTUNWorker", dependencies: ["HideEngine"]),
        .executableTarget(name: "Hide", dependencies: ["HideEngine", "HideGeo", .product(name: "Yams", package: "Yams")], resources: [.process("Resources")]),
        .testTarget(name: "HideTests", dependencies: ["Hide", "HideTunnelLab", "HideEngine", "HideDarwin"])
    ]
)
