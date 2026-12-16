import CryptoKit
import Darwin
import Foundation

/// Generates the initial blocking configuration for native TUN and checks it without installing routes.
struct MihomoNativeTUNPreflight {
    private static let engineDigest = "059cdc6ea7b10b4fdbf61be6541160a833a095f53ba1618aec3363a8c37c0f05"
    private static let maximumEngineBytes = 96 * 1024 * 1024

    static func configuration() throws -> Data {
        try JSONSerialization.data(withJSONObject: [
            "mode": "rule",
            "allow-lan": false,
            "ipv6": true,
            "dns": ["enable": false, "fake-ip-range": "198.18.25.1/16"],
            "tun": [
                "enable": true,
                "stack": "gvisor",
                "auto-route": true,
                "auto-detect-interface": false,
                "dns-mode": "disabled",
                "mtu": 1380,
                "inet6-address": ["fd7d:25ca:3510:90::1/126"],
                "route-address": ["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"]
            ],
            "rules": ["MATCH,REJECT"]
        ], options: [.sortedKeys, .withoutEscapingSlashes])
    }

    /// The caller can cancel verification. The checker always runs against a private executable copy.
    static func validate(binary: URL) async throws {
        try Task.checkCancellation()
        guard binary.isFileURL else { throw MihomoPreflightError.unverifiedBinary }
        let descriptor = open(binary.path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC)
        guard descriptor >= 0 else { throw MihomoPreflightError.unverifiedBinary }
        let source = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
        defer { try? source.close() }
        var metadata = stat()
        guard fstat(descriptor, &metadata) == 0, metadata.st_mode & S_IFMT == S_IFREG,
              metadata.st_size > 0, metadata.st_size <= maximumEngineBytes else {
            throw MihomoPreflightError.unverifiedBinary
        }
        let executableBytes = try source.read(upToCount: maximumEngineBytes + 1) ?? Data()
        guard executableBytes.count <= maximumEngineBytes,
              SHA256.hash(data: executableBytes).map({ String(format: "%02x", $0) }).joined() == engineDigest else {
            throw MihomoPreflightError.unverifiedBinary
        }
        try Task.checkCancellation()

        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("Hide-Mihomo-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false,
                                                attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: directory) }
        let executable = directory.appendingPathComponent("mihomo")
        try executableBytes.write(to: executable)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: executable.path)
        let config = directory.appendingPathComponent("config.json")
        try configuration().write(to: config)
        try Task.checkCancellation()

        let process = Process()
        process.executableURL = executable
        process.arguments = ["-t", "-d", directory.path, "-f", config.path]
        process.currentDirectoryURL = directory
        process.environment = ["PATH": "/usr/bin:/bin"]
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        try process.run()
        defer {
            if process.isRunning {
                _ = kill(process.processIdentifier, SIGKILL)
                process.waitUntilExit()
            }
        }

        let clock = ContinuousClock()
        let deadline = clock.now.advanced(by: .seconds(5))
        while process.isRunning {
            if clock.now >= deadline { throw MihomoPreflightError.timedOut }
            try await clock.sleep(for: .milliseconds(50))
        }
        try Task.checkCancellation()
        guard process.terminationStatus == 0 else { throw MihomoPreflightError.configurationRejected }
    }
}

enum MihomoPreflightError: Error, Equatable {
    case unverifiedBinary
    case timedOut
    case configurationRejected
}
