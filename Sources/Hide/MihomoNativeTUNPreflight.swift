import Darwin
import Foundation

/// Generates the initial blocking configuration for native TUN and checks it without installing routes.
struct MihomoNativeTUNPreflight {
    static func configuration(vpn: MihomoVPNConfiguration? = nil) throws -> Data {
        var result: [String: Any] = [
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
        ]
        if let vpn {
            guard let rendered = try JSONSerialization.jsonObject(with: vpn.encode()) as? [String: Any],
                  let rules = rendered["rules"] as? [String],
                  rules.last == "MATCH,REJECT", rules.allSatisfy({ !$0.contains(",DIRECT") }),
                  let proxies = rendered["proxies"] as? [[String: Any]] else {
                throw MihomoPreflightError.configurationRejected
            }
            result["rules"] = rules
            result["proxies"] = proxies
        }
        return try JSONSerialization.data(withJSONObject: result, options: [.sortedKeys, .withoutEscapingSlashes])
    }

    /// The caller can cancel verification. The checker always runs against a private executable copy.
    static func validate(binary: URL, vpn: MihomoVPNConfiguration? = nil) async throws {
        try Task.checkCancellation()
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("Hide-Mihomo-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false,
                                                attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: directory) }
        let executable = try PinnedMihomo.stage(binary: binary, in: directory)
        let config = directory.appendingPathComponent("config.json")
        try configuration(vpn: vpn).write(to: config)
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
