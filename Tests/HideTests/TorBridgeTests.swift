import Foundation
import Testing
@testable import Hide

private let fingerprint = String(repeating: "A", count: 40)

@Test func importsBridgeTransportsWithoutRetainingDuplicateLines() throws {
    let certificate = Data(repeating: 3, count: 52).base64EncodedString().replacingOccurrences(of: "=", with: "")
    let obfs = "obfs4 192.0.2.10:443 \(fingerprint) cert=\(certificate) iat-mode=0"
    let bridges = try TorBridge.parseList("""
    Bridge \(obfs)
    \(obfs)
    webtunnel [2001:db8::155]:443 \(fingerprint) url=https://bridge.example/example ver=0.0.1
    192.0.2.20:9001 \(fingerprint)
    """)
    #expect(bridges.map(\.transport) == [.obfs4, .webtunnel, .vanilla])
}

@Test func rejectsMalformedBridgeLinesAndExtraDirectives() throws {
    let valid = "192.0.2.20:9001 \(fingerprint)"
    for invalid in [
        "ClientTransportPlugin exec /tmp/plugin",
        "webtunnel 192.0.2.20:443 \(fingerprint) url=http://bridge.example/",
        "webtunnel 192.0.2.20:443 \(fingerprint) url=https://user:pass@bridge.example/",
        "webtunnel 192.0.2.20:443 \(fingerprint) url=https://bridge.example/\"",
        "webtunnel 192.0.2.20:443 \(fingerprint) url=https://bridge.example/\\path",
        "webtunnel 192.0.2.20:443 \(fingerprint) url=https://bridge.example/ ver=0.0.1#comment",
        "webtunnel 192.0.2.20:443 \(fingerprint) url=https://bridge.example/ ver=0.0.1\"",
        "webtunnel 192.0.2.20:443 \(fingerprint) url=https://bridge.example/ url=https://other.example/",
        "192.0.2.20:0 \(fingerprint)"
    ] {
        #expect(throws: BridgeInputError.invalidLine(2)) { try TorBridge.parseList(valid + "\n" + invalid) }
    }
}

@Test func chainedTorRequiresAuthenticatedLoopbackAndRejectsAnUpstreamLoop() throws {
    for invalid in ["", "user pass", "user\nUseBridges 0", String(repeating: "x", count: 256)] {
        #expect(throws: TorConfigurationError.invalidUpstream) {
            try TorSOCKSUpstream(port: 19051, username: "hide-test", password: invalid)
        }
    }

    let directory = URL(fileURLWithPath: "/tmp/hide-test-tor")
    let upstream = try TorSOCKSUpstream(port: 19051, username: "hide-test", password: "synthetic_password")
    let config = TorClientConfiguration(
        bridgePolicy: .off, savedBridges: [], bundledBridges: [], transportExecutable: nil
    )
    let chained = try config.render(dataDirectory: directory, socksPort: 19052, upstream: upstream)
    #expect(chained.contains("Socks5Proxy 127.0.0.1:19051\nSocks5ProxyUsername hide-test\nSocks5ProxyPassword synthetic_password\n"))
    #expect(try !config.render(dataDirectory: directory, socksPort: 19052).contains("Socks5Proxy"))
    #expect(throws: TorConfigurationError.proxyLoop) {
        try config.render(dataDirectory: directory, socksPort: upstream.port, upstream: upstream)
    }

    let web = try TorBridge.parseList("webtunnel 192.0.2.20:443 \(fingerprint) url=https://bridge.example/")
    let bridged = TorClientConfiguration(
        bridgePolicy: .manual, savedBridges: web, bundledBridges: [], transportExecutable: nil
    )
    #expect(throws: TorConfigurationError.upstreamRequiresNativeTor) {
        try bridged.render(dataDirectory: directory, socksPort: 19052, upstream: upstream)
    }
}

@Test(.enabled(if: ProcessInfo.processInfo.environment["HIDE_TEST_TOR"] != nil,
               "Set HIDE_TEST_TOR to verify configuration with a local Tor binary."))
func torAcceptsTheNormalizedBridgeConfiguration() throws {
    guard let engine = ProcessInfo.processInfo.environment["HIDE_TEST_TOR"] else { return }
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
    defer { try? FileManager.default.removeItem(at: directory) }

    let bridge = try #require(TorBridge.parseList("192.0.2.20:9001 \(fingerprint)").first)
    let configuration = directory.appendingPathComponent("torrc")
    let torrc = TorClientConfiguration(
        bridgePolicy: .manual, savedBridges: [bridge], bundledBridges: [], transportExecutable: nil
    )
    let upstream = try TorSOCKSUpstream(port: 19051, username: "hide-test", password: "synthetic_password")
    try torrc.render(dataDirectory: directory.appendingPathComponent("private tor data"), socksPort: 0, upstream: upstream)
        .write(to: configuration, atomically: true, encoding: .utf8)

    let tor = Process()
    tor.executableURL = URL(fileURLWithPath: engine)
    tor.arguments = ["--verify-config", "--defaults-torrc", "/dev/null", "-f", configuration.path]
    let output = Pipe()
    tor.standardOutput = output
    tor.standardError = output
    try tor.run()
    _ = output.fileHandleForReading.readDataToEndOfFile()
    tor.waitUntilExit()
    #expect(tor.terminationStatus == 0, "Tor rejected the generated configuration.")
}

@Test func bridgePolicyRequiresAnEligibleBridgeAndTransport() throws {
    let directory = URL(fileURLWithPath: "/tmp/hide-test-tor")
    let bridge = try #require(TorBridge.parseList("192.0.2.20:9001 \(fingerprint)").first)
    let manual = TorClientConfiguration(
        bridgePolicy: .manual, savedBridges: [], bundledBridges: [bridge], transportExecutable: nil
    )
    #expect(throws: TorConfigurationError.bridgesUnavailable) {
        try manual.render(dataDirectory: directory, socksPort: 9050)
    }

    let automatic = TorClientConfiguration(
        bridgePolicy: .automatic, savedBridges: [], bundledBridges: [bridge], transportExecutable: nil
    )
    let config = try automatic.render(dataDirectory: directory, socksPort: 9050)
    #expect(config.contains("SocksPort 127.0.0.1:9050"))
    #expect(config.contains("UseBridges 1\nBridge "))

    let web = try TorBridge.parseList("webtunnel 192.0.2.20:443 \(fingerprint) url=https://bridge.example/")
    let missingTransport = TorClientConfiguration(
        bridgePolicy: .manual, savedBridges: web, bundledBridges: [], transportExecutable: nil
    )
    #expect(throws: TorConfigurationError.transportUnavailable) {
        try missingTransport.render(dataDirectory: directory, socksPort: 9050)
    }
}

@Test func automaticCandidatesTrySavedBeforeBundledAndStopAfterBootstrap() async throws {
    let saved = try TorBridge.parseList("""
    webtunnel 192.0.2.10:443 \(fingerprint) url=https://bridge.example/
    192.0.2.11:9001 \(fingerprint)
    """)
    let bundled = try TorBridge.parseList((11...16).map { "192.0.2.\($0):9001 \(fingerprint)" }.joined(separator: "\n"))
    let candidates = try TorBridgeCandidates(saved: saved, bundled: bundled, managedTransportsAvailable: false)
    #expect(candidates.bridges == Array(bundled.prefix(4)))

    var attempted: [TorBridge] = []
    let selected = try await candidates.firstBootstrapped { bridge in
        attempted.append(bridge)
        return bridge == bundled[1]
    }
    #expect(selected == bundled[1])
    #expect(attempted == Array(bundled.prefix(2)))
    await #expect(throws: TorConfigurationError.bootstrapFailed) {
        try await candidates.firstBootstrapped { _ in false }
    }
}

@Test(.enabled(if: ProcessInfo.processInfo.environment["HIDE_TEST_TOR"] != nil,
               "Set HIDE_TEST_TOR to exercise the local Tor process lifecycle."))
func startsAndStopsTorWithNetworkingDisabled() async throws {
    let path = try #require(ProcessInfo.processInfo.environment["HIDE_TEST_TOR"])
    try await TorDirectRuntime.runOfflineCheck(binary: URL(fileURLWithPath: path))
    let upstream = try TorSOCKSUpstream(port: 19051, username: "hide-test", password: "synthetic_password")
    try await TorDirectRuntime.runOfflineCheck(binary: URL(fileURLWithPath: path), upstream: upstream)
    let runtime = TorDirectRuntime()
    let config = TorClientConfiguration(
        bridgePolicy: .off, savedBridges: [], bundledBridges: [], transportExecutable: nil
    )
    try await runtime.launch(binary: URL(fileURLWithPath: path), configuration: config, socksPort: 0)
    #expect(await runtime.isRunning)
    await #expect(throws: TorRuntimeError.bootstrapUnavailable) {
        try await runtime.waitForBootstrap(timeout: .milliseconds(100))
    }
    try await runtime.stop()
    #expect(await !runtime.isRunning)
    // DisableNetwork prevents Tor from opening sockets, including the configured local listener.
    try await runtime.launch(binary: URL(fileURLWithPath: path), configuration: config, socksPort: 19052,
                             networkEnabled: false)
    await #expect(throws: TorRuntimeError.bootstrapTimedOut) {
        try await runtime.waitForBootstrap(timeout: .milliseconds(500))
    }
    #expect(await !runtime.isRunning)

    // Cancelling a pending bootstrap must retire the owned Tor process as well.
    try await runtime.launch(binary: URL(fileURLWithPath: path), configuration: config, socksPort: 19052,
                             networkEnabled: false)
    let waiting = Task { try await runtime.waitForBootstrap(timeout: .seconds(30)) }
    waiting.cancel()
    await #expect(throws: CancellationError.self) { try await waiting.value }
    #expect(await !runtime.isRunning)

    let bridges = try TorBridge.parseList("192.0.2.20:9001 \(fingerprint)\n192.0.2.21:9001 \(fingerprint)")
    await #expect(throws: TorConfigurationError.bootstrapFailed) {
        try await TorDirectRuntime.startBridgeSession(
            binary: URL(fileURLWithPath: path), saved: bridges, bundled: [], socksPort: 19052,
            attemptTimeout: .milliseconds(500), networkEnabled: false
        )
    }
}
