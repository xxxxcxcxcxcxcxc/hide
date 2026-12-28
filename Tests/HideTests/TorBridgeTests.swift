import Foundation
import HideEngine
import Testing
@testable import Hide

private let fingerprint = String(repeating: "A", count: 40)

@Test(.enabled(if: ProcessInfo.processInfo.environment["HIDE_TEST_TOR"] != nil))
func packagedManagedTransportsUseOnlyTheirApprovedEntryPaths() throws {
    let tor = URL(fileURLWithPath: try #require(ProcessInfo.processInfo.environment["HIDE_TEST_TOR"]))
    let catalog = tor.deletingLastPathComponent().appendingPathComponent("pluggable_transports/pt_config.json")
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
    defer { try? FileManager.default.removeItem(at: directory) }
    let upstream = try TorSOCKSUpstream(port: 19051, username: "test", password: "example")
    for transport in [TorBridgeDirectory.BundledTransport.meek, .snowflake] {
        let lines = try TorBridgeDirectory.managedLines(transport, catalog: catalog)
        #expect(!lines.isEmpty)
        let config = TorClientConfiguration(bridgePolicy: .off, savedBridges: [], bundledBridges: [],
                                            transportExecutable: TorDirectRuntime.preferredWebTunnel(tor: tor),
                                            bundledTransport: transport)
        #expect(throws: TorConfigurationError.transportUnavailable) {
            try config.render(dataDirectory: directory, socksPort: 19052, upstream: transport == .meek ? nil : upstream)
        }
        let rendered = try config.render(dataDirectory: directory, socksPort: 0,
            upstream: transport == .meek ? upstream : nil, socket: URL(fileURLWithPath: "/tmp/hide-test/socks"),
            catalog: catalog)
        #expect(rendered.contains("ClientTransportPlugin " + transport.rawValue + " exec "))
        let torrc = directory.appendingPathComponent("torrc")
        try (rendered + "DisableNetwork 1\n").write(to: torrc, atomically: true, encoding: .utf8)
        let process = Process()
        process.executableURL = tor
        process.arguments = ["--defaults-torrc", "/dev/null", "-f", torrc.path, "--verify-config"]
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        try process.run()
        process.waitUntilExit()
        #expect(process.terminationStatus == 0)
    }
}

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
        bridgePolicy: .manual, savedBridges: web, bundledBridges: [], transportExecutable: URL(fileURLWithPath: "/tmp/lyrebird")
    )
    #expect(throws: TorConfigurationError.upstreamRequiresNativeTor) {
        try bridged.render(dataDirectory: directory, socksPort: 19052)
    }
    let throughVPN = try bridged.render(dataDirectory: directory, socksPort: 19052, upstream: upstream)
    #expect(throughVPN.contains("ClientTransportPlugin webtunnel exec /tmp/lyrebird"))
    #expect(throughVPN.contains("Socks5Proxy 127.0.0.1:19051"))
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
        let upstream = try TorSOCKSUpstream(port: 19051, username: "test", password: "example")
        _ = try missingTransport.render(dataDirectory: directory, socksPort: 9050, upstream: upstream)
    }
}

@Test func automaticCandidatesTrySavedBeforeBundledAndStopAfterBootstrap() async throws {
    let saved = try TorBridge.parseList("""
    webtunnel 192.0.2.10:443 \(fingerprint) url=https://bridge.example/
    192.0.2.11:9001 \(fingerprint)
    """)
    let bundled = try TorBridge.parseList((11...16).map { "192.0.2.\($0):9001 \(fingerprint)" }.joined(separator: "\n"))
    let candidates = try TorBridgeCandidates(saved: saved, bundled: bundled, managedTransportsAvailable: false)
    #expect(candidates.bridges == Array(bundled.prefix(5)))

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

@Test func automaticBridgeCandidatesReserveFreshAttemptsAfterSavedFailures() throws {
    let saved = try TorBridge.parseList((1...6).map { "192.0.2.\($0):9001 \(fingerprint)" }.joined(separator: "\n"))
    let fresh = try TorBridge.parseList((21...26).map { "192.0.2.\($0):9001 \(fingerprint)" }.joined(separator: "\n"))
    let candidates = try TorBridgeCandidates(saved: saved, bundled: fresh, managedTransportsAvailable: true)
    #expect(candidates.bridges == Array(saved.prefix(4)) + Array(fresh.prefix(4)))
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
    try await runtime.launch(binary: URL(fileURLWithPath: path), configuration: config, listener: false)
    #expect(await runtime.isRunning)
    await #expect(throws: TorRuntimeError.bootstrapUnavailable) {
        try await runtime.waitForBootstrap(timeout: .milliseconds(100))
    }
    try await runtime.stop()
    #expect(await !runtime.isRunning)
    // DisableNetwork prevents Tor from opening sockets, including the configured local listener.
    try await runtime.launch(binary: URL(fileURLWithPath: path), configuration: config, listener: true,
                             networkEnabled: false)
    await #expect(throws: TorRuntimeError.bootstrapTimedOut) {
        try await runtime.waitForBootstrap(timeout: .milliseconds(500))
    }
    #expect(await !runtime.isRunning)

    // Cancelling a pending bootstrap must retire the owned Tor process as well.
    try await runtime.launch(binary: URL(fileURLWithPath: path), configuration: config, listener: true,
                             networkEnabled: false)
    let waiting = Task { try await runtime.waitForBootstrap(timeout: .seconds(30)) }
    waiting.cancel()
    await #expect(throws: CancellationError.self) { try await waiting.value }
    #expect(await !runtime.isRunning)

    let bridges = try TorBridge.parseList("192.0.2.20:9001 \(fingerprint)\n192.0.2.21:9001 \(fingerprint)")
    await #expect(throws: TorConfigurationError.bootstrapFailed) {
        try await TorDirectRuntime.startBridgeSession(
            binary: URL(fileURLWithPath: path), saved: bridges, bundled: [],
            attemptTimeout: .milliseconds(500), networkEnabled: false
        )
    }
}

@Test func torRouteCheckKeepsBridgeAndEntryPolicies() async throws {
    let url = try #require(URL(string: "https://check.invalid/"))
    let binary = URL(fileURLWithPath: "/unused")
    let bridges = try TorBridge.parseList("192.0.2.20:9001 \(fingerprint)\n192.0.2.21:9001 \(fingerprint)")
    var profile = ConnectionProfile()
    profile.policy = Preset.chained.policy
    func plan(_ saved: [TorBridge]) -> TorProfileCheck {
        TorProfileCheck(profile: profile, bridges: saved, tor: binary, endpoint: url)
    }
    #expect(throws: TorConfigurationError.bridgesUnavailable) { try plan([]).configurations() }
    let configs = try plan(bridges).configurations()
    #expect(configs.map(\.savedBridges) == [bridges])
    #expect(configs.allSatisfy { $0.bridgePolicy == .manual })
    profile.bridges = .manual
    #expect(try plan(bridges).configurations().map(\.savedBridges) == [bridges])
    profile.bridges = .off
    #expect(try plan(bridges).configurations().first?.savedBridges.isEmpty == true)
    await #expect(throws: TorProfileCheck.Failure.missingVPN) {
        try await plan([]).run(engine: nil, candidates: .init(nodes: []), resolver: nil, networkEnabled: false)
    }
}

@Test(.enabled(if: ProcessInfo.processInfo.environment["HIDE_TEST_TOR"] != nil))
func privateTorProfileStopsAfterDisabledBootstrap() async throws {
    let binary = URL(fileURLWithPath: try #require(ProcessInfo.processInfo.environment["HIDE_TEST_TOR"]))
    let url = try #require(URL(string: "https://check.invalid/"))
    var profile = ConnectionProfile()
    profile.policy = Preset.tor.policy
    profile.bridges = .off
    let plan = TorProfileCheck(profile: profile, bridges: [], tor: binary, endpoint: url)
    let runtime = TorDirectRuntime()
    try await runtime.launch(binary: binary, configuration: try #require(plan.configurations().first),
                             listener: true, networkEnabled: false)
    let socket = try #require(await runtime.socket)
    let directory = socket.deletingLastPathComponent()
    let contents = try String(contentsOf: directory.appendingPathComponent("torrc"), encoding: .utf8)
    #expect(contents.contains("SocksPort unix:" + socket.path))
    #expect(!contents.contains("SocksPort 127.0.0.1"))
    try await runtime.stop()
    #expect(!FileManager.default.fileExists(atPath: directory.path))
    await #expect(throws: TorProfileCheck.Failure.noRoute) {
        try await plan.run(engine: nil, candidates: .init(nodes: []), resolver: nil,
                           timeout: .milliseconds(400), networkEnabled: false)
    }
}

private func fixtureObfs4() -> String {
    let cert = Data(repeating: 8, count: 52).base64EncodedString().replacingOccurrences(of: "=", with: "")
    return "obfs4 192.0.2.23:443 \(fingerprint) cert=\(cert) iat-mode=0"
}

@Test func publicBridgeCatalogIgnoresPluginDirectives() throws {
    func catalog(_ entries: [String]) throws -> Data {
        try JSONSerialization.data(withJSONObject: ["bridges": ["obfs4": entries],
                                                     "pluggableTransports": ["obfs4": "ignored"]])
    }
    let list = try TorBridgeDirectory.decode(catalog([fixtureObfs4(), fixtureObfs4()]))
    #expect(list.count == 1 && list.first?.transport == .obfs4)
    for entries in [[], ["192.0.2.23:443 " + fingerprint], [fixtureObfs4() + "\nSocksPort 9999"]] {
        #expect(throws: (any Error).self) { try TorBridgeDirectory.decode(catalog(entries)) }
    }
}

@Test func publicBridgeLookupNeverBypassesVPNOrManualChoice() async throws {
    let node = ImportedNode(name: "Fixture", kind: .vless, server: "192.0.2.1", port: 443, options: [:])
    let engine = URL(fileURLWithPath: "/unused")
    for policy in [Preset.chained.policy, Preset.tor.policy] {
        var profile = ConnectionProfile()
        profile.policy = policy
        profile.bridges = policy.tcp == .chained ? .automatic : .manual
        var plan = TorProfileCheck(profile: profile, bridges: [], tor: URL(fileURLWithPath: "/unused"),
                                   endpoint: URL(string: "https://check.invalid/")!)
        await #expect(throws: TorConfigurationError.transportUnavailable) {
            try await plan.addPublicBridges { Issue.record("Unexpected network request"); return [] }
        }
        profile.bridges = policy.tcp == .chained ? .manual : .automatic
        var protectedPlan = TorProfileCheck(profile: profile, bridges: [], tor: engine,
                                             endpoint: URL(string: "https://check.invalid/")!)
        await #expect(throws: TorConfigurationError.transportUnavailable) {
            try await protectedPlan.addPublicBridgesThroughVPN(node: node, engine: engine, route: nil, resolver: nil)
        }
    }
}

@Test(.enabled(if: TorDirectRuntime.preferredObfs4() != nil && ProcessInfo.processInfo.environment["HIDE_TEST_TOR"] != nil))
func publicBridgeSelectionSupervisesOfflineTor() async throws {
    let binary = URL(fileURLWithPath: try #require(ProcessInfo.processInfo.environment["HIDE_TEST_TOR"]))
    var profile = ConnectionProfile()
    profile.policy = Preset.tor.policy
    profile.bridges = .automatic
    let saved = try TorBridge.parseList("192.0.2.1:443 " + fingerprint)
    var plan = TorProfileCheck(profile: profile, bridges: saved, tor: binary,
                               endpoint: URL(string: "https://check.invalid/")!)
    try await plan.addPublicBridges { try TorBridge.parseList(fixtureObfs4()) }
    let options = try plan.configurations()
    #expect(options.first?.savedBridges == saved)
    let config = try #require(options.dropFirst().first)
    #expect(config.savedBridges == (try TorBridge.parseList(fixtureObfs4())))
    #expect(config.savedBridges.first?.transport == .obfs4)
    plan.directory = try TorBridge.parseList((23...26).map { octet in
        fixtureObfs4().replacingOccurrences(of: "192.0.2.23", with: "192.0.2.\(octet)")
    }.joined(separator: "\n"))
    let batches = try plan.configurations().dropFirst().map(\.savedBridges)
    #expect(batches.map(\.count) == [2, 2])
    #expect(Set(batches.flatMap { $0 }.map(\.line)).count == 4)
    let runtime = TorDirectRuntime()
    try await runtime.launch(binary: binary, configuration: config, listener: true, networkEnabled: false)
    try await Task.sleep(for: .milliseconds(350))
    #expect(await runtime.isRunning)
    try await runtime.stop()
    #expect(await !runtime.isRunning)
}

@Test(.enabled(if: ProcessInfo.processInfo.environment["HIDE_TEST_TOR_DIRECTORY"] == "1"))
func publicBridgeCatalogFromTorProject() async throws {
    let list = try await TorBridgeDirectory.fetch()
    #expect(!list.isEmpty)
}

@Test(.enabled(if: ProcessInfo.processInfo.environment["HIDE_TEST_TOR_LIVE_BRIDGES"] == "1",
               "Opt in to a live public obfs4 bridge and Tor HTTPS check."))
func publicBridgeLiveConnectivity() async throws {
    let binary = URL(fileURLWithPath: try #require(ProcessInfo.processInfo.environment["HIDE_TEST_TOR"]))
    let measure = ProcessInfo.processInfo.environment["HIDE_TEST_TOR_SPEED"] == "1"
    var profile = ConnectionProfile()
    profile.policy = Preset.tor.policy
    profile.bridges = .automatic
    let plan = TorProfileCheck(profile: profile, bridges: [], tor: binary,
                               endpoint: VPNReachability.carrierHealthEndpoint, measureSpeed: measure)
    let report = try await plan.run(engine: nil, candidates: .init(nodes: []), resolver: nil,
                                    timeout: .seconds(45), includePublicBridges: true) { stage in
        print(stage)
    }
    #expect(report.entry == "Current network")
    #expect(report.udp == nil)
    if measure {
        let sample = try #require(report.download, "Tor download failed. \(report.downloadIssue ?? "No sample")")
        #expect((1...100_000_000).contains(sample.bytes))
        #expect(sample.seconds > 0 && sample.seconds < 12)
        #expect(sample.mbps.isFinite && sample.mbps > 0)
        print("Tor route measured \(sample.bytes) bytes in \(sample.seconds) seconds.")
    }
}

#if os(macOS)
import AppKit
import SwiftUI

@Test(.enabled(if: ProcessInfo.processInfo.environment["HIDE_TEST_TOR_DISCOVERY_SCREENSHOT"] != nil))
@MainActor func renderAutomaticTorDiscovery() throws {
    let directory = URL(fileURLWithPath: try #require(ProcessInfo.processInfo.environment["HIDE_TEST_TOR_DISCOVERY_SCREENSHOT"]))
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    var identity = Identity(name: "Example identity")
    identity.profile.policy = Preset.tor.policy
    identity.profile.bridges = .automatic
    let content = TorProfileCheckView(identity: identity)
        .background(Appearance.dark.surface).environment(\.colorScheme, .dark).tint(Appearance.dark.accent)
    let host = NSHostingView(rootView: content)
    host.frame = NSRect(origin: .zero, size: host.fittingSize)
    host.layoutSubtreeIfNeeded()
    let bitmap = try #require(host.bitmapImageRepForCachingDisplay(in: host.bounds))
    host.cacheDisplay(in: host.bounds, to: bitmap)
    let png = try #require(bitmap.representation(using: .png, properties: [:]))
    try png.write(to: directory.appendingPathComponent("124-automatic-tor.png"))
}
#endif

@Test(.enabled(if: TorDirectRuntime.preferredObfs4() != nil && ProcessInfo.processInfo.environment["HIDE_TEST_TOR"] != nil))
func managedObfs4UsesAuthenticatedSOCKSUpstream() async throws {
    let binary = URL(fileURLWithPath: try #require(ProcessInfo.processInfo.environment["HIDE_TEST_TOR"]))
    let plugin = try #require(TorDirectRuntime.preferredObfs4(tor: binary))
    let script = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        .deletingLastPathComponent().appendingPathComponent("Fixtures/tor_managed_proxy_witness.py")
    let witness = Process()
    let output = Pipe()
    witness.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
    witness.arguments = ["-B", script.path]
    witness.standardOutput = output
    try witness.run()
    defer { if witness.isRunning { witness.terminate(); witness.waitUntilExit() } }
    var line = Data()
    while let byte = try output.fileHandleForReading.read(upToCount: 1), !byte.isEmpty, byte != Data([10]) {
        line.append(byte)
    }
    let port = try #require(UInt16(String(decoding: line, as: UTF8.self)))
    let bridge = try #require(TorBridge.parseList(fixtureObfs4()).first)
    let config = TorClientConfiguration(bridgePolicy: .manual, savedBridges: [bridge],
                                        bundledBridges: [], transportExecutable: plugin)
    let runtime = TorDirectRuntime()
    let upstream = try TorSOCKSUpstream(port: port, username: "fixture_user", password: "fixture_password")
    try await runtime.launchThroughVPN(binary: binary, configuration: config, upstream: upstream, listener: true)
    do {
        let deadline = ContinuousClock.now.advanced(by: .seconds(17))
        while witness.isRunning && ContinuousClock.now < deadline {
            #expect(await runtime.isRunning)
            try await Task.sleep(for: .milliseconds(100))
        }
        try #require(!witness.isRunning)
        #expect(witness.terminationStatus == 0)
        try await runtime.stop()
        #expect(await !runtime.isRunning)
    } catch {
        try await runtime.stop()
        throw error
    }
}

@Test func torControlParsesOnlyBuiltGeneralCircuitsAndNumericRelayEndpoints() throws {
    let first = String(repeating: "A", count: 40)
    let second = String(repeating: "B", count: 40)
    let third = String(repeating: "C", count: 40)
    let path = "$\(first)~alpha,$\(second)~beta,$\(third)~gamma"
    let circuits = TorControl.parseCircuits([
        "10 BUILT \(path) PURPOSE=GENERAL",
        "11 EXTENDED \(path) PURPOSE=GENERAL",
        "12 BUILT \(path) PURPOSE=HS_CLIENT_REND",
        "13 BUILT $invalid,$invalid,$invalid PURPOSE=GENERAL"
    ])
    #expect(circuits.map(\.id) == ["10"])
    #expect(circuits.first?.relays == [first, second, third])
    let endpoints = TorControl.parseEndpoints([
        "r relay identity digest 2026-12-19 00:00:00 192.0.2.5 9001 0",
        "a [2001:db8::5]:443", "a invalid.example:443"
    ])
    #expect(Set(endpoints.map(\.address)) == ["192.0.2.5", "2001:db8::5"])
}

@Test(.enabled(if: ProcessInfo.processInfo.environment["HIDE_TEST_TOR"] != nil))
func torControlAuthenticatesToLocalNetworkDisabledTor() async throws {
    let binary = URL(fileURLWithPath: try #require(ProcessInfo.processInfo.environment["HIDE_TEST_TOR"]))
    let runtime = TorDirectRuntime()
    let config = TorClientConfiguration(bridgePolicy: .off, savedBridges: [], bundledBridges: [], transportExecutable: nil)
    try await runtime.launch(binary: binary, configuration: config, listener: true, networkEnabled: false)
    do {
        let maybeControl = await runtime.control
        let control = try #require(maybeControl)
        var circuits: [TorControl.Circuit]?
        for _ in 0..<20 {
            circuits = try? control.circuits()
            if circuits != nil { break }
            try await Task.sleep(for: .milliseconds(100))
        }
        #expect(try #require(circuits).isEmpty)
        try control.newCircuit()
        try await runtime.stop()
    } catch {
        try await runtime.stop()
        throw error
    }
}

@Test func directTorGuardAdmitsOnlyObservedAdvertisedEntryRelays() throws {
    let actual = try PacketFilterPolicy.Endpoint(address: "192.0.2.5", port: 443, carrier: .tcp)
    let unrelated = try PacketFilterPolicy.Endpoint(address: "192.0.2.6", port: 443, carrier: .tcp)
    let unobserved = try PacketFilterPolicy.Endpoint(address: "192.0.2.7", port: 443, carrier: .tcp)
    let data = Data("""
    {"connections":[
      {"metadata":{"network":"tcp","destinationIP":"192.0.2.5","destinationPort":"443"},"chains":["Hide-Tor-Carrier"]},
      {"metadata":{"network":"tcp","destinationIP":"192.0.2.6","destinationPort":443},"chains":["Hide-Tor-Carrier"]},
      {"metadata":{"network":"udp","destinationIP":"192.0.2.7","destinationPort":"443"},"chains":["Hide-Tor-Carrier"]}]}
    """.utf8)
    let observed = MihomoTorUpstreamRuntime.relayEndpoints(from: data)
    #expect(observed == [actual, unrelated])
    let circuit = TorControl.Circuit(id: "1", relays: [fingerprint, fingerprint, fingerprint])
    let selected = try TorProfileCheck.selectGuardEndpoints(circuits: [circuit], actual: observed, limit: 1) { id in
        #expect(id == fingerprint)
        return [actual, unobserved]
    }
    #expect(selected == [actual])
    #expect(try TorProfileCheck.selectGuardEndpoints(circuits: [circuit], actual: observed, limit: 1) { _ in [unobserved] }.isEmpty)
}

@Test func torProgressUsesOnlyBoundedBootstrapNotices() {
    #expect(TorDirectRuntime.bootstrapPercent("[notice] Bootstrapped 5% (conn): Connecting\n[notice] Bootstrapped 90% (ap_handshake): Handshake") == 90)
    #expect(TorDirectRuntime.bootstrapPercent("[notice] Bootstrapped 101%") == nil)
    #expect(TorDirectRuntime.bootstrapPercent("[warn] Bootstrapped 100%") == nil)
}

@Test func bridgeDownloadAcceptsOnlyValidHTTPSDataAndExpectedTimeout() throws {
    let full = try VPNReachability.parseDownload(status: 0, output: "200 10000000 0.8 application/octet-stream", limit: 10)
    #expect(full.mbps == 100)
    let partial = try VPNReachability.parseDownload(status: 28, output: "206 125000 1.0", limit: 1)
    #expect(partial.mbps == 1)
    for result in ["200 0 10", "200 100 0", "302 100 10", "200 100 1", "200 42 nan", "000 0 10", "200 100 10 text/html"] {
        #expect(throws: VPNReachability.DownloadFailure.self) {
            try VPNReachability.parseDownload(status: 28, output: result, limit: 10)
        }
    }
    #expect(throws: VPNReachability.DownloadFailure.self) {
        try VPNReachability.parseDownload(status: 60, output: "200 100 10", limit: 10)
    }
}

@Test func torDisplayUsesBuiltCircuitWhenNoStreamsAreActive() {
    let idle = TorControl.Circuit(id: "1", relays: ["A", "B", "C"])
    let active = TorControl.Circuit(id: "2", relays: ["D", "E", "F"])
    #expect(TorControl.displayedCircuit([idle, active], activeIDs: ["2"]) == active)
    #expect(TorControl.displayedCircuit([idle], activeIDs: []) == idle)
    #expect(TorControl.displayedCircuit([], activeIDs: []) == nil)
}
