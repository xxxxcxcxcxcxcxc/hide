import Foundation
import HideEngine
import Testing
@testable import Hide

@Test func strictRoutePlanDoesNotAcceptUnclassifiedTraffic() {
    for preset in Preset.allCases {
        let plan = RoutePlan(policy: preset.policy)
        #expect(plan.rules.last == "MATCH,REJECT")
        #expect(plan.rules.allSatisfy { !$0.contains("DIRECT") })
        #expect(plan.udp == (preset.policy.udp ? .vpn : .block))
    }
    #expect(RoutePlan(policy: Preset.chained.policy).requiredOutbounds == [.torOverVPN])
    #expect(RoutePlan(policy: Preset.hybrid.policy).requiredOutbounds == [.tor, .vpn])
}

@Test func tunnelTransportCanBeBoundToAnObservedInterface() throws {
    let node = ImportedNode(name: "Example", kind: .vless, server: "192.0.2.1", port: 443,
                            options: ["uuid": .text("8fa00acf-56a2-42d2-8e90-27720be0f052"),
                                      "tls": .flag(true)])
    let candidates = VPNCandidates(nodes: [node])
    var config = MihomoVPNConfiguration(policy: Preset.vpn.policy, candidates: candidates,
                                         verified: .init(tcp: [node.id]), transportInterface: "utun4")
    let object = try #require(JSONSerialization.jsonObject(with: config.encode()) as? [String: Any])
    let nodes = try #require(object["proxies"] as? [[String: Any]])
    #expect(nodes.first?["interface-name"] as? String == "utun4")
    for bad in ["", "utun4\n", "utun4,foo", String(repeating: "a", count: 16)] {
        config.transportInterface = bad
        #expect(throws: MihomoVPNConfigurationError.invalidInterface) { try config.encode() }
    }
}

private struct Relay: Encodable {
    var name: Route
    let type = "socks5"
    let server = "127.0.0.1"
    let port: Int
    var udp: Bool
}

private struct EngineFixture: Encodable {
    let mode = "rule"
    let proxies: [Relay]
    let rules: [String]
}

@Test(.enabled(if: ProcessInfo.processInfo.environment["HIDE_TEST_MIHOMO"] != nil,
               "Set HIDE_TEST_MIHOMO to run against a local engine binary."))
func mihomoAcceptsPresetRules() throws {
    guard let engine = ProcessInfo.processInfo.environment["HIDE_TEST_MIHOMO"] else { return }
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false)
    defer { try? FileManager.default.removeItem(at: dir) }

    for preset in Preset.allCases {
        let plan = RoutePlan(policy: preset.policy)
        let config = EngineFixture(
            proxies: plan.requiredOutbounds.sorted { $0.rawValue < $1.rawValue }.enumerated().map {
                Relay(name: $0.element, port: 18080 + $0.offset, udp: $0.element == .vpn)
            },
            rules: plan.rules
        )
        let path = dir.appendingPathComponent("config.json")
        try JSONEncoder().encode(config).write(to: path)
        let process = Process()
        process.executableURL = URL(fileURLWithPath: engine)
        process.arguments = ["-t", "-d", dir.path, "-f", path.path]
        let messages = Pipe()
        process.standardOutput = messages
        process.standardError = messages
        try process.run()
        let output = messages.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        #expect(process.terminationStatus == 0,
                "\(preset.rawValue): \(String(decoding: output, as: UTF8.self))")
    }
}

@Test(.enabled(if: ProcessInfo.processInfo.environment["HIDE_TEST_MIHOMO"] != nil,
               "Set HIDE_TEST_MIHOMO to run against a local engine binary."))
func mihomoHybridSelectsTCPAndUDPRelaysAndDoesNotFallBackToDirect() throws {
    guard let engine = ProcessInfo.processInfo.environment["HIDE_TEST_MIHOMO"] else { return }
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false)
    defer { try? FileManager.default.removeItem(at: dir) }

    let node = ImportedNode(name: "Synthetic UDP relay", kind: .hysteria2, server: "127.0.0.1", port: 18080, options: [:])
    // Synthetic loopback fixture; this is not a production Tor configuration.
    let fixture: [String: Any] = ["mode": "rule", "proxies": [
        ["name": VPNSelection.server(node).outbound, "type": "socks5", "server": "127.0.0.1", "port": 18080, "udp": true],
        ["name": "Hide-Tor", "type": "socks5", "server": "127.0.0.1", "port": 18081, "udp": false]
    ], "rules": ["NETWORK,udp,\(VPNSelection.server(node).outbound)", "NETWORK,tcp,Hide-Tor", "MATCH,REJECT"]]
    let config = dir.appendingPathComponent("config.json")
    try JSONSerialization.data(withJSONObject: fixture).write(to: config)
    let script = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        .deletingLastPathComponent().appendingPathComponent("Fixtures/mihomo_loopback.py")
    let process = Process()
    process.executableURL = URL(fileURLWithPath: "/usr/bin/env")
    process.arguments = ["python3", script.path, engine, config.path]
    let output = Pipe()
    process.standardOutput = output
    process.standardError = output
    try process.run()
    let messages = output.fileHandleForReading.readDataToEndOfFile()
    process.waitUntilExit()
    #expect(process.terminationStatus == 0, "\(String(decoding: messages, as: UTF8.self))")
}

@Test(.enabled(if: ProcessInfo.processInfo.environment["HIDE_TEST_MIHOMO"] != nil &&
               ProcessInfo.processInfo.environment["HIDE_TEST_TUN2SOCKS"] != nil,
               "Set HIDE_TEST_MIHOMO and HIDE_TEST_TUN2SOCKS for the local IP packet test."))
func sendsAndReceivesPacketsThroughMihomoWithoutAnOSTunnel() throws {
    let environment = ProcessInfo.processInfo.environment
    guard let engine = environment["HIDE_TEST_MIHOMO"], let adapter = environment["HIDE_TEST_TUN2SOCKS"] else { return }
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false)
    defer { try? FileManager.default.removeItem(at: dir) }

    let fixture = EngineFixture(proxies: [Relay(name: .vpn, port: 18080, udp: true)],
                                rules: RoutePlan(policy: Preset.vpn.policy).rules)
    let config = dir.appendingPathComponent("config.json")
    try JSONEncoder().encode(fixture).write(to: config)
    let script = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        .deletingLastPathComponent().appendingPathComponent("Fixtures/packet_loopback.py")
    let process = Process()
    process.executableURL = URL(fileURLWithPath: "/usr/bin/env")
    process.arguments = ["python3", "-B", script.path, engine, adapter, config.path]
    let output = Pipe()
    process.standardOutput = output
    process.standardError = output
    try process.run()
    let messages = output.fileHandleForReading.readDataToEndOfFile()
    process.waitUntilExit()
    #expect(process.terminationStatus == 0, "\(String(decoding: messages, as: UTF8.self))")
}

@Test func applicationRoutesBlockUnknownProcessesAndUnsupportedTransports() throws {
    let safari = try ApplicationRoute(
        executablePath: "/Applications/Safari.app/Contents/MacOS/Safari", policy: Preset.chained.policy
    )
    let rules = try ApplicationRoutes([safari])
    #expect(rules.rules == [
        "AND,((PROCESS-PATH,/Applications/Safari.app/Contents/MacOS/Safari),(NETWORK,udp)),REJECT",
        "AND,((PROCESS-PATH,/Applications/Safari.app/Contents/MacOS/Safari),(NETWORK,tcp)),Hide-Tor-Over-VPN",
        "PROCESS-PATH,/Applications/Safari.app/Contents/MacOS/Safari,REJECT",
        "MATCH,REJECT"
    ])
    #expect(rules.requiredOutbounds == [.torOverVPN])
    #expect(try ApplicationRoutes([]).rules == ["MATCH,REJECT"])
}

@Test func applicationRulesRejectMalformedOrDuplicatePaths() throws {
    for unsafe in ["Safari", "/tmp/bad,element", "/tmp/bad)path", "/tmp/bad\npath"] {
        #expect(throws: ApplicationRouteError.invalidExecutablePath) {
            try ApplicationRoute(executablePath: unsafe, policy: Preset.vpn.policy)
        }
    }
    let first = try ApplicationRoute(executablePath: "/Applications/Example App", policy: Preset.vpn.policy)
    let duplicate = try ApplicationRoute(executablePath: "/Applications/example app", policy: Preset.tor.policy)
    #expect(throws: ApplicationRouteError.duplicateExecutablePath) {
        try ApplicationRoutes([first, duplicate])
    }
}

@Test(.enabled(if: ProcessInfo.processInfo.environment["HIDE_TEST_MIHOMO"] != nil,
               "Set HIDE_TEST_MIHOMO to validate native TUN and process rule fixtures."))
func mihomoValidatesNativeTunAndRejectsUnresolvedApplications() throws {
    guard let engine = ProcessInfo.processInfo.environment["HIDE_TEST_MIHOMO"] else { return }
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false)
    defer { try? FileManager.default.removeItem(at: dir) }
    let fixtures = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        .deletingLastPathComponent().appendingPathComponent("Fixtures")
    try verifyProcess(
        executable: engine,
        arguments: ["-t", "-d", dir.path, "-f", fixtures.appendingPathComponent("native_tun_lab.yaml").path]
    )

    let rule = try ApplicationRoute(executablePath: "/usr/bin/curl", policy: Preset.tor.policy)
    let plan = try ApplicationRoutes([rule])
    let fixture = EngineFixture(proxies: [Relay(name: .tor, port: 18080, udp: false)], rules: plan.rules)
    var config = try #require(JSONSerialization.jsonObject(with: JSONEncoder().encode(fixture)) as? [String: Any])
    config["find-process-mode"] = "always"
    config["log-level"] = "debug"
    let path = dir.appendingPathComponent("config.json")
    try JSONSerialization.data(withJSONObject: config, options: .withoutEscapingSlashes).write(to: path)
    let script = fixtures.appendingPathComponent("mihomo_loopback.py")
    try verifyProcess(executable: "/usr/bin/env",
                      arguments: ["python3", "-B", script.path, engine, path.path, "--process-rules"])
}

private func verifyProcess(executable: String, arguments: [String]) throws {
    let process = Process()
    process.executableURL = URL(fileURLWithPath: executable)
    process.arguments = arguments
    let output = Pipe()
    process.standardOutput = output
    process.standardError = output
    try process.run()
    let messages = output.fileHandleForReading.readDataToEndOfFile()
    process.waitUntilExit()
    let text = String(decoding: messages, as: UTF8.self)
    #expect(process.terminationStatus == 0, "\(text)")
    for line in text.split(whereSeparator: \.isNewline) where line.hasPrefix("Application routing: ") {
        print(line)
    }
}

@Test(.enabled(if: ProcessInfo.processInfo.environment["HIDE_TEST_MIHOMO"] != nil,
               "Set HIDE_TEST_MIHOMO to validate the privileged native TUN lab configuration."))
func nativeTunLabConfigValidatesWithoutAdministratorAccess() throws {
    guard let engine = ProcessInfo.processInfo.environment["HIDE_TEST_MIHOMO"] else { return }
    let project = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        .deletingLastPathComponent().deletingLastPathComponent()
    let targetTests = project.appendingPathComponent("Tests/Fixtures/native_tun_targets.py")
    try verifyProcess(executable: "/usr/bin/python3", arguments: ["-B", targetTests.path])
    let launcher = project.appendingPathComponent("scripts/native-tun-lab.py")
    try verifyProcess(executable: "/usr/bin/python3",
                      arguments: ["-B", launcher.path, "--check", "--engine", engine])
    try verifyProcess(executable: "/usr/bin/python3",
                      arguments: ["-B", launcher.path, "--check", "--interface-only", "--engine", engine])
}

@Test(.enabled(if: ProcessInfo.processInfo.environment["HIDE_TEST_PINNED_MIHOMO"] != nil,
               "Set HIDE_TEST_PINNED_MIHOMO to validate native TUN with the pinned arm64 binary."))
func pinnedMihomoAcceptsInitialBlockingNativeTUNConfig() async throws {
    let path = try #require(ProcessInfo.processInfo.environment["HIDE_TEST_PINNED_MIHOMO"])
    let configuration = try #require(JSONSerialization.jsonObject(with: MihomoNativeTUNPreflight.configuration()) as? [String: Any])
    let tun = try #require(configuration["tun"] as? [String: Any])
    #expect(configuration["rules"] as? [String] == ["MATCH,REJECT"])
    #expect(tun["route-address"] as? [String] == ["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"])
    #expect(configuration["external-controller"] == nil)
    #expect(configuration["mixed-port"] == nil)
    await #expect(throws: MihomoPreflightError.unverifiedBinary) {
        try await MihomoNativeTUNPreflight.validate(binary: URL(fileURLWithPath: "/usr/bin/true"))
    }
    for stack in TunnelSettings.Stack.allCases {
        let tunnel = TunnelSettings(stack: stack, mtu: stack == .mixed ? .minimum : .standard)
        try await MihomoNativeTUNPreflight.validate(binary: URL(fileURLWithPath: path), tunnel: tunnel)
    }
    let node = ImportedNode(name: "Local fixture", kind: .hysteria2, server: "127.0.0.1", port: 18080, options: [:])
    let vpn = MihomoVPNConfiguration(policy: Preset.vpn.policy, candidates: VPNCandidates(nodes: [node]),
                                      verified: .init(tcp: [node.id], udp: [node.id]),
                                      transportInterface: "utun4")
    let routed = try #require(JSONSerialization.jsonObject(with: MihomoNativeTUNPreflight.configuration(vpn: vpn)) as? [String: Any])
    let rules = try #require(routed["rules"] as? [String])
    #expect(rules.last == "MATCH,REJECT")
    #expect(rules.allSatisfy { !$0.contains(",DIRECT") })
    #expect(routed["tun"] != nil)
    try await MihomoNativeTUNPreflight.validate(binary: URL(fileURLWithPath: path), vpn: vpn)
    let dns = try ProtectedDNS(address: "https://192.0.2.53/dns-query", outbound: VPNSelection.server(node).outbound)
    try await MihomoNativeTUNPreflight.validate(binary: URL(fileURLWithPath: path), vpn: vpn, protectedDNS: dns)
}

@Test(.enabled(if: ProcessInfo.processInfo.environment["HIDE_TEST_PINNED_MIHOMO"] != nil,
               "Set HIDE_TEST_PINNED_MIHOMO to start the pinned Tor upstream against local fixtures."))
func torUpstreamRequiresAuthenticationAndNeverRetriesDirectly() async throws {
    let path = try #require(ProcessInfo.processInfo.environment["HIDE_TEST_PINNED_MIHOMO"])
    let script = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        .deletingLastPathComponent().appendingPathComponent("Fixtures/tor_upstream_loopback.py")

    func runFixture(arguments: [String] = [], input: Data? = nil) throws -> String {
        let process = Process()
        let output = Pipe()
        let stdin = Pipe()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        process.arguments = ["-B", script.path] + arguments
        process.standardOutput = output
        process.standardError = output
        process.standardInput = stdin
        try process.run()
        if let input { try stdin.fileHandleForWriting.write(contentsOf: input) }
        try stdin.fileHandleForWriting.close()
        let message = String(decoding: output.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        process.waitUntilExit()
        try #require(process.terminationStatus == 0, "\(message)")
        return message
    }

    let ports = try runFixture(arguments: ["reserve"]).split(whereSeparator: \.isWhitespace).compactMap { UInt16($0) }
    try #require(ports.count == 2)
    let node = ImportedNode(name: "Offline VPN", kind: .vless, server: "127.0.0.1", port: Int(ports[1]),
                            options: ["uuid": .text("8fa00acf-56a2-42d2-8e90-27720be0f052"), "tls": .flag(true)])
    let candidates = VPNCandidates(nodes: [node])
    #expect(throws: MihomoTorUpstreamError.noVerifiedVPN) {
        try MihomoTorUpstreamRuntime(port: ports[0], candidates: candidates, verified: .init())
    }
    let runtime = try MihomoTorUpstreamRuntime(port: ports[0], candidates: candidates, verified: .init(tcp: [node.id]))
    let configurationData = try await runtime.configuration()
    let config = try #require(JSONSerialization.jsonObject(with: configurationData) as? [String: Any])
    #expect(config["log-level"] as? String == "silent")
    try await runtime.launch(binary: URL(fileURLWithPath: path))
    do {
        let connection = try JSONSerialization.data(withJSONObject: [
            "port": runtime.port, "username": runtime.username, "password": runtime.password
        ])
        _ = try runFixture(input: connection)
    } catch {
        try await runtime.stop()
        throw error
    }
    try await runtime.stop()
    #expect(await !runtime.isRunning)

    if let torPath = ProcessInfo.processInfo.environment["HIDE_TEST_TOR"] {
        let configuration = TorClientConfiguration(
            bridgePolicy: .off, savedBridges: [], bundledBridges: [], transportExecutable: nil
        )
        await #expect(throws: TorRuntimeError.bootstrapTimedOut) {
            try await TorOverVPNSession.start(
                mihomoBinary: URL(fileURLWithPath: path), torBinary: URL(fileURLWithPath: torPath),
                mihomo: runtime, torConfiguration: configuration,
                bootstrapTimeout: .milliseconds(500), networkEnabled: false
            )
        }
        #expect(await !runtime.isRunning)
    }
}

@Test func tunnelSettingsStayLocalToEachIdentity() throws {
    var preferences = Preferences()
    let old = try JSONEncoder().encode(preferences)
    #expect(!String(decoding: old, as: UTF8.self).contains("\"tunnel\""))
    preferences = try JSONDecoder().decode(Preferences.self, from: old)
    #expect(preferences.identities[0].tunnelSettings == TunnelSettings(stack: .gvisor, mtu: .standard))
    preferences.identities.append(Identity(name: "Travel"))
    let custom = TunnelSettings(stack: .system, mtu: .medium)
    preferences.identities[1].tunnel = custom
    let restored = try JSONDecoder().decode(Preferences.self, from: JSONEncoder().encode(preferences))
    #expect(restored.identities[0].tunnelSettings == TunnelSettings())
    #expect(restored.identities[1].tunnelSettings == custom)
}

@Test func tunnelOptionsPreserveBlockingRules() throws {
    for stack in TunnelSettings.Stack.allCases {
        for mtu in TunnelSettings.MTU.allCases {
            let data = try MihomoNativeTUNPreflight.configuration(tunnel: .init(stack: stack, mtu: mtu))
            let config = try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])
            let tun = try #require(config["tun"] as? [String: Any])
            #expect(tun["mtu"] as? Int == mtu.rawValue)
            #expect(tun["stack"] as? String == stack.rawValue.lowercased())
            #expect(tun["route-address"] as? [String] == ["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"])
            #expect(config["rules"] as? [String] == ["MATCH,REJECT"])
            let native = try NativePacketEngine.configuration(profile: data)
            let actual = try #require(JSONSerialization.jsonObject(with: native) as? [String: Any])
            let reader = try #require(actual["tun"] as? [String: Any])
            #expect(reader["file-descriptor"] as? Int == 3)
            #expect(reader["route-address"] == nil)
            #expect(reader["dns-hijack"] as? [String] == [])
            #expect(reader["auto-route"] as? Bool == false)
            #expect(reader["mtu"] as? Int == mtu.rawValue)
            #expect(reader["stack"] as? String == stack.rawValue.lowercased())
            #expect(actual["rules"] as? [String] == ["MATCH,REJECT"])
            #expect(try NativePacketEngine.configuration(profile: native) == native)
        }
    }
}


@Test func chainedNativeProfileRoutesTCPAndDNSThroughTor() async throws {
    let node = ImportedNode(name: "Synthetic", kind: .vless, server: "192.0.2.1", port: 443,
                            options: ["uuid": .text("8fa00acf-56a2-42d2-8e90-27720be0f052"),
                                      "tls": .flag(true), "udp": .flag(true)])
    let dns = try ProtectedDNS(address: "https://192.0.2.53/dns-query", outbound: Route.torOverVPN.rawValue)
    for udp in [false, true] {
        let vpn = MihomoVPNConfiguration(policy: .init(tcp: .vpn, udp: udp), candidates: .init(nodes: [node]),
                                         verified: .init(tcp: [node.id], udp: udp ? [node.id] : []))
        let bytes = try MihomoNativeTUNPreflight.configuration(vpn: vpn, protectedDNS: dns, torPort: 18081)
        let config = try #require(JSONSerialization.jsonObject(with: bytes) as? [String: Any])
        let rules = try #require(config["rules"] as? [String])
        #expect(rules == ["NETWORK,udp,\(udp ? VPNSelection.server(node).outbound : "REJECT")",
                          "NETWORK,tcp,Hide-Tor-Over-VPN", "MATCH,REJECT"])
        let resolver = try #require(config["dns"] as? [String: Any])
        #expect(resolver["nameserver"] as? [String] == ["https://192.0.2.53/dns-query#Hide-Tor-Over-VPN"])
        let tor = try #require((config["proxies"] as? [[String: Any]])?.first { $0["name"] as? String == Route.torOverVPN.rawValue })
        #expect(tor["server"] as? String == "127.0.0.1")
        #expect(tor["udp"] as? Bool == false)
        if let path = ProcessInfo.processInfo.environment["HIDE_TEST_PINNED_MIHOMO"] {
            try await MihomoNativeTUNPreflight.validate(binary: URL(fileURLWithPath: path), vpn: vpn,
                                                        protectedDNS: dns, torPort: 18081)
        }
    }
}

@Test func directTorSystemUsesOnlyTheSelectedBridgeCarrier() async throws {
    let fingerprint = String(repeating: "A", count: 40)
    for (address, cidr) in [("192.0.2.1", "IP-CIDR,192.0.2.1/32"), ("[2001:db8::1]", "IP-CIDR6,2001:db8::1/128")] {
        let bridge = try #require(TorBridge.parseList("\(address):443 \(fingerprint)").first)
        let endpoint = try bridge.directEndpoint()
        let runtime = try MihomoTorUpstreamRuntime(bridge: endpoint, port: LocalListenerPort.reserve(),
                                                   route: .init(interface: "en0", index: 1))
        let data = try await runtime.configuration()
        let config = try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])
        #expect(config["rules"] as? [String] == ["AND,((NETWORK,tcp),(DST-PORT,443),(\(cidr),no-resolve)),Hide-Bridge", "MATCH,REJECT"])
        let proxy = try #require((config["proxies"] as? [[String: Any]])?.first)
        #expect(proxy["type"] as? String == "direct")
        #expect(proxy["interface-name"] as? String == "en0")
        if let path = ProcessInfo.processInfo.environment["HIDE_TEST_PINNED_MIHOMO"] {
            try await runtime.launch(binary: URL(fileURLWithPath: path))
            try await runtime.stop()
        }
    }
    let vpn = MihomoVPNConfiguration(policy: .init(tcp: .vpn, udp: false),
                                     candidates: .init(nodes: []), verified: .init())
    let dns = try ProtectedDNS(address: "https://192.0.2.53/dns-query", outbound: Route.tor.rawValue)
    let bytes = try MihomoNativeTUNPreflight.configuration(vpn: vpn, protectedDNS: dns, torPort: 18082, torRoute: .tor)
    let config = try #require(JSONSerialization.jsonObject(with: bytes) as? [String: Any])
    #expect(config["rules"] as? [String] == ["NETWORK,udp,REJECT", "NETWORK,tcp,Hide-Tor", "MATCH,REJECT"])
    if let path = ProcessInfo.processInfo.environment["HIDE_TEST_PINNED_MIHOMO"] {
        try await MihomoNativeTUNPreflight.validate(binary: URL(fileURLWithPath: path), vpn: vpn,
                                                    protectedDNS: dns, torPort: 18082, torRoute: .tor)
    }
}
