import Darwin
import Foundation
import Testing
@testable import Hide

private let sample = """
mixed-port: 7890
external-controller: 0.0.0.0:9090
rules: [MATCH,DIRECT]
proxy-providers:
  external:
    type: http
    url: https://unreachable.example/secret
proxies:
  - name: Example VLESS
    type: vless
    server: relay.example
    port: 443
    uuid: 8fa00acf-56a2-42d2-8e90-27720be0f052
    tls: true
    udp: true
  - name: Example Hysteria2
    type: hysteria2
    server: 2001:db8::1
    port: 443
    password: sample-password
    sni: relay.example
  - name: Unsupported
    type: socks5
    server: 127.0.0.1
    port: 10080
"""

@Test func importProjectsOnlyAllowedEndpointFields() throws {
    let result = try MihomoImport.decode(Data(sample.utf8))
    #expect(result.nodes.map(\.kind) == [.vless, .hysteria2])
    #expect(result.rejected == 1)
    #expect(result.omittedSections == 4)
    let config = result.nodes[0].config(named: Route.vpn.rawValue)
    #expect(Set(config.keys) == ["name", "type", "server", "port", "uuid", "tls", "udp", "network"])
    #expect(config["name"] as? String == Route.vpn.rawValue)
}

@Test func importRejectsAnchorsDuplicateKeysAndDeepNesting() throws {
    let anchored = sample.replacingOccurrences(of: "Example VLESS", with: "&name Example VLESS")
    #expect(throws: MihomoImportError.unsupportedStructure) {
        try MihomoImport.decode(Data(anchored.utf8))
    }
    let duplicate = sample + "\nproxies: []"
    #expect(throws: MihomoImportError.self) { try MihomoImport.decode(Data(duplicate.utf8)) }
    let deep = sample + "\nother: " + String(repeating: "[", count: 3000) + "0" + String(repeating: "]", count: 3000)
    #expect(throws: MihomoImportError.self) { try MihomoImport.decode(Data(deep.utf8)) }
    #expect(throws: MihomoImportError.tooLarge) {
        try MihomoImport.decode(Data(count: MihomoImport.maxBytes + 1))
    }
}

@Test func importSkipsNodesWithRoutingOverridesOrDisabledTLSValidation() throws {
    let unsafe = sample
        .replacingOccurrences(of: "udp: true", with: "udp: true\n    dialer-proxy: DIRECT")
        .replacingOccurrences(of: "sni: relay.example", with: "sni: relay.example\n    skip-cert-verify: true")
    #expect(throws: MihomoImportError.noSupportedNodes) { try MihomoImport.decode(Data(unsafe.utf8)) }
}

@Test(.enabled(if: ProcessInfo.processInfo.environment["HIDE_TEST_MIHOMO"] != nil,
               "Set HIDE_TEST_MIHOMO to validate imported nodes against a local engine binary."))
func mihomoParsesImportedEndpointTypes() throws {
    guard let engine = ProcessInfo.processInfo.environment["HIDE_TEST_MIHOMO"] else { return }
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false)
    defer { try? FileManager.default.removeItem(at: dir) }

    let sampleNodes = try MihomoImport.decode(Data(sample.utf8)).nodes
    let amneziaNodes = try MihomoImport.decode(Data(exampleAmnezia.utf8)).nodes
    let modern = try MihomoImport.decode(Data(exampleAmnezia3.utf8)).nodes
    for node in sampleNodes + amneziaNodes + modern {
        let config = MihomoVPNConfiguration(
            policy: Preset.vpn.policy,
            candidates: VPNCandidates(nodes: [node]),
            verified: .init(tcp: [node.id], udp: [node.id])
        )
        let path = dir.appendingPathComponent("config.json")
        try config.encode().write(to: path)
        let process = Process()
        process.executableURL = URL(fileURLWithPath: engine)
        process.arguments = ["-t", "-d", dir.path, "-f", path.path]
        let messages = Pipe()
        process.standardOutput = messages
        process.standardError = messages
        try process.run()
        let output = messages.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        #expect(process.terminationStatus == 0, "\(String(decoding: output, as: UTF8.self))")
    }
}

@Test func fallbackPreservesPriorityAndRejectsUnsupportedUDP() throws {
    let tcpOnlySample = sample.replacingOccurrences(of: "udp: true", with: "udp: false")
    let importResult = try MihomoImport.decode(Data(tcpOnlySample.utf8))
    let first = importResult.nodes[0]
    let second = importResult.nodes[1]
    let pool = VPNCandidates(nodes: importResult.nodes)
    let bothVerified = VerifiedVPNTransports(tcp: [first.id, second.id], udp: [first.id, second.id])
    #expect(pool.route(for: .tcp, verified: bothVerified) == .server(first))
    #expect(pool.route(for: .tcp, verified: VerifiedVPNTransports(tcp: [second.id])) == .server(second))
    #expect(pool.route(for: .udp, verified: bothVerified) == .server(second))
    #expect(pool.route(for: .udp, verified: VerifiedVPNTransports(udp: [first.id])).outbound == "REJECT")
    #expect(pool.route(for: .udp, verified: VerifiedVPNTransports(tcp: [second.id])).outbound == "REJECT")
    #expect(pool.route(for: .tcp, verified: VerifiedVPNTransports(udp: [second.id])).outbound == "REJECT")
    #expect(pool.route(for: .tcp, verified: VerifiedVPNTransports()).outbound == "REJECT")
}

private let exampleAmnezia = """
proxies:
  - name: Example AmneziaWG
    type: wireguard
    server: awg.example
    port: 51820
    private-key: AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=
    public-key: AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=
    ip: 192.0.2.10/32
    ipv6: 2001:db8::10/128
    udp: true
    allowed-ips: [0.0.0.0/0, "::/0"]
    amnezia-wg-option:
      version: 2
      jc: 4
      jmin: 24
      jmax: 64
      s1: 18
      s2: 22
      h1: 12345
      h2: 23456
      h3: 34567
      h4: 45678
"""

@Test func importsSinglePeerAmneziaWG() throws {
    let result = try MihomoImport.decode(Data(exampleAmnezia.utf8))
    let peer = try #require(result.nodes.first)
    #expect(peer.protocolName == "AmneziaWG")
    #expect(peer.supportsUDP)
    let config = peer.config(named: Route.vpn.rawValue)
    #expect(config["allowed-ips"] as? [String] == ["0.0.0.0/0", "::/0"])
    #expect((config["amnezia-wg-option"] as? [String: Any])?["version"] as? Int == 2)
    for malformed in [
        exampleAmnezia.replacingOccurrences(of: "version: 2", with: "version: 4"),
        exampleAmnezia.replacingOccurrences(of: "jmin: 24", with: "jmin: 70"),
        exampleAmnezia.replacingOccurrences(of: "192.0.2.10/32", with: "192.0.2.10/33")
    ] {
        #expect(throws: MihomoImportError.noSupportedNodes) { try MihomoImport.decode(Data(malformed.utf8)) }
    }
}

@Test func importsSinglePeerWireGuardFileWithoutAdoptingDNSOrHooks() throws {
    let source = """
    [Interface]
    PrivateKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=
    Address = 192.0.2.10/32, 2001:db8::10/128
    DNS = 192.0.2.53
    Jc = 4
    Jmin = 24
    Jmax = 64

    [Peer]
    PublicKey = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=
    Endpoint = [2001:db8::1]:51820
    AllowedIPs = 0.0.0.0/0, ::/0
    """
    let importResult = try WireGuardImport.decode(Data(source.utf8))
    #expect(importResult.omittedSections == 1)
    let node = try #require(importResult.nodes.first)
    #expect(node.supportsUDP && node.protocolName == "AmneziaWG")
    #expect(node.server == "2001:db8::1")
    #expect(node.options["dns"] == nil)
    #expect(throws: WireGuardImportError.invalid) {
        try WireGuardImport.decode(Data((source + "\nPostUp = ignored").utf8))
    }
}

@Test func compiledVPNConfigUsesOnlyVerifiedTransportRoutes() throws {
    let imported = try MihomoImport.decode(Data(sample.utf8))
    let first = imported.nodes[0]
    let second = imported.nodes[1]
    let candidates = VPNCandidates(nodes: imported.nodes)
    let config = MihomoVPNConfiguration(
        policy: Preset.vpn.policy, candidates: candidates, verified: .init(tcp: [first.id], udp: [second.id])
    )
    let data = try config.encode()
    let document = try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])
    #expect(Set(document.keys) == ["mode", "allow-lan", "proxies", "rules"])
    #expect(document["allow-lan"] as? Bool == false)
    #expect(document["rules"] as? [String] == [
        "NETWORK,udp,Hide-node-" + second.id.uuidString,
        "NETWORK,tcp,Hide-node-" + first.id.uuidString,
        "MATCH,REJECT",
    ])
    let unverified = MihomoVPNConfiguration(policy: Preset.vpn.policy, candidates: candidates, verified: .init())
    let blocked = try #require(JSONSerialization.jsonObject(with: unverified.encode()) as? [String: Any])
    #expect(blocked["rules"] as? [String] == ["NETWORK,udp,REJECT", "NETWORK,tcp,REJECT", "MATCH,REJECT"])
    #expect((blocked["proxies"] as? [[String: Any]])?.isEmpty == true)
    let chained = MihomoVPNConfiguration(policy: Preset.chained.policy, candidates: candidates, verified: config.verified)
    #expect(throws: MihomoVPNConfigurationError.requiresTorRuntime) { try chained.encode() }
    for preset in [Preset.tor, Preset.hybrid] {
        let config = MihomoVPNConfiguration(policy: preset.policy, candidates: candidates, verified: .init())
        #expect(throws: MihomoVPNConfigurationError.requiresTorRuntime) { try config.encode() }
    }
}

@Test func importedServerMergePreservesExistingIDsAndRejectsOversizedList() throws {
    let nodes = try MihomoImport.decode(Data(sample.utf8)).nodes
    let repeated = try MihomoImport.decode(Data(sample.utf8)).nodes
    let merged = try ImportedNode.merging([nodes[0]], with: repeated)
    #expect(merged.count == 2)
    #expect(merged[0].id == nodes[0].id)
    #expect(merged[1] == repeated[1])
    let tooMany = Array(repeating: nodes[1], count: MihomoImport.maxEntries)
    #expect(throws: MihomoImportError.tooManyEntries) {
        try ImportedNode.merging(tooMany, with: [repeated[0]])
    }
}

@Test func xhttpHTTP3RequiresAUDPGuardCarrier() throws {
    let source = """
    proxies:
      - name: QUIC fixture
        type: vless
        server: 192.0.2.10
        port: 443
        uuid: 8fa00acf-56a2-42d2-8e90-27720be0f052
        tls: true
        network: xhttp
        alpn: [h3]
        xhttp-opts: {mode: stream-up, path: /}
    """
    let node = try #require(MihomoImport.decode(Data(source.utf8)).nodes.first)
    let config = MihomoVPNConfiguration(policy: .init(tcp: .vpn, udp: false), candidates: .init(nodes: [node]),
        verified: .init(tcp: [node.id]))
    #expect(try config.filterEndpoints().first?.carrier == .udp)
    #expect(throws: MihomoImportError.noSupportedNodes) {
        try MihomoImport.decode(Data(source.replacingOccurrences(of: "[h3]", with: "[h3, h2]").utf8))
    }
}

@Test func vlessSubscriptionRefreshMigratesUnspecifiedUDPButRespectsManualChoice() throws {
    let old = ImportedNode(name: "Fixture", kind: .vless, server: "192.0.2.14", port: 443, options: [:])
    var updated = old
    updated.id = UUID()
    updated.options["udp"] = .flag(true)
    updated.options["packet-encoding"] = .text("xudp")
    for replace in [false, true] {
        let merged = try ImportedNode.merging([old], with: [updated], replace: replace)
        #expect(merged.count == 1)
        #expect(merged.first?.id == old.id)
        #expect(merged.first?.supportsUDP == true)
        #expect(merged.first?.options["packet-encoding"] == .text("xudp"))
        var disabled = old
        disabled.options["udp"] = .flag(false)
        let kept = try ImportedNode.merging([disabled], with: [updated], replace: replace)
        #expect(kept.count == 1)
        #expect(kept.first?.id == old.id)
        #expect(kept.first?.supportsUDP == false)
        let changed = try ImportedNode.merging([updated], with: [disabled], replace: replace)
        #expect(changed.first?.supportsUDP == !replace)
    }
}

@Test func importsPlainAndBase64VLESSSubscriptions() throws {
    let line = "vless://8fa00acf-56a2-42d2-8e90-27720be0f052@relay.example:443?security=tls&type=ws&sni=relay.example&path=%2Fws#Example"
    for input in [line, Data(line.utf8).base64EncodedString()] {
        let result = try SubscriptionDownload.decode(Data(input.utf8))
        #expect(result.nodes.count == 1)
        #expect(result.nodes[0].kind == .vless)
        #expect(result.nodes[0].supportsUDP)
        #expect(result.nodes[0].options["ws-opts"] == .group(["path": .text("/ws")]))
    }
    let invalid = line.replacingOccurrences(of: "#Example", with: "&allowInsecure=1#Example")
    #expect(throws: (any Error).self) { try SubscriptionDownload.decode(Data(invalid.utf8)) }
}

@Test func importsMixedLinksFromOpaqueSubscriptions() throws {
    let vless = "vless://8fa00acf-56a2-42d2-8e90-27720be0f052@relay.example:443?encryption=none&security=reality&type=raw&headerType=none&host=&path=%2F&sni=relay.example&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=&spx=%2F#Example"
    let hy2 = "hy2://sample%3Asecret@relay.example:443?sni=relay.example&insecure=0&obfs=salamander&obfs-password=sample#UDP"
    let mixed = "ss://unsupported\n\(vless)\n\(hy2)\n"
    for input in [mixed, Data(mixed.utf8).base64EncodedString()] {
        let result = try SubscriptionDownload.decode(Data(input.utf8))
        #expect(result.nodes.map(\.kind) == [.vless, .hysteria2])
        #expect(result.rejected == 1)
        #expect(result.nodes[1].options["password"] == .text("sample:secret"))
    }
    #expect(throws: (any Error).self) {
        try SubscriptionDownload.decode(Data(hy2.replacingOccurrences(of: "insecure=0", with: "insecure=1").utf8))
    }
}

@Test(.enabled(if: ProcessInfo.processInfo.environment["HIDE_TEST_PINNED_MIHOMO"] != nil,
               "Set HIDE_TEST_PINNED_MIHOMO to validate VLESS URI transports."))
func pinnedMihomoAcceptsImportedVLESSSubscriptionTransports() throws {
    let binary = try #require(ProcessInfo.processInfo.environment["HIDE_TEST_PINNED_MIHOMO"])
    let uuid = "8fa00acf-56a2-42d2-8e90-27720be0f052"
    let prefix = "vless://\(uuid)@relay.example:443?"
    let variants = [
        "security=tls&type=tcp&sni=relay.example",
        "security=tls&type=ws&sni=relay.example&path=%2Fws",
        "security=tls&type=grpc&sni=relay.example&serviceName=service",
        "security=reality&type=tcp&sni=relay.example&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=12345678&fp=chrome"
    ]
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
    defer { try? FileManager.default.removeItem(at: directory) }
    for variant in variants {
        let importResult = try SubscriptionDownload.decode(Data((prefix + variant).utf8))
        let node = try #require(importResult.nodes.first)
        let config = MihomoVPNConfiguration(policy: Preset.vpn.policy, candidates: VPNCandidates(nodes: [node]),
                                            verified: .init(tcp: [node.id]))
        let file = directory.appendingPathComponent("config.json")
        try config.encode().write(to: file)
        let process = Process()
        process.executableURL = URL(fileURLWithPath: binary)
        process.arguments = ["-t", "-d", directory.path, "-f", file.path]
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        try process.run()
        process.waitUntilExit()
        #expect(process.terminationStatus == 0, "Mihomo rejected an imported VLESS transport.")
    }
}

private let exampleAmnezia3 = exampleAmnezia.replacingOccurrences(of: "version: 2", with: """
version: 3
      random-trailers: true
      disable-cookies: false
""")

@Test func amneziaVersionsPreserveTypesAndRejectMixedSettings() throws {
    let peer = try #require(MihomoImport.decode(Data(exampleAmnezia3.utf8)).nodes.first)
    guard case .group(let opts) = peer.options["amnezia-wg-option"] else {
        Issue.record("Missing AmneziaWG options")
        return
    }
    #expect(opts["random-trailers"] == .flag(true))
    #expect(opts["disable-cookies"] == .flag(false))
    #expect(opts["version"] == .integer(3))
    let old = exampleAmnezia.replacingOccurrences(of: "version: 2", with: "version: 1\n      itime: 100")
    #expect(try MihomoImport.decode(Data(old.utf8)).nodes.count == 1)
    for bad in ["version: 2\n      itime: 1", "version: 3\n      j1: legacy", "random-trailers: true",
                "version: 3\n      random-trailers: invalid", "version: 1\n      rekey-timeout: '5'"] {
        let input = exampleAmnezia.replacingOccurrences(of: "version: 2", with: bad)
        #expect(throws: MihomoImportError.noSupportedNodes) { try MihomoImport.decode(Data(input.utf8)) }
    }
}

@Test func amneziaConfAcceptsExplicitVersionAndRefusesAmbiguousAliases() throws {
    let input = """
    [Interface]
    Address = 192.0.2.10/32
    PrivateKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=
    Version = 3
    RandomTrailers = 1
    DisableCookies = 0
    [Peer]
    PublicKey = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=
    Endpoint = 192.0.2.23:51820
    AllowedIPs = 0.0.0.0/0
    """
    let peer = try #require(WireGuardImport.decode(Data(input.utf8)).nodes.first)
    guard case .group(let opts) = peer.options["amnezia-wg-option"] else {
        Issue.record("Missing AmneziaWG options")
        return
    }
    #expect(opts["version"] == .integer(3))
    #expect(opts["random-trailers"] == .flag(true))
    #expect(opts["disable-cookies"] == .flag(false))
    let duplicate = input.replacingOccurrences(of: "RandomTrailers = 1", with: "RandomTrailers = 1\nrandom_trailers = 0")
    #expect(throws: WireGuardImportError.invalid) { try WireGuardImport.decode(Data(duplicate.utf8)) }
}

@Test(.enabled(if: ProcessInfo.processInfo.environment["HIDE_TEST_PINNED_MIHOMO"] != nil))
func amneziaPacketEngineContactsOnlyLocalFixture() async throws {
    let path = try #require(ProcessInfo.processInfo.environment["HIDE_TEST_PINNED_MIHOMO"])
    for profile in [exampleAmnezia, exampleAmnezia3] {
        let fd = socket(AF_INET, SOCK_DGRAM, 0)
        try #require(fd >= 0)
        defer { close(fd) }
        let port = try LocalListenerPort.bindLoopback(fd)
        let local = profile.replacingOccurrences(of: "awg.example", with: "127.0.0.1")
            .replacingOccurrences(of: "51820", with: String(port))
        let node = try #require(MihomoImport.decode(Data(local.utf8)).nodes.first)
        let task = Task {
            try await UDPReachability.verifyPacket(node: node, engine: URL(fileURLWithPath: path),
                target: UDPEchoTarget(host: "192.0.2.90", port: 12345), route: nil, tunnel: .init())
        }
        defer { task.cancel() }
        var buffer = [UInt8](repeating: 0, count: 2048)
        let deadline = ContinuousClock.now.advanced(by: .seconds(6))
        var largest = 0
        while ContinuousClock.now < deadline && largest < 100 {
            largest = max(largest, recv(fd, &buffer, buffer.count, MSG_DONTWAIT))
            try await Task.sleep(for: .milliseconds(20))
        }
        task.cancel()
        _ = await task.result
        #expect(largest >= 100)
    }
}

@Test func largeSubscriptionImportsYAMLAndRefreshesTheWholeList() throws {
    let count = MihomoImport.maxEntries
    let entries = (1...count).map { index in
        "  - {name: Node \(index), type: vless, server: r\(index).example, port: 443, uuid: 8fa00acf-56a2-42d2-8e90-27720be0f052, tls: true, udp: true}"
    }
    let source = "proxies:\n" + entries.joined(separator: "\n") + "\n# " + String(repeating: "x", count: 100_000)
    #expect(source.utf8.count > 128 * 1024)
    let result = try SubscriptionDownload.decode(Data(source.utf8))
    #expect(result.nodes.count == count)
    let list = VPNSubscription(name: "Large", address: "https://provider.example/list")
    var library = ServerLibrary(subscriptions: [list])
    try library.refresh(list, incoming: result.nodes)
    try library.validate()
    let ids = library.nodes.map(\.id)
    library.preferences.tcp = ids.last
    library.nodes[0].options["udp"] = .flag(false)
    let next = try SubscriptionDownload.decode(Data(source.utf8))
    try library.refresh(library.subscriptions[0], incoming: next.nodes)
    try library.validate()
    #expect(library.nodes.map(\.id) == ids)
    #expect(!library.nodes[0].supportsUDP)
    #expect(library.preferences.tcp == ids.last)
    #expect(throws: MihomoImportError.tooManyEntries) {
        try SubscriptionDownload.decode(Data(("proxies:\n" + (entries + [entries[0]]).joined(separator: "\n")).utf8))
    }
}

@Test func largeSubscriptionImportsPlainAndEncodedLinks() throws {
    let lines = (1...MihomoImport.maxEntries).map {
        "vless://8fa00acf-56a2-42d2-8e90-27720be0f052@r\($0).example:443?security=tls#relay-\($0)"
    }
    let plain = Data(lines.joined(separator: "\n").utf8)
    for payload in [plain, plain.base64EncodedData()] {
        let list = try SubscriptionDownload.decode(payload)
        #expect(list.nodes.count == lines.count)
    }
    #expect(throws: MihomoImportError.tooManyEntries) {
        try SubscriptionDownload.decode(Data((lines + [lines[0]]).joined(separator: "\n").utf8))
    }
}

@Test func largeSubscriptionImportsXrayBeyondBothOldLimits() throws {
    let configs = (1...200).map { index in
        """
        {"remarks":"Relay \(index)","metadata":"\(String(repeating: "a", count: 60_000))","outbounds":[
        {"protocol":"vless","settings":{"address":"r\(index).example","port":443,"id":"8fa00acf-56a2-42d2-8e90-27720be0f052"},
        "streamSettings":{"network":"tcp","security":"tls"}}]}
        """
    }
    let payload = Data(("[" + configs.joined(separator: ",") + "]").utf8)
    #expect(payload.count > 10 * 1024 * 1024)
    let imported = try SubscriptionDownload.decode(payload)
    #expect(imported.nodes.count == 200)
}

@Test @MainActor func subscriptionLimitMessagesIdentifyTheFailingLimit() throws {
    let errors: [Error] = [MihomoImportError.tooLarge, MihomoImportError.tooManyEntries,
                           ServerLibrary.Failure.tooManyServers, ServerLibrary.Failure.tooManySubscriptions]
    let messages = errors.map { SubscriptionImport.message(for: $0) }
    #expect(Set(messages).count == errors.count)
    #expect(SubscriptionImport.message(for: SubscriptionDownloadError.tooLarge) == messages[0])
    #expect(throws: MihomoImportError.tooLarge) {
        try SubscriptionDownload.decode(Data(count: MihomoImport.maxBytes + 1))
    }
    let node = try #require(try MihomoImport.decode(Data(sample.utf8)).nodes.first)
    let library = ServerLibrary(nodes: Array(repeating: node, count: ServerLibrary.maximumServers + 1))
    #expect(throws: ServerLibrary.Failure.tooManyServers) { try library.validate() }
}
