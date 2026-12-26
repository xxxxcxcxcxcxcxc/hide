import HideEngine
import Foundation
import Testing
@testable import Hide

private func fixtureRoute(_ address: String) -> TransportRoute {
    TransportRoute(interface: "utun4", index: 9)
}

private func server(_ number: Int) -> ImportedNode {
    ImportedNode(name: "Fixture \(number)", kind: .hysteria2, server: "192.0.2.\(number)",
                 port: 443, options: ["password": .text("example")])
}

@Test func rankedPlanHonorsManualRoutesAndRequiresVerifiedStandby() throws {
    let nodes = [server(1), server(2), server(3)]
    let requests = VPNServerHealth.requests(candidates: .init(nodes: nodes), policy: Preset.vpn.policy)
    let checks = requests.enumerated().map { index, request in
        VPNServerHealth.Check(request: request, node: request.node, route: TransportRoute(interface: "en0", index: 4),
                              tcp: .init(milliseconds: 10 + index, regionalReplies: index == 0 ? 1 : 2),
                              udpMilliseconds: index == 2 ? nil : 20)
    }
    let resolver = try CustomDNS("https://192.0.2.53/dns-query")
    let endpoint = URL(string: "https://example.test/204")!
    let auto = try VPNProfileCheck.rankedPlan(policy: Preset.vpn.policy, candidates: .init(nodes: nodes),
        resolver: resolver, geoRoutes: nil, failoverEndpoint: endpoint, checks: checks)
    #expect(auto.vpn.candidates.preferences.tcp == nodes[1].id)
    #expect(auto.vpn.candidates.preferences.udp == nodes[1].id)
    #expect(auto.vpn.fallback?.serverID == nodes[0].id)
    #expect(try auto.vpn.filterEndpoints().count == 2)
    let manual = VPNCandidates(nodes: nodes, preferences: .init(tcp: nodes[0].id, udp: nodes[1].id))
    let selected = try VPNProfileCheck.rankedPlan(policy: Preset.vpn.policy, candidates: manual,
        resolver: resolver, geoRoutes: nil, failoverEndpoint: endpoint, checks: checks)
    #expect(selected.vpn.candidates.preferences == manual.preferences)
    #expect(selected.vpn.fallback == nil)
    #expect(throws: VPNProfileCheck.Failure.noTCP) {
        try VPNProfileCheck.rankedPlan(policy: Preset.vpn.policy, candidates: manual, resolver: resolver,
            geoRoutes: nil, failoverEndpoint: endpoint, checks: Array(checks.dropFirst()))
    }
}

@Test func auditCompatibilityPreservesSavedSettingsAndProtectedDNS() async throws {
    let old = try JSONDecoder().decode(TunnelSettings.self, from: Data(#"{"stack":"Mixed","mtu":1500}"#.utf8))
    #expect(!old.auditEnabled)
    var saved = old
    saved.auditEnabled = true
    var identity = Identity(name: "Audit fixture", profile: .init(policy: Preset.vpn.policy), tunnel: saved)
    #expect(identity.tunnelSettings.stack == .gvisor)
    #expect(identity.tunnelSettings.mtu == .medium)
    identity.profile.policy = Preset.chained.policy
    #expect(identity.tunnelSettings.mtu == .minimum)
    identity.tunnel?.auditEnabled = false
    #expect(identity.tunnelSettings == old)

    let node = server(1)
    let plan = try await VPNProfileCheck.prepare(policy: Preset.vpn.policy, candidates: .init(nodes: [node]),
        resolver: CustomDNS("https://192.0.2.53/dns-query"), lookup: fixtureRoute) { _, _, _ in true }
    let effective = saved.effective(for: .vpn)
    let data = try MihomoNativeTUNPreflight.configuration(vpn: plan.vpn, protectedDNS: plan.dns, tunnel: effective)
    let config = try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])
    #expect(config["sniffer"] as? [String: Bool] == ["enable": false])
    let dns = try #require(config["dns"] as? [String: Any])
    #expect(dns["enhanced-mode"] as? String == "redir-host")
    #expect(dns["fake-ip-range"] as? String == "198.18.25.1/16")
    let rules = try #require(config["rules"] as? [String])
    #expect(rules.last == "MATCH,REJECT")
    #expect(!rules.contains { $0.contains(",DIRECT") })
    if let path = ProcessInfo.processInfo.environment["HIDE_TEST_PINNED_MIHOMO"] {
        try await MihomoNativeTUNPreflight.validate(binary: URL(fileURLWithPath: path), vpn: plan.vpn,
            protectedDNS: plan.dns, tunnel: effective)
    }
}

@Test func profileUsesOnlyObservedTransportWinners() async throws {
    let a = server(1), b = server(2), unused = server(3)
    let plan = try await VPNProfileCheck.prepare(policy: Preset.vpn.policy, candidates: .init(nodes: [a, b, unused]),
        resolver: CustomDNS("https://192.0.2.53/dns-query"), lookup: fixtureRoute) { transport, node, route in
        #expect(route == fixtureRoute(node.server))
        switch transport {
        case .tcp: return node.id == b.id
        case .udp: return node.id == a.id
        }
    }
    #expect(plan.tcp == b.name)
    #expect(plan.udp == a.name)
    #expect(plan.dns?.outbound == VPNSelection.server(b).outbound)
    let rendered = try MihomoNativeTUNPreflight.configuration(vpn: plan.vpn, protectedDNS: plan.dns)
    let config = try #require(JSONSerialization.jsonObject(with: rendered) as? [String: Any])
    #expect(config["rules"] as? [String] == ["NETWORK,udp,\(VPNSelection.server(a).outbound)",
                                            "NETWORK,tcp,\(VPNSelection.server(b).outbound)", "MATCH,REJECT"])
    let proxies = try #require(config["proxies"] as? [[String: Any]])
    #expect(proxies.compactMap { $0["server"] as? String } == [b.server, a.server])
}

@Test func profileHonorsUDPBlockAndRejectsMissingEvidence() async throws {
    let pool = VPNCandidates(nodes: [server(1)])
    let plan = try await VPNProfileCheck.prepare(policy: .init(tcp: .vpn, udp: false),
        candidates: pool, resolver: nil, lookup: fixtureRoute) { transport, _, _ in
        #expect(transport == .tcp)
        return true
    }
    #expect(plan.udp == nil)
    #expect(plan.vpn.verified.udp.isEmpty)
    await #expect(throws: VPNProfileCheck.Failure.noUDP) {
        try await VPNProfileCheck.prepare(policy: Preset.vpn.policy, candidates: pool, resolver: nil, lookup: fixtureRoute) {
            transport, _, _ in transport == .tcp
        }
    }
    await #expect(throws: VPNProfileCheck.Failure.noTCP) {
        try await VPNProfileCheck.prepare(policy: Preset.vpn.policy, candidates: pool, resolver: nil, lookup: fixtureRoute) { _, _, _ in false }
    }
    for preset in [Preset.chained, .tor, .hybrid] {
        await #expect(throws: VPNProfileCheck.Failure.requiresTor) {
            try await VPNProfileCheck.prepare(policy: preset.policy, candidates: pool, resolver: nil, lookup: fixtureRoute) { _, _, _ in
                Issue.record("Tor profiles must never start a VPN-only probe")
                return true
            }
        }
    }
}

@Test(.enabled(if: ProcessInfo.processInfo.environment["HIDE_TEST_PINNED_MIHOMO"] != nil))
func profileChecksCombinedTunAndFilterSyntax() async throws {
    let path = try #require(ProcessInfo.processInfo.environment["HIDE_TEST_PINNED_MIHOMO"])
    let plan = try await VPNProfileCheck.prepare(policy: Preset.vpn.policy, candidates: .init(nodes: [server(1)]),
        resolver: CustomDNS("https://192.0.2.53/dns-query"), lookup: fixtureRoute) { _, _, _ in true }
    let report = try await plan.validate(engine: URL(fileURLWithPath: path), tunnel: .init(stack: .mixed, mtu: .medium)) { _ in
        TransportRoute(interface: "utun4", index: 9)
    }
    #expect(report.filter == .numeric("utun4"))
    #expect(report.includesDNS)
    #expect(report.tcp == report.udp)
}

@Test func routeChangeInvalidatesSuccessfulProbe() async throws {
    var count = 0
    await #expect(throws: TransportRoute.Failure.changed) {
        try await VPNProfileCheck.prepare(policy: Preset.vpn.policy, candidates: .init(nodes: [server(1)]),
            resolver: nil, lookup: { _ in
                count += 1
                return TransportRoute(interface: "en0", index: UInt32(count))
            }) { _, _, _ in true }
    }
    #expect(count == 2)
}

@Test func probeBindsOnlyItsOuterTransport() async throws {
    let node = server(1)
    let runtime = try MihomoTorUpstreamRuntime(probeNode: node, port: 19001, route: fixtureRoute(node.server))
    let data = try await runtime.configuration()
    let config = try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])
    let proxies = try #require(config["proxies"] as? [[String: Any]])
    #expect(proxies.first?["interface-name"] as? String == "utun4")
    #expect(config["interface-name"] == nil)
}

@Test func unavailableOrUnsupportedRoutesSkipProbes() async throws {
    let a = server(1), b = server(2), c = server(3)
    let plan = try await VPNProfileCheck.prepare(policy: .init(tcp: .vpn, udp: false),
        candidates: .init(nodes: [a, b, c]), resolver: nil, lookup: { address in
            if address == a.server { throw TransportRoute.Failure.unavailable }
            if address == b.server { return TransportRoute(interface: "lo0", index: 1) }
            return fixtureRoute(address)
        }) { _, node, route in
            #expect(node.id == c.id)
            #expect(route == fixtureRoute(c.server))
            return true
        }
    #expect(plan.tcp == c.name)
}

@Test func manualCustomDNSCannotBorrowAnotherServerForBootstrap() async throws {
    let named = ImportedNode(name: "Named", kind: .vless, server: "vpn.test", port: 443, options: [:])
    let candidates = VPNCandidates(nodes: [server(1), named])
    let resolver = try CustomDNS("https://192.0.2.53/dns-query")
    await #expect(throws: ServerDNS.Failure.missingBootstrap) {
        try await candidates.withServerRoute(node: named, selected: named.id, resolver: resolver,
            engine: URL(fileURLWithPath: "/unused"), lookup: fixtureRoute) { _, _ -> Bool? in
                Issue.record("A manual hostname must not use an implicit DNS path")
                return nil
            }
    }
}

@Test func subscriptionDiscardsResponseOnRouteChange() async throws {
    let numeric = server(1)
    let candidates = VPNCandidates(nodes: [numeric])
    var calls = 0
    await #expect(throws: TransportRoute.Failure.changed) {
        try await candidates.withServerRoute(node: numeric, selected: numeric.id, resolver: nil,
            engine: URL(fileURLWithPath: "/unused"), lookup: { _ in
                calls += 1
                return TransportRoute(interface: "en0", index: UInt32(calls))
            }) { _, route -> Data? in
                #expect(route?.index == 1)
                return Data([42])
            }
    }
    #expect(calls == 2)
}

@Test func profileAutoChecksBeyondThreeUnavailableServers() async throws {
    let nodes = (1...5).map(server)
    var tcpAttempts: [UUID] = []
    var udpAttempts: [UUID] = []
    let plan = try await VPNProfileCheck.prepare(policy: Preset.vpn.policy, candidates: .init(nodes: nodes),
        resolver: nil, lookup: fixtureRoute) { transport, node, _ in
        if transport == .tcp { tcpAttempts.append(node.id) } else { udpAttempts.append(node.id) }
        return node.id == nodes[4].id
    }
    #expect(tcpAttempts == nodes.map(\.id))
    #expect(udpAttempts == nodes.map(\.id))
    #expect(plan.vpn.verified.tcp == [nodes[4].id])
    #expect(plan.vpn.verified.udp == [nodes[4].id])
}

@Test func savedRoutesSelectIndependentCarriersBeyondAutoLimit() async throws {
    let nodes = (1...5).map(server)
    let preferences = VPNPreferences(tcp: nodes[4].id, udp: nodes[3].id)
    let restored = try JSONDecoder().decode(VPNPreferences.self, from: JSONEncoder().encode(preferences))
    let pool = VPNCandidates(nodes: nodes, preferences: restored)
    var attempts: [UUID] = []
    let plan = try await VPNProfileCheck.prepare(policy: Preset.vpn.policy, candidates: pool,
        resolver: nil, lookup: fixtureRoute) { _, node, _ in
            attempts.append(node.id)
            return true
        }
    #expect(attempts == [nodes[4].id, nodes[3].id])
    #expect(try plan.vpn.filterEndpoints().map(\.address).sorted() == ["192.0.2.4", "192.0.2.5"])
    let result = try await pool.firstSuccess(for: .tcp, selected: nil) { node -> Bool? in
        #expect(node.id == nodes[4].id)
        return nil
    }
    #expect(result == nil)
}

@Test func savedRoutesSurviveExactRefreshAndRejectChangedCredentials() throws {
    let old = server(1)
    let same = try ImportedNode.merging([old], with: [server(2), server(1)], replace: true)
    #expect(same.last?.id == old.id)
    var changed = server(1)
    changed.options["password"] = .text("replaced")
    let refreshed = try ImportedNode.merging(same, with: [changed], replace: true)
    let pool = VPNCandidates(nodes: refreshed, preferences: .init(tcp: old.id))
    #expect(pool.attempts(for: .tcp, selected: nil).isEmpty)
    #expect(throws: VPNCandidates.Unavailable.self) { try pool.validate(Preset.chained.policy, resolver: nil) }
    try pool.validate(Preset.hybrid.policy, resolver: nil)
}

@Test func savedRoutesRejectInvalidUDPBeforeTCPOrDNS() async throws {
    let tcp = server(1)
    let udp = ImportedNode(name: "Disabled", kind: .vless, server: "192.0.2.2", port: 443, options: [:])
    let pool = VPNCandidates(nodes: [tcp, udp], preferences: .init(tcp: tcp.id, udp: udp.id))
    await #expect(throws: VPNCandidates.Unavailable.self) {
        try await VPNProfileCheck.prepare(policy: Preset.vpn.policy, candidates: pool,
            resolver: nil, lookup: { _ in Issue.record("Unexpected lookup"); return fixtureRoute("") }) { _, _, _ in
                Issue.record("Unexpected probe")
                return true
            }
    }
    try pool.validate(Preset.chained.policy, resolver: nil)
    let named = ImportedNode(name: "Named", kind: .vless, server: "server.invalid", port: 443, options: [:])
    let manual = VPNCandidates(nodes: [tcp, named], preferences: .init(tcp: named.id))
    #expect(throws: ServerDNS.Failure.missingBootstrap) {
        try manual.validate(Preset.chained.policy, resolver: CustomDNS("https://192.0.2.53/dns-query"))
    }
}

@Test(.enabled(if: ProcessInfo.processInfo.environment["HIDE_TEST_PINNED_MIHOMO"] != nil))
func preparedProfileStartsOnGuardDescriptor() async throws {
    let path = try #require(ProcessInfo.processInfo.environment["HIDE_TEST_PINNED_MIHOMO"])
    let a = server(1), b = server(2)
    let candidates = VPNCandidates(nodes: [a, b], preferences: .init(tcp: b.id, udp: a.id))
    let plan = try await VPNProfileCheck.prepare(policy: Preset.vpn.policy, candidates: candidates,
        resolver: CustomDNS("https://192.0.2.53/dns-query"), lookup: fixtureRoute) { _, _, _ in true }
    let report = try await plan.validate(engine: URL(fileURLWithPath: path),
                                         tunnel: .init(stack: .gvisor, mtu: .large), lookup: fixtureRoute)
    #expect(report.startedProfile)
    #expect(report.tcp == b.name)
    #expect(report.udp == a.name)
}

@Test func systemSessionRefusesMissingDNSOrUnsupportedStack() async throws {
    let plan = try await VPNProfileCheck.prepare(policy: Preset.vpn.policy,
        candidates: .init(nodes: [server(1)]), resolver: nil, lookup: fixtureRoute) { _, _, _ in true }
    for stack in TunnelSettings.Stack.allCases {
        await #expect(throws: MihomoPreflightError.configurationRejected) {
            try await plan.runSystem(engine: URL(fileURLWithPath: "/unused"), tunnel: .init(stack: stack)) { _ in
                Issue.record("Unexpected system session")
                return false
            }
        }
    }
}

@Test func geoRoutesRejectRuleInjectionAndMissingSelection() throws {
    for entry in ["DIRECT", "DOMAIN,example.com,DIRECT", "+.a..b", "0.0.0.0/33", "::/129", "bad\0.test"] {
        #expect(throws: GeoRoutes.Failure.self) { try GeoRoutes(data: Data(entry.utf8), serverID: nil) }
    }
    let routes = try GeoRoutes(data: Data("192.0.2.0/24\n+.example.test".utf8), serverID: UUID())
    #expect(throws: GeoRoutes.Failure.missingServer) {
        try routes.node(in: .init(nodes: [server(1)]), udp: false)
    }
}

@Test func geoRoutesKeepDefaultAndSplitProbesIndependent() async throws {
    let main = server(1), alternate = server(2)
    let pool = VPNCandidates(nodes: [alternate, main], preferences: .init(tcp: main.id, udp: main.id))
    let routes = try GeoRoutes(data: Data("# test\n192.0.2.0/24\n2001:db8::/32\n+.example.test\nx.example".utf8),
                               serverID: alternate.id)
    var probes = [UUID]()
    let plan = try await VPNProfileCheck.prepare(policy: Preset.vpn.policy, candidates: pool,
        resolver: nil, geoRoutes: routes, lookup: fixtureRoute) { _, node, _ in
            probes.append(node.id)
            return true
        }
    #expect(probes == [main.id, main.id, alternate.id, alternate.id])
    #expect(try plan.vpn.filterEndpoints().count == 2)
    let data = try MihomoNativeTUNPreflight.configuration(vpn: plan.vpn)
    let config = try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])
    let rules = try #require(config["rules"] as? [String])
    let other = VPNSelection.server(alternate).outbound
    let primary = VPNSelection.server(main).outbound
    #expect(rules == ["AND,((NETWORK,tcp),(RULE-SET,HideSites)),\(other)",
                      "AND,((NETWORK,udp),(RULE-SET,HideSites)),\(other)",
                      "AND,((NETWORK,tcp),(RULE-SET,HideIPs,no-resolve)),\(other)",
                      "AND,((NETWORK,udp),(RULE-SET,HideIPs,no-resolve)),\(other)",
                      "NETWORK,udp,\(primary)", "NETWORK,tcp,\(primary)", "MATCH,REJECT"])
    if let path = ProcessInfo.processInfo.environment["HIDE_TEST_PINNED_MIHOMO"] {
        try await MihomoNativeTUNPreflight.validate(binary: URL(fileURLWithPath: path), vpn: plan.vpn)
    }
    await #expect(throws: GeoRoutes.Failure.checkFailed) {
        try await VPNProfileCheck.prepare(policy: Preset.vpn.policy, candidates: pool, resolver: nil,
            geoRoutes: routes, lookup: fixtureRoute) { _, node, _ in node.id == main.id }
    }
}

@Test func automaticFallbackUsesOnlyBothVerifiedCarriers() async throws {
    let primary = server(1), standby = server(2)
    let endpoint = URL(string: "https://example.test/204")!
    let resolver = try CustomDNS("https://192.0.2.53/dns-query")
    let plan = try await VPNProfileCheck.prepare(policy: Preset.vpn.policy,
        candidates: .init(nodes: [primary, standby]), resolver: resolver,
        failoverEndpoint: endpoint, lookup: fixtureRoute) { _, _, _ in true }
    #expect(plan.vpn.fallback?.serverID == standby.id)
    #expect(try plan.vpn.filterEndpoints().count == 2)
    #expect(plan.dns?.outbound == "Hide-Fallback")
    let data = try MihomoNativeTUNPreflight.configuration(vpn: plan.vpn, protectedDNS: plan.dns)
    let config = try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])
    let group = try #require((config["proxy-groups"] as? [[String: Any]])?.first)
    #expect(group["proxies"] as? [String] == [VPNSelection.server(primary).outbound, VPNSelection.server(standby).outbound])
    #expect(config["rules"] as? [String] == ["NETWORK,udp,Hide-Fallback", "NETWORK,tcp,Hide-Fallback", "MATCH,REJECT"])
    if let path = ProcessInfo.processInfo.environment["HIDE_TEST_PINNED_MIHOMO"] {
        try await MihomoNativeTUNPreflight.validate(binary: URL(fileURLWithPath: path), vpn: plan.vpn, protectedDNS: plan.dns)
    }
    let failed = try await VPNProfileCheck.prepare(policy: Preset.vpn.policy,
        candidates: .init(nodes: [primary, standby]), resolver: resolver,
        failoverEndpoint: endpoint, lookup: fixtureRoute) { transport, node, _ in
            node.id == primary.id || transport == .tcp
        }
    #expect(failed.vpn.fallback == nil)
    let manual = try await VPNProfileCheck.prepare(policy: Preset.vpn.policy,
        candidates: .init(nodes: [primary, standby], preferences: .init(tcp: primary.id, udp: primary.id)),
        resolver: resolver, failoverEndpoint: endpoint, lookup: fixtureRoute) { _, _, _ in true }
    #expect(manual.vpn.fallback == nil)
}

@Test func initialCarrierHostnameCanBePinnedWithExplicitBootstrapChoice() async throws {
    let node = ImportedNode(name: "Named VPN", kind: .vless, server: "vpn.example.test", port: 443,
                            options: ["uuid": .text("8fa00acf-56a2-42d2-8e90-27720be0f052"), "tls": .flag(true)])
    let pool = VPNCandidates(nodes: [node], preferences: .init(tcp: node.id))
    let resolver = try CustomDNS("https://192.0.2.53/dns-query")
    await #expect(throws: ServerDNS.Failure.missingBootstrap) {
        try await VPNProfileCheck.prepare(policy: .init(tcp: .vpn, udp: false), candidates: pool,
            resolver: resolver, lookup: fixtureRoute) { _, _, _ in true }
    }
    let plan = try await VPNProfileCheck.prepare(policy: .init(tcp: .vpn, udp: false), candidates: pool,
        resolver: resolver, allowBootstrap: true, lookup: fixtureRoute, resolve: { name, _ in
            #expect(name == "vpn.example.test")
            return "192.0.2.19"
        }) { _, pinned, _ in
            #expect(pinned.server == "192.0.2.19")
            #expect(pinned.options["servername"] == .text("vpn.example.test"))
            return true
        }
    #expect(plan.resolvedCount == 1)
    #expect(try plan.vpn.filterEndpoints().first?.address == "192.0.2.19")
    let defaults = ProfileCheckInputs.standard
    #expect(defaults.ready(udp: true))
    #expect(defaults.echo?.mode == .dns)
}
