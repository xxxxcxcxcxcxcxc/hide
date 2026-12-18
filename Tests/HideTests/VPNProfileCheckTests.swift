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
