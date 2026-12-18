import Foundation
import Testing
@testable import Hide

private func server(_ number: Int) -> ImportedNode {
    ImportedNode(name: "Fixture \(number)", kind: .hysteria2, server: "192.0.2.\(number)",
                 port: 443, options: ["password": .text("example")])
}

@Test func profileUsesOnlyObservedTransportWinners() async throws {
    let a = server(1), b = server(2), unused = server(3)
    let plan = try await VPNProfileCheck.prepare(policy: Preset.vpn.policy, candidates: .init(nodes: [a, b, unused]),
        resolver: CustomDNS("https://192.0.2.53/dns-query")) { transport, node in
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
        candidates: pool, resolver: nil) { transport, _ in
        #expect(transport == .tcp)
        return true
    }
    #expect(plan.udp == nil)
    #expect(plan.vpn.verified.udp.isEmpty)
    await #expect(throws: VPNProfileCheck.Failure.noUDP) {
        try await VPNProfileCheck.prepare(policy: Preset.vpn.policy, candidates: pool, resolver: nil) {
            transport, _ in transport == .tcp
        }
    }
    await #expect(throws: VPNProfileCheck.Failure.noTCP) {
        try await VPNProfileCheck.prepare(policy: Preset.vpn.policy, candidates: pool, resolver: nil) { _, _ in false }
    }
    for preset in [Preset.chained, .tor, .hybrid] {
        await #expect(throws: VPNProfileCheck.Failure.requiresTor) {
            try await VPNProfileCheck.prepare(policy: preset.policy, candidates: pool, resolver: nil) { _, _ in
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
        resolver: CustomDNS("https://192.0.2.53/dns-query")) { _, _ in true }
    let report = try await plan.validate(engine: URL(fileURLWithPath: path), tunnel: .init(stack: .mixed, mtu: .medium))
    #expect(report.filter == .numeric)
    #expect(report.includesDNS)
    #expect(report.tcp == report.udp)
}
