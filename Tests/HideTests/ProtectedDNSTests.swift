import Foundation
import Testing
@testable import Hide

@Test func protectedDNSRequiresNumericEndpointAndOwnedOutbound() throws {
    let node = ImportedNode(name: "Example", kind: .hysteria2, server: "192.0.2.1", port: 443,
                            options: ["password": .text("example")])
    let outbound = VPNSelection.server(node).outbound
    let dns = try ProtectedDNS(address: "https://192.0.2.53/dns-query", outbound: outbound)
    let vpn = MihomoVPNConfiguration(policy: Preset.vpn.policy, candidates: VPNCandidates(nodes: [node]),
                                     verified: .init(tcp: [node.id]))
    let config = try #require(JSONSerialization.jsonObject(with: MihomoNativeTUNPreflight.configuration(vpn: vpn, protectedDNS: dns)) as? [String: Any])
    let values = try #require(config["dns"] as? [String: Any])
    #expect(values["nameserver"] as? [String] == ["https://192.0.2.53/dns-query#" + outbound])
    #expect(throws: MihomoPreflightError.self) { try ProtectedDNS(address: "https://example.test/dns-query", outbound: outbound) }
    #expect(throws: MihomoPreflightError.self) { try MihomoNativeTUNPreflight.configuration(protectedDNS: dns) }
}

@Test func savedResolverMustSupportProtectedQueries() {
    #expect(ProtectedDNS.supports("https://192.0.2.53/dns-query?token=example"))
    #expect(ProtectedDNS.supports("https://[2001:db8::53]/dns-query"))
    #expect(!ProtectedDNS.supports("https://resolver.test/dns-query"))
    #expect(!ProtectedDNS.supports("https://192.0.2.53/dns-query?%64ns=duplicate"))
}
