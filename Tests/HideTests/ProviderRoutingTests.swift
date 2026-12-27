import Foundation
import Testing
@testable import Hide

#if os(macOS) && DEBUG
import AppKit
import SwiftUI

@Test(.enabled(if: ProcessInfo.processInfo.environment["HIDE_TEST_PROVIDER_SCREENSHOT"] != nil))
@MainActor func renderProviderRoutingPolicy() throws {
    let path = try #require(ProcessInfo.processInfo.environment["HIDE_TEST_PROVIDER_SCREENSHOT"])
    let imported = try fixtureProviderRouting()
    let policy = try #require(imported.providerRouting)
    let subscription = VPNSubscription(name: "Example subscription", address: "https://subscription.example/list",
                                       nodeIDs: imported.nodes.map(\.id), providerRouting: policy)
    let library = ServerLibrary(nodes: imported.nodes, subscriptions: [subscription])
    var identity = Identity(name: "Synthetic")
    identity.profile.policy = Preset.vpn.policy
    let selection = GeoRoutes.ProviderSelection(name: subscription.name, policy: policy,
        assignments: ["Primary": imported.nodes[0].id, "Alternate": imported.nodes[1].id])
    let content = VStack(alignment: .leading, spacing: 16) {
        Text("Routing").font(.title.bold())
        GeoRouteSettings(preview: identity, library: library, selection: selection)
    }.padding(24).frame(width: 720, alignment: .leading)
        .background(Appearance.dark.surface).environment(\.colorScheme, .dark).tint(Appearance.dark.accent)
    let renderer = ImageRenderer(content: content)
    renderer.scale = 2
    let image = try #require(renderer.nsImage)
    let tiff = try #require(image.tiffRepresentation)
    let bitmap = try #require(NSBitmapImageRep(data: tiff))
    try #require(bitmap.representation(using: .png, properties: [:])).write(to: URL(fileURLWithPath: path))
}
#endif

@Test func localMihomoPayloadImportsLiteralLists() throws {
    let payload = Data("""
    payload:
      - 'DOMAIN,one.example'
      - 'DOMAIN-SUFFIX,two.example'
      - 'IP-CIDR,192.0.2.0/24,no-resolve'
      - '2001:db8::/32'
    """.utf8)
    let routes = try GeoRoutes(data: GeoRoutes.localList(payload, yaml: true), serverID: nil)
    #expect(routes.domains == ["one.example", "+.two.example"])
    #expect(routes.networks == ["192.0.2.0/24", "2001:db8::/32"])
    for bad in ["payload: ['DOMAIN,one.example,DIRECT']", "payload: &a [*a]", "url: https://example.test/geo.list"] {
        #expect(throws: (any Error).self) { try GeoRoutes.localList(Data(bad.utf8), yaml: true) }
    }
}

private func fixtureProviderRouting() throws -> MihomoImport {
    try MihomoImport.decode(Data("""
    proxies:
      - name: Primary
        type: hysteria2
        server: 192.0.2.10
        port: 443
        password: sample-primary
      - name: Alternate
        type: hysteria2
        server: 192.0.2.20
        port: 443
        password: sample-alternate
    rule-providers:
      destinations:
        type: inline
        behavior: domain
        payload: ["+.example.test", "a.example.test"]
      external:
        type: http
        behavior: ipcidr
        url: https://example.test/geo.list
        path: /tmp/ignored
    rules:
      - DOMAIN,blocked.example.test,DIRECT
      - RULE-SET,destinations,Alternate
      - IP-CIDR,198.51.100.0/24,Primary,no-resolve
      - IP-CIDR6,2001:db8::/32,Alternate,no-resolve
      - RULE-SET,external,Alternate
      - GEOSITE,example,Alternate
      - MATCH,DIRECT
    """.utf8))
}

@Test func providerRoutingProjectsOnlyExplicitSelectorsAndKeepsPriority() throws {
    let imported = try fixtureProviderRouting()
    let policy = try #require(imported.providerRouting)
    try policy.validate()
    #expect(policy.targets == ["DIRECT", "Alternate", "Primary"])
    #expect(policy.ruleCount == 5)
    #expect(policy.geoTags == ["GEOSITE:example"])
    #expect(policy.omittedRules == 3)
    #expect(policy.rules.map(\.target) == ["DIRECT", "Alternate", "Primary", "Alternate"])
    let primary = imported.nodes[0], alternate = imported.nodes[1]
    let routes = try GeoRoutes(provider: .init(name: "Example subscription", policy: policy,
                                                assignments: ["Primary": primary.id, "Alternate": alternate.id]))
    let candidates = VPNCandidates(nodes: imported.nodes, preferences: .init(tcp: primary.id, udp: primary.id))
    let vpn = MihomoVPNConfiguration(policy: Preset.vpn.policy, candidates: candidates,
        verified: .init(tcp: [primary.id, alternate.id], udp: [primary.id, alternate.id]), geoRoutes: routes)
    #expect(try vpn.filterEndpoints().count == 2)
    let config = try #require(JSONSerialization.jsonObject(with: vpn.encode()) as? [String: Any])
    let rules = try #require(config["rules"] as? [String])
    #expect(rules == [
        "AND,((NETWORK,tcp),(RULE-SET,HideProvider0Sites)),REJECT",
        "AND,((NETWORK,udp),(RULE-SET,HideProvider0Sites)),REJECT",
        "AND,((NETWORK,tcp),(RULE-SET,HideProvider1Sites)),\(VPNSelection.server(alternate).outbound)",
        "AND,((NETWORK,udp),(RULE-SET,HideProvider1Sites)),\(VPNSelection.server(alternate).outbound)",
        "AND,((NETWORK,tcp),(RULE-SET,HideProvider2IPs,no-resolve)),\(VPNSelection.server(primary).outbound)",
        "AND,((NETWORK,udp),(RULE-SET,HideProvider2IPs,no-resolve)),\(VPNSelection.server(primary).outbound)",
        "AND,((NETWORK,tcp),(RULE-SET,HideProvider3IPs,no-resolve)),\(VPNSelection.server(alternate).outbound)",
        "AND,((NETWORK,udp),(RULE-SET,HideProvider3IPs,no-resolve)),\(VPNSelection.server(alternate).outbound)",
        "NETWORK,udp,\(VPNSelection.server(primary).outbound)",
        "NETWORK,tcp,\(VPNSelection.server(primary).outbound)", "MATCH,REJECT"])
    let providers = try #require(config["rule-providers"] as? [String: [String: Any]])
    #expect(providers.count == 4)
    #expect(providers.values.allSatisfy { Set($0.keys) == ["type", "behavior", "payload"] && $0["type"] as? String == "inline" })
    #expect(!String(decoding: try vpn.encode(), as: UTF8.self).contains("https://example.test/geo.list"))
    #expect(throws: GeoRoutes.Failure.checkFailed) {
        try MihomoVPNConfiguration(policy: Preset.vpn.policy, candidates: candidates,
            verified: .init(tcp: [primary.id], udp: [primary.id]), geoRoutes: routes).filterEndpoints()
    }
}

@Test func xrayProviderRoutingProjectsLiteralFieldsAndRejectsConflatedConditions() throws {
    let config: [String: Any] = ["routing": ["rules": [
        ["type": "field", "domain": ["full:server.example.test", "domain:example.test"], "outboundTag": "proxy"],
        ["type": "field", "ip": ["192.0.2.22", "2001:db8::/32"], "outboundTag": "other"],
        ["type": "field", "domain": ["geosite:private"], "outboundTag": "direct"],
        ["type": "field", "domain": ["full:server.example.test"], "port": "443", "outboundTag": "direct"]
    ]]]
    let result = try #require(ProviderRoutingPolicy.xray([config, config]))
    #expect(result.ruleCount == 4)
    #expect(result.geoTags == ["GEOSITE:private"])
    #expect(result.omittedRules == 2)
    #expect(result.rules[0].entries == ["server.example.test", "+.example.test"])
    #expect(result.rules[1].entries == ["192.0.2.22/32", "2001:db8::/32"])
    let differing = ["routing": ["rules": [["type": "field", "ip": ["192.0.2.22"], "outboundTag": "other"]]]]
    let conflict = try #require(ProviderRoutingPolicy.xray([config, differing]))
    #expect(conflict.rules.isEmpty)
    #expect(conflict.omittedRules == 5)
    #expect(ProviderRoutingPolicy.xray([config, [:]])?.rules.isEmpty == true)
}

@Test(.enabled(if: ProcessInfo.processInfo.environment["HIDE_TEST_PINNED_MIHOMO"] != nil))
func providerRoutingPassesPinnedNativeMihomoSyntaxCheck() async throws {
    let imported = try fixtureProviderRouting()
    let policy = try #require(imported.providerRouting)
    let primary = imported.nodes[0], alternate = imported.nodes[1]
    let routes = try GeoRoutes(provider: .init(name: "Example subscription", policy: policy,
                                                assignments: ["Primary": primary.id, "Alternate": alternate.id]))
    let vpn = MihomoVPNConfiguration(policy: Preset.vpn.policy,
        candidates: .init(nodes: imported.nodes, preferences: .init(tcp: primary.id, udp: primary.id)),
        verified: .init(tcp: [primary.id, alternate.id], udp: [primary.id, alternate.id]), geoRoutes: routes)
    let path = try #require(ProcessInfo.processInfo.environment["HIDE_TEST_PINNED_MIHOMO"])
    try await MihomoNativeTUNPreflight.validate(binary: URL(fileURLWithPath: path), vpn: vpn)
}

@Test func happProviderRoutingFromHeaderOrProxyLinkBodyHonorsOrder() throws {
    let profile = try JSONSerialization.data(withJSONObject: [
        "Name": "Example", "GlobalProxy": "true", "RouteOrder": "BLOCK_DIRECT_PROXY",
        "BlockSites": ["domain:blocked.example.test", "geosite:ads"],
        "DirectIp": ["192.0.2.0/24", "geoip:private"],
        "ProxySites": ["full:target.example.test"],
        "Geositeurl": "https://example.test/geosite.dat", "RemoteDNSIP": "1.1.1.1"
    ])
    let link = "happ://routing/onadd/" + profile.base64EncodedString()
    let policy = try #require(ProviderRoutingPolicy.happ(link))
    #expect(policy.targets == ["BLOCK", "DIRECT", "PROXY"])
    #expect(policy.ruleCount == 3)
    #expect(policy.geoTags == ["GEOSITE:ads", "GEOIP:private"])
    #expect(policy.omittedRules == 2)
    #expect(policy.rules[0].entries == ["+.blocked.example.test"])
    #expect(policy.rules[1].entries == ["192.0.2.0/24"])
    let subscription = link + "\nhysteria2://example-password@192.0.2.20:443#Example"
    for data in [Data(subscription.utf8), Data(Data(subscription.utf8).base64EncodedString().utf8)] {
        let imported = try ProxyLinkSubscription.decode(data)
        #expect(imported.providerRouting == policy)
        #expect(imported.nodes.count == 1)
        #expect(imported.rejected == 0)
    }
    #expect(ProviderRoutingPolicy.happ("happ://routing/off")?.rules.isEmpty == true)
    #expect(ProviderRoutingPolicy.happ("happ://routing/onadd/?") == nil)
}

@Test func splitTorRoutesBlockUDPAndRequireAVerifiedTorListener() async throws {
    let imported = try fixtureProviderRouting()
    let primary = imported.nodes[0]
    let policy = try #require(imported.providerRouting)
    let selection = GeoRoutes.ProviderSelection(name: "Example", policy: policy,
        assignments: ["Primary": primary.id], torTargets: ["Alternate"])
    let routes = try GeoRoutes(provider: selection)
    let vpn = MihomoVPNConfiguration(policy: Preset.vpn.policy,
        candidates: .init(nodes: [primary]), verified: .init(tcp: [primary.id], udp: [primary.id]), geoRoutes: routes)
    let dns = try ProtectedDNS(address: "https://192.0.2.53/dns-query", outbound: Route.torOverVPN.rawValue)
    #expect(throws: (any Error).self) { try MihomoNativeTUNPreflight.configuration(vpn: vpn) }
    let data = try MihomoNativeTUNPreflight.configuration(vpn: vpn, protectedDNS: dns, torPort: 19052)
    let object = try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])
    let rules = try #require(object["rules"] as? [String])
    #expect(rules.contains("AND,((NETWORK,tcp),(RULE-SET,HideProvider1Sites)),Hide-Tor-Over-VPN"))
    #expect(rules.contains("AND,((NETWORK,udp),(RULE-SET,HideProvider1Sites)),REJECT"))
    #expect(rules.contains("NETWORK,tcp," + VPNSelection.server(primary).outbound))
    #expect(!rules.contains { $0.contains("DIRECT") })
    #expect(try vpn.filterEndpoints().count == 1)
    let local = try GeoRoutes(data: GeoRoutes.destinationList("192.0.2.3\n2001:db8::1\nexample.test"),
                              serverID: nil, tor: true)
    #expect(local.networks == ["192.0.2.3/32", "2001:db8::1/128"])
    #expect(local.domains == ["example.test"])
    #expect(local.usesTor)
    if let path = ProcessInfo.processInfo.environment["HIDE_TEST_PINNED_MIHOMO"] {
        try await MihomoNativeTUNPreflight.validate(binary: URL(fileURLWithPath: path),
                                                    vpn: vpn, protectedDNS: dns, torPort: 19052)
    }
}

@Test func compareProviderExitsByAddressFamilyAndOriginalIP() {
    func compare(_ addresses: [String?]) -> EgressProbe.Comparison? {
        let observations = zip(EgressTarget.all, addresses).map { EgressObservation(target: $0, address: $1) }
        return EgressProbe.Comparison.assess(observations, original: "192.0.2.1")
    }
    #expect(compare(["192.0.2.1", nil]) == .original)
    #expect(compare(["192.0.2.2", "192.0.2.3"]) == .different)
    #expect(compare(["192.0.2.2", "2001:db8::1"]) == .mixed)
    #expect(compare(["192.0.2.2", "192.0.2.2"]) == .same)
    #expect(compare(["192.0.2.2", nil]) == nil)
}
