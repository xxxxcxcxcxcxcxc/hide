import Foundation
import HideEngine
import Testing
@testable import Hide

@Test func stockMacOSNormalizationAnchorDoesNotPrecedeFilterDecision() {
    let rules = """
    scrub-anchor "com.apple/*" all fragment reassemble
    anchor "com.apple/*" all
    """
    #expect(PacketFilterPolicy.hasUnconditionalFirstAnchor(rules))
    #expect(PacketFilterPolicy.hasUnconditionalFirstAnchor("anchor \"com.apple/*\" all\n"))
    #expect(PacketFilterPolicy.filterRules("scrub on en0 all fragment reassemble\n").isEmpty)
    #expect(!PacketFilterPolicy.hasUnconditionalFirstAnchor("pass out quick all\n" + rules))
    #expect(!PacketFilterPolicy.hasUnconditionalFirstAnchor("anchor \"another-vpn\" all\n" + rules))
    #expect(!PacketFilterPolicy.hasUnconditionalFirstAnchor("scrub-anchor \"com.apple/*\" all fragment reassemble\n"))
    #expect(!PacketFilterPolicy.hasUnconditionalFirstAnchor("anchor \"com.apple/*\" on en0"))
    #expect(!PacketFilterPolicy.filterRules("scrub all\npass out quick all\n").isEmpty)
}

private typealias PF = PacketFilterPolicy

@Test func filterRulesFollowSelectedCarriers() async throws {
    let vless = ImportedNode(name: "TCP", kind: .vless, server: "192.0.2.23", port: 443, options: [:])
    let hy = ImportedNode(name: "UDP", kind: .hysteria2, server: "2001:db8::1", port: 8443, options: [:])
    let unused = ImportedNode(name: "Other", kind: .wireguard, server: "192.0.2.98", port: 51820, options: [:])
    let vpn = MihomoVPNConfiguration(policy: Preset.vpn.policy, candidates: .init(nodes: [vless, hy, unused]),
                                      verified: .init(tcp: [vless.id, unused.id], udp: [hy.id]), transportInterface: "en0")
    let selected = try vpn.filterEndpoints()
    #expect(selected.count == 2)
    let blocked = try PF.render(.blocked, uplink: "en0", uid: 501, endpoints: selected)
    #expect(!blocked.contains("en0"))
    #expect(!blocked.contains("utun"))
    for invalid in [UInt32(0), UInt32.max] {
        #expect(throws: PF.Failure.invalidUser) {
            try PF.render(.starting, uplink: "en0", uid: invalid, endpoints: selected)
        }
    }
    let starting = try PF.render(.starting, uplink: "en0", uid: 501, endpoints: selected)
    #expect(starting.contains("on en0 inet proto tcp to 192.0.2.23 port = 443 user = 501 no state"))
    #expect(starting.contains("on en0 inet6 proto udp to 2001:db8::1 port = 8443 user = 501 no state"))
    #expect(!starting.contains("192.0.2.98"))
    #expect(!starting.contains("utun"))
    #expect(starting.contains("pass in quick on en0 inet proto tcp from 192.0.2.23 port = 443 no state"))
    #expect(starting.contains("icmp6-type { 133, 134, 135, 136 }"))
    #expect(!blocked.contains("port 68"))
    let active = try PF.render(.connected(tunnel: "utun4"), uplink: "en0", uid: 501, endpoints: selected)
    #expect(active.contains("pass quick on utun4 all no state"))
    for rules in [blocked, starting, active] {
        #expect(rules.hasSuffix("block drop quick all\n"))
    }
    let result = try await MihomoNativeTUNPreflight.validateFilter(vpn: vpn)
    #expect(result == .numeric("en0"))
}

@Test func filterDoesNotResolveServerNamesOrTrustRuleFragments() async throws {
    let server = ImportedNode(name: "DNS", kind: .vless, server: "vpn.invalid", port: 443, options: [:])
    let vpn = MihomoVPNConfiguration(policy: Preset.vpn.policy, candidates: .init(nodes: [server]),
                                      verified: .init(tcp: [server.id]))
    let result = try await MihomoNativeTUNPreflight.validateFilter(vpn: vpn)
    #expect(result == .hostname)
    for address in ["0.0.0.0/0", "192.0.2.1\0bad", "::1\npass all", "vpn.invalid"] {
        #expect(throws: PF.Failure.self) { try PF.Endpoint(address: address, port: 443, carrier: .tcp) }
    }
    let endpoint = try PF.Endpoint(address: "192.0.2.1", port: 443, carrier: .tcp)
    for name in ["lo0", "utun", "utun0\npass all", "en0", "utun1:network"] {
        #expect(throws: PF.Failure.self) {
            try PF.render(.connected(tunnel: name), uplink: "en0", uid: 501, endpoints: [endpoint])
        }
    }
    #expect(throws: PF.Failure.self) { try PF.render(.connected(tunnel: "utun2"), uplink: "utun2", uid: 501, endpoints: [endpoint]) }
    #expect(throws: PF.Failure.self) { try PF.render(.starting, uplink: "en0", uid: 501, endpoints: []) }
}

@Test func packetFilterRequiresDistinctOutboundCounters() {
    let rows = "hide-lab-4 29 13 902 10 800 3 102\nhide-lab-6 12 10 720 10 720 0 0\n"
    #expect(PF.outboundPackets(rows, label: "hide-lab-4") == 3)
    #expect(PF.outboundPackets(rows, label: "hide-lab-6") == 0)
    #expect(PF.outboundPackets(rows + rows, label: "hide-lab-4") == nil)
    #expect(PF.outboundPackets(rows, label: "hide-lab") == nil)
    #expect(PF.outboundPackets("hide-lab-4 1 1 1 1 1 x 1", label: "hide-lab-4") == nil)
}

@Test func systemDNSRequiresOnlyTheUnscopedTunnelResolver() {
    let valid = """
    DNS configuration

    resolver #1
      nameserver[0] : 127.0.0.1
      port : 15553
      flags : Request A records

    resolver #2
      domain : local

    DNS configuration (for scoped queries)

    resolver #1
      nameserver[0] : 192.0.2.53
    """
    #expect(SystemDNSPolicy.hasLoopbackDefault(valid))
    #expect(!SystemDNSPolicy.hasLoopbackDefault(valid.replacingOccurrences(of: "flags : Request A records", with: "nameserver[1] : 192.0.2.53")))
    #expect(!SystemDNSPolicy.hasLoopbackDefault("DNS configuration (for scoped queries)\nresolver #1\nnameserver[0] : 127.0.0.1\nport : 15553"))
    #expect(!SystemDNSPolicy.hasLoopbackDefault(valid.replacingOccurrences(of: "127.0.0.1", with: "192.0.2.53")))
    #expect(!SystemDNSPolicy.hasLoopbackDefault(valid.replacingOccurrences(of: "port : 15553", with: "port : 53")))
    #expect(!SystemDNSPolicy.hasLoopbackDefault(valid.replacingOccurrences(of: "port : 15553", with: "")))
}
