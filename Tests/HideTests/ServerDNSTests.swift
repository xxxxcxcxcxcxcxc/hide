import Foundation
import HideEngine
import Testing
@testable import Hide

@Test func serverDNSRejectsUnrelatedTruncatedAndCyclicReplies() throws {
    let dns = try ProtectedDNS(address: "https://192.0.2.53/dns-query", outbound: "Hide-node-" + UUID().uuidString)
    let query = try ServerDNS(host: "vpn.test", type: .a, resolver: dns)
    let header: [UInt8] = [0,0,129,128,0,1,0,1,0,0,0,0]
    let answer: [UInt8] = [192,12,0,1,0,1,0,0,0,60,0,4,192,0,2,1]
    let packet = Data(header + query.question + answer)
    #expect(try query.addresses(packet) == ["192.0.2.1"])
    for end in 0..<packet.count {
        #expect(throws: ServerDNS.Failure.invalid) { try query.addresses(packet.prefix(end)) }
    }
    for (offset, value) in [(0,1), (2,131), (3,131), (13,97), (12 + query.question.count + 1, 26)] {
        var invalid = packet
        invalid[offset] = UInt8(value)
        #expect(throws: ServerDNS.Failure.invalid) { try query.addresses(invalid) }
    }
    var alias = header
    alias[7] = 2
    let cname: [UInt8] = [192,12,0,5,0,1,0,0,0,60,0,6,3,111,110,101,192,16]
    var second = answer
    second[1] = UInt8(12 + query.question.count + 12)
    #expect(try query.addresses(Data(alias + query.question + cname + second)) == ["192.0.2.1"])
}

@Test func profilePinsOneAddressOnlyForTheCurrentRun() async throws {
    let node = ImportedNode(name: "Host", kind: .hysteria2, server: "vpn.test", port: 443,
                            options: ["password": .text("example")])
    let resolver = try CustomDNS("https://192.0.2.53/dns-query")
    var queries = 0
    let plan = try await VPNProfileCheck.prepare(policy: Preset.vpn.policy, candidates: .init(nodes: [node]),
        resolver: resolver, lookup: { _ in TransportRoute(interface: "en0", index: 4) },
        resolve: { name, _ in
            #expect(name == node.server)
            queries += 1
            return "192.0.2.9"
        }) { _, candidate, _ in
            #expect(candidate.server == "192.0.2.9")
            #expect(candidate.id == node.id)
            #expect(candidate.options["sni"] == .text("vpn.test"))
            return true
        }
    #expect(queries == 1)
    #expect(plan.resolvedCount == 1)
    #expect(try plan.vpn.filterEndpoints().map(\.address) == ["192.0.2.9"])
    #expect(node.server == "vpn.test")
    await #expect(throws: ServerDNS.Failure.missingBootstrap) {
        try await ServerDNS.resolve(host: node.server, resolver: resolver, candidates: .init(nodes: [node]),
                                    engine: URL(fileURLWithPath: "/nonexistent"))
    }
}

@Test func numericDialPreservesTLSAndWebSocketIdentity() throws {
    let vless = ImportedNode(name: "WebSocket", kind: .vless, server: "vpn.test", port: 443, options: [
        "network": .text("ws"), "servername": .text("tls.test"), "ws-opts": .group(["path": .text("/socket")])
    ])
    let pinned = try vless.pinningServer(to: "2001:db8::1")
    #expect(pinned.options["servername"] == .text("tls.test"))
    #expect(pinned.options["ws-opts"] == .group([
        "path": .text("/socket"), "headers": .group(["Host": .text("vpn.test")])
    ]))
    let bare = ImportedNode(name: "TLS", kind: .vless, server: "vpn.test", port: 443, options: [:])
    #expect(try bare.pinningServer(to: "192.0.2.1").options["servername"] == .text("vpn.test"))
    #expect(throws: ServerDNS.Failure.invalid) { try bare.pinningServer(to: "other.test") }
}

@Test func failedCustomDNSNeverProbesTheOriginalHostname() async throws {
    let node = ImportedNode(name: "Host", kind: .hysteria2, server: "vpn.test", port: 443, options: [:])
    let resolver = try CustomDNS("https://192.0.2.53/dns-query")
    await #expect(throws: ServerDNS.Failure.missingBootstrap) {
        try await VPNProfileCheck.prepare(policy: Preset.vpn.policy, candidates: .init(nodes: [node]),
            resolver: resolver, lookup: { _ in throw TransportRoute.Failure.unavailable }) { _, _, _ in
            Issue.record("Unexpected probe after DNS failure")
            return false
        }
    }
}
