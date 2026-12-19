import Foundation
import HideEngine
import Testing
@testable import Hide

@Test func stagedIdentitySelectionPinsOnlyNecessaryCarriers() async throws {
    let named = ImportedNode(name: "Named carrier", kind: .vless, server: "vpn.example.test", port: 443,
                            options: ["uuid": .text("8fa00acf-56a2-42d2-8e90-27720be0f052"), "udp": .flag(true)])
    let standby = ImportedNode(name: "Standby", kind: .hysteria2, server: "192.0.2.40", port: 443,
                               options: ["password": .text("fixture")])
    var identity = Identity(name: "Fixture")
    identity.profile.policy = Preset.vpn.policy
    let resolver = try CustomDNS("https://192.0.2.53/dns-query")
    let selection = try StagedSystemSelection.choose(identity: identity,
        candidates: .init(nodes: [named, standby]), resolver: resolver, geoRoutes: nil, bridges: [])
    #expect(throws: StagedSystemSelection.Failure.self) { try selection.endpoints() }
    let pinned = try await selection.pin { host, _ in
        #expect(host == "vpn.example.test")
        return "192.0.2.39"
    }
    #expect(try pinned.endpoints().count == 2)
    #expect(pinned.candidates.nodes.first?.options["servername"] == .text("vpn.example.test"))
}

@Test func stagedHybridUsesOnlyItsBridgeAndUDPServer() throws {
    var identity = Identity(name: "Hybrid fixture")
    identity.profile.policy = Preset.hybrid.policy
    identity.profile.bridges = .manual
    let node = ImportedNode(name: "UDP", kind: .hysteria2, server: "192.0.2.40", port: 443,
                            options: ["password": .text("fixture")])
    let bridge = try #require(TorBridge.parseList("192.0.2.41:9001 " + String(repeating: "A", count: 40)).first)
    let resolver = try CustomDNS("https://192.0.2.53/dns-query")
    let selection = try StagedSystemSelection.choose(identity: identity, candidates: .init(nodes: [node]),
        resolver: resolver, geoRoutes: nil, bridges: [bridge])
    #expect(try selection.endpoints().count == 2)
    #expect(try selection.endpoints().contains(bridge.directEndpoint()))
    identity.profile.bridges = .off
    #expect(throws: StagedSystemSelection.Failure.self) {
        try StagedSystemSelection.choose(identity: identity, candidates: .init(nodes: [node]),
            resolver: resolver, geoRoutes: nil, bridges: [])
    }
}

@Test(.enabled(if: ProcessInfo.processInfo.environment["HIDE_TEST_PINNED_MIHOMO"] != nil))
func stagedNativeEnginePreparesBeforeHandoffAndRetainsBlock() async throws {
    let binary = URL(fileURLWithPath: try #require(ProcessInfo.processInfo.environment["HIDE_TEST_PINNED_MIHOMO"]))
    let endpoint = try PacketFilterPolicy.Endpoint(address: "192.0.2.14", port: 443, carrier: .tcp)
    let request = try TunnelRequest(uplink: "en0", mtu: 1380, endpoints: [endpoint], staged: true)
    try await NativePacketEngine.runProfile(worker: MihomoNativeTUNPreflight.workerURL, binary: binary,
        request: request, system: false, holdOnStop: true, prepare: {
            try MihomoNativeTUNPreflight.configuration()
        }) { _ in false }
}
