import Foundation
import Testing
@testable import Hide

private func check(_ policy: Policy) throws -> TorProfileCheck {
    var profile = ConnectionProfile()
    profile.policy = policy
    profile.bridges = .off
    return TorProfileCheck(profile: profile, bridges: [], tor: URL(fileURLWithPath: "/unused"),
                           endpoint: try #require(URL(string: "https://check.invalid/")))
}

private func pool() -> VPNCandidates {
    .init(nodes: (1...5).map { number in
        ImportedNode(name: "Node \(number)", kind: number == 1 ? .vless : .hysteria2,
                     server: "192.0.2.\(number)", port: 443, options: [:])
    })
}

@Test func hybridRequiresBothResponsesAndKeepsVPNFallbackIndependent() async throws {
    for tcp in [TCP.tor, .chained] {
        let plan = try check(.init(tcp: tcp, udp: true))
        var events: [String] = []
        let report = try await plan.checkTraffic(entry: "Original", candidates: pool(), running: { true }) {
            events.append("HTTPS")
            return true
        } udp: { server in
            events.append(server.name)
            if server.name == "Node 2" { throw UDPProbeError.failed }
            return server.name == "Node 4"
        }
        #expect(events == ["HTTPS", "Node 2", "Node 3", "Node 4"])
        #expect(report.udp == "Node 4")
        #expect(report.entry == "Original")
        await #expect(throws: TorProfileCheck.Failure.noUDP) {
            try await plan.checkTraffic(entry: "Original", candidates: pool(), running: { true },
                                        https: { true }, udp: { $0.name == "Node 5" })
        }
        await #expect(throws: TorProfileCheck.Failure.rejected) {
            try await plan.checkTraffic(entry: "Original", candidates: pool(), running: { true },
                                        https: { false }, udp: { _ in Issue.record("Unexpected UDP"); return true })
        }
    }
}

@Test func torOnlyHasNoUDPDependency() async throws {
    let plan = try check(Preset.tor.policy)
    let report = try await plan.checkTraffic(entry: "Current network", candidates: pool(), running: { true },
                                             https: { true }, udp: { _ in Issue.record("UDP must stay off"); return true })
    #expect(report.udp == nil)
}

@Test func hybridStopsOnTorLoss() async throws {
    actor Session {
        var live = true
        func stop() { live = false }
    }
    let session = Session()
    let plan = try check(Preset.hybrid.policy)
    await #expect(throws: TorProfileCheck.Failure.torStopped) {
        try await plan.checkTraffic(entry: "Test", candidates: pool(), running: { await session.live },
                                    https: { true }, udp: { _ in await session.stop(); return true })
    }
}

@Test func hybridRejectsIncompleteInputBeforeLaunchingTor() async throws {
    let plan = try check(Preset.hybrid.policy)
    await #expect(throws: TorProfileCheck.Failure.missingVPN) {
        try await plan.run(engine: nil, candidates: pool(), resolver: nil, networkEnabled: false)
    }
    await #expect(throws: TorProfileCheck.Failure.missingEcho) {
        try await plan.run(engine: URL(fileURLWithPath: "/unused"), candidates: pool(),
                           resolver: nil, networkEnabled: false)
    }
    var inputs = ProfileCheckInputs(endpoint: "https://check.invalid/")
    #expect(inputs.ready(udp: false))
    #expect(!inputs.ready(udp: true))
    inputs.host = "192.0.2.1"
    inputs.port = "12345"
    #expect(inputs.ready(udp: true))
    inputs.endpoint = "https://check.invalid:99999/"
    #expect(!inputs.ready(udp: true))
}

@Test func echoTargetKeepsIPv6RulesHostSpecific() throws {
    let target = try UDPEchoTarget(host: "2001:db8::7", port: 12345)
    #expect(target.isIPv6)
    #expect(target.rule == "IP-CIDR6,2001:db8::7/128")
    #expect(ProfileCheckInputs(endpoint: "https://check.invalid/", host: target.host, port: "12345").ready(udp: true))
    for invalid in ["::", "::1", "ff02::1", "fe80::1", "::ffff:192.0.2.1", "2001:db8::7/64",
                    "2001:db8::7\0,REJECT", "echo.invalid", "224.0.0.1", "0.0.0.0"] {
        #expect(throws: UDPProbeError.invalidAddress) { try UDPEchoTarget(host: invalid, port: 12345) }
    }
}

@Test func savedRoutesKeepHybridUDPOnChosenServer() async throws {
    var servers = pool()
    servers.preferences.udp = servers.nodes.last?.id
    let report = try await check(Preset.hybrid.policy).checkTraffic(entry: "Current network",
        candidates: servers, running: { true }, https: { true }, udp: { _ in true })
    #expect(report.udp == "Node 5")
}
