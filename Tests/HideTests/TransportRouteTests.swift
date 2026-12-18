import Foundation
@testable import Hide
import HideEngine
import Testing

@Test func kernelRouteLookupSupportsBothLoopbackFamilies() async throws {
    for address in ["127.0.0.1", "::1"] {
        let first = try await TransportRoute.lookup(address)
        #expect(first.interface == "lo0")
        #expect(first.index > 0)
        let second = try await TransportRoute.lookup(address)
        #expect(first == second)
    }
    for address in ["example.invalid", "0.0.0.0/0", "127.0.0.1\0bad"] {
        await #expect(throws: TransportRoute.Failure.unavailable) { try await TransportRoute.lookup(address) }
    }
}


private func routeFixture(second: Bool = false) -> MihomoVPNConfiguration {
    let a = ImportedNode(name: "First", kind: .hysteria2, server: "192.0.2.14", port: 443,
                         options: ["password": .text("example")])
    let b = ImportedNode(name: "Second", kind: .hysteria2, server: "2001:db8::1", port: 443,
                         options: ["password": .text("example")])
    return MihomoVPNConfiguration(policy: Preset.vpn.policy, candidates: .init(nodes: [a, b]),
                                    verified: .init(tcp: [a.id], udp: [second ? b.id : a.id]))
}

@Test func routeValidationRejectsStaleEvidence() async throws {
    let original = TransportRoute(interface: "en0", index: 4, gateway: Data([1]))
    for changed in [TransportRoute(interface: "utun4", index: 8),
                    TransportRoute(interface: "en0", index: 5, gateway: Data([1])),
                    TransportRoute(interface: "en0", index: 4, gateway: Data([2]))] {
        var calls = 0
        await #expect(throws: TransportRoute.Failure.changed) {
            try await routeFixture().withObservedRoutes(lookup: { address in
                #expect(address == "192.0.2.14")
                calls += 1
                return calls == 1 ? original : changed
            }) { bound in
                #expect(bound.transportInterface == "en0")
                let json = try #require(JSONSerialization.jsonObject(with: bound.encode()) as? [String: Any])
                let proxies = try #require(json["proxies"] as? [[String: Any]])
                #expect(proxies.compactMap { $0["interface-name"] as? String } == ["en0"])
            }
        }
        #expect(calls == 2)
    }
}

@Test func routeValidationRejectsMixedInterfaces() async throws {
    await #expect(throws: TransportRoute.Failure.differentInterfaces) {
        try await routeFixture(second: true).withObservedRoutes(lookup: { address in
            address.contains(":") ? TransportRoute(interface: "utun5", index: 10)
                                  : TransportRoute(interface: "en0", index: 4)
        }) { _ in Issue.record("Mixed uplinks must stop validation") }
    }
}

@Test(.enabled(if: ProcessInfo.processInfo.environment["HIDE_TEST_SYSTEM_ROUTE"] == "1"))
func systemRouteMatchesKernelUtility() async throws {
    let address = "192.0.2.14"
    let observed = try await TransportRoute.lookup(address)
    let route = Process()
    route.executableURL = URL(fileURLWithPath: "/sbin/route")
    route.arguments = ["-n", "get", "-inet", address]
    let output = Pipe()
    route.standardOutput = output
    try route.run()
    route.waitUntilExit()
    try #require(route.terminationStatus == 0)
    let lines = String(decoding: output.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
    let matches = lines.split(separator: "\n").contains {
        $0.trimmingCharacters(in: .whitespaces) == "interface: " + observed.interface
    }
    #expect(matches)
    if let engine = ProcessInfo.processInfo.environment["HIDE_TEST_PINNED_MIHOMO"] {
        let filter = try await MihomoNativeTUNPreflight.validateProfile(
            binary: URL(fileURLWithPath: engine), vpn: routeFixture(), dns: nil, tunnel: .init())
        #expect(filter == .numeric(observed.interface))
    }
}

@Test func tunnelReaderRequiresBothRoutesOnItsOwnInterface() async throws {
    let v4 = "192.0.2.23"
    let v6 = "2001:db8:14::14"
    let owned = TransportRoute(interface: "utun7", index: 17)
    try await TransportRoute.verifyTunnel(index: 17, ipv4: v4, ipv6: v6) { _ in owned }
    for other in [TransportRoute(interface: "utun7", index: 18),
                  TransportRoute(interface: "utun6", index: 17),
                  TransportRoute(interface: "en0", index: 3)] {
        for changed in [v4, v6] {
            await #expect(throws: TransportRoute.Failure.changed) {
                try await TransportRoute.verifyTunnel(index: 17, ipv4: v4, ipv6: v6) {
                    $0 == changed ? other : owned
                }
            }
        }
    }
    await #expect(throws: TransportRoute.Failure.unavailable) {
        try await TransportRoute.verifyTunnel(index: 17, ipv4: v4, ipv6: v4) { _ in owned }
    }
    await #expect(throws: TransportRoute.Failure.unavailable) {
        try await TransportRoute.verifyTunnel(index: 17, ipv4: v4, ipv6: v6) { address in
            if address == v6 { throw TransportRoute.Failure.unavailable }
            return owned
        }
    }
}
