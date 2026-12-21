import Foundation
import Testing
@testable import Hide

@Test func internetCheckSkipsAllRequestsWithoutAnActiveGuardedRoute() async {
    let report = await SystemInternetCheck.run(index: 0, resolver: "https://192.0.2.53/dns-query",
        endpoint: VPNReachability.carrierHealthEndpoint, active: { false })
    #expect(report.numericHTTPS == .skipped)
    #expect(report.tunnelDNS == .skipped)
    #expect(report.loopbackDNS == .skipped)
    #expect(report.systemDNS == .skipped)
    #expect(report.ordinaryHTTPS == .skipped)
    #expect(report.filterDelta == nil)
    #expect(await SystemInternetCheck.checkEgress(index: 0, active: { false }).isEmpty)
}

@Test func internetCheckReadsOnlyNumericSystemResolverAnswers() {
    let report = """
    name: example.com
    ip_address: 192.0.2.4
    ipv6_address: 2001:db8::4
    ip_address: invalid
    """
    #expect(SystemInternetCheck.systemAddresses(report) == ["192.0.2.4", "2001:db8::4"])
}

@Test func internetCheckComputesRedactedPacketCounterDeltas() throws {
    let before = try #require(SystemInternetCheck.FilterCounters.parse("""
    hide-carrier-0-out 2 2 20 0 0 2 20
    hide-carrier-0-in 3 3 30 3 30 0 0
    hide-system-block 3 3 30 1 10 2 20
    hide-tunnel-pass 10 10 100 6 60 4 40
    """))
    let after = try #require(SystemInternetCheck.FilterCounters.parse("""
    hide-carrier-0-out 7 7 70 0 0 7 70
    hide-carrier-0-in 4 4 40 4 40 0 0
    hide-system-block 6 6 60 2 20 4 40
    hide-tunnel-pass 18 18 180 8 80 10 100
    """))
    let delta = after.delta(from: before)
    #expect(delta.carrierSent == 5)
    #expect(delta.carrierReceived == 1)
    #expect(delta.tunnelSent == 6)
    #expect(delta.blockedSent == 2)
    #expect(before.delta(from: after).carrierSent == nil)
}
