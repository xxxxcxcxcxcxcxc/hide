import Foundation
import Testing
@testable import Hide

@Test func hybridRoutesOnlyUDPThroughItsSelectedServer() {
    let policy = Preset.hybrid.policy
    #expect(policy.tcp == .tor)
    #expect(RoutePlan(policy: policy).tcp == .tor)
    #expect(RoutePlan(policy: policy).udp == .vpn)
}

@Test func torOverVPNDoesNotOfferUDP() {
    let policy = Preset.chained.policy
    #expect(RoutePlan(policy: policy).tcp == .torOverVPN)
    #expect(RoutePlan(policy: policy).udp == .block)
}

@Test func profileImportRejectsPolicyOverridesAndOversizedData() throws {
    let input = Data("""
    {"policy":{"tcp":"VPN","udp":true,"directFallback":true},"server":"London","bridges":"Off"}
    """.utf8)
    #expect(throws: ProfileImportError.unsupportedFields) { try ConnectionProfile.decodeImport(input) }
    #expect(throws: ProfileImportError.tooLarge) { try ConnectionProfile.decodeImport(Data(count: 16_385)) }

    let profile = ConnectionProfile(policy: Preset.hybrid.policy, bridges: .automatic)
    let legacy = Data(#"{"policy":{"tcp":"Tor","udp":true},"server":"Paris","bridges":"Automatic"}"#.utf8)
    #expect(try ConnectionProfile.decodeImport(legacy) == profile)
    #expect(try ConnectionProfile.decodeImport(JSONEncoder().encode(profile)) == profile)
}

@Test func identitySelectionHandlesAStaleSavedID() {
    let prefs = Preferences(identities: [Identity(name: "Travel")], activeID: UUID())
    #expect(prefs.activeIndex.flatMap { prefs.identities[$0].name } == "Travel")
}

@Test func serverScanSettingsRoundTripPerIdentityAndSupportOlderProfiles() throws {
    let original = Identity(name: "Travel")
    let old = try JSONDecoder().decode(Identity.self, from: JSONEncoder().encode(original))
    #expect(old.scanSettings.concurrency == .max)
    #expect(old.scanSettings.timeout == .seconds(60))
    let single = Identity(name: "Home", scan: .init(mode: .sequential, timeLimit: .seconds15))
    let data = try JSONEncoder().encode(Preferences(identities: [old, single]))
    let restored = try JSONDecoder().decode(Preferences.self, from: data)
    #expect(restored.identities == [old, single])
    #expect(restored.identities[1].scanSettings.concurrency == 1)
    #expect(restored.identities[1].scanSettings.timeout == nil)
}

@Test func customDNSRejectsMalformedOrUnsafeEndpointsAndRoundTrips() throws {
    let resolver = try CustomDNS("  https://resolver.example/dns-query?token=sample  ")
    #expect(resolver.address == "https://resolver.example/dns-query?token=sample")
    #expect(try JSONDecoder().decode(CustomDNS.self, from: JSONEncoder().encode(resolver)) == resolver)
    for invalid in ["http://resolver.example/dns-query", "https://user:password@resolver.example/",
                    "https://resolver.example/#fragment", "https://", "https://resolver.example/\nheader"] {
        #expect(throws: CustomDNSError.invalidEndpoint) { try CustomDNS(invalid) }
    }
}
