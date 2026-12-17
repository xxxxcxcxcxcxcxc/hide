import Foundation
import Testing
@testable import Hide

@Test func hybridRoutesOnlyUDPThroughItsSelectedServer() {
    let policy = Preset.hybrid.policy
    #expect(policy.tcp == .tor)
    #expect(policy.cities(forUDP: false, server: .paris) == ["Frankfurt", "Stockholm"])
    #expect(policy.cities(forUDP: true, server: .paris) == ["Paris"])
}

@Test func torOverVPNDoesNotOfferUDP() {
    let policy = Preset.chained.policy
    #expect(policy.cities(forUDP: false, server: .london) == ["London", "Frankfurt", "Stockholm"])
    #expect(policy.cities(forUDP: true, server: .london).isEmpty)
}

@Test func profileImportRejectsPolicyOverridesAndOversizedData() throws {
    let input = Data("""
    {"policy":{"tcp":"VPN","udp":true,"directFallback":true},"server":"London","bridges":"Off"}
    """.utf8)
    #expect(throws: ProfileImportError.unsupportedFields) { try ConnectionProfile.decodeImport(input) }
    #expect(throws: ProfileImportError.tooLarge) { try ConnectionProfile.decodeImport(Data(count: 16_385)) }

    let profile = ConnectionProfile(policy: Preset.hybrid.policy, server: .paris, bridges: .automatic)
    #expect(try ConnectionProfile.decodeImport(JSONEncoder().encode(profile)) == profile)
}

@Test func identitySelectionHandlesAStaleSavedID() {
    let prefs = Preferences(identities: [Identity(name: "Travel")], activeID: UUID())
    #expect(prefs.activeIndex.flatMap { prefs.identities[$0].name } == "Travel")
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
