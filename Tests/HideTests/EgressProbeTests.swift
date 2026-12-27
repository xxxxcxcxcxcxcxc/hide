import Foundation
import Testing
@testable import Hide

@Test func egressAddressAcceptsOneCanonicalPublicAddress() {
    #expect(EgressTarget.address(from: Data("8.8.8.8\n".utf8)) == "8.8.8.8")
    #expect(EgressTarget.address(from: Data(" 2001:4860:4860:0:0:0:0:8888\n".utf8)) == "2001:4860:4860::8888")
    for rejected in ["192.0.2.1", "127.0.0.1", "10.0.0.1", "100.64.0.1", "::1", "fe80::1", "2001:db8::1",
                     "8.8.8.8, 1.1.1.1", "https://8.8.8.8", "8.8.8.8\n1.1.1.1", "8.8.8.8\u{0}"] {
        #expect(EgressTarget.address(from: Data(rejected.utf8)) == nil)
    }
    #expect(EgressTarget.all[2].url.path == "/")
    #expect(EgressTarget.all.count == 4)
    #expect(Set(EgressTarget.all.map(\.domain)).count == 4)
}

@Test func egressRuntimeUsesOnlyTheSelectedProxyAndProtectedDNS() async throws {
    let node = ImportedNode(name: "Gateway fixture", kind: .hysteria2, server: "192.0.2.14", port: 443,
                            options: ["password": .text("fixture")])
    let outbound = VPNSelection.server(node).outbound
    let dns = try ProtectedDNS(address: "https://1.1.1.1/dns-query", outbound: outbound)
    let runtime = try MihomoTorUpstreamRuntime(probeNode: node, port: 19005, probeDNS: dns)
    let data = try await runtime.configuration()
    let config = try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])
    let resolver = try #require(config["dns"] as? [String: Any])
    #expect(resolver["nameserver"] as? [String] == ["https://1.1.1.1/dns-query#\(outbound)"])
    #expect(resolver["use-system-hosts"] as? Bool == false)
    #expect(config["rules"] as? [String] == ["NETWORK,tcp,\(outbound)", "MATCH,REJECT"])
    #expect((config["proxies"] as? [[String: Any]])?.count == 1)
}

#if os(macOS) && DEBUG
import AppKit
import SwiftUI

@Test(.enabled(if: ProcessInfo.processInfo.environment["HIDE_TEST_EGRESS_SCREENSHOT"] != nil))
@MainActor func renderDestinationEgress() throws {
    let path = try #require(ProcessInfo.processInfo.environment["HIDE_TEST_EGRESS_SCREENSHOT"])
    let gateway = ImportedNode(name: "Example VPN gateway", kind: .hysteria2, server: "192.0.2.14", port: 443, options: [:])
    let replies: [String?] = ["192.0.2.10", "192.0.2.10", "2001:db8::14", nil]
    let observations = zip(EgressTarget.all, replies).map { EgressObservation(target: $0.0, address: $0.1) }
    let content = ServerEgressView(preview: gateway, identity: Identity(name: "Synthetic"), observations: observations)
        .background(Appearance.dark.surface).environment(\.colorScheme, .dark).tint(Appearance.dark.accent)
    let renderer = ImageRenderer(content: content)
    renderer.scale = 2
    let image = try #require(renderer.nsImage)
    let tiff = try #require(image.tiffRepresentation)
    let bitmap = try #require(NSBitmapImageRep(data: tiff))
    try #require(bitmap.representation(using: .png, properties: [:])).write(to: URL(fileURLWithPath: path))
}
#endif

@Test func missingExitWitnessRetriesOnlyItsOwnRegion() async throws {
    let targets = EgressTarget.all
    let results = try await EgressProbe.regional { target in
        if target == targets[0] { return Data() }
        if target == targets[3] { Issue.record("A working region should not be retried") }
        return Data("8.8.8.8".utf8)
    }
    #expect(results.map(\.target) == [targets[1], targets[2]])
    #expect(EgressProbe.Comparison.assess(results, original: nil) == .same)
    let partial = try await EgressProbe.regional { target in
        target == targets[2] ? Data("8.8.8.8".utf8) : Data()
    }
    #expect(partial.compactMap(\.address).count == 1)
    #expect(EgressProbe.Comparison.assess(partial, original: nil) == nil)
}
