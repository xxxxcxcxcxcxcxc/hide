import Foundation
import Testing
import HideEngine
@testable import Hide

@Test(.enabled(if: ProcessInfo.processInfo.environment["HIDE_TEST_PINNED_MIHOMO"] != nil,
               "Set HIDE_TEST_PINNED_MIHOMO to exercise the local DNS proxy fixture."))
func dnsUsesSOCKSAndDoesNotFallBackToDirect() throws {
    let binary = try #require(ProcessInfo.processInfo.environment["HIDE_TEST_PINNED_MIHOMO"])
    let fixture = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        .deletingLastPathComponent().appendingPathComponent("Fixtures/dns_proxy_probe.py")
    let process = Process()
    process.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
    process.arguments = ["-B", fixture.path, binary]
    process.standardOutput = FileHandle.nullDevice
    // The fixture only uses synthetic values. Keep its failure details visible.
    process.standardError = FileHandle.standardError
    try process.run()
    process.waitUntilExit()
    #expect(process.terminationStatus == 0)
}

@Test(.enabled(if: ProcessInfo.processInfo.environment["HIDE_TEST_PINNED_MIHOMO"] != nil,
               "Set HIDE_TEST_PINNED_MIHOMO to exercise the local DoH proxy fixture."))
func dohUsesSOCKSAndDoesNotFallBackToDirect() throws {
    try runDoHFixture(tunnel: nil)
}

@Test(.enabled(if: ProcessInfo.processInfo.environment["HIDE_TEST_PINNED_MIHOMO"] != nil,
               "Set HIDE_TEST_PINNED_MIHOMO to check DNS interception through the native packet reader."))
func nativePacketDNSUsesProtectedDoHAndRejectsDirectFallback() throws {
    let node = ImportedNode(name: "Fixture", kind: .vless, server: "192.0.2.14", port: 443, options: [:])
    let vpn = MihomoVPNConfiguration(policy: Preset.vpn.policy, candidates: .init(nodes: [node]),
                                     verified: .init(tcp: [node.id]))
    let dns = try ProtectedDNS(address: "https://192.0.2.53/dns-query", outbound: VPNSelection.server(node).outbound)
    let intent = try MihomoNativeTUNPreflight.configuration(vpn: vpn, protectedDNS: dns)
    let profile = try NativePacketEngine.configuration(profile: intent, systemDNS: true)
    let config = try #require(JSONSerialization.jsonObject(with: profile) as? [String: Any])
    let tunnel = try #require(config["tun"] as? [String: Any])
    #expect(tunnel["dns-hijack"] as? [String] == ["any:53", "tcp://any:53"])
    #expect(tunnel["stack"] as? String == "gvisor")
    let localDNS = try #require(config["dns"] as? [String: Any])
    #expect(localDNS["listen"] as? String == SystemDNSPolicy.listener)
    #expect(localDNS["nameserver"] as? [String] == ["https://192.0.2.53/dns-query#\(VPNSelection.server(node).outbound)"])
    let data = try JSONSerialization.data(withJSONObject: tunnel)
    try runDoHFixture(tunnel: data)
    try runDoHFixture(tunnel: data, systemAddresses: true)
    try runDoHFixture(tunnel: data, systemAddresses: true, localListener: true)
}

private func runDoHFixture(tunnel: Data?, systemAddresses: Bool = false, localListener: Bool = false) throws {
    let binary = try #require(ProcessInfo.processInfo.environment["HIDE_TEST_PINNED_MIHOMO"])
    let fixture = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        .deletingLastPathComponent().appendingPathComponent("Fixtures/doh_proxy_probe.py")
    let process = Process()
    process.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
    process.arguments = ["-B", fixture.path, binary]
    process.standardOutput = FileHandle.nullDevice
    process.standardError = FileHandle.nullDevice
    let input = Pipe()
    if tunnel != nil {
        process.arguments?.append("--packet")
        if systemAddresses { process.arguments?.append("--system-addresses") }
        if localListener { process.arguments?.append("--local-listener") }
        process.standardInput = input
    }
    try process.run()
    if let tunnel {
        try input.fileHandleForWriting.write(contentsOf: tunnel)
        try input.fileHandleForWriting.close()
    }
    process.waitUntilExit()
    #expect(process.terminationStatus == 0)
}
