import Foundation
import Testing
@testable import Hide

private let fingerprint = String(repeating: "A", count: 40)

@Test func importsBridgeTransportsWithoutRetainingDuplicateLines() throws {
    let certificate = Data(repeating: 3, count: 52).base64EncodedString().replacingOccurrences(of: "=", with: "")
    let obfs = "obfs4 192.0.2.10:443 \(fingerprint) cert=\(certificate) iat-mode=0"
    let bridges = try TorBridge.parseList("""
    Bridge \(obfs)
    \(obfs)
    webtunnel [2001:db8::155]:443 \(fingerprint) url=https://bridge.example/example ver=0.0.1
    192.0.2.20:9001 \(fingerprint)
    """)
    #expect(bridges.map(\.transport) == [.obfs4, .webtunnel, .vanilla])
}

@Test func rejectsMalformedBridgeLinesAndExtraDirectives() throws {
    let valid = "192.0.2.20:9001 \(fingerprint)"
    for invalid in [
        "ClientTransportPlugin exec /tmp/plugin",
        "webtunnel 192.0.2.20:443 \(fingerprint) url=http://bridge.example/",
        "webtunnel 192.0.2.20:443 \(fingerprint) url=https://user:pass@bridge.example/",
        "webtunnel 192.0.2.20:443 \(fingerprint) url=https://bridge.example/ url=https://other.example/",
        "192.0.2.20:0 \(fingerprint)"
    ] {
        #expect(throws: BridgeInputError.invalidLine(2)) { try TorBridge.parseList(valid + "\n" + invalid) }
    }
}

@Test(.enabled(if: ProcessInfo.processInfo.environment["HIDE_TEST_TOR"] != nil,
               "Set HIDE_TEST_TOR to verify configuration with a local Tor binary."))
func torAcceptsTheNormalizedBridgeConfiguration() throws {
    guard let engine = ProcessInfo.processInfo.environment["HIDE_TEST_TOR"] else { return }
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
    defer { try? FileManager.default.removeItem(at: directory) }

    let bridge = try #require(TorBridge.parseList("192.0.2.20:9001 \(fingerprint)").first)
    let configuration = directory.appendingPathComponent("torrc")
    try """
    DataDirectory "\(directory.path)/data"
    DisableNetwork 1
    SocksPort 0
    UseBridges 1
    Bridge \(bridge.line)
    """.write(to: configuration, atomically: true, encoding: .utf8)

    let tor = Process()
    tor.executableURL = URL(fileURLWithPath: engine)
    tor.arguments = ["--verify-config", "-f", configuration.path]
    let output = Pipe()
    tor.standardOutput = output
    tor.standardError = output
    try tor.run()
    let messages = output.fileHandleForReading.readDataToEndOfFile()
    tor.waitUntilExit()
    #expect(tor.terminationStatus == 0, "\(String(decoding: messages, as: UTF8.self))")
}
