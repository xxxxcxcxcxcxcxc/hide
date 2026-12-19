import Foundation
import Testing
import zlib
@testable import Hide

private func payload(extra: [String: Any] = [:], copies: Int = 1) throws -> Data {
    let config = """
    [Interface]
    Address = 192.0.2.10/32
    PrivateKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=
    DNS = $PRIMARY_DNS
    [Peer]
    PublicKey = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=
    Endpoint = 192.0.2.23:51820
    AllowedIPs = 0.0.0.0/0
    """
    var client = extra
    client["config"] = config
    let last = try JSONSerialization.data(withJSONObject: client)
    let container = ["container": "amnezia-awg", "awg": ["last_config": String(decoding: last, as: UTF8.self)]] as [String: Any]
    return try JSONSerialization.data(withJSONObject: ["containers": Array(repeating: container, count: copies),
                                                        "password": "management-only", "dns1": "192.0.2.53"])
}

private func link(_ bytes: Data) -> Data {
    let encoded = bytes.base64EncodedString().replacingOccurrences(of: "+", with: "-")
        .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    return Data(("vpn://" + encoded).utf8)
}

private func compressed(_ bytes: Data) throws -> Data {
    var length = compressBound(UInt(bytes.count))
    var result = Data(count: Int(length))
    let status = result.withUnsafeMutableBytes { target in
        bytes.withUnsafeBytes { source in
            compress(target.bindMemory(to: UInt8.self).baseAddress, &length,
                     source.bindMemory(to: UInt8.self).baseAddress, UInt(bytes.count))
        }
    }
    try #require(status == Z_OK)
    var count = UInt32(bytes.count).bigEndian
    return withUnsafeBytes(of: &count) { Data($0) } + result.prefix(Int(length))
}

@Test func amneziaLinkImportsOnlyPeerAndRecognizedClientFields() throws {
    let data = try payload(extra: ["Jc": 4, "RandomTrailers": true, "PostUp": "ignored"])
    for body in [data, try compressed(data)] {
        let result = try SubscriptionDownload.decode(link(body))
        let node = try #require(result.nodes.first)
        #expect(node.protocolName == "AmneziaWG")
        #expect(node.server == "192.0.2.23")
        #expect(node.options["dns"] == nil)
        guard case .group(let options) = node.options["amnezia-wg-option"] else {
            Issue.record("Missing AWG fields")
            return
        }
        #expect(options["jc"] == .integer(4))
        #expect(options["version"] == .integer(3))
        #expect(options["random-trailers"] == .flag(true))
        let json = String(decoding: try JSONEncoder().encode(node), as: UTF8.self)
        #expect(!json.contains("management-only") && !json.contains("ignored"))
    }
}

@Test func amneziaLinkRejectsMalformedOrAmbiguousPayloads() throws {
    let packed = try compressed(payload(extra: ["Jc": 4]))
    for body in [packed + Data([1]), Data(packed.dropLast()), Data([255, 255, 255, 255]) + packed.dropFirst(4),
                 try payload(), try payload(extra: ["Jc": 4], copies: 2),
                 try payload(extra: ["Version": 2, "RandomTrailers": true])] {
        #expect(throws: WireGuardImportError.invalid) { try AmneziaLink.decode(link(body)) }
    }
}
