import Foundation
import HideEngine

struct TorBridge: Codable, Equatable {
    enum Transport: String, Codable {
        case vanilla, obfs4, webtunnel
    }

    let transport: Transport
    let line: String

    func directEndpoint() throws -> PacketFilterPolicy.Endpoint {
        let words = line.split(separator: " ")
        let index = transport == .vanilla ? 0 : 1
        guard transport == .vanilla || transport == .obfs4,
              try Self.parseList(line) == [self], words.indices.contains(index),
              let split = words[index].lastIndex(of: ":"),
              let port = Int(words[index][words[index].index(after: split)...]) else {
            throw TorConfigurationError.transportUnavailable
        }
        let host = String(words[index][..<split]).trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        return try .init(address: host, port: port, carrier: .tcp)
    }

    static func parseList(_ input: String) throws -> [Self] {
        guard input.utf8.count <= 16_384 else { throw BridgeInputError.tooLarge }
        let lines = input.split(whereSeparator: \.isNewline).map {
            $0.trimmingCharacters(in: .whitespaces)
        }.filter { !$0.isEmpty }
        guard lines.count <= 32 else { throw BridgeInputError.tooLarge }
        var seen = Set<String>()
        return try lines.enumerated().compactMap { index, text in
            guard let bridge = parse(text) else { throw BridgeInputError.invalidLine(index + 1) }
            return seen.insert(bridge.line).inserted ? bridge : nil
        }
    }

    private static func parse(_ line: String) -> Self? {
        guard line.utf8.allSatisfy({ (32...126).contains($0) || $0 == 9 }) else { return nil }
        var words = ArraySlice(line.split(whereSeparator: \.isWhitespace))
        if words.first?.lowercased() == "bridge" { words.removeFirst() }
        var transport = Transport.vanilla
        if let first = words.first, let kind = Transport(rawValue: String(first)), kind != .vanilla {
            transport = kind
            words.removeFirst()
        }

        guard let endpoint = words.popFirst(), isEndpoint(endpoint),
              let fingerprint = words.popFirst(), fingerprint.utf8.count == 40,
              fingerprint.utf8.allSatisfy(isHex) else { return nil }
        var parameters: [String: String] = [:]
        for word in words {
            let pair = word.split(separator: "=", maxSplits: 1)
            guard pair.count == 2, parameters[String(pair[0])] == nil else { return nil }
            parameters[String(pair[0])] = String(pair[1])
        }

        switch transport {
        case .vanilla:
            guard parameters.isEmpty else { return nil }
        case .obfs4:
            guard Set(parameters.keys) == ["cert", "iat-mode"],
                  let cert = parameters["cert"], cert.utf8.count <= 256, isCertificate(cert),
                  let mode = parameters["iat-mode"], ["0", "1", "2"].contains(mode) else { return nil }
        case .webtunnel:
            guard Set(parameters.keys).isSubset(of: ["url", "ver"]),
                  let link = parameters["url"],
                  !link.contains(where: { $0 == "#" || $0 == "\"" || $0 == "\\" }),
                  let url = URLComponents(string: link), url.scheme == "https",
                  let host = url.host, !host.isEmpty, url.user == nil, url.password == nil, url.fragment == nil,
                  parameters["ver"].map({ version in
                      version.utf8.count <= 32 && version.utf8.allSatisfy { (48...57).contains($0) || $0 == 46 }
                  }) ?? true else {
                return nil
            }
        }

        let parts = (transport == .vanilla ? [] : [transport.rawValue])
            + [String(endpoint), fingerprint.uppercased()]
            + parameters.keys.sorted().compactMap { key in parameters[key].map { key + "=" + $0 } }
        return Self(transport: transport, line: parts.joined(separator: " "))
    }

    private static func isEndpoint(_ endpoint: Substring) -> Bool {
        guard let split = endpoint.lastIndex(of: ":"),
              let port = UInt16(endpoint[endpoint.index(after: split)...]), port > 0 else { return false }
        let host = endpoint[..<split]
        var address = in6_addr()
        if host.first == "[", host.last == "]" {
            return String(host.dropFirst().dropLast()).withCString { inet_pton(AF_INET6, $0, &address) } == 1
        }
        return String(host).withCString { inet_pton(AF_INET, $0, &address) } == 1
    }

    private static func isCertificate(_ cert: String) -> Bool {
        let padded = cert + String(repeating: "=", count: (4 - cert.utf8.count % 4) % 4)
        return Data(base64Encoded: padded)?.count == 52
    }

    private static func isHex(_ byte: UInt8) -> Bool {
        (48...57).contains(byte) || (65...70).contains(byte) || (97...102).contains(byte)
    }
}

enum BridgeInputError: LocalizedError, Equatable {
    case tooLarge, invalidLine(Int)

    var errorDescription: String? {
        switch self {
        case .tooLarge: "Import up to 32 bridges and 16 KB of text."
        case .invalidLine(let index): "Bridge entry \(index) is invalid or uses an unsupported transport."
        }
    }
}
