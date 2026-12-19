import Foundation

/// A DNS-over-HTTPS endpoint saved for an identity. It contains no routing overrides.
struct CustomDNS: Codable, Equatable {
    let address: String

    static func effective(identity: UUID) throws -> Self {
        try IdentityVault.load(Self.self, secret: .dns, identity: identity) ?? Self("https://1.1.1.1/dns-query")
    }

    init(_ input: String) throws {
        let value = input.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !value.isEmpty, value.utf8.count <= 2048,
              !value.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains),
              let parts = URLComponents(string: value), parts.scheme?.lowercased() == "https",
              let host = parts.host, !host.isEmpty, parts.user == nil, parts.password == nil,
              parts.fragment == nil, parts.port.map({ (1...65535).contains($0) }) ?? true,
              let url = parts.url, url.host != nil else {
            throw CustomDNSError.invalidEndpoint
        }
        address = value
    }

    init(from decoder: Decoder) throws {
        let value = try decoder.singleValueContainer().decode(String.self)
        try self.init(value)
    }

    func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(address)
    }
}

enum CustomDNSError: LocalizedError {
    case invalidEndpoint

    var errorDescription: String? {
        "Enter a valid HTTPS DNS endpoint without embedded credentials or a fragment."
    }
}
