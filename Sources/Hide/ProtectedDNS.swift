import HideEngine
import Foundation

/// A numeric DoH endpoint avoids resolver bootstrap for the endpoint itself.
/// OS DNS interception and proxy-node bootstrap still require separate enforcement.
struct ProtectedDNS {
    let address: String
    let outbound: String

    static func supports(_ address: String) -> Bool {
        guard let parts = URLComponents(string: address), parts.scheme == "https",
              let host = parts.host, parts.user == nil, parts.password == nil,
              parts.fragment == nil, parts.port.map({ (1...65535).contains($0) }) ?? true,
              parts.queryItems?.contains(where: { $0.name.lowercased() == "dns" }) != true,
              !address.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains) else { return false }
        return TransportRoute.isNumeric(host.trimmingCharacters(in: CharacterSet(charactersIn: "[]")))
    }

    init(address: String, outbound: String) throws {
        guard Self.supports(address), [Route.torOverVPN.rawValue, Route.tor.rawValue, MihomoVPNConfiguration.Fallback.name].contains(outbound) ||
              (outbound.hasPrefix("Hide-node-") &&
               UUID(uuidString: String(outbound.dropFirst("Hide-node-".count))) != nil) else {
            throw MihomoPreflightError.configurationRejected
        }
        self.address = address
        self.outbound = outbound
    }

    var configuration: [String: Any] {
        // Mihomo derives the TUN IPv4 address from this range even in redir-host mode.
        ["enable": true, "ipv6": true, "enhanced-mode": "redir-host", "use-hosts": false,
         "use-system-hosts": false, "fake-ip-range": "198.18.25.1/16",
         "nameserver": [address + "#" + outbound]]
    }
}
