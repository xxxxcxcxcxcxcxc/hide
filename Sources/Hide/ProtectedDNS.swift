import Darwin
import Foundation

/// A numeric DoH endpoint avoids resolver bootstrap for the endpoint itself.
/// OS DNS interception and proxy-node bootstrap still require separate enforcement.
struct ProtectedDNS {
    let address: String
    let outbound: String

    init(address: String, outbound: String) throws {
        guard let parts = URLComponents(string: address), parts.scheme == "https",
              let host = parts.host, parts.user == nil, parts.password == nil,
              parts.fragment == nil, parts.port.map({ (1...65535).contains($0) }) ?? true,
              !address.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains),
              outbound.hasPrefix("Hide-node-"),
              UUID(uuidString: String(outbound.dropFirst("Hide-node-".count))) != nil else {
            throw MihomoPreflightError.configurationRejected
        }
        var buffer = in6_addr()
        let ip = host.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        guard ip.withCString({ inet_pton(AF_INET, $0, &buffer) }) == 1 ||
              ip.withCString({ inet_pton(AF_INET6, $0, &buffer) }) == 1 else {
            throw MihomoPreflightError.configurationRejected
        }
        self.address = address
        self.outbound = outbound
    }

    var configuration: [String: Any] {
        ["enable": true, "ipv6": true, "enhanced-mode": "redir-host", "use-hosts": false,
         "use-system-hosts": false, "fake-ip-range": "198.18.25.1/16",
         "nameserver": [address + "#" + outbound]]
    }
}
