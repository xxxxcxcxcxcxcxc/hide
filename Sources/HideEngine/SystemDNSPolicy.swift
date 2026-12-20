import Foundation

package enum SystemDNSPolicy {
    package static let address = "198.18.25.2"
    package static let loopbackAddress = "127.0.0.1"
    package static let loopbackPort = 15553
    package static let listener = "\(loopbackAddress):\(loopbackPort)"

    /// Read the first unscoped resolver only. A scoped resolver, or a
    /// surviving secondary server, is insufficient for system activation.
    package static func hasLoopbackDefault(_ report: String) -> Bool {
        var global = false
        var first = false
        var servers = [String]()
        var ports = [String]()
        for line in report.split(separator: "\n") {
            let value = line.trimmingCharacters(in: .whitespaces)
            if value == "DNS configuration" { global = true; continue }
            if value.hasPrefix("DNS configuration (") { break }
            guard global else { continue }
            if value == "resolver #1" { first = true; continue }
            if first && value.hasPrefix("resolver #") { break }
            if first && value.hasPrefix("nameserver["),
               let address = value.split(separator: ":", maxSplits: 1).last?.trimmingCharacters(in: .whitespaces) {
                servers.append(address)
            }
            if first {
                let fields = value.split(separator: ":", maxSplits: 1)
                if fields.count == 2 && fields[0].trimmingCharacters(in: .whitespaces) == "port" {
                    ports.append(fields[1].trimmingCharacters(in: .whitespaces))
                }
            }
        }
        return servers == [loopbackAddress] && ports == [String(loopbackPort)]
    }
}
