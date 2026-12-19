import Foundation

package enum SystemDNSPolicy {
    package static let address = "198.18.25.2"

    /// Read the first unscoped resolver only. A scoped resolver, or a
    /// surviving secondary server, is insufficient for system activation.
    package static func hasTunnelDefault(_ report: String) -> Bool {
        var global = false
        var first = false
        var servers = [String]()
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
        }
        return servers == [address]
    }
}
