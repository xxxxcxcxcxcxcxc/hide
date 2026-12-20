import Darwin
import Foundation

/// Standalone anchor contents. The caller must independently verify anchor
/// reachability, state handling, interface ownership and the engine UID.
package enum PacketFilterPolicy {
    package enum Failure: Error { case invalidInterface, invalidEndpoint, requiresNumericAddress, invalidUser }
    package enum Carrier: String { case tcp, udp }

    /// macOS includes normalization rules in `pfctl -s rules`; they do not decide the filter verdict.
    package static func filterRules(_ report: String) -> [String] {
        report.split(whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty && !$0.hasPrefix("scrub ") && !$0.hasPrefix("scrub-anchor ") && !$0.hasPrefix("no scrub ") }
    }

    package static func hasUnconditionalFirstAnchor(_ report: String) -> Bool {
        filterRules(report).first == "anchor \"com.apple/*\" all"
    }

    package struct Endpoint: Hashable {
        package let address: String
        private let family: String
        package let port: Int
        package let carrier: Carrier

        package init(address: String, port: Int, carrier: Carrier) throws {
            guard (1...65535).contains(port), !address.utf8.contains(0) else { throw Failure.invalidEndpoint }
            var v4 = in_addr()
            var v6 = in6_addr()
            if inet_pton(AF_INET, address, &v4) == 1 {
                family = "inet"
            } else if inet_pton(AF_INET6, address, &v6) == 1 {
                family = "inet6"
            } else {
                throw Failure.requiresNumericAddress
            }
            self.address = address
            self.port = port
            self.carrier = carrier
        }

        fileprivate func rules(on interface: String, uid: uid_t, index: Int) -> [String] {
            [
                "pass out quick on \(interface) \(family) proto \(carrier.rawValue) to \(address) port = \(port) user = \(uid) no state label \"hide-carrier-\(index)-out\"",
                "pass in quick on \(interface) \(family) proto \(carrier.rawValue) from \(address) port = \(port) no state label \"hide-carrier-\(index)-in\""
            ]
        }
    }

    package enum Phase {
        case blocked
        case starting
        case connected(tunnel: String)
    }

    package static func render(_ phase: Phase, uplink: String, uid: uid_t, endpoints: Set<Endpoint>) throws -> String {
        var lines = [
            "pass quick on lo0 inet from 127.0.0.0/8 to 127.0.0.0/8 no state",
            "pass quick on lo0 inet6 from ::1 to ::1 no state"
        ]
        if case .blocked = phase {
            // Deliberately discard every prior transport and tunnel exception.
        } else {
            guard uid != 0, uid != uid_t.max else { throw Failure.invalidUser }
            guard supportsUplink(uplink) else { throw Failure.invalidInterface }
            guard (1...2).contains(endpoints.count) else { throw Failure.invalidEndpoint }
            let ordered = endpoints.sorted {
                ($0.address, $0.port, $0.carrier.rawValue) < ($1.address, $1.port, $1.carrier.rawValue)
            }
            lines += ordered.enumerated().flatMap { $1.rules(on: uplink, uid: uid, index: $0) }.sorted()
            // Keep the physical link usable without permitting ordinary IP data.
            lines += [
                "pass out quick on \(uplink) inet proto udp from any port 68 to any port 67 no state",
                "pass in quick on \(uplink) inet proto udp from any port 67 to any port 68 no state",
                "pass out quick on \(uplink) inet6 proto udp from any port 546 to any port 547 no state",
                "pass in quick on \(uplink) inet6 proto udp from any port 547 to any port 546 no state",
                "pass quick on \(uplink) inet6 proto ipv6-icmp icmp6-type { 133, 134, 135, 136 } no state"
            ]
            if case .connected(let tunnel) = phase {
                guard tunnel != uplink, valid(tunnel, prefix: "utun") else { throw Failure.invalidInterface }
                lines.append("pass quick on \(tunnel) all no state label \"hide-tunnel-pass\"")
            }
        }
        lines.append("block drop quick all")
        return lines.joined(separator: "\n") + "\n"
    }

    /// pfctl -s labels prints the outbound packet count in column seven.
    /// Missing, malformed and duplicate labels cannot establish a block.
    package static func outboundPackets(_ report: String, label: String) -> UInt64? {
        labeledPackets(report, label: label, outbound: true)
    }

    package static func labeledPackets(_ report: String, label: String, outbound: Bool) -> UInt64? {
        let rows = report.split(separator: "\n").map { $0.split(whereSeparator: { $0.isWhitespace }) }
        let matching = rows.filter { $0.first == Substring(label) }
        guard matching.count == 1, let row = matching.first, row.count >= 8,
              row[1...7].allSatisfy({ UInt64($0) != nil }) else { return nil }
        return UInt64(row[outbound ? 6 : 4])
    }

    package static func supportsUplink(_ name: String) -> Bool {
        valid(name, prefix: "en") || valid(name, prefix: "utun")
    }

    private static func valid(_ name: String, prefix: String) -> Bool {
        guard name.hasPrefix(prefix), name.utf8.count < IFNAMSIZ else { return false }
        let suffix = name.dropFirst(prefix.count)
        return !suffix.isEmpty && suffix.utf8.allSatisfy { (48...57).contains($0) }
    }
}
