import HideEngine
import Foundation

/// The tunnel owner supplies transport-specific evidence from the active session before rendering.
struct MihomoVPNConfiguration {
    let policy: Policy
    let candidates: VPNCandidates
    let verified: VerifiedVPNTransports
    /// Binding tunnel transport to an observed pre-tunnel interface prevents routing it into itself.
    /// Its continued availability and actual route still require independent runtime checks.
    var transportInterface: String? = nil

    private func selections() throws -> (VPNSelection, VPNSelection) {
        guard !policy.tcp.usesTor else { throw MihomoVPNConfigurationError.requiresTorRuntime }
        return (candidates.route(for: .tcp, verified: verified),
                policy.udp ? candidates.route(for: .udp, verified: verified) : .block)
    }

    func filterEndpoints() throws -> Set<PacketFilterPolicy.Endpoint> {
        let (tcp, udp) = try selections()
        return try Set([tcp, udp].compactMap { selection in
            guard case .server(let node) = selection else { return nil }
            // The outer protocol is independent of the traffic inside the VPN.
            let carrier: PacketFilterPolicy.Carrier = switch node.kind {
            case .vless: .tcp
            case .hysteria2, .wireguard: .udp
            }
            return try PacketFilterPolicy.Endpoint(address: node.server, port: node.port, carrier: carrier)
        })
    }

    func encode() throws -> Data {
        if let name = transportInterface {
            let bytes = name.utf8
            guard !bytes.isEmpty, bytes.count <= 15,
                  bytes.allSatisfy({ (48...57).contains($0) || (65...90).contains($0) ||
                                      (97...122).contains($0) }) else {
                throw MihomoVPNConfigurationError.invalidInterface
            }
        }
        let (tcp, udp) = try selections()
        var proxies: [[String: Any]] = []
        var emittedNames = Set<String>()
        for selection in [tcp, udp] {
            if case .server(let node) = selection, emittedNames.insert(selection.outbound).inserted {
                var config = node.config(named: selection.outbound)
                if let transportInterface { config["interface-name"] = transportInterface }
                proxies.append(config)
            }
        }

        return try JSONSerialization.data(withJSONObject: [
            "mode": "rule",
            "allow-lan": false,
            "proxies": proxies,
            "rules": ["NETWORK,udp,\(udp.outbound)", "NETWORK,tcp,\(tcp.outbound)", "MATCH,REJECT"]
        ], options: [.sortedKeys, .withoutEscapingSlashes])
    }
}

enum MihomoVPNConfigurationError: Error, Equatable {
    case requiresTorRuntime
    case invalidInterface
}
