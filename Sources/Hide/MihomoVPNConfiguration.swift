import Foundation

/// The tunnel owner supplies transport-specific evidence from the active session before rendering.
struct MihomoVPNConfiguration {
    let policy: Policy
    let candidates: VPNCandidates
    let verified: VerifiedVPNTransports
    var verifiedTorSOCKSPort: UInt16? = nil
    /// Binding tunnel transport to an observed pre-tunnel interface prevents routing it into itself.
    /// Its continued availability and actual route still require independent runtime checks.
    var transportInterface: String? = nil

    func encode() throws -> Data {
        if let name = transportInterface {
            let bytes = name.utf8
            guard !bytes.isEmpty, bytes.count <= 15,
                  bytes.allSatisfy({ (48...57).contains($0) || (65...90).contains($0) ||
                                      (97...122).contains($0) }) else {
                throw MihomoVPNConfigurationError.invalidInterface
            }
        }
        if policy.tcp == .chained {
            throw MihomoVPNConfigurationError.requiresTorRuntime
        }

        let tcp = policy.tcp == .vpn ? candidates.route(for: .tcp, verified: verified) : .block
        let udp = policy.udp ? candidates.route(for: .udp, verified: verified) : .block
        var proxies: [[String: Any]] = []
        var emittedNames = Set<String>()
        for selection in [tcp, udp] {
            if case .server(let node) = selection, emittedNames.insert(selection.outbound).inserted {
                var config = node.config(named: selection.outbound)
                if let transportInterface { config["interface-name"] = transportInterface }
                proxies.append(config)
            }
        }
        var tcpOutbound = tcp.outbound
        let torPort = verifiedTorSOCKSPort
        if policy.tcp.usesTor, let port = torPort, port != 0 {
            tcpOutbound = (policy.tcp == .chained ? Route.torOverVPN : Route.tor).rawValue
            proxies.append([
                "name": tcpOutbound, "type": "socks5", "server": "127.0.0.1",
                "port": Int(port), "udp": false
            ])
        }

        return try JSONSerialization.data(withJSONObject: [
            "mode": "rule",
            "allow-lan": false,
            "proxies": proxies,
            "rules": ["NETWORK,udp,\(udp.outbound)", "NETWORK,tcp,\(tcpOutbound)", "MATCH,REJECT"]
        ], options: [.sortedKeys, .withoutEscapingSlashes])
    }
}

enum MihomoVPNConfigurationError: Error, Equatable {
    case requiresTorRuntime
    case invalidInterface
}
