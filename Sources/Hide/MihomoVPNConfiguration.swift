import Foundation

/// Compiles the VPN-only routing policy. The tunnel owner supplies transport-specific evidence
/// from the active session before rendering this configuration.
struct MihomoVPNConfiguration {
    let policy: Policy
    let candidates: VPNCandidates
    let verified: VerifiedVPNTransports

    func encode() throws -> Data {
        guard policy.tcp == .vpn else { throw MihomoVPNConfigurationError.requiresTorRuntime }

        let tcp = candidates.route(for: .tcp, verified: verified)
        let udp = policy.udp ? candidates.route(for: .udp, verified: verified) : .block
        var proxies: [[String: Any]] = []
        var emittedNames = Set<String>()
        for selection in [tcp, udp] {
            if case .server(let node) = selection, emittedNames.insert(selection.outbound).inserted {
                proxies.append(node.config(named: selection.outbound))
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
}
