import Foundation

/// The tunnel owner supplies transport-specific evidence from the active session before rendering.
struct MihomoVPNConfiguration {
    let policy: Policy
    let candidates: VPNCandidates
    let verified: VerifiedVPNTransports
    var verifiedTorSOCKSPort: UInt16? = nil
    var chainedTorBootstrap: TorOverVPNBootstrap? = nil

    func encode() throws -> Data {
        if policy.tcp == .chained && chainedTorBootstrap == nil {
            throw MihomoVPNConfigurationError.requiresTorRuntime
        }

        let tcp = policy.tcp == .vpn ? candidates.route(for: .tcp, verified: verified) : .block
        let udp = policy.udp ? candidates.route(for: .udp, verified: verified) : .block
        var proxies: [[String: Any]] = []
        var emittedNames = Set<String>()
        for selection in [tcp, udp] {
            if case .server(let node) = selection, emittedNames.insert(selection.outbound).inserted {
                proxies.append(node.config(named: selection.outbound))
            }
        }
        var tcpOutbound = tcp.outbound
        let torPort = policy.tcp == .chained ? chainedTorBootstrap?.socksPort : verifiedTorSOCKSPort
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
}
