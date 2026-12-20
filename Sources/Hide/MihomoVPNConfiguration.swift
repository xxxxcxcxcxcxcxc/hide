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

    var geoRoutes: GeoRoutes? = nil
    var fallback: Fallback? = nil

    struct Fallback {
        static let name = "Hide-Fallback"
        let serverID: UUID
        let healthURL: URL
    }

    private func fallbackSelection(tcp: VPNSelection, udp: VPNSelection) throws -> VPNSelection {
        guard let fallback else { return .block }
        try VPNReachability.validate(fallback.healthURL)
        guard geoRoutes?.serverIDs.isEmpty != false, case .server(let primary) = tcp,
              !policy.udp || udp == tcp,
              let standby = candidates.nodes.first(where: { $0.id == fallback.serverID }),
              standby.id != primary.id, verified.tcp.contains(standby.id),
              !policy.udp || (standby.supportsUDP && verified.udp.contains(standby.id)) else {
            throw MihomoPreflightError.configurationRejected
        }
        return .server(standby)
    }

    private func splitSelections() throws -> [VPNSelection] {
        let nodes = try geoRoutes?.selectedNodes(in: candidates, udp: policy.udp) ?? []
        guard nodes.allSatisfy({ verified.tcp.contains($0.id) && (!policy.udp || verified.udp.contains($0.id)) }) else {
            throw GeoRoutes.Failure.checkFailed
        }
        return nodes.map(VPNSelection.server)
    }

    private func selections() throws -> (VPNSelection, VPNSelection) {
        guard !policy.tcp.usesTor else { throw MihomoVPNConfigurationError.requiresTorRuntime }
        return (candidates.route(for: .tcp, verified: verified),
                policy.udp ? candidates.route(for: .udp, verified: verified) : .block)
    }

    func filterEndpoints() throws -> Set<PacketFilterPolicy.Endpoint> {
        let (tcp, udp) = try selections()
        let split = try splitSelections()
        let standby = try fallbackSelection(tcp: tcp, udp: udp)
        let endpoints = try Set<PacketFilterPolicy.Endpoint>(([tcp, udp, standby] + split).compactMap { selection in
            guard case .server(let node) = selection else { return nil }
            return try PacketFilterPolicy.Endpoint(address: node.server, port: node.port, carrier: node.outerCarrier())
        })
        guard endpoints.count <= 2 else { throw GeoRoutes.Failure.tooManyCarriers }
        return endpoints
    }

    /// Only the selected numeric carriers need a route. Never resolve a name
    /// through the system resolver just to produce a firewall preview.
    func withObservedRoutes<T: Sendable>(
        lookup: (String) async throws -> TransportRoute,
        validate: (Self) async throws -> T
    ) async throws -> T {
        let addresses: [String]
        do { addresses = try Set(filterEndpoints().map(\.address)).sorted() }
        catch PacketFilterPolicy.Failure.requiresNumericAddress { return try await validate(self) }
        guard !addresses.isEmpty else { throw TransportRoute.Failure.unavailable }
        var routes: [String: TransportRoute] = [:]
        for address in addresses {
            try Task.checkCancellation()
            routes[address] = try await lookup(address)
        }
        guard let route = routes.values.first,
              PacketFilterPolicy.supportsUplink(route.interface) else {
            throw TransportRoute.Failure.unavailable
        }
        guard routes.values.allSatisfy({ $0.interface == route.interface && $0.index == route.index }) else {
            throw TransportRoute.Failure.differentInterfaces
        }
        var bound = self
        bound.transportInterface = route.interface
        let result = try await validate(bound)
        for address in addresses {
            try Task.checkCancellation()
            guard try await lookup(address) == routes[address] else { throw TransportRoute.Failure.changed }
        }
        try Task.checkCancellation()
        return result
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
        let split = try splitSelections()
        let standby = try fallbackSelection(tcp: tcp, udp: udp)
        for selection in ([tcp, udp, standby] + split) {
            if case .server(let node) = selection, emittedNames.insert(selection.outbound).inserted {
                var config = node.config(named: selection.outbound)
                if let transportInterface { config["interface-name"] = transportInterface }
                proxies.append(config)
            }
        }

        var result: [String: Any] = [
            "mode": "rule",
            "allow-lan": false,
            "proxies": proxies,
            "rules": ["NETWORK,udp,\(udp.outbound)", "NETWORK,tcp,\(tcp.outbound)", "MATCH,REJECT"]
        ]
        if let fallback {
            let name = Fallback.name
            result["proxy-groups"] = [[
                "name": name, "type": "fallback", "proxies": [tcp.outbound, standby.outbound],
                "url": fallback.healthURL.absoluteString, "interval": 30, "lazy": false,
                "expected-status": 204, "timeout": 5000, "empty-fallback": "REJECT", "disable-udp": !policy.udp
            ] as [String: Any]]
            result["rules"] = ["NETWORK,udp,\(policy.udp ? name : "REJECT")", "NETWORK,tcp,\(name)", "MATCH,REJECT"]
        }
        geoRoutes?.apply(to: &result, udp: policy.udp)
        return try JSONSerialization.data(withJSONObject: result, options: [.sortedKeys, .withoutEscapingSlashes])
    }
}

enum MihomoVPNConfigurationError: Error, Equatable {
    case requiresTorRuntime
    case invalidInterface
}


extension ImportedNode {
    /// The carrier is independent of traffic inside the tunnel. HTTP/3 XHTTP uses QUIC.
    func outerCarrier() throws -> PacketFilterPolicy.Carrier {
        guard kind == .vless else { return .udp }
        if case .list(let alpn) = options["alpn"], alpn.contains("h3") {
            guard options["network"] == .text("xhttp"), alpn == ["h3"] else {
                throw MihomoPreflightError.configurationRejected
            }
            return .udp
        }
        return .tcp
    }
}
