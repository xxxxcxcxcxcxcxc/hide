import HideEngine
import Foundation

/// Evidence belongs to one run. Never persist it as permission for a later connection.
struct VPNProfileCheck {
    enum Failure: Error {
        case requiresTor, noTCP, noUDP, invalidDNS, duplicateServer
    }

    let vpn: MihomoVPNConfiguration
    let dns: ProtectedDNS?
    let tcp: String
    let udp: String?
    let observed: [String: TransportRoute]

    static func prepare(policy: Policy, candidates: VPNCandidates, resolver: CustomDNS?,
                        lookup: (String) async throws -> TransportRoute,
                        isolation: isolated (any Actor)? = #isolation,
                        probe: (Transport, ImportedNode, TransportRoute?) async throws -> Bool) async throws -> Self {
        guard policy.tcp == .vpn else { throw Failure.requiresTor }
        guard Set(candidates.nodes.map(\.id)).count == candidates.nodes.count else {
            throw Failure.duplicateServer
        }
        var observed: [String: TransportRoute] = [:]
        func check(_ transport: Transport, _ node: ImportedNode) async throws -> Bool? {
            let route: TransportRoute?
            if TransportRoute.isNumeric(node.server) {
                do { route = try await lookup(node.server) }
                catch TransportRoute.Failure.unavailable { return nil }
                guard let route, PacketFilterPolicy.supportsUplink(route.interface) else { return nil }
            } else {
                route = nil
            }
            if let prior = observed[node.server], prior != route { throw TransportRoute.Failure.changed }
            guard try await probe(transport, node, route) else { return nil }
            if let route {
                guard try await lookup(node.server) == route else { throw TransportRoute.Failure.changed }
                observed[node.server] = route
            }
            return true
        }
        guard let tcp = try await candidates.firstSuccess(for: .tcp, selected: nil, perform: { node in
            try await check(.tcp, node)
        }) else { throw Failure.noTCP }
        var verified = VerifiedVPNTransports(tcp: [tcp.node.id])
        let dns: ProtectedDNS?
        do {
            dns = try resolver.map {
                try ProtectedDNS(address: $0.address, outbound: VPNSelection.server(tcp.node).outbound)
            }
        } catch { throw Failure.invalidDNS }
        var udpName: String?
        if policy.udp {
            guard let udp = try await candidates.firstSuccess(for: .udp, selected: nil, perform: { node in
                try await check(.udp, node)
            }) else { throw Failure.noUDP }
            verified.udp.insert(udp.node.id)
            udpName = udp.node.name
        }
        try Task.checkCancellation()
        return Self(vpn: .init(policy: policy, candidates: candidates, verified: verified),
                    dns: dns, tcp: tcp.node.name, udp: udpName, observed: observed)
    }

    struct Report {
        let tcp: String
        let udp: String?
        let includesDNS: Bool
        let filter: MihomoNativeTUNPreflight.FilterCheck
    }

    func validate(engine: URL, tunnel: TunnelSettings,
                  lookup: (String) async throws -> TransportRoute = TransportRoute.lookup) async throws -> Report {
        let filter = try await MihomoNativeTUNPreflight.validateProfile(
            binary: engine, vpn: vpn, dns: dns, tunnel: tunnel) { address in
                let current = try await lookup(address)
                guard observed[address] == current else { throw TransportRoute.Failure.changed }
                return current
            }
        try Task.checkCancellation()
        return Report(tcp: tcp, udp: udp, includesDNS: dns != nil, filter: filter)
    }
}
