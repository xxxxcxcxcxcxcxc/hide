import HideEngine
import Foundation

/// Evidence belongs to one run. Never persist it as permission for a later connection.
struct VPNProfileCheck {
    enum Failure: Error {
        case requiresTor, noTCP, noUDP, invalidDNS, duplicateServer, preparedDNSUnavailable
    }

    let vpn: MihomoVPNConfiguration
    let dns: ProtectedDNS?
    let tcp: String
    let udp: String?
    let resolvedCount: Int
    let observed: [String: TransportRoute]

    static func prepare(policy: Policy, candidates: VPNCandidates, resolver: CustomDNS?,
                        geoRoutes: GeoRoutes? = nil, failoverEndpoint: URL? = nil, allowBootstrap: Bool = false,
                        lookup: (String) async throws -> TransportRoute,
                        resolve: (String, CustomDNS) async throws -> String = { _, _ in
                            throw ServerDNS.Failure.missingBootstrap
                        },
                        isolation: isolated (any Actor)? = #isolation,
                        probe: (Transport, ImportedNode, TransportRoute?) async throws -> Bool) async throws -> Self {
        guard policy.tcp == .vpn else { throw Failure.requiresTor }
        guard Set(candidates.nodes.map(\.id)).count == candidates.nodes.count else {
            throw Failure.duplicateServer
        }
        try candidates.validate(policy, resolver: resolver, allowNamedSelection: allowBootstrap)
        if let resolver, let node = candidates.nodes.first {
            do { _ = try ProtectedDNS(address: resolver.address, outbound: VPNSelection.server(node).outbound) }
            catch { throw Failure.invalidDNS }
        }
        let splits = try geoRoutes?.selectedNodes(in: candidates, udp: policy.udp) ?? []
        var pinned: [String: String] = [:]
        var observed: [String: TransportRoute] = [:]
        func check(_ transport: Transport, _ original: ImportedNode) async throws -> Bool? {
            var node = original
            if let resolver, !TransportRoute.isNumeric(original.server) {
                if pinned[original.server] == nil {
                    do { pinned[original.server] = try await resolve(original.server, resolver) }
                    catch ServerDNS.Failure.noAnswer { return nil }
                }
                guard let address = pinned[original.server] else { throw ServerDNS.Failure.noAnswer }
                node = try original.pinningServer(to: address)
            }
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
        var testedTCP = Set<UUID>()
        var testedUDP = Set<UUID>()
        guard let tcp = try await candidates.firstSuccess(for: .tcp, selected: nil, limit: candidates.nodes.count, perform: { node in
            testedTCP.insert(node.id)
            return try await check(.tcp, node)
        }) else { throw Failure.noTCP }
        var verified = VerifiedVPNTransports(tcp: [tcp.node.id])
        var dns: ProtectedDNS?
        do {
            dns = try resolver.map {
                try ProtectedDNS(address: $0.address, outbound: VPNSelection.server(tcp.node).outbound)
            }
        } catch { throw Failure.invalidDNS }
        if policy.udp {
            guard let udp = try await candidates.firstSuccess(for: .udp, selected: nil, limit: candidates.nodes.count, perform: { node in
                testedUDP.insert(node.id)
                return try await check(.udp, node)
            }) else { throw Failure.noUDP }
            verified.udp.insert(udp.node.id)
        }
        let defaultUDP = verified.udp.first
        // Keep the primary selection fixed even when the split server
        // precedes it in the imported list.
        for split in splits {
            if !verified.tcp.contains(split.id) {
                guard try await check(.tcp, split) == true else { throw GeoRoutes.Failure.checkFailed }
                verified.tcp.insert(split.id)
            }
            if policy.udp && !verified.udp.contains(split.id) {
                guard try await check(.udp, split) == true else { throw GeoRoutes.Failure.checkFailed }
                verified.udp.insert(split.id)
            }
        }
        var fallback: MihomoVPNConfiguration.Fallback?
        if let failoverEndpoint, geoRoutes?.serverIDs.isEmpty != false, candidates.preferences.tcp == nil,
           (!policy.udp || (candidates.preferences.udp == nil && defaultUDP == tcp.node.id)) {
            try VPNReachability.validate(failoverEndpoint)
            let remaining = VPNCandidates(nodes: candidates.nodes.filter { !testedTCP.contains($0.id) && (!policy.udp || !testedUDP.contains($0.id)) })
            let standby = try await remaining.firstSuccess(for: .tcp, selected: nil) { node -> Bool? in
                guard !policy.udp || node.supportsUDP,
                      try await check(.tcp, node) == true else { return nil }
                if policy.udp { guard try await check(.udp, node) == true else { return nil } }
                let primary = pinned[tcp.node.server] ?? tcp.node.server
                let alternate = pinned[node.server] ?? node.server
                guard let a = observed[primary], let b = observed[alternate],
                      a.interface == b.interface, a.index == b.index else { return nil }
                return true
            }
            if let standby {
                verified.tcp.insert(standby.node.id)
                if policy.udp { verified.udp.insert(standby.node.id) }
                fallback = .init(serverID: standby.node.id, healthURL: failoverEndpoint)
                if let resolver { dns = try ProtectedDNS(address: resolver.address, outbound: MihomoVPNConfiguration.Fallback.name) }
            }
        }
        try Task.checkCancellation()
        let prepared = try candidates.nodes.map { node in
            guard let ip = pinned[node.server] else { return node }
            return try node.pinningServer(to: ip)
        }
        var choices = candidates.preferences
        if !splits.isEmpty || fallback != nil {
            choices.tcp = tcp.node.id
            choices.udp = defaultUDP
        }
        let locations = GeoLocation.lookup(prepared.map(\.server))
        let tcpName = (prepared.first { $0.id == tcp.node.id } ?? tcp.node).presentation(in: locations).summary
        let udpName = prepared.first { $0.id == defaultUDP }?.presentation(in: locations).summary
        return Self(vpn: .init(policy: policy, candidates: .init(nodes: prepared, preferences: choices),
                               verified: verified, geoRoutes: geoRoutes, fallback: fallback),
                    dns: dns, tcp: tcpName, udp: udpName, resolvedCount: pinned.count, observed: observed)
    }

    struct Report {
        let tcp: String
        let udp: String?
        let splitRoute: String?
        let standby: String?
        let includesDNS: Bool
        let resolvedCount: Int
        let filter: MihomoNativeTUNPreflight.FilterCheck
        let startedProfile: Bool
        let verifiedPreparedDNS: Bool
    }

    func validate(engine: URL, tunnel: TunnelSettings, verifyPreparedDNS: Bool = false,
                  lookup: (String) async throws -> TransportRoute = TransportRoute.lookup) async throws -> Report {
        let filter = try await MihomoNativeTUNPreflight.validateProfile(
            binary: engine, vpn: vpn, dns: dns, tunnel: tunnel, startPreparedProfile: true,
            verifyPreparedDNS: verifyPreparedDNS) { address in
                let current = try await lookup(address)
                guard observed[address] == current else { throw TransportRoute.Failure.changed }
                return current
            }
        try Task.checkCancellation()
        let started: Bool
        if case .numeric = filter { started = tunnel.stack == .gvisor } else { started = false }
        let split = try vpn.geoRoutes.map { routes in
            let nodes = try routes.selectedNodes(in: vpn.candidates, udp: vpn.policy.udp)
            return nodes.isEmpty ? "Block" : nodes.map(\.displayName).joined(separator: " · ")
        }
        let standby = vpn.fallback.flatMap { fallback in vpn.candidates.nodes.first { $0.id == fallback.serverID }?.displayName }
        return Report(tcp: tcp, udp: udp, splitRoute: split, standby: standby, includesDNS: dns != nil,
                      resolvedCount: resolvedCount, filter: filter, startedProfile: started,
                      verifiedPreparedDNS: verifyPreparedDNS && started && dns != nil)
    }
}
