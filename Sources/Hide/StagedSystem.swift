import Foundation
import HideEngine

/// Selection is separate from verification. The guard can temporarily permit a
/// bounded set of carrier endpoints while all ordinary traffic stays blocked.
struct StagedSystemSelection: Sendable {
    let identity: Identity
    let candidates: VPNCandidates
    let resolver: CustomDNS
    let geoRoutes: GeoRoutes?
    let bridge: TorBridge?
    let alternateBridges: [TorBridge]

    enum Failure: LocalizedError {
        case unavailable, requiresBridge, unresolved, tooManyCarriers

        var errorDescription: String? {
            switch self {
            case .unavailable: "No eligible VPN server is saved for this identity."
            case .requiresBridge: "Choose a numeric vanilla or obfs4 bridge before switching to direct Tor."
            case .unresolved: "A VPN server name needs protected bootstrap before switching."
            case .tooManyCarriers: "This profile exceeds the system guard's two-carrier limit."
            }
        }
    }

    static func choose(identity: Identity, candidates: VPNCandidates, resolver: CustomDNS,
                       geoRoutes: GeoRoutes?, bridges: [TorBridge], publicCatalog: [TorBridge] = []) throws -> Self {
        let policy = identity.profile.policy
        try candidates.validate(policy, resolver: nil)
        var nodes = [ImportedNode]()
        func append(_ node: ImportedNode) {
            if !nodes.contains(where: { $0.id == node.id }) { nodes.append(node) }
        }
        let tcp: ImportedNode?
        if policy.tcp == .tor {
            tcp = nil
        } else {
            guard let node = candidates.attempts(for: .tcp, selected: nil).first else { throw Failure.unavailable }
            tcp = node
            append(node)
        }
        if policy.udp {
            let selected = candidates.preferences.udp == nil && tcp?.supportsUDP == true ? tcp :
                candidates.attempts(for: .udp, selected: nil).first
            guard let selected else { throw Failure.unavailable }
            append(selected)
        }
        if policy.tcp == .vpn {
            for split in try geoRoutes?.selectedNodes(in: candidates, udp: policy.udp) ?? [] { append(split) }
        }
        let bridge: TorBridge?
        var alternateBridges = [TorBridge]()
        if policy.tcp == .tor {
            guard identity.profile.bridges != .off else { throw Failure.requiresBridge }
            let plugin = TorDirectRuntime.preferredObfs4()
            let catalog = identity.profile.bridges == .automatic && plugin != nil
                ? Array((publicCatalog.shuffled() + TorBridgeDirectory.bundled().shuffled()).prefix(32)) : []
            let eligible = bridges.filter { $0.transport == .vanilla || ($0.transport == .obfs4 && plugin != nil) }
            if identity.profile.bridges == .manual, eligible.count != bridges.count {
                throw TorConfigurationError.transportUnavailable
            }
            guard let pool = try? TorBridgeCandidates(saved: eligible, bundled: catalog,
                                                           managedTransportsAvailable: plugin != nil).bridges,
                  let selected = pool.first else { throw Failure.requiresBridge }
            bridge = selected
            alternateBridges = Array(pool.dropFirst())
        } else { bridge = nil }
        if policy.tcp == .vpn, nodes.count == 1, candidates.preferences.tcp == nil,
           !policy.udp || candidates.preferences.udp == nil,
           geoRoutes?.usesTor != true, geoRoutes?.serverIDs.isEmpty != false,
           let standby = candidates.attempts(for: .tcp, selected: nil).first(where: {
               $0.id != tcp?.id && (!policy.udp || $0.supportsUDP) && TransportRoute.isNumeric($0.server)
           }) {
            append(standby)
        }
        return Self(identity: identity, candidates: .init(nodes: nodes, preferences: candidates.preferences),
                    resolver: resolver, geoRoutes: policy.tcp == .vpn ? geoRoutes : nil,
                    bridge: bridge, alternateBridges: alternateBridges)
    }

    func pin(isolation: isolated (any Actor)? = #isolation, resolve: (String, CustomDNS) async throws -> String) async throws -> Self {
        var nodes = [ImportedNode]()
        for node in candidates.nodes {
            if TransportRoute.isNumeric(node.server) { nodes.append(node) }
            else { nodes.append(try node.pinningServer(to: await resolve(node.server, resolver))) }
        }
        return Self(identity: identity, candidates: .init(nodes: nodes, preferences: candidates.preferences),
                    resolver: resolver, geoRoutes: geoRoutes, bridge: bridge, alternateBridges: alternateBridges)
    }

    func variants() -> [Self] {
        [self] + alternateBridges.map {
            Self(identity: identity, candidates: candidates, resolver: resolver, geoRoutes: geoRoutes,
                 bridge: $0, alternateBridges: [])
        }
    }

    func endpoints() throws -> Set<PacketFilterPolicy.Endpoint> {
        var result = Set<PacketFilterPolicy.Endpoint>()
        for node in candidates.nodes {
            guard TransportRoute.isNumeric(node.server) else { throw Failure.unresolved }
            result.insert(try .init(address: node.server, port: node.port, carrier: node.outerCarrier()))
        }
        if let bridge { result.insert(try bridge.directEndpoint()) }
        guard (1...2).contains(result.count) else { throw Failure.tooManyCarriers }
        return result
    }
}

private actor StagedTorSession {
    private var tor: TorOverVPNSession?
    func set(_ value: TorOverVPNSession) { tor = value }
    func running() async -> Bool {
        guard let tor else { return true }
        return await tor.isRunning
    }
    func stop() async throws { if let tor { try await tor.stop() }; tor = nil }
}

extension StagedSystemSelection {
    func run(engine: URL, inputs: ProfileCheckInputs,
             starting: @escaping @MainActor @Sendable () -> Bool,
             observe: @escaping @Sendable (TrafficSnapshot?) async -> Void,
             control: @escaping @Sendable (TorControl?) async -> Void,
             onVPN: @escaping @Sendable ([ImportedNode]) async -> Void,
             onTorEntry: @escaping @Sendable (String?) async -> Void,
             keepRunning: @escaping @MainActor @Sendable (Int32) -> Bool) async throws {
        let allowed = try endpoints()
        var routes = [String: TransportRoute]()
        for endpoint in allowed { routes[endpoint.address] = try await TransportRoute.lookup(endpoint.address) }
        guard let route = routes.values.first, route.interface.hasPrefix("en"),
              routes.values.allSatisfy({ $0.interface == route.interface && $0.index == route.index }),
              identity.tunnelSettings.stack == .gvisor, let endpoint = URL(string: inputs.endpoint) else {
            throw TransportRoute.Failure.differentInterfaces
        }
        let request = try TunnelRequest(uplink: route.interface, mtu: identity.tunnelSettings.mtu.rawValue,
                                         endpoints: allowed, staged: true)
        let holder = StagedTorSession()
        let baseline = routes
        do {
            try await NativePacketEngine.runProfile(worker: MihomoNativeTUNPreflight.workerURL,
                binary: engine, request: request, system: true, holdOnStop: true, prepare: {
                    guard await starting() else { throw CancellationError() }
                    let policy = identity.profile.policy
                    let vpn: MihomoVPNConfiguration
                    let dns: ProtectedDNS?
                    if policy.tcp == .tor {
                        // Hybrid's TCP is Tor, so only its UDP VPN needs an
                        // independent VPN packet check.
                        var verified = VerifiedVPNTransports()
                        if policy.udp {
                            guard let node = candidates.nodes.first, let echo = inputs.echo,
                                  let observed = baseline[node.server],
                                  try await UDPReachability.verifyPacket(node: node, engine: engine, target: echo,
                                      route: observed, tunnel: identity.tunnelSettings) else { throw VPNProfileCheck.Failure.noUDP }
                            verified.udp.insert(node.id)
                        }
                        vpn = .init(policy: .init(tcp: .vpn, udp: policy.udp), candidates: candidates,
                                    verified: verified, transportInterface: route.interface)
                        dns = nil
                    } else {
                        let plan = try await VPNProfileCheck.prepare(policy: .init(tcp: .vpn, udp: policy.udp),
                            candidates: candidates, resolver: resolver, geoRoutes: geoRoutes,
                            failoverEndpoint: policy.tcp == .vpn ? endpoint : nil, lookup: { address in
                                let current = try await TransportRoute.lookup(address)
                                guard baseline[address] == current else { throw TransportRoute.Failure.changed }
                                return current
                            }) { transport, node, observed in
                                guard await starting() else { throw CancellationError() }
                                switch transport {
                                case .tcp:
                                    return try await VPNReachability.verifyTCP(node: node, engine: engine,
                                        port: LocalListenerPort.reserve(), endpoint: policy.tcp == .chained ? VPNReachability.carrierHealthEndpoint : endpoint,
                                        route: observed, resolver: resolver)
                                case .udp:
                                    guard let echo = inputs.echo else { throw VPNProfileCheck.Failure.noUDP }
                                    return try await UDPReachability.verifyPacket(node: node, engine: engine, target: echo,
                                        route: observed, tunnel: identity.tunnelSettings)
                                }
                            }
                        var bound = plan.vpn
                        bound.transportInterface = route.interface
                        vpn = bound
                        dns = plan.dns
                    }
                    guard await starting() else { throw CancellationError() }
                    for (address, observed) in baseline {
                        guard try await TransportRoute.lookup(address) == observed else { throw TransportRoute.Failure.changed }
                    }
                    await onVPN(vpn.candidates.nodes)
                    if policy.tcp == .vpn && geoRoutes?.usesTor != true {
                        return try MihomoNativeTUNPreflight.configuration(vpn: vpn, protectedDNS: dns,
                            tunnel: identity.tunnelSettings)
                    }
                    guard let tor = TorDirectRuntime.preferredTor() else { throw TorRuntimeError.invalidBinary }
                    let entryPort = try LocalListenerPort.reserve()
                    let upstream: MihomoTorUpstreamRuntime
                    let configs: [TorClientConfiguration]
                    let torRoute: Route
                    if policy.tcp == .chained || geoRoutes?.usesTor == true {
                        guard case .server(let node) = vpn.candidates.route(for: .tcp, verified: vpn.verified),
                              let observed = baseline[node.server] else { throw VPNProfileCheck.Failure.noTCP }
                        let carrierDNS = try ProtectedDNS(address: resolver.address, outbound: VPNSelection.server(node).outbound)
                        upstream = try MihomoTorUpstreamRuntime(probeNode: node, port: entryPort, route: observed,
                                                               probeDNS: carrierDNS)
                        let saved = identity.profile.bridges == .off ? [] :
                            try await IdentityVault.perform { [id = identity.id] in
                                try IdentityVault.load([TorBridge].self, secret: .bridges, identity: id) ?? []
                            }
                        var profile = identity.profile
                        profile.policy.tcp = .chained
                        var plan = TorProfileCheck(profile: profile, bridges: saved, tor: tor, endpoint: endpoint)
                        if plan.canDiscoverPublicBridges {
                            try await plan.addPublicBridgesThroughVPN(node: node, engine: engine, route: observed, resolver: carrierDNS)
                        }
                        configs = try plan.configurations()
                        torRoute = .torOverVPN
                        await onTorEntry(VPNSelection.server(node).outbound)
                    } else {
                        guard let bridge, let observed = baseline[try bridge.directEndpoint().address] else {
                            throw Failure.requiresBridge
                        }
                        upstream = try MihomoTorUpstreamRuntime(bridge: bridge.directEndpoint(), port: entryPort, route: observed)
                        configs = [.init(bridgePolicy: .manual, savedBridges: [bridge],
                            bundledBridges: [], transportExecutable: bridge.transport == .obfs4 ? TorDirectRuntime.preferredObfs4() : nil)]
                        torRoute = .tor
                    }
                    for config in configs {
                        guard await starting() else { throw CancellationError() }
                        let packetPort = try LocalListenerPort.reserve()
                        let session: TorOverVPNSession
                        do {
                            session = try await TorOverVPNSession.start(mihomoBinary: engine, torBinary: tor,
                                mihomo: upstream, torConfiguration: config, bootstrapTimeout: .seconds(30), packetPort: packetPort)
                        } catch TorRuntimeError.bootstrapTimedOut { continue }
                        catch TorRuntimeError.processExited { continue }
                        catch MihomoTorUpstreamError.processExited { continue }
                        catch MihomoTorUpstreamError.listenerUnavailable { continue }
                        await holder.set(session)
                        do {
                            guard let socket = await session.socket,
                                  try await VPNReachability.throughTor(endpoint, socket: socket,
                                    isRunning: { await session.isRunning }) else {
                                try await holder.stop()
                                continue
                            }
                        } catch VPNReachabilityError.upstreamStopped {
                            try await holder.stop()
                            continue
                        }
                        guard await starting() else { throw CancellationError() }
                        for (address, observed) in baseline {
                            guard try await TransportRoute.lookup(address) == observed else { throw TransportRoute.Failure.changed }
                        }
                        await control(session.control)
                        let protectedDNS = try ProtectedDNS(address: resolver.address, outbound: torRoute.rawValue)
                        return try MihomoNativeTUNPreflight.configuration(vpn: vpn, protectedDNS: protectedDNS,
                            tunnel: identity.tunnelSettings, torPort: packetPort, torRoute: torRoute)
                    }
                    throw TorProfileCheck.Failure.noRoute
                }, observe: observe) { index in
                    guard await holder.running() else { throw TorProfileCheck.Failure.torStopped }
                    return await keepRunning(index)
                }
        } catch {
            try await holder.stop()
            throw error
        }
        try await holder.stop()
    }
}
