import Foundation
import HideEngine

extension TorProfileCheck {
    /// Direct Tor allows only a numeric bridge or observed Tor guard connections
    /// once the native PF session starts.
    func runDirectSystem(engine: URL, candidates: VPNCandidates, resolver: CustomDNS,
                         echo: UDPEchoTarget?, tunnel: TunnelSettings, allowBootstrap: Bool, includePublicBridges: Bool = true,
                         starting: @escaping @MainActor @Sendable () -> Bool,
                         observe: (@Sendable (TrafficSnapshot?) async -> Void)? = nil,
                         onControl: (@Sendable (TorControl?) async -> Void)? = nil,
                         onVPN: (@Sendable ([ImportedNode]) async -> Void)? = nil,
                         keepRunning: @escaping @MainActor @Sendable (Int32) -> Bool) async throws {
        guard profile.policy.tcp == .tor, tunnel.stack == .gvisor else {
            throw TorConfigurationError.transportUnavailable
        }
        try SystemHelper.check(worker: MihomoNativeTUNPreflight.workerURL)
        var plan = self
        if includePublicBridges && plan.canDiscoverPublicBridges { try await plan.addPublicBridges() }
        let plugin = TorDirectRuntime.preferredObfs4()
        let bundled = plan.automaticDirectory
        let entries: [TorBridge?]
        if profile.bridges == .off {
            entries = [nil]
        } else {
            entries = try TorBridgeCandidates(saved: bridges.filter {
                $0.transport == .vanilla || ($0.transport == .obfs4 && plugin != nil)
            }, bundled: bundled, managedTransportsAvailable: plugin != nil).bridges.map(Optional.some)
        }
        var udpNode: ImportedNode?
        var udpRoute: TransportRoute?
        if profile.policy.udp {
            guard let echo else { throw Failure.missingEcho }
            try candidates.validate(profile.policy, resolver: resolver, allowNamedSelection: allowBootstrap)
            let result = try await candidates.firstSuccess(for: .udp, selected: nil, limit: candidates.nodes.count) { node -> (ImportedNode, TransportRoute)? in
                try await candidates.withServerRoute(node: node, selected: candidates.preferences.udp,
                                                     resolver: resolver, engine: engine, allowBootstrap: allowBootstrap) { pinned, route in
                    guard let route, route.interface.hasPrefix("en"), await starting() else { return nil }
                    guard try await UDPReachability.verifyPacket(node: pinned, engine: engine, target: echo,
                                                                   route: route, tunnel: tunnel) else { return nil }
                    return (pinned, route)
                }
            }
            guard let result else { throw Failure.noUDP }
            (udpNode, udpRoute) = result.value
        }
        let dns = try ProtectedDNS(address: resolver.address, outbound: Route.tor.rawValue)
        for bridge in entries {
            guard await starting() else { throw CancellationError() }
            let fixed = try bridge?.directEndpoint()
            let route: TransportRoute
            if let fixed {
                route = try await TransportRoute.lookup(fixed.address)
            } else if let udpRoute {
                route = udpRoute
            } else {
                guard let host = URLComponents(string: resolver.address)?.host else { throw Failure.noRoute }
                route = try await TransportRoute.lookup(host.trimmingCharacters(in: CharacterSet(charactersIn: "[]")))
            }
            guard route.interface.hasPrefix("en"),
                  udpRoute.map({ $0.interface == route.interface && $0.index == route.index }) ?? true else { continue }
            let entryPort = try LocalListenerPort.reserve()
            let carrier: MihomoTorUpstreamRuntime
            if let fixed {
                carrier = try MihomoTorUpstreamRuntime(bridge: fixed, port: entryPort, route: route)
            } else {
                carrier = try MihomoTorUpstreamRuntime(directTorPort: entryPort, route: route)
            }
            let config = TorClientConfiguration(bridgePolicy: bridge == nil ? .off : .manual,
                savedBridges: bridge.map { [$0] } ?? [], bundledBridges: [],
                transportExecutable: bridge?.transport == .obfs4 ? plugin : nil)
            let port = try LocalListenerPort.reserve()
            let session: TorOverVPNSession
            do {
                session = try await TorOverVPNSession.start(mihomoBinary: engine, torBinary: tor, mihomo: carrier,
                    torConfiguration: config, bootstrapTimeout: .seconds(40), packetPort: port)
            } catch TorRuntimeError.bootstrapTimedOut { continue }
            catch TorRuntimeError.processExited { continue }
            do {
                guard let socket = await session.socket,
                      try await VPNReachability.throughTor(self.endpoint, socket: socket,
                                                           isRunning: { await session.isRunning }) else { throw Failure.rejected }
                guard await starting() else { throw CancellationError() }
                let endpoints: Set<PacketFilterPolicy.Endpoint>
                if let fixed {
                    endpoints = [fixed]
                } else {
                    guard let control = await session.control else { throw Failure.noRoute }
                    let actual = await carrier.observedRelayEndpoints()
                    let limit = udpNode == nil ? 2 : 1
                    endpoints = try await Task.detached {
                        try Self.guardEndpoints(control: control, actual: actual, limit: limit)
                    }.value
                    guard !endpoints.isEmpty else { throw Failure.noRoute }
                }
                var observed = [String: TransportRoute]()
                for endpoint in endpoints {
                    let current = try await TransportRoute.lookup(endpoint.address)
                    guard current.interface == route.interface, current.index == route.index else {
                        throw TransportRoute.Failure.changed
                    }
                    observed[endpoint.address] = current
                }
                if let udpNode, let udpRoute { observed[udpNode.server] = udpRoute }
                let plan = VPNProfileCheck(
                    vpn: .init(policy: .init(tcp: .vpn, udp: profile.policy.udp),
                               candidates: .init(nodes: udpNode.map { [$0] } ?? []),
                               verified: .init(udp: udpNode.map { [$0.id] } ?? [])),
                    dns: dns, tcp: "Tor", udp: udpNode?.displayName, resolvedCount: 0, observed: observed)
                guard await starting() else { throw CancellationError() }
                await onControl?(session.control)
                await onVPN?(plan.vpn.candidates.nodes)
                try await plan.runSystem(engine: engine, tunnel: tunnel, torPort: port, tor: session,
                                         torCarriers: endpoints, observe: observe, keepRunning: keepRunning)
            } catch {
                try await session.stop()
                throw error
            }
            try await session.stop()
            return
        }
        throw Failure.noRoute
    }

    static func guardEndpoints(control: TorControl, actual: Set<PacketFilterPolicy.Endpoint>,
                               limit: Int) throws -> Set<PacketFilterPolicy.Endpoint> {
        try selectGuardEndpoints(circuits: control.circuits(), actual: actual, limit: limit) {
            try control.relayEndpoints($0)
        }
    }

    static func selectGuardEndpoints(circuits: [TorControl.Circuit], actual: Set<PacketFilterPolicy.Endpoint>,
                                     limit: Int, advertised: (String) throws -> Set<PacketFilterPolicy.Endpoint>) throws -> Set<PacketFilterPolicy.Endpoint> {
        guard limit > 0 else { return [] }
        var result = Set<PacketFilterPolicy.Endpoint>()
        var inspected = Set<String>()
        for circuit in circuits {
            guard let fingerprint = circuit.relays.first, inspected.insert(fingerprint).inserted else { continue }
            guard let relays = try? advertised(fingerprint) else { continue }
            for endpoint in relays.intersection(actual).sorted(by: { ($0.address, $0.port) < ($1.address, $1.port) }) {
                result.insert(endpoint)
                if result.count >= limit { return result }
            }
            if inspected.count >= 4 { break }
        }
        return result
    }
}
