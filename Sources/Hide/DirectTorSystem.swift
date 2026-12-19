import Foundation
import HideEngine

extension TorProfileCheck {
    /// Direct Tor keeps the guard limited to one numeric vanilla or obfs4 bridge.
    /// Bridge-free Tor needs a separate carrier ownership mechanism.
    func runDirectSystem(engine: URL, candidates: VPNCandidates, resolver: CustomDNS,
                         echo: UDPEchoTarget?, tunnel: TunnelSettings, allowBootstrap: Bool,
                         starting: @escaping @MainActor @Sendable () -> Bool,
                         observe: (@Sendable (TrafficSnapshot?) async -> Void)? = nil,
                         keepRunning: @escaping @MainActor @Sendable (Int32) -> Bool) async throws {
        guard profile.policy.tcp == .tor, profile.bridges != .off, tunnel.stack == .gvisor else {
            throw TorConfigurationError.transportUnavailable
        }
        try SystemHelper.check(worker: MihomoNativeTUNPreflight.workerURL)
        let plugin = TorDirectRuntime.preferredObfs4()
        let bundled = profile.bridges == .automatic && plugin != nil ? TorBridgeDirectory.bundled().shuffled() : []
        let entries = try TorBridgeCandidates(saved: bridges.filter {
            $0.transport == .vanilla || ($0.transport == .obfs4 && plugin != nil)
        }, bundled: bundled, managedTransportsAvailable: plugin != nil).bridges
        var udpNode: ImportedNode?
        var udpRoute: TransportRoute?
        if profile.policy.udp {
            guard let echo else { throw Failure.missingEcho }
            try candidates.validate(profile.policy, resolver: resolver, allowNamedSelection: allowBootstrap)
            let result = try await candidates.firstSuccess(for: .udp, selected: nil) { node -> (ImportedNode, TransportRoute)? in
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
            let endpoint = try bridge.directEndpoint()
            let route = try await TransportRoute.lookup(endpoint.address)
            guard route.interface.hasPrefix("en"),
                  udpRoute.map({ $0.interface == route.interface && $0.index == route.index }) ?? true else { continue }
            var observed = [endpoint.address: route]
            if let udpNode, let udpRoute { observed[udpNode.server] = udpRoute }
            let plan = VPNProfileCheck(
                vpn: .init(policy: .init(tcp: .vpn, udp: profile.policy.udp),
                           candidates: .init(nodes: udpNode.map { [$0] } ?? []),
                           verified: .init(udp: udpNode.map { [$0.id] } ?? [])),
                dns: dns, tcp: "Tor", udp: udpNode?.name, resolvedCount: 0, observed: observed)
            let carrier = try MihomoTorUpstreamRuntime(bridge: endpoint, port: LocalListenerPort.reserve(), route: route)
            let config = TorClientConfiguration(bridgePolicy: .manual, savedBridges: [bridge],
                                                bundledBridges: [], transportExecutable: bridge.transport == .obfs4 ? plugin : nil)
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
                try await plan.runSystem(engine: engine, tunnel: tunnel, torPort: port, tor: session,
                                         bridge: endpoint, observe: observe, keepRunning: keepRunning)
            } catch {
                try await session.stop()
                throw error
            }
            try await session.stop()
            return
        }
        throw Failure.noRoute
    }
}
