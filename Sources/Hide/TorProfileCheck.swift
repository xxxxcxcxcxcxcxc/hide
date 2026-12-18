import Foundation

/// One user-requested HTTPS check. The destination is always resolved by Tor.
struct TorProfileCheck {
    enum Failure: Error { case missingVPN, noRoute, rejected }
    let profile: ConnectionProfile
    let bridges: [TorBridge]
    let tor: URL
    let endpoint: URL

    func configurations() throws -> [TorClientConfiguration] {
        func config(_ mode: Bridges, _ saved: [TorBridge]) -> TorClientConfiguration {
            .init(bridgePolicy: mode, savedBridges: saved, bundledBridges: [], transportExecutable: nil)
        }
        switch profile.bridges {
        case .off: return [config(.off, [])]
        case .manual:
            guard !bridges.isEmpty else { throw TorConfigurationError.bridgesUnavailable }
            guard bridges.allSatisfy({ $0.transport == .vanilla }) else {
                throw TorConfigurationError.transportUnavailable
            }
            return [config(.manual, bridges)]
        case .automatic:
            let pool = try TorBridgeCandidates(saved: bridges, bundled: [], managedTransportsAvailable: false)
            return pool.bridges.map { config(.manual, [$0]) }
        }
    }

    func run(engine: URL?, candidates: VPNCandidates, resolver: CustomDNS?,
             timeout: Duration = .seconds(45), networkEnabled: Bool = true,
             progress: @MainActor @Sendable (String) -> Void = { _ in }) async throws -> String {
        try VPNReachability.validate(endpoint)
        guard profile.policy.tcp.usesTor else { throw Failure.noRoute }
        let configs = try configurations()
        if profile.policy.tcp == .chained {
            guard let engine, !candidates.nodes.isEmpty else { throw Failure.missingVPN }
            let winner = try await candidates.firstSuccess(for: .tcp, selected: nil) { node -> Bool? in
                try await candidates.withServerRoute(node: node, selected: nil, resolver: resolver, engine: engine) {
                    server, route -> Bool? in
                    for (i, config) in configs.enumerated() {
                        try Task.checkCancellation()
                        await progress("VPN · " + server.name + attempt(i, total: configs.count))
                        let upstream = try MihomoTorUpstreamRuntime(probeNode: server,
                            port: LocalListenerPort.reserve(), route: route)
                        let session: TorOverVPNSession
                        do {
                            session = try await TorOverVPNSession.start(mihomoBinary: engine, torBinary: tor,
                                mihomo: upstream, torConfiguration: config, bootstrapTimeout: timeout,
                                networkEnabled: networkEnabled)
                        } catch TorRuntimeError.bootstrapTimedOut { continue }
                        catch TorRuntimeError.processExited { continue }
                        do {
                            await progress("Tor ready · Checking HTTPS…")
                            guard let socket = await session.socket,
                                  try await VPNReachability.throughTor(endpoint, socket: socket,
                                    isRunning: { await session.isRunning }) else { throw Failure.rejected }
                        } catch {
                            try await session.stop()
                            throw error
                        }
                        try await session.stop()
                        return true
                    }
                    return nil
                }
            }
            guard let winner else { throw Failure.noRoute }
            return winner.node.name
        }

        for (i, config) in configs.enumerated() {
            try Task.checkCancellation()
            await progress("Starting Tor" + attempt(i, total: configs.count))
            let runtime = TorDirectRuntime()
            try await runtime.launch(binary: tor, configuration: config, listener: true, networkEnabled: networkEnabled)
            do {
                try await runtime.waitForBootstrap(timeout: timeout)
            } catch TorRuntimeError.bootstrapTimedOut { continue }
            catch TorRuntimeError.processExited { continue }
            do {
                await progress("Tor ready · Checking HTTPS…")
                guard let socket = await runtime.socket,
                      try await VPNReachability.throughTor(endpoint, socket: socket,
                        isRunning: { await runtime.isRunning }) else { throw Failure.rejected }
            } catch {
                try await runtime.stop()
                throw error
            }
            try await runtime.stop()
            return "Current network"
        }
        throw Failure.noRoute
    }

    private func attempt(_ index: Int, total: Int) -> String {
        profile.bridges == .automatic ? " · Bridge \(index + 1) of \(total)" : ""
    }
}
