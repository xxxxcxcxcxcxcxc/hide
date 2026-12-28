import Foundation
import HideEngine

/// The HTTPS hostname stays inside Tor. Only an explicit UDP policy permits a separate VPN echo.
struct TorProfileCheck {
    static let measuring = "Measuring Tor download speed…"
    enum Failure: Error { case missingVPN, noRoute, rejected, missingEcho, noUDP, torStopped, directoryUnavailable }

    struct Report: Sendable {
        let entry: String
        let udp: String?
        var download: VPNReachability.Download?
        var downloadIssue: String?
    }
    let profile: ConnectionProfile
    let bridges: [TorBridge]
    let tor: URL
    let endpoint: URL
    var directory: [TorBridge] = []
    var snowflakeDiagnostic = false
    var measureSpeed = false

    private var plugin: URL? {
        TorDirectRuntime.preferredObfs4(tor: tor)
    }

    private var webTunnel: URL? {
        profile.policy.tcp == .chained ? TorDirectRuntime.preferredWebTunnel(tor: tor) : nil
    }

    func supports(_ bridge: TorBridge) -> Bool {
        switch bridge.transport {
        case .vanilla: true
        case .obfs4: plugin != nil
        // A WebTunnel bridge's advertised address may be synthetic; the
        // real destination is the URL hostname, which uses the VPN carrier.
        case .webtunnel: webTunnel != nil
        }
    }

    var canDiscoverPublicBridges: Bool { profile.bridges == .automatic && plugin != nil }

    var automaticDirectory: [TorBridge] {
        guard plugin != nil, profile.bridges == .automatic else { return [] }
        // Prefer freshly discovered entries and keep the combined catalog within the parser limit.
        return Array((directory.shuffled() + TorBridgeDirectory.bundled().shuffled()).prefix(32))
    }

    mutating func addPublicBridges(fetch: () async throws -> [TorBridge] = TorBridgeDirectory.fetch) async throws {
        guard profile.policy.tcp == .tor else { throw TorConfigurationError.transportUnavailable }
        try await includePublicDirectory(fetch: fetch)
    }

    mutating func addPublicBridgesThroughVPN(node: ImportedNode, engine: URL, route: TransportRoute?,
                                             resolver: ProtectedDNS?) async throws {
        guard profile.policy.tcp == .chained else { throw TorConfigurationError.transportUnavailable }
        try await includePublicDirectory {
            try await TorBridgeDirectory.fetchThroughVPN(node: node, engine: engine, route: route, resolver: resolver)
        }
    }

    private mutating func includePublicDirectory(fetch: () async throws -> [TorBridge]) async throws {
        guard profile.bridges == .automatic, plugin != nil else { throw TorConfigurationError.transportUnavailable }
        let saved = bridges.filter(supports)
        try Task.checkCancellation()
        do {
            directory = try await fetch().shuffled()
        } catch {
            try Task.checkCancellation()
            guard !saved.isEmpty || !TorBridgeDirectory.bundled().isEmpty else { throw Failure.directoryUnavailable }
        }
        try Task.checkCancellation()
    }

    func configurations() throws -> [TorClientConfiguration] {
        if snowflakeDiagnostic {
            guard profile.policy == Preset.tor.policy, let lyrebird = TorDirectRuntime.preferredWebTunnel(tor: tor) else {
                throw TorConfigurationError.transportUnavailable
            }
            return [.init(bridgePolicy: .off, savedBridges: [], bundledBridges: [],
                          transportExecutable: lyrebird, bundledTransport: .snowflake)]
        }
        func config(_ mode: Bridges, _ saved: [TorBridge]) -> TorClientConfiguration {
            let executable = saved.contains { $0.transport == .webtunnel } ? webTunnel :
                saved.contains { $0.transport == .obfs4 } ? plugin : nil
            return .init(bridgePolicy: mode, savedBridges: saved, bundledBridges: [], transportExecutable: executable)
        }
        switch profile.bridges {
        case .off: return [config(.off, [])]
        case .manual:
            guard !bridges.isEmpty else { throw TorConfigurationError.bridgesUnavailable }
            guard bridges.allSatisfy(supports) else {
                throw TorConfigurationError.transportUnavailable
            }
            return [config(.manual, bridges)]
        case .automatic:
            let catalog = automaticDirectory
            let eligible = bridges.filter(supports)
            if eligible.isEmpty && catalog.isEmpty && !bridges.isEmpty {
                throw TorConfigurationError.transportUnavailable
            }
            var attempts = [TorClientConfiguration]()
            if !eligible.isEmpty || !catalog.isEmpty {
                let pool = try TorBridgeCandidates(saved: eligible, bundled: catalog,
                                                    managedTransportsAvailable: plugin != nil, webTunnelAvailable: webTunnel != nil)
                // Keep saved bridges first. For direct checks reserve a distinct
                // public pair for a fresh bootstrap if the first process stalls.
                let saved = Set(eligible.map(\.line))
                let discovered = pool.bridges.filter { !saved.contains($0.line) }
                let batch = profile.policy.tcp == .tor ? 2 : TorBridgeCandidates.maximumAttemptsPerSource
                let groups = [pool.bridges.filter { saved.contains($0.line) },
                              Array(discovered.prefix(batch)), Array(discovered.dropFirst(batch))]
                attempts = groups.filter { !$0.isEmpty }.map { config(.manual, $0) }
            }
            if let webTunnel, (try? TorBridgeDirectory.managedLines(.meek)) != nil {
                attempts.append(.init(bridgePolicy: .off, savedBridges: [], bundledBridges: [],
                                      transportExecutable: webTunnel, bundledTransport: .meek))
            }
            guard !attempts.isEmpty else { throw TorConfigurationError.bridgesUnavailable }
            return attempts
        }
    }

    func checkTraffic(entry: String, candidates: VPNCandidates,
                      running: @Sendable () async -> Bool,
                      https: () async throws -> Bool,
                      udp: (ImportedNode) async throws -> Bool?) async throws -> Report {
        try Task.checkCancellation()
        guard await running() else { throw Failure.torStopped }
        guard try await https() else { throw Failure.rejected }
        try Task.checkCancellation()
        guard await running() else { throw Failure.torStopped }
        guard profile.policy.udp else { return Report(entry: entry, udp: nil) }
        let winner = try await candidates.firstSuccess(for: .udp, selected: nil, limit: candidates.nodes.count) { node -> Bool? in
            guard await running() else { throw Failure.torStopped }
            return try await udp(node) == true ? true : nil
        }
        try Task.checkCancellation()
        guard await running() else { throw Failure.torStopped }
        guard let winner else { throw Failure.noUDP }
        return Report(entry: entry, udp: winner.node.displayName)
    }

    func run(engine: URL?, candidates: VPNCandidates, resolver: CustomDNS?,
             echo: UDPEchoTarget? = nil, tunnel: TunnelSettings = .init(), allowBootstrap: Bool = false,
             timeout: Duration = .seconds(45), networkEnabled: Bool = true, includePublicBridges: Bool = true,
             progress: @escaping @MainActor @Sendable (String) -> Void = { _ in }) async throws -> Report {
        try VPNReachability.validate(endpoint)
        guard profile.policy.tcp.usesTor else { throw Failure.noRoute }
        try candidates.validate(profile.policy, resolver: resolver, allowNamedSelection: allowBootstrap)
        if profile.policy.udp {
            guard engine != nil, !candidates.nodes.isEmpty else { throw Failure.missingVPN }
            guard echo != nil else { throw Failure.missingEcho }
            guard !candidates.eligible(for: .udp).isEmpty else { throw Failure.noUDP }
        }

        func verify(entry: String, socket: URL?, running: @escaping @Sendable () async -> Bool,
                    stop: () async throws -> Void) async throws -> Report {
            var report: Report
            do {
                guard let socket else { throw Failure.torStopped }
                report = try await checkTraffic(entry: entry, candidates: candidates, running: running) {
                    await progress("Tor ready · Checking HTTPS…")
                    return try await VPNReachability.throughTor(endpoint, socket: socket, isRunning: running)
                } udp: { node in
                    guard let engine, let echo else { throw Failure.missingEcho }
                    await progress("HTTPS 204 · Checking UDP through " + node.displayName)
                    return try await candidates.withServerRoute(node: node, selected: candidates.preferences.udp,
                                                                 resolver: resolver, engine: engine, allowBootstrap: allowBootstrap) { server, route in
                        try Task.checkCancellation()
                        guard await running() else { throw Failure.torStopped }
                        return try await UDPReachability.verifyPacket(node: server, engine: engine, target: echo,
                                                                      route: route, tunnel: tunnel)
                    }
                }
                if measureSpeed {
                    await progress(Self.measuring)
                    do {
                        report.download = try await VPNReachability.torDownload(socket: socket, isRunning: running)
                    } catch let error as VPNReachability.DownloadFailure {
                        report.downloadIssue = error.localizedDescription
                    }
                }
            } catch {
                try await stop()
                throw error
            }
            try await stop()
            try Task.checkCancellation()
            return report
        }

        if profile.policy.tcp == .chained {
            guard let engine, !candidates.nodes.isEmpty else { throw Failure.missingVPN }
            var rejected = false
            let winner = try await candidates.firstSuccess(for: .tcp, selected: nil, limit: candidates.nodes.count) { node -> Report? in
                try await candidates.withServerRoute(node: node, selected: candidates.preferences.tcp, resolver: resolver, engine: engine, allowBootstrap: allowBootstrap) {
                    server, route -> Report? in
                    if networkEnabled {
                        await progress("Checking VPN carrier · " + server.displayName)
                        guard try await VPNReachability.verifyTCP(node: server, engine: engine,
                            port: LocalListenerPort.reserve(), endpoint: VPNReachability.carrierHealthEndpoint,
                            route: route, resolver: resolver) else { return nil }
                    }
                    var plan = self
                    if includePublicBridges && networkEnabled && plan.canDiscoverPublicBridges {
                        await progress("Fetching public bridges through the VPN…")
                        let protected = try resolver.map { try ProtectedDNS(address: $0.address, outbound: VPNSelection.server(server).outbound) }
                        try await plan.addPublicBridgesThroughVPN(node: server, engine: engine, route: route, resolver: protected)
                    }
                    let configs = try plan.configurations()
                    for (i, config) in configs.enumerated() {
                        try Task.checkCancellation()
                        await progress("VPN · " + server.displayName + attempt(i, total: configs.count))
                        let protected = try resolver.map { try ProtectedDNS(address: $0.address, outbound: VPNSelection.server(server).outbound) }
                        let upstream = try MihomoTorUpstreamRuntime(probeNode: server,
                            port: LocalListenerPort.reserve(), route: route, probeDNS: protected)
                        let session: TorOverVPNSession
                        do {
                            session = try await TorOverVPNSession.start(mihomoBinary: engine, torBinary: tor,
                                mihomo: upstream, torConfiguration: config, bootstrapTimeout: timeout,
                                networkEnabled: networkEnabled)
                        } catch TorRuntimeError.bootstrapTimedOut { continue }
                        catch TorRuntimeError.processExited { continue }
                        catch MihomoTorUpstreamError.processExited { continue }
                        catch MihomoTorUpstreamError.listenerUnavailable { continue }
                        do {
                            return try await verify(entry: server.displayName, socket: session.socket,
                                                    running: { await session.isRunning }, stop: { try await session.stop() })
                        } catch Failure.rejected { rejected = true; continue }
                        catch Failure.torStopped { continue }
                        catch VPNReachabilityError.upstreamStopped { continue }
                    }
                    return nil
                }
            }
            guard let winner else { throw rejected ? Failure.rejected : Failure.noRoute }
            return winner.value
        }

        var plan = self
        if !snowflakeDiagnostic && includePublicBridges && networkEnabled && plan.canDiscoverPublicBridges {
            await progress("Fetching public obfs4 bridges…")
            try await plan.addPublicBridges()
        }
        let configs = try plan.configurations()
        var reachedTor = false
        for (i, config) in configs.enumerated() {
            try Task.checkCancellation()
            let stage = "Starting Tor" + attempt(i, total: configs.count)
            await progress(stage)
            let runtime = TorDirectRuntime()
            try await runtime.launch(binary: tor, configuration: config, listener: true, networkEnabled: networkEnabled)
            do {
                try await runtime.waitForBootstrap(timeout: timeout) { percent in
                    await progress(stage + " · \(percent)%")
                }
            } catch TorRuntimeError.bootstrapTimedOut { continue }
            catch TorRuntimeError.processExited { continue }
            do {
                reachedTor = true
                return try await verify(entry: "Current network", socket: runtime.socket,
                                        running: { await runtime.isRunning }, stop: { try await runtime.stop() })
            } catch Failure.rejected { continue }
            catch Failure.torStopped { continue }
            catch VPNReachabilityError.upstreamStopped { continue }
        }
        throw reachedTor ? Failure.rejected : Failure.noRoute
    }

    private func attempt(_ index: Int, total: Int) -> String {
        profile.bridges == .automatic ? " · Attempt \(index + 1) of \(total)" : ""
    }
}
