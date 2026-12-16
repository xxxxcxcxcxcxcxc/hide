import Foundation

struct TorOverVPNBootstrap: Sendable {
    let socksPort: UInt16

    fileprivate init(socksPort: UInt16) {
        self.socksPort = socksPort
    }
}

/// Couples Tor to its owned VPN entry listener. Bootstrap does not verify system tunnel coverage.
final class TorOverVPNSession: Sendable {
    private let mihomo: MihomoTorUpstreamRuntime
    private let tor: TorDirectRuntime
    private let monitor: Task<Void, Never>
    let socksPort: UInt16

    private init(mihomo: MihomoTorUpstreamRuntime, tor: TorDirectRuntime, socksPort: UInt16) {
        self.mihomo = mihomo
        self.tor = tor
        self.socksPort = socksPort
        monitor = Task {
            do {
                while !Task.isCancelled {
                    let upstreamRunning = await mihomo.isRunning
                    let torRunning = await tor.isRunning
                    if !upstreamRunning || !torRunning {
                        try? await tor.stop()
                        try? await mihomo.stop()
                        return
                    }
                    try await Task.sleep(for: .milliseconds(100))
                }
            } catch is CancellationError {
                return
            } catch {
                try? await tor.stop()
                try? await mihomo.stop()
            }
        }
    }

    deinit { monitor.cancel() }

    static func start(mihomoBinary: URL, torBinary: URL, mihomo: MihomoTorUpstreamRuntime,
                      torConfiguration: TorClientConfiguration, socksPort: UInt16,
                      bootstrapTimeout: Duration, networkEnabled: Bool = true) async throws -> TorOverVPNSession {
        guard socksPort >= 1024, socksPort != mihomo.port else { throw MihomoTorUpstreamError.invalidPort }
        let tor = TorDirectRuntime()
        let upstream = try TorSOCKSUpstream(port: mihomo.port, username: mihomo.username, password: mihomo.password)
        try await mihomo.launch(binary: mihomoBinary)
        do {
            try await tor.launchThroughVPN(binary: torBinary, configuration: torConfiguration, upstream: upstream,
                                           socksPort: socksPort, networkEnabled: networkEnabled)
        } catch {
            try await mihomo.stop()
            throw error
        }
        let session = TorOverVPNSession(mihomo: mihomo, tor: tor, socksPort: socksPort)
        do {
            try await tor.waitForBootstrap(timeout: bootstrapTimeout)
            let upstreamRunning = await mihomo.isRunning
            let torRunning = await tor.isRunning
            guard upstreamRunning, torRunning else { throw MihomoTorUpstreamError.processExited }
            return session
        } catch {
            try await session.stop()
            throw error
        }
    }

    func stop() async throws {
        monitor.cancel()
        await monitor.value
        do {
            try await tor.stop()
        } catch {
            try? await mihomo.stop()
            throw error
        }
        try await mihomo.stop()
    }

    func bootstrapEvidence() async throws -> TorOverVPNBootstrap {
        let upstreamRunning = await mihomo.isRunning
        let torRunning = await tor.isRunning
        guard upstreamRunning, torRunning else { throw MihomoTorUpstreamError.processExited }
        return TorOverVPNBootstrap(socksPort: socksPort)
    }
}
