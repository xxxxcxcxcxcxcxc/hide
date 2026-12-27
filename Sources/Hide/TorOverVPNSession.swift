import Foundation

/// Couples Tor to its owned VPN entry listener. Bootstrap does not verify system tunnel coverage.
final class TorOverVPNSession: Sendable {
    private let mihomo: MihomoTorUpstreamRuntime
    private let tor: TorDirectRuntime
    private let monitor: Task<Void, Never>
    var socket: URL? { get async { await tor.socket } }
    var control: TorControl? { get async { await tor.control } }
    var isRunning: Bool {
        get async {
            guard await mihomo.isRunning else { return false }
            return await tor.isRunning
        }
    }

    private init(mihomo: MihomoTorUpstreamRuntime, tor: TorDirectRuntime) {
        self.mihomo = mihomo
        self.tor = tor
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

    deinit {
        guard !monitor.isCancelled else { return }
        monitor.cancel()
        let tor = tor
        let mihomo = mihomo
        Task {
            try? await tor.stop()
            try? await mihomo.stop()
        }
    }

    static func start(mihomoBinary: URL, torBinary: URL, mihomo: MihomoTorUpstreamRuntime,
                      torConfiguration: TorClientConfiguration,
                      bootstrapTimeout: Duration, networkEnabled: Bool = true, packetPort: UInt16? = nil,
                      progress: (@Sendable (Int) async -> Void)? = nil) async throws -> TorOverVPNSession {
        let tor = TorDirectRuntime()
        let upstream = try TorSOCKSUpstream(port: mihomo.port, username: mihomo.username, password: mihomo.password)
        try await mihomo.launch(binary: mihomoBinary)
        do {
            try await tor.launchThroughVPN(binary: torBinary, configuration: torConfiguration, upstream: upstream,
                                           listener: true, networkEnabled: networkEnabled, packetPort: packetPort)
        } catch {
            try await mihomo.stop()
            throw error
        }
        let session = TorOverVPNSession(mihomo: mihomo, tor: tor)
        do {
            try await tor.waitForBootstrap(timeout: bootstrapTimeout, progress: progress)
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

}
