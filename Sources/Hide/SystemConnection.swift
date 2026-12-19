import Foundation
import HideEngine
import Observation

@MainActor @Observable
final class SystemConnection {
    enum Phase: Equatable {
        case idle, starting, active(Int32), stopping, failed
    }

    private(set) var phase = Phase.idle
    private(set) var detail = ""
    var busy: Bool { phase == .starting || phase == .stopping || active }
    var active: Bool {
        if case .active = phase { return true }
        return false
    }

    var title: String {
        switch phase {
        case .idle: "Tunnel inactive"
        case .starting: "Starting system tunnel"
        case .active: "Tunnel running · Protection unverified"
        case .stopping: "Disconnecting"
        case .failed: "Protection unverified"
        }
    }

    static var enabled: Bool { ProcessInfo.processInfo.arguments.contains("--system-lab") }

    func disconnect() {
        if active || phase == .starting { phase = .stopping }
    }

    func connect(plan: VPNProfileCheck, engine: URL, identity: Identity) {
        guard !busy, Self.enabled else { return }
        phase = .starting
        detail = identity.name + " · TCP " + plan.tcp + " · UDP " + (plan.udp ?? "blocked")
        Task {
            let access = engine.startAccessingSecurityScopedResource()
            defer { if access { engine.stopAccessingSecurityScopedResource() } }
            do {
                try await plan.runSystem(engine: engine, tunnel: identity.tunnelSettings) { index in
                    if self.phase == .starting { self.phase = .active(index) }
                    return self.active
                }
                phase = .idle
                detail = ""
            } catch {
                phase = .failed
                switch error {
                case SystemHelper.Failure.unavailable:
                    detail = "Install the matching helper with the system lab launcher."
                case SystemHelper.Failure.conflict:
                    detail = "Routing conflict. Hide! left the existing tunnel in place."
                case is TransportRoute.Failure:
                    detail = "Routes changed. Check the active VPN and run system recovery if traffic is blocked."
                default:
                    detail = "System session interrupted. Check administrator authorization and run system recovery before retrying."
                }
            }
        }
    }
}

extension VPNProfileCheck {
    func runSystem(engine: URL, tunnel: TunnelSettings,
                   keepRunning: @escaping @MainActor @Sendable (Int32) -> Bool) async throws {
        guard let dns, tunnel.stack == .gvisor, vpn.policy.tcp == .vpn else {
            throw MihomoPreflightError.configurationRejected
        }
        let worker = MihomoNativeTUNPreflight.workerURL
        try SystemHelper.check(worker: worker)
        let endpoints = try vpn.filterEndpoints()
        guard let baseline = observed.values.first, baseline.interface.hasPrefix("en"),
              !endpoints.isEmpty else { throw TransportRoute.Failure.unavailable }
        for endpoint in endpoints {
            let current = try await TransportRoute.lookup(endpoint.address)
            guard current == observed[endpoint.address], current.index == baseline.index,
                  current.interface == baseline.interface else { throw TransportRoute.Failure.changed }
        }
        var bound = vpn
        bound.transportInterface = baseline.interface
        let request = try TunnelRequest(uplink: baseline.interface, mtu: tunnel.mtu.rawValue, endpoints: endpoints)
        let data = try MihomoNativeTUNPreflight.configuration(vpn: bound, protectedDNS: dns, tunnel: tunnel)
        try await NativePacketEngine.runProfile(worker: worker, binary: engine, profile: data,
                                                 request: request, system: true) { index in
            await keepRunning(index)
        }
    }
}
