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
    private(set) var traffic: TrafficSnapshot?
    private var routeNames: [String: String] = [:]
    private var torControl: TorControl?
    private(set) var torCircuitCount: Int?
    private(set) var torActiveCircuitCount = 0
    private(set) var torLocations: [GeoPlace?] = []
    private(set) var torLocationTime: Date?
    private(set) var vpnLocations: [String: GeoPlace] = [:]
    private var torVPNEntry: String?
    private var hideTorEntryLocation = false
    var torEntryLocation: GeoPlace? { torVPNEntry.flatMap { vpnLocations[$0] } }
    private(set) var torMessage = ""
    private(set) var rotatingTor = false
    private var nextTorObservation = ContinuousClock.now
    private var nextTorRotation = ContinuousClock.now

    var canRotateTor: Bool { active && torControl != nil && !rotatingTor }

    func newTorCircuit() {
        guard canRotateTor, let control = torControl else { return }
        guard ContinuousClock.now >= nextTorRotation else {
            torMessage = "Wait a few seconds before requesting another circuit."
            return
        }
        rotatingTor = true
        Task {
            defer { rotatingTor = false }
            do {
                try await Task.detached { try control.newCircuit() }.value
                guard active, torControl?.socket == control.socket else { return }
                nextTorRotation = ContinuousClock.now.advanced(by: .seconds(10))
                torMessage = "New circuit requested. Existing connections may continue."
            } catch {
                if active { torMessage = "Tor did not accept the circuit request." }
            }
        }
    }

    private func setTorControl(_ control: TorControl?) {
        torControl = control
        torCircuitCount = nil
        torActiveCircuitCount = 0
        torLocations = []
        torLocationTime = nil
        torMessage = ""
        nextTorObservation = .now
        nextTorRotation = .now
    }

    func routeName(_ outbound: String) -> String {
        routeNames[outbound] ?? (outbound == Route.tor.rawValue ? "Tor" :
            outbound == Route.torOverVPN.rawValue ? "Tor over VPN" : "Unclassified")
    }

    private func observe(_ snapshot: TrafficSnapshot?) async {
        guard active else { return }
        traffic = snapshot
        if let control = torControl, ContinuousClock.now >= nextTorObservation {
            nextTorObservation = ContinuousClock.now.advanced(by: .seconds(5))
            let hiddenEntry = hideTorEntryLocation
            let result = try? await Task.detached { () -> (TorControl.Observation, [GeoPlace?]) in
                let report = try control.observe()
                var addresses = report.addresses
                if hiddenEntry && !addresses.isEmpty { addresses[0] = nil }
                let locations = GeoLocation.lookup(addresses.compactMap { $0 })
                return (report, addresses.map { $0.flatMap { locations[$0] } })
            }.value
            if active && torControl?.socket == control.socket {
                torCircuitCount = result?.0.builtCount
                torActiveCircuitCount = result?.0.activeCount ?? 0
                if let places = result?.1, !places.isEmpty {
                    torLocations = places
                    torLocationTime = .now
                } else if let last = torLocationTime, Date.now.timeIntervalSince(last) > 30 {
                    torLocations = []
                    torLocationTime = nil
                }
            }
        }
    }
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

    private func setVPNLocations(_ nodes: [ImportedNode]) async {
        let byAddress = await Task.detached { GeoLocation.lookup(nodes.map(\.server)) }.value
        vpnLocations = nodes.reduce(into: [:]) { result, node in
            if let place = byAddress[node.server] { result[VPNSelection.server(node).outbound] = place }
        }
    }

    func disconnect() {
        if active || phase == .starting { phase = .stopping }
    }

    func connect(plan: VPNProfileCheck, engine: URL, identity: Identity) {
        guard !busy, Self.enabled else { return }
        routeNames = Dictionary(uniqueKeysWithValues: plan.vpn.candidates.nodes.map { (VPNSelection.server($0).outbound, $0.name) })
        start(engine: engine, detail: identity.name + " · TCP " + plan.tcp + " · UDP " + (plan.udp ?? "blocked")) { keepRunning in
            await self.setVPNLocations(plan.vpn.candidates.nodes)
            try await plan.runSystem(engine: engine, tunnel: identity.tunnelSettings,
                                     observe: { await self.observe($0) }, keepRunning: keepRunning)
        }
    }

    func connectTor(check: TorProfileCheck, engine: URL, identity: Identity, candidates: VPNCandidates,
                    resolver: CustomDNS, echo: UDPEchoTarget?, allowBootstrap: Bool) {
        guard !busy, Self.enabled, identity.profile.policy.tcp.usesTor else { return }
        routeNames = candidates.nodes.reduce(into: [:]) { $0[VPNSelection.server($1).outbound] = $1.name }
        start(engine: engine, detail: identity.name + " · " + identity.profile.policy.tcp.rawValue) { keepRunning in
            self.hideTorEntryLocation = check.profile.bridges != .off
            if identity.profile.policy.tcp == .tor {
                try await check.runDirectSystem(engine: engine, candidates: candidates, resolver: resolver,
                    echo: echo, tunnel: identity.tunnelSettings, allowBootstrap: allowBootstrap, starting: { self.phase == .starting },
                    observe: { await self.observe($0) }, onControl: { await self.setTorControl($0) },
                    onVPN: { await self.setVPNLocations($0) }, keepRunning: keepRunning)
                return
            }
            let plan = try await VPNProfileCheck.prepare(policy: .init(tcp: .vpn, udp: identity.profile.policy.udp),
                candidates: candidates, resolver: resolver, allowBootstrap: allowBootstrap, lookup: TransportRoute.lookup,
                resolve: { name, dns in
                    try await ServerDNS.resolveForConnection(host: name, resolver: dns, candidates: candidates, engine: engine, allowBootstrap: allowBootstrap)
                }) { transport, node, route in
                    guard self.phase == .starting else { throw CancellationError() }
                    switch transport {
                    case .tcp:
                        return try await VPNReachability.verifyTCP(node: node, engine: engine,
                            port: LocalListenerPort.reserve(), endpoint: check.endpoint, route: route, resolver: resolver)
                    case .udp:
                        guard let echo else { throw VPNProfileCheck.Failure.noUDP }
                        return try await UDPReachability.verifyPacket(node: node, engine: engine,
                            target: echo, route: route, tunnel: identity.tunnelSettings)
                    }
                }
            guard self.phase == .starting else { throw CancellationError() }
            await self.setVPNLocations(plan.vpn.candidates.nodes)
            self.torVPNEntry = plan.vpn.candidates.route(for: .tcp, verified: plan.vpn.verified).outbound
            try await plan.runTorSystem(check: check, engine: engine, tunnel: identity.tunnelSettings,
                                        starting: { self.phase == .starting }, observe: { await self.observe($0) }, onControl: { await self.setTorControl($0) }, keepRunning: keepRunning)
        }
    }

    private func start(engine: URL, detail connectionDetail: String,
                       run: @escaping (@escaping @MainActor @Sendable (Int32) -> Bool) async throws -> Void) {
        phase = .starting
        traffic = nil
        vpnLocations = [:]
        torVPNEntry = nil
        self.detail = connectionDetail
        Task {
            let access = engine.startAccessingSecurityScopedResource()
            defer {
                if access { engine.stopAccessingSecurityScopedResource() }
                traffic = nil
                vpnLocations = [:]
                torVPNEntry = nil
                setTorControl(nil)
            }
            do {
                try await run { index in
                    if self.phase == .starting { self.phase = .active(index) }
                    return self.active
                }
                phase = .idle
                detail = ""
            } catch is CancellationError {
                phase = .idle
                detail = ""
            } catch {
                phase = .failed
                switch error {
                case SystemHelper.Failure.unavailable:
                    detail = "Install the matching helper with the system lab launcher."
                case SystemHelper.Failure.conflict:
                    detail = "Routing conflict. Hide! left the existing tunnel in place."
                case VPNProfileCheck.Failure.noTCP:
                    detail = "No selected VPN server passed the HTTPS check."
                case VPNProfileCheck.Failure.noUDP:
                    detail = "No selected VPN server returned the UDP probe."
                case TorProfileCheck.Failure.noRoute, TorProfileCheck.Failure.rejected:
                    detail = "Tor did not establish the checked route through the selected VPN."
                case TorProfileCheck.Failure.torStopped:
                    detail = "Tor stopped. Run system recovery if traffic is blocked."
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
                   torPort: UInt16? = nil, tor: TorOverVPNSession? = nil,
                   torCarriers: Set<PacketFilterPolicy.Endpoint> = [], observe: (@Sendable (TrafficSnapshot?) async -> Void)? = nil,
                   keepRunning: @escaping @MainActor @Sendable (Int32) -> Bool) async throws {
        guard (torPort == nil) == (tor == nil), let dns, tunnel.stack == .gvisor, vpn.policy.tcp == .vpn else {
            throw MihomoPreflightError.configurationRejected
        }
        let worker = MihomoNativeTUNPreflight.workerURL
        try SystemHelper.check(worker: worker)
        var endpoints = try vpn.filterEndpoints()
        endpoints.formUnion(torCarriers)
        guard let endpoint = endpoints.first, let baseline = observed[endpoint.address], baseline.interface.hasPrefix("en") else { throw TransportRoute.Failure.unavailable }
        for endpoint in endpoints {
            let current = try await TransportRoute.lookup(endpoint.address)
            guard current == observed[endpoint.address], current.index == baseline.index,
                  current.interface == baseline.interface else { throw TransportRoute.Failure.changed }
        }
        var bound = vpn
        bound.transportInterface = baseline.interface
        let request = try TunnelRequest(uplink: baseline.interface, mtu: tunnel.mtu.rawValue, endpoints: endpoints)
        let torRoute: Route = torCarriers.isEmpty ? .torOverVPN : .tor
        let systemDNS = try torPort == nil ? dns : ProtectedDNS(address: dns.address, outbound: torRoute.rawValue)
        let data = try MihomoNativeTUNPreflight.configuration(vpn: bound, protectedDNS: systemDNS,
                                                              tunnel: tunnel, torPort: torPort, torRoute: torRoute)
        if let torPort {
            try await MihomoNativeTUNPreflight.validate(binary: engine, vpn: bound,
                protectedDNS: systemDNS, tunnel: tunnel, torPort: torPort, torRoute: torRoute)
        }
        try await NativePacketEngine.runProfile(worker: worker, binary: engine, profile: data,
                                                 request: request, system: true, observe: observe) { index in
            if let tor, !(await tor.isRunning) { throw TorProfileCheck.Failure.torStopped }
            return await keepRunning(index)
        }
    }

    func runTorSystem(check: TorProfileCheck, engine: URL, tunnel: TunnelSettings,
                      starting: @escaping @MainActor @Sendable () -> Bool,
                      observe: (@Sendable (TrafficSnapshot?) async -> Void)? = nil,
                      onControl: (@Sendable (TorControl?) async -> Void)? = nil,
                      keepRunning: @escaping @MainActor @Sendable (Int32) -> Bool) async throws {
        guard check.profile.policy.tcp == .chained, dns != nil, tunnel.stack == .gvisor,
              case .server(let entry) = vpn.candidates.route(for: .tcp, verified: vpn.verified),
              let route = observed[entry.server], route.interface.hasPrefix("en"),
              try await TransportRoute.lookup(entry.server) == route else {
            throw MihomoPreflightError.configurationRejected
        }
        try SystemHelper.check(worker: MihomoNativeTUNPreflight.workerURL)
        for config in try check.configurations() {
            guard await starting() else { throw CancellationError() }
            let upstream = try MihomoTorUpstreamRuntime(probeNode: entry, port: LocalListenerPort.reserve(), route: route)
            let port = try LocalListenerPort.reserve()
            let session: TorOverVPNSession
            do {
                session = try await TorOverVPNSession.start(mihomoBinary: engine, torBinary: check.tor,
                    mihomo: upstream, torConfiguration: config, bootstrapTimeout: .seconds(40), packetPort: port)
            } catch TorRuntimeError.bootstrapTimedOut { continue }
            catch TorRuntimeError.processExited { continue }
            do {
                guard let socket = await session.socket,
                      try await VPNReachability.throughTor(check.endpoint, socket: socket,
                                                           isRunning: { await session.isRunning }) else {
                    throw TorProfileCheck.Failure.rejected
                }
                guard await starting() else { throw CancellationError() }
                await onControl?(session.control)
                try await runSystem(engine: engine, tunnel: tunnel, torPort: port, tor: session, observe: observe, keepRunning: keepRunning)
            } catch {
                try await session.stop()
                throw error
            }
            try await session.stop()
            return
        }
        throw TorProfileCheck.Failure.noRoute
    }
}
