import Foundation
import HideEngine
import Observation

@MainActor @Observable
final class SystemConnection {
    enum Phase: Equatable {
        case idle, starting, active(Int32), stopping, blocked, failed
    }

    private(set) var phase = Phase.idle
    private(set) var detail = ""
    private(set) var traffic: TrafficSnapshot?
    private(set) var systemObservation: SystemPathObservation?
    private(set) var internetCheck: SystemInternetCheck?
    private(set) var checkingInternet = false
    private(set) var egressObservations: [EgressObservation] = []
    private(set) var egressPlaces: [String: GeoPlace] = [:]
    @ObservationIgnored private var internetCheckTask: Task<Void, Never>?
    @ObservationIgnored private var checkResolver: String?
    @ObservationIgnored private var checkEndpoint = VPNReachability.carrierHealthEndpoint
    @ObservationIgnored private var systemObservationTask: Task<Void, Never>?
    @ObservationIgnored private var nextSystemObservation = ContinuousClock.now
    private var routeNames: [String: String] = [:]
    private var currentEngine: URL?
    private var pendingSwitch: (() -> Void)?
    private(set) var switchingIdentity = false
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
        guard case .active(let index) = phase else { return }
        traffic = snapshot
        if internetCheck == nil, !checkingInternet { checkInternet() }
        if index > 0, systemObservationTask == nil, ContinuousClock.now >= nextSystemObservation {
            nextSystemObservation = .now.advanced(by: .seconds(5))
            systemObservationTask = Task { [weak self] in
                let result = await SystemPathObservation.read(index: UInt32(index))
                guard !Task.isCancelled, let self, self.phase == .active(index) else { return }
                self.systemObservation = result
                self.systemObservationTask = nil
                self.saveSessionObservation()
            }
        }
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
        case .active:
            if checkingInternet { "Tunnel running · Checking internet" }
            else if internetCheck?.ordinaryHTTPS == .passed { "Tunnel running · HTTPS verified" }
            else if internetCheck?.ordinaryHTTPS == .failed || internetCheck?.numericHTTPS == .failed || internetCheck?.tunnelDNS == .failed || internetCheck?.loopbackDNS == .failed || internetCheck?.systemDNS == .failed { "Tunnel running · Internet check failed" }
            else if internetCheck != nil { "Tunnel running · Internet check incomplete" }
            else { "Tunnel running · Protection unverified" }
        case .stopping: "Disconnecting"
        case .blocked: "Firewall block retained"
        case .failed: "Protection unverified"
        }
    }

    static var enabled: Bool { ProcessInfo.processInfo.arguments.contains("--system-lab") }

    func checkInternet() {
        guard case .active(let index) = phase, index > 0, let resolver = checkResolver, !checkingInternet else { return }
        let endpoint = checkEndpoint
        checkingInternet = true
        egressObservations = []
        egressPlaces = [:]
        saveSessionObservation()
        internetCheckTask = Task { [weak self] in
            let report = await SystemInternetCheck.run(index: UInt32(index), resolver: resolver, endpoint: endpoint) { [weak self] in
                await self?.phase == .active(index)
            }
            guard !Task.isCancelled, let self, self.phase == .active(index) else { return }
            self.internetCheck = report
            self.saveSessionObservation()
            let exits = await SystemInternetCheck.checkEgress(index: UInt32(index)) { [weak self] in
                await self?.phase == .active(index)
            }
            let locations = await Task.detached { GeoLocation.lookup(exits.compactMap(\.address)) }.value
            guard !Task.isCancelled, self.phase == .active(index) else { return }
            self.egressObservations = exits
            self.egressPlaces = locations
            self.checkingInternet = false
            self.internetCheckTask = nil
            self.saveSessionObservation()
        }
    }

    private func saveSessionObservation(failure: String? = nil) {
        guard active || failure != nil else { return }
        let observation = systemObservation
        let evidence = SessionObservationFile(time: .now, routeIPv4: observation?.ipv4,
            routeIPv6: observation?.ipv6, resolver: observation?.resolver,
            tunnelReceived: observation?.counters?.received, tunnelSent: observation?.counters?.sent,
            coreDownload: traffic?.download, coreUpload: traffic?.upload, internet: internetCheck, failure: failure,
            egressSites: egressObservations.isEmpty ? nil : Dictionary(uniqueKeysWithValues: egressObservations.map { ($0.target.domain, $0.address != nil) }))
        evidence.save()
    }

    #if DEBUG
    static func preview(detail: String, traffic: TrafficSnapshot, routeNames: [String: String],
                        observation: SystemPathObservation? = nil, internet: SystemInternetCheck? = nil,
                        egress: [EgressObservation] = [], egressPlaces: [String: GeoPlace] = [:]) -> SystemConnection {
        let connection = SystemConnection()
        connection.phase = .active(-1)
        connection.detail = detail
        connection.traffic = traffic
        connection.routeNames = routeNames
        connection.systemObservation = observation
        connection.internetCheck = internet
        connection.egressObservations = egress
        connection.egressPlaces = egressPlaces
        return connection
    }
    #endif

    private func setVPNLocations(_ nodes: [ImportedNode]) async {
        let byAddress = await Task.detached { GeoLocation.lookup(nodes.map(\.server)) }.value
        vpnLocations = nodes.reduce(into: [:]) { result, node in
            if let place = byAddress[node.server] { result[VPNSelection.server(node).outbound] = place }
        }
    }

    private func setRouteNames(_ nodes: [ImportedNode]) {
        let locations = GeoLocation.lookup(nodes.map(\.server))
        routeNames = nodes.reduce(into: [:]) {
            $0[VPNSelection.server($1).outbound] = $1.presentation(in: locations).summary
        }
    }

    func disconnect() {
        if active || phase == .starting {
            internetCheckTask?.cancel()
            phase = .stopping
        }
    }

    private func selection(for identity: Identity) async throws -> StagedSystemSelection {
        let (nodes, dns, geo, bridges) = try await IdentityVault.perform {
            let nodes = try VPNCandidates.load(identity.id)
            let dns = try CustomDNS.effective(identity: identity.id)
            let geo = identity.profile.policy.tcp == .vpn ? try GeoRouteStore.load(identity.id) : nil
            let bridges = identity.profile.bridges == .off ? [] :
                try IdentityVault.load([TorBridge].self, secret: .bridges, identity: identity.id) ?? []
            return (nodes, dns, geo, bridges)
        }
        try Task.checkCancellation()
        let publicCatalog: [TorBridge]
        if active, identity.profile.policy.tcp == .tor, identity.profile.bridges == .automatic,
           TorDirectRuntime.preferredObfs4() != nil {
            // The existing protected system route remains active until the staged switch begins.
            publicCatalog = (try? await TorBridgeDirectory.fetch()) ?? []
        } else { publicCatalog = [] }
        return try StagedSystemSelection.choose(identity: identity, candidates: nodes,
            resolver: dns, geoRoutes: geo, bridges: bridges, publicCatalog: publicCatalog)
    }

    func requestSwitch(to identity: Identity, selected: @escaping () -> Void) {
        guard active, !switchingIdentity, let engine = currentEngine else { return }
        switchingIdentity = true
        let previous = detail
        detail = "Preparing " + identity.name + " through the current tunnel"
        Task {
            do {
                let chosen = try await selection(for: identity)
                guard active else { throw CancellationError() }
                let pinned = try await chosen.pin { host, resolver in
                    guard self.active else { throw CancellationError() }
                    return try await ServerDNS.resolveOnCurrentNetwork(host: host, resolver: resolver)
                }
                _ = try pinned.endpoints()
                guard active else { throw CancellationError() }
                pendingSwitch = {
                    selected()
                    self.connectStaged(pinned, engine: engine, inputs: .standard)
                }
                phase = .stopping
            } catch {
                switchingIdentity = false
                if active { detail = previous + " · Switch unavailable: " + error.localizedDescription }
            }
        }
    }

    func connectHeld(identity: Identity, engine: URL, inputs: ProfileCheckInputs) {
        guard (phase == .idle || phase == .blocked || phase == .failed), Self.enabled, !switchingIdentity else { return }
        switchingIdentity = true
        Task {
            do {
                let chosen = try await selection(for: identity)
                _ = try chosen.endpoints()
                guard phase == .blocked || phase == .failed else { throw CancellationError() }
                connectStaged(chosen, engine: engine, inputs: inputs)
            } catch {
                switchingIdentity = false
                if phase == .blocked || phase == .failed { detail = error.localizedDescription }
            }
        }
    }

    private func connectStaged(_ selection: StagedSystemSelection, engine: URL, inputs: ProfileCheckInputs) {
        guard phase == .blocked || phase == .failed else { switchingIdentity = false; return }
        switchingIdentity = false
        setRouteNames(selection.candidates.nodes)
        hideTorEntryLocation = selection.identity.profile.bridges != .off
        start(engine: engine, detail: selection.identity.name + " · Preparing with internet blocked", fromBlock: true,
              resolver: selection.resolver.address, endpoint: URL(string: inputs.endpoint) ?? VPNReachability.carrierHealthEndpoint) { keepRunning in
            let variants = selection.variants()
            for (index, variant) in variants.enumerated() {
                guard self.phase == .starting else { throw CancellationError() }
                do {
                    try await variant.run(engine: engine, inputs: inputs, starting: { self.phase == .starting },
                        observe: { await self.observe($0) }, control: { await self.setTorControl($0) },
                        onVPN: { await self.setVPNLocations($0) }, onTorEntry: { entry in await self.setTorEntry(entry) },
                        keepRunning: keepRunning)
                    return
                } catch TorProfileCheck.Failure.noRoute where self.phase == .starting && index + 1 < variants.count {
                    continue
                } catch TorProfileCheck.Failure.rejected where self.phase == .starting && index + 1 < variants.count {
                    continue
                }
            }
        }
    }

    private func setTorEntry(_ entry: String?) { torVPNEntry = entry }

    func unlock() {
        guard (phase == .blocked || phase == .failed), Self.enabled, !switchingIdentity else { return }
        phase = .stopping
        detail = "Restoring normal network access"
        Task {
            let released = await Task.detached { () -> Bool in
                guard SystemHelper.installed() else { return false }
                let process = Process()
                process.executableURL = URL(fileURLWithPath: "/usr/bin/sudo")
                process.arguments = ["-n", SystemHelper.path, "--recover-system"]
                process.standardInput = FileHandle.nullDevice
                process.standardOutput = FileHandle.nullDevice
                process.standardError = FileHandle.nullDevice
                process.environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin"]
                do {
                    try process.run()
                    let deadline = ContinuousClock.now.advanced(by: .seconds(6))
                    while process.isRunning && ContinuousClock.now < deadline { usleep(20_000) }
                    if process.isRunning { process.terminate(); return false }
                    return process.terminationStatus == 0
                } catch { return false }
            }.value
            phase = released ? .idle : .failed
            detail = released ? "" : "Unable to unlock. Run the system lab recovery command in your authorized terminal."
        }
    }

    func connect(plan: VPNProfileCheck, engine: URL, identity: Identity, endpoint: URL) {
        guard !busy, Self.enabled else { return }
        setRouteNames(plan.vpn.candidates.nodes)
        start(engine: engine, detail: identity.name + " · TCP " + plan.tcp + " · UDP " + (plan.udp ?? "blocked"),
              resolver: plan.dns?.address, endpoint: endpoint) { keepRunning in
            await self.setVPNLocations(plan.vpn.candidates.nodes)
            try await plan.runSystem(engine: engine, tunnel: identity.tunnelSettings,
                                     observe: { await self.observe($0) }, keepRunning: keepRunning)
        }
    }

    func connectTor(check: TorProfileCheck, engine: URL, identity: Identity, candidates: VPNCandidates,
                    resolver: CustomDNS, echo: UDPEchoTarget?, allowBootstrap: Bool, includePublicBridges: Bool = true) {
        guard !busy, Self.enabled, identity.profile.policy.tcp.usesTor else { return }
        setRouteNames(candidates.nodes)
        start(engine: engine, detail: identity.name + " · " + identity.profile.policy.tcp.rawValue,
              resolver: resolver.address, endpoint: check.endpoint) { keepRunning in
            self.hideTorEntryLocation = check.profile.bridges != .off
            if identity.profile.policy.tcp == .tor {
                try await check.runDirectSystem(engine: engine, candidates: candidates, resolver: resolver,
                    echo: echo, tunnel: identity.tunnelSettings, allowBootstrap: allowBootstrap, includePublicBridges: includePublicBridges, starting: { self.phase == .starting },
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
                            port: LocalListenerPort.reserve(), endpoint: VPNReachability.carrierHealthEndpoint, route: route, resolver: resolver)
                    case .udp:
                        guard let echo else { throw VPNProfileCheck.Failure.noUDP }
                        return try await UDPReachability.verifyPacket(node: node, engine: engine,
                            target: echo, route: route, tunnel: identity.tunnelSettings)
                    }
                }
            guard self.phase == .starting else { throw CancellationError() }
            await self.setVPNLocations(plan.vpn.candidates.nodes)
            self.torVPNEntry = plan.vpn.candidates.route(for: .tcp, verified: plan.vpn.verified).outbound
            try await plan.runTorSystem(check: check, engine: engine, tunnel: identity.tunnelSettings, includePublicBridges: includePublicBridges,
                                        starting: { self.phase == .starting }, observe: { await self.observe($0) }, onControl: { await self.setTorControl($0) }, keepRunning: keepRunning)
        }
    }

    private func start(engine: URL, detail connectionDetail: String, fromBlock: Bool = false, resolver: String?, endpoint: URL,
                       run: @escaping (@escaping @MainActor @Sendable (Int32) -> Bool) async throws -> Void) {
        phase = .starting
        currentEngine = engine
        traffic = nil
        internetCheckTask?.cancel()
        internetCheckTask = nil
        checkingInternet = false
        internetCheck = nil
        egressObservations = []
        egressPlaces = [:]
        checkResolver = resolver
        checkEndpoint = endpoint
        systemObservationTask?.cancel()
        systemObservationTask = nil
        systemObservation = nil
        nextSystemObservation = .now
        vpnLocations = [:]
        torVPNEntry = nil
        self.detail = connectionDetail
        Task {
            let access = engine.startAccessingSecurityScopedResource()
            defer {
                if access { engine.stopAccessingSecurityScopedResource() }
                traffic = nil
                internetCheckTask?.cancel()
                internetCheckTask = nil
                checkingInternet = false
                egressObservations = []
                egressPlaces = [:]
                systemObservationTask?.cancel()
                systemObservationTask = nil
                systemObservation = nil
                vpnLocations = [:]
                torVPNEntry = nil
                setTorControl(nil)
            }
            do {
                try await run { index in
                    if self.phase == .starting { self.phase = .active(index) }
                    return self.active
                }
                phase = .blocked
                detail = "Choose another identity or unlock internet access."
                let next = pendingSwitch
                pendingSwitch = nil
                if let next { next() } else { switchingIdentity = false }
            } catch is CancellationError {
                pendingSwitch = nil
                switchingIdentity = false
                phase = fromBlock ? .failed : .idle
                detail = fromBlock ? "Switch cancelled. Use guarded retry or administrator recovery." : ""
            } catch {
                pendingSwitch = nil
                switchingIdentity = false
                phase = .failed
                switch error {
                case let failure as SystemHelper.Failure:
                    detail = failure.message
                case EngineLease.Failure.interfaceUnavailable:
                    detail = "The system helper could not hand off the tunnel interface. Check recovery and administrator authorization."
                case EngineLease.Failure.activationFailed:
                    detail = "The system firewall or DNS activation did not complete. Use Unlock Internet before retrying."
                case EngineLease.Failure.lostClient:
                    detail = "The tunnel engine or firewall guard stopped. Check recovery before reconnecting."
                case MihomoPreflightError.timedOut:
                    detail = "Mihomo did not acknowledge the tunnel interface before its deadline."
                case MihomoPreflightError.systemDNSUnavailable:
                    detail = "The protected local DNS listener could not start. Check recovery and retry."
                case MihomoPreflightError.configurationRejected, EngineLease.Failure.invalidRequest:
                    detail = "The system tunnel configuration could not be applied. Review the checked profile and recovery options."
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
                saveSessionObservation(failure: detail)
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
                                                 request: request, system: true, holdOnStop: true, observe: observe) { index in
            if let tor, !(await tor.isRunning) { throw TorProfileCheck.Failure.torStopped }
            return await keepRunning(index)
        }
    }

    func runTorSystem(check: TorProfileCheck, engine: URL, tunnel: TunnelSettings, includePublicBridges: Bool = true,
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
        var plan = check
        if includePublicBridges && plan.canDiscoverPublicBridges {
            guard await starting() else { throw CancellationError() }
            try await plan.addPublicBridgesThroughVPN(node: entry, engine: engine, route: route, resolver: dns)
        }
        for config in try plan.configurations() {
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
