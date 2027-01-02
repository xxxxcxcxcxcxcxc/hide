import Foundation
import HideEngine
import Observation

@MainActor @Observable
final class SystemConnection {
    enum Phase: Equatable {
        case idle, starting, active(Int32), stopping, blocked, failed
    }

    private(set) var phase = Phase.idle
    private(set) var startupFailure: SystemHelper.Failure?
    var startupMessage: String? { startupFailure?.message }
    private(set) var startingAuthorization = false
    private(set) var checkingOriginalIP = false
    var recentScan: VPNServerHealth.Recent? {
        didSet {
            guard let stamp = recentScan?.completed else { return }
            Task { [weak self] in
                try? await Task.sleep(until: stamp.advanced(by: .seconds(120)), clock: .continuous)
                if self?.recentScan?.completed == stamp { self?.recentScan = nil }
            }
        }
    }
    private(set) var latencies: [UUID: ServerLatency] = [:]
    var exitDetails: [UUID: [EgressObservation]] = [:]
    var exitComparisons: [UUID: EgressProbe.Comparison] = [:]

    func resetServerMeasurements() {
        recentScan = nil
        latencies.removeAll()
    }

    func clearServerEvidence() {
        resetServerMeasurements()
        exitComparisons.removeAll()
        exitDetails.removeAll()
    }
    private(set) var originalIP: String?
    private(set) var originalPlace: GeoPlace?
    private(set) var startupAttempted = false
    private(set) var detail = ""
    private var torStage: String?
    private(set) var traffic: TrafficSnapshot?
    private(set) var systemObservation: SystemPathObservation?
    private(set) var internetCheck: SystemInternetCheck?
    private(set) var checkingInternet = false
    @ObservationIgnored private var sessionTask: Task<Void, Never>?
    @ObservationIgnored private var sessionID: UUID?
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
    private(set) var primaryTCP: String?
    private(set) var primaryUDP: String?
    private var torVPNEntry: String?
    private var hideTorEntryLocation = false
    var torPath: String {
        var hops = [String]()
        if let entry = torVPNEntry { hops.append("VPN · " + (vpnLocations[entry]?.title ?? routeName(entry))) }
        for (index, place) in torLocations.enumerated() {
            if index == 0 && hideTorEntryLocation {
                hops.append(tr("Bridge · private"))
                continue
            }
            let role = index == 0 ? "Guard" : index == torLocations.count - 1 ? "Exit" : "Relay"
            hops.append(tr(role) + " · " + (place?.title ?? tr("Unknown")))
        }
        return hops.joined(separator: " → ")
    }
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
                let report = try control.observe(hideEntry: hiddenEntry)
                let addresses = report.addresses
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
        case .starting: torStage ?? "Starting system tunnel"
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

    func authorizeStartup(retry: Bool = false) async {
        guard !startingAuthorization, !startupAttempted || retry, phase == .idle else { return }
        startupAttempted = true
        startingAuthorization = true
        startupFailure = nil
        do {
            try await SystemHelper.authorizeStartup(worker: MihomoNativeTUNPreflight.workerURL)
        } catch let failure as SystemHelper.Failure {
            startupFailure = failure
            if failure == .recoveryRequired {
                phase = .failed
                detail = failure.message
            }
        } catch {
            startupFailure = .unauthorized
        }
        startingAuthorization = false
        guard phase == .idle, !Task.isCancelled else { return }
        await checkOriginalIP()
    }

    func checkOriginalIP() async {
        guard phase == .idle, !checkingOriginalIP else { return }
        checkingOriginalIP = true
        defer { checkingOriginalIP = false }
        clearServerEvidence()
        originalIP = nil
        originalPlace = nil
        guard phase == .idle, let address = try? await EgressProbe.currentNetworkAddress() else { return }
        let place = await Task.detached { GeoLocation.lookup([address])[address] }.value
        guard phase == .idle, !Task.isCancelled else { return }
        originalIP = address
        originalPlace = place
    }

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
    static func previewStartup(failure: SystemHelper.Failure?, address: String? = nil, phase: Phase = .idle) -> SystemConnection {
        let connection = SystemConnection()
        connection.startupAttempted = true
        connection.startupFailure = failure
        connection.originalIP = address
        connection.phase = phase
        return connection
    }

    static func preview(detail: String, traffic: TrafficSnapshot, routeNames: [String: String],
                        observation: SystemPathObservation? = nil, internet: SystemInternetCheck? = nil,
                        egress: [EgressObservation] = [], egressPlaces: [String: GeoPlace] = [:],
                        origin: GeoPlace? = nil, relays: [GeoPlace] = []) -> SystemConnection {
        let connection = SystemConnection()
        connection.phase = .active(-1)
        connection.detail = detail
        connection.traffic = traffic
        connection.routeNames = routeNames
        connection.systemObservation = observation
        connection.internetCheck = internet
        connection.egressObservations = egress
        connection.egressPlaces = egressPlaces
        if let origin {
            connection.originalPlace = origin
            connection.originalIP = "192.0.2.14"
        }
        if !relays.isEmpty {
            connection.torLocations = relays
            connection.torCircuitCount = 1
            connection.torActiveCircuitCount = 1
        }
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
            if phase == .starting { sessionTask?.cancel() }
            phase = .stopping
        }
    }

    private func selection(for identity: Identity) async throws -> StagedSystemSelection {
        let (nodes, dns, geo, bridges) = try await IdentityVault.perform {
            let nodes = try VPNCandidates.forConnection(identity)
            let dns = try CustomDNS.effective(identity: identity.id)
            let geo = identity.profile.policy.tcp == .vpn ? try GeoRouteStore.load(identity.id) : nil
            let bridges = identity.profile.bridges == .off ? [] :
                try IdentityVault.load([TorBridge].self, secret: .bridges, identity: identity.id) ?? []
            return (nodes, dns, geo, bridges)
        }
        try Task.checkCancellation()
        if let geo, geo.serverIDs.contains(where: { exitComparisons[$0]?.warning == true }) {
            throw GeoRoutes.Failure.checkFailed
        }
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
        guard (phase == .idle || phase == .blocked || phase == .failed), !switchingIdentity else { return }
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
        guard (phase == .blocked || phase == .failed), !switchingIdentity else { return }
        phase = .stopping
        detail = "Restoring normal network access"
        Task {
            do {
                try await SystemHelper.recover(worker: MihomoNativeTUNPreflight.workerURL)
                phase = .idle
                detail = ""
                startupFailure = nil
                await checkOriginalIP()
            } catch {
                phase = .failed
                detail = (error as? SystemHelper.Failure)?.message ?? "Network recovery needs administrator authorization. Try Unlock Internet again."
            }
        }
    }

    func connect(plan: VPNProfileCheck, engine: URL, identity: Identity, endpoint: URL) {
        guard !busy else { return }
        setRouteNames(plan.vpn.candidates.nodes)
        start(engine: engine, detail: identity.name + " · TCP " + plan.tcp + " · UDP " + (plan.udp ?? "blocked"),
              resolver: plan.dns?.address, endpoint: endpoint) { keepRunning in
            await self.setVPNLocations(plan.vpn.candidates.nodes)
            self.primaryTCP = plan.vpn.candidates.route(for: .tcp, verified: plan.vpn.verified).outbound
            self.primaryUDP = plan.vpn.candidates.route(for: .udp, verified: plan.vpn.verified).outbound
            if plan.vpn.geoRoutes?.usesTor == true {
                guard let tor = TorDirectRuntime.preferredTor() else { throw TorRuntimeError.invalidBinary }
                let bridges = try await IdentityVault.perform {
                    try IdentityVault.load([TorBridge].self, secret: .bridges, identity: identity.id) ?? []
                }
                var profile = identity.profile
                profile.policy.tcp = .chained
                self.detail = identity.name + " · Checking Tor over VPN for selected destinations"
                self.hideTorEntryLocation = profile.bridges != .off
                self.torVPNEntry = plan.vpn.candidates.route(for: .tcp, verified: plan.vpn.verified).outbound
                let check = TorProfileCheck(profile: profile, bridges: bridges, tor: tor, endpoint: endpoint)
                try await plan.runTorSystem(check: check, engine: engine, tunnel: identity.tunnelSettings,
                    starting: { self.phase == .starting }, stage: { self.torStage = $0 }, observe: { await self.observe($0) },
                    onControl: { await self.setTorControl($0) }, keepRunning: keepRunning)
                return
            }
            try await plan.runSystem(engine: engine, tunnel: identity.tunnelSettings,
                                     observe: { await self.observe($0) }, keepRunning: keepRunning)
        }
    }

    func connectTor(check: TorProfileCheck, engine: URL, identity: Identity, candidates: VPNCandidates,
                    resolver: CustomDNS, echo: UDPEchoTarget?, allowBootstrap: Bool, includePublicBridges: Bool = true) {
        guard !busy, identity.profile.policy.tcp.usesTor else { return }
        setRouteNames(candidates.nodes)
        start(engine: engine, detail: identity.name + " · " + identity.profile.policy.tcp.rawValue,
              resolver: resolver.address, endpoint: check.endpoint) { keepRunning in
            self.hideTorEntryLocation = check.profile.bridges != .off
            if identity.profile.policy.tcp == .tor {
                try await check.runDirectSystem(engine: engine, candidates: candidates, resolver: resolver,
                    echo: echo, tunnel: identity.tunnelSettings, settings: identity.scanSettings,
                    allowBootstrap: allowBootstrap, recent: self.recentScan, includePublicBridges: includePublicBridges, starting: { self.phase == .starting },
                    stage: { self.torStage = $0 }, observe: { await self.observe($0) }, onControl: { await self.setTorControl($0) },
                    onVPN: { await self.setVPNLocations($0) }, keepRunning: keepRunning)
                return
            }
            let plan = try await VPNProfileCheck.prepareRanked(policy: .init(tcp: .vpn, udp: identity.profile.policy.udp),
                candidates: candidates, resolver: resolver, allowBootstrap: allowBootstrap, engine: engine,
                endpoint: VPNReachability.carrierHealthEndpoint, target: echo, tunnel: identity.tunnelSettings, settings: identity.scanSettings,
                recent: self.recentScan, isRunning: { await self.phase == .starting }, progress: { check, completed, total in
                    await self.updateServerCheckProgress(check: check, completed: completed, total: total)
                })
            guard self.phase == .starting else { throw CancellationError() }
            await self.setVPNLocations(plan.vpn.candidates.nodes)
            self.primaryTCP = plan.vpn.candidates.route(for: .tcp, verified: plan.vpn.verified).outbound
            self.primaryUDP = plan.vpn.candidates.route(for: .udp, verified: plan.vpn.verified).outbound
            self.torVPNEntry = plan.vpn.candidates.route(for: .tcp, verified: plan.vpn.verified).outbound
            let shared = plan.vpn.candidates.preferences.udp == plan.vpn.candidates.preferences.tcp
            self.detail = identity.name + " · Tor over VPN · " + plan.tcp
                + (plan.udp.map { shared ? " · UDP via same VPN" : " · UDP " + $0 } ?? " · UDP blocked")
            try await plan.runTorSystem(check: check, engine: engine, tunnel: identity.tunnelSettings, includePublicBridges: includePublicBridges,
                                        starting: { self.phase == .starting }, stage: { self.torStage = $0 }, observe: { await self.observe($0) }, onControl: { await self.setTorControl($0) }, keepRunning: keepRunning)
        }
    }

    private func start(engine: URL, detail connectionDetail: String, fromBlock: Bool = false, resolver: String?, endpoint: URL,
                       run: @escaping (@escaping @MainActor @Sendable (Int32) -> Bool) async throws -> Void) {
        let id = UUID()
        sessionID = id
        torStage = nil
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
        primaryTCP = nil
        primaryUDP = nil
        setTorControl(nil)
        self.detail = connectionDetail
        sessionTask = Task {
            let access = engine.startAccessingSecurityScopedResource()
            defer {
                if access { engine.stopAccessingSecurityScopedResource() }
                if sessionID == id {
                    sessionTask = nil
                    sessionID = nil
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
                phase = .failed
                detail = "Connection cancelled. Use Unlock Internet to restore normal access or retry."
            } catch SystemHelper.Failure.authorizationCancelled where !fromBlock {
                pendingSwitch = nil
                switchingIdentity = false
                phase = .idle
                detail = ""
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
                case TorProfileCheck.Failure.noRoute:
                    detail = "Tor could not establish a working entry. Check the bridge policy and try another bridge."
                case TorProfileCheck.Failure.rejected:
                    detail = "Tor started, but the selected HTTPS endpoint did not return 204."
                case TorConfigurationError.transportUnavailable, TorConfigurationError.bridgesUnavailable:
                    detail = "No compatible bridge. Open Subscriptions & Tor."
                case TorRuntimeError.invalidBinary:
                    detail = "The packaged Tor runtime is unavailable."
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

    func recordServerCheck(_ check: VPNServerHealth.Check) {
        latencies[check.id, default: .init()].record(check)
        guard check.request.tcp else { return }
        exitDetails[check.id] = check.tcp?.exits
        exitComparisons[check.id] = EgressProbe.Comparison.assess(check.tcp?.exits ?? [], original: originalIP)
    }

    private func updateServerCheckProgress(check: VPNServerHealth.Check, completed: Int, total: Int) {
        recordServerCheck(check)
        if phase == .starting { detail = "Checking VPN servers · \(completed) of \(total)" }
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
                      stage: @escaping @MainActor @Sendable (String) -> Void = { _ in },
                      observe: (@Sendable (TrafficSnapshot?) async -> Void)? = nil,
                      onControl: (@Sendable (TorControl?) async -> Void)? = nil,
                      keepRunning: @escaping @MainActor @Sendable (Int32) -> Bool) async throws {
        guard check.profile.policy.tcp == .chained, let dns, tunnel.stack == .gvisor,
              case .server(let entry) = vpn.candidates.route(for: .tcp, verified: vpn.verified),
              let route = observed[entry.server], route.interface.hasPrefix("en"),
              try await TransportRoute.lookup(entry.server) == route else {
            throw MihomoPreflightError.configurationRejected
        }
        try SystemHelper.check(worker: MihomoNativeTUNPreflight.workerURL)
        var plan = check
        if includePublicBridges && plan.canDiscoverPublicBridges {
            guard await starting() else { throw CancellationError() }
            await stage("Fetching Tor bridges through VPN…")
            try await plan.addPublicBridgesThroughVPN(node: entry, engine: engine, route: route, resolver: dns)
        }
        let carrierDNS = try ProtectedDNS(address: dns.address, outbound: VPNSelection.server(entry).outbound)
        let configs = try plan.configurations()
        var reachedTor = false
        for (index, config) in configs.enumerated() {
            let attempt = "Tor over VPN · \(index + 1) of \(configs.count)"
            await stage(attempt)
            guard await starting() else { throw CancellationError() }
            let upstream = try MihomoTorUpstreamRuntime(probeNode: entry, port: LocalListenerPort.reserve(),
                                                       route: route, probeDNS: carrierDNS)
            let port = try LocalListenerPort.reserve()
            let session: TorOverVPNSession
            do {
                session = try await TorOverVPNSession.start(mihomoBinary: engine, torBinary: check.tor,
                    mihomo: upstream, torConfiguration: config, bootstrapTimeout: .seconds(40), packetPort: port,
                    progress: { await stage(attempt + " · \($0)%") })
            } catch TorRuntimeError.bootstrapTimedOut { continue }
            catch TorRuntimeError.processExited { continue }
            catch MihomoTorUpstreamError.processExited { continue }
            catch MihomoTorUpstreamError.listenerUnavailable { continue }
            do {
                reachedTor = true
                await stage("Tor connected · Checking HTTPS…")
                guard let socket = await session.socket,
                      try await VPNReachability.throughTor(check.endpoint, socket: socket,
                                                           isRunning: { await session.isRunning }) else {
                    try await session.stop()
                    continue
                }
            } catch VPNReachabilityError.upstreamStopped {
                try await session.stop()
                continue
            } catch {
                try await session.stop()
                throw error
            }
            do {
                guard await starting() else { throw CancellationError() }
                await stage("Starting system tunnel")
                await onControl?(session.control)
                try await runSystem(engine: engine, tunnel: tunnel, torPort: port, tor: session, observe: observe, keepRunning: keepRunning)
            } catch {
                try await session.stop()
                throw error
            }
            try await session.stop()
            return
        }
        throw reachedTor ? TorProfileCheck.Failure.rejected : TorProfileCheck.Failure.noRoute
    }
}
