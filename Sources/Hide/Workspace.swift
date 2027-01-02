import SwiftUI
import HideEngine

enum Destination: String, Identifiable, CaseIterable {
    case overview = "Connection", identities = "Identities", profiles = "Profiles"
    case servers = "Subscriptions & Tor", routing = "Routing"
    case inspector = "Inspector", settings = "Settings"

    static let sidebar: [Self] = [.overview, .servers, .settings]
    var parent: Self { Self.sidebar.contains(self) ? self : .settings }
    var id: Self { self }

    var icon: String {
        switch self {
        case .overview: "power"
        case .identities: "person"
        case .profiles: "square.3.layers.3d"
        case .servers: "link"
        case .routing: "point.3.connected.trianglepath.dotted"
        case .inspector: "magnifyingglass"
        case .settings: "gearshape"
        }
    }
}

enum SettingsSection: String, CaseIterable {
    case index = "Settings", general = "General", servers = "Server scanning", network = "Network"
}

enum EditorSheet: String, Identifiable {
    case identity, profile, importProfile
    var id: Self { self }
}

@MainActor @Observable
final class Workspace {
    private static let key = "hide.preview.preferences.v1"

    enum KeychainAccess { case warning, checking, denied, ready }
    private(set) var keychainAccess = KeychainAccess.warning
    private(set) var removingIdentity = false

    var preferences: Preferences {
        didSet {
            if let data = try? JSONEncoder().encode(preferences) {
                UserDefaults.standard.set(data, forKey: Self.key)
            }
        }
    }
    var destination = Destination.overview {
        didSet {
            if destination != .overview { serverOptions = nil }
        }
    }
    var settingsSection = SettingsSection.index
    func showSettings(_ section: SettingsSection) {
        settingsSection = section
        destination = .settings
    }

    private(set) var season = Appearance.season(on: .now)
    var appearance: Appearance {
        preferences.seasonalThemes == true ? season : preferences.appearance
    }

    var navigationEnabled: Bool {
        keychainAccess == .ready && !removingIdentity && sheet == nil && connectionSheet == nil
    }
    var sheet: EditorSheet?
    var subscriptionDraft: (identity: UUID, address: String)?
    var serverRevision = 0
    private(set) var refreshRevision = 0
    var serverOptions: ServerOptions?
    private var scannedSplitIDs = Set<UUID>()
    // Observations are session-only and never enter preferences.
    var exitComparisons: [UUID: EgressProbe.Comparison] {
        get { connection.exitComparisons }
        set { connection.exitComparisons = newValue }
    }
    private(set) var subscriptionRefreshErrors = Set<UUID>()
    @ObservationIgnored private var lastRefreshAttempt: [UUID: Date] = [:]
    let connection: SystemConnection
    var forUDP = false

    init(preferences: Preferences? = nil, connection: SystemConnection? = nil) {
        self.connection = connection ?? SystemConnection()
        if let preferences {
            self.preferences = preferences
        } else if let data = UserDefaults.standard.data(forKey: Self.key),
           let saved = try? JSONDecoder().decode(Preferences.self, from: data),
           !saved.identities.isEmpty {
            var restored = saved
            // Older versions also stored a manually selected season as the base palette.
            if !Appearance.baseThemes.contains(restored.appearance) { restored.appearance = .system }
            self.preferences = restored
        } else {
            self.preferences = Preferences()
        }
    }

    #if DEBUG
    private(set) var previewLibrary: ServerLibrary?

    func previewServers(_ library: ServerLibrary, checks: [VPNServerHealth.Check]) {
        previewLibrary = library
        serverOptions = ServerOptions(library)
        if identity.profile.policy == Preset.tor.policy { preparation = .tor; return }
        checks.forEach { connection.recordServerCheck($0) }
        preparation = library.nodes.isEmpty ? .empty : .assess(checks, policy: identity.profile.policy,
                                                              preferences: library.preferences, splitIDs: [])
    }
    #endif

    func unlockKeychain(check: @escaping @Sendable (UUID) throws -> Void = IdentityVault.verifyAccess) async {
        guard keychainAccess == .warning || keychainAccess == .denied else { return }
        keychainAccess = .checking
        do {
            try await IdentityVault.perform { [id = identity.id] in try check(id) }
            keychainAccess = .ready
        } catch {
            keychainAccess = .denied
        }
    }

    func refreshSeason(on date: Date = .now) {
        let current = Appearance.season(on: date)
        if current != season { season = current }
    }

    var identity: Identity {
        preferences.activeIndex.map { preferences.identities[$0] } ?? Identity(name: "Personal")
    }

    var tunnelSettings: TunnelSettings {
        get { identity.tunnel ?? TunnelSettings() }
        set {
            guard let index = preferences.activeIndex else { return }
            preferences.identities[index].tunnel = newValue
        }
    }

    var scanSettings: ServerScanSettings {
        get { identity.scanSettings }
        set {
            guard let index = preferences.activeIndex else { return }
            preferences.identities[index].scan = newValue
        }
    }

    var identityBinding: Binding<UUID> {
        Binding(get: { self.identity.id }, set: { self.selectIdentity($0) })
    }

    struct PreparationKey: Equatable {
        let identity: Identity
        let revision: Int
    }

    enum Preparation: Equatable {
        case idle, loading, checking(Int, Int), complete(Int, Int), tor, empty, failed(String), noRoute(Int, Int, String)

        var running: Bool {
            switch self {
            case .loading, .checking: true
            default: false
            }
        }

        static func assess(_ checks: [VPNServerHealth.Check], policy: Policy,
                           preferences: VPNPreferences, splitIDs: Set<UUID>) -> Self {
            let passed = checks.filter(\.reachable).count
            if policy.tcp != .tor && !checks.contains(where: {
                $0.tcp != nil && (preferences.tcp == nil || $0.id == preferences.tcp)
            }) { return .noRoute(passed, checks.count, "No TCP route responded") }
            if policy.udp && !checks.contains(where: {
                $0.udpMilliseconds != nil && (preferences.udp == nil || $0.id == preferences.udp)
            }) { return .noRoute(passed, checks.count, "No UDP route responded") }
            if !splitIDs.allSatisfy({ id in
                checks.contains { $0.id == id && $0.tcp != nil && (!policy.udp || $0.udpMilliseconds != nil) }
            }) { return .noRoute(passed, checks.count, "Review destination routes") }
            return .complete(passed, checks.count)
        }

        var canStartQueued: Bool {
            switch self {
            case .tor: true
            case .complete(let passed, _): passed > 0
            default: false
            }
        }

        @MainActor var label: String {
            switch self {
            case .idle: tr("Waiting for startup checks")
            case .loading: tr("Checking saved routes and subscriptions…")
            case let .checking(done, total): tr("Checking servers · %@ of %@", done, total)
            case let .complete(passed, total): tr("%@ of %@ servers responded", passed, total)
            case .tor: tr("Tor available · circuit checked on connect")
            case .empty: tr("Add a VPN server or choose Tor only")
            case .failed(let reason): tr(reason)
            case let .noRoute(passed, total, reason): tr("%@ of %@", passed, total) + " · " + tr(reason)
            }
        }
    }

    private(set) var preparation = Preparation.idle
    private var preparationRun: UUID?
    enum ConnectionSheet: Identifiable {
        case connect, options
        var id: Self { self }
    }
    var connectionSheet: ConnectionSheet?

    var preparationKey: PreparationKey? {
        guard keychainAccess == .ready, connection.startupAttempted, !connection.startingAuthorization,
              !connection.checkingOriginalIP, connection.startupFailure == nil || connection.startupFailure == .conflict,
              connectionSheet == nil, refreshIdentity != nil else { return nil }
        return PreparationKey(identity: identity, revision: serverRevision)
    }

    // Isolated probes may use an existing VPN. Starting a system tunnel
    // still requires a successful helper diagnosis after that VPN stops.
    var canOpenConnection: Bool {
        sheet == nil && (connection.phase != .idle || (preparationKey != nil && connection.startupFailure == nil))
    }

    var refreshIdentity: UUID? {
        guard connection.phase == .idle, destination != .servers,
              sheet == nil, !removingIdentity else { return nil }
        return identity.id
    }

    func pingServers() {
        guard preparationKey != nil, !preparation.running,
              !ServerScope.choices(for: identity.profile.policy).isEmpty else { return }
        connection.resetServerMeasurements()
        serverRevision += 1
    }

    // Selecting a row changes the required route, never the scope of a comparison.
    func didSelectServer(_ options: ServerOptions) {
        serverOptions = options
        switch preparation {
        case .complete, .noRoute:
            if let recent = connection.recentScan {
                preparation = .assess(recent.checks, policy: identity.profile.policy,
                                      preferences: options.preferences, splitIDs: scannedSplitIDs)
            }
        default: break
        }
    }

    func prepare(_ key: PreparationKey) async {
        guard preparationKey == key else { return }
        #if DEBUG
        if previewLibrary != nil { return }
        #endif
        let token = UUID()
        preparationRun = token
        let id = key.identity.id
        defer {
            if preparationRun == token {
                preparationRun = nil
                if preparation.running { preparation = .idle }
            }
        }
        guard let engine = PinnedMihomo.bundled else {
            preparation = .failed("Choose Mihomo when connecting")
            return
        }
        var needsScan = true
        while !Task.isCancelled && preparationKey == key {
            if needsScan { preparation = .loading }
            do {
                var library = try await IdentityVault.perform { try ServerLibrary.load(id) }
                for subscription in library.subscriptions where subscription.isDue(at: .now) {
                    guard !Task.isCancelled, preparationRun == token, preparationKey == key else { return }
                    if let last = lastRefreshAttempt[subscription.id], Date.now.timeIntervalSince(last) < 3600 { continue }
                    lastRefreshAttempt[subscription.id] = .now
                    preparation = .loading
                    needsScan = true
                    do {
                        let request = SubscriptionImport(subscription: subscription, path: .vpn(engine, library.preferences.tcp))
                        let result = try await request.download(identity: id, nodes: library.nodes, scheduled: true)
                        guard !Task.isCancelled, preparationRun == token, preparationKey == key else { return }
                        library = try await request.save(result, identity: id)
                        refreshRevision += 1
                        connection.clearServerEvidence()
                        subscriptionRefreshErrors.remove(subscription.id)
                    } catch {
                        guard !Task.isCancelled, preparationRun == token, preparationKey == key else { return }
                        subscriptionRefreshErrors.insert(subscription.id)
                    }
                }
                try Task.checkCancellation()
                guard preparationKey == key, preparationRun == token else { return }
                if needsScan {
                    try await checkServers(library, key: key, engine: engine, token: token)
                    needsScan = false
                }
            } catch {
                guard !Task.isCancelled, preparationRun == token, preparationKey == key else { return }
                preparation = .failed("Check failed. Retry or review your subscriptions.")
            }
            do { try await Task.sleep(for: .seconds(3600)) } catch { return }
        }
    }

    private func checkServers(_ library: ServerLibrary, key: PreparationKey, engine: URL, token: UUID) async throws {
        let profile = key.identity.profile
        let policy = profile.policy
        let id = key.identity.id
        let (resolver, splitIDs, bridges) = try await IdentityVault.perform {
            let routes = policy.tcp == .vpn ? try GeoRouteStore.load(id) : nil
            let bridges = profile.bridges == .manual && policy.tcp.usesTor
                ? try IdentityVault.load([TorBridge].self, secret: .bridges, identity: id) ?? [] : []
            return (try CustomDNS.effective(identity: id), routes?.serverIDs ?? [], bridges)
        }
        try Task.checkCancellation()
        guard preparationRun == token, preparationKey == key else { return }
        // A missing bridge blocks the Tor route, but VPN measurements remain useful.
        let torFailure = Self.torReadiness(profile, bridges: bridges)
        if policy == Preset.tor.policy {
            preparation = torFailure ?? .tor
            return
        }
        guard !library.nodes.isEmpty else { preparation = torFailure ?? .empty; return }
        let pool = library.comparisonCandidates
        let settings = key.identity.scanSettings
        let inputs = ProfileCheckInputs.standard
        let count = VPNServerHealth.requests(candidates: pool, policy: policy, splitIDs: splitIDs).count
        if count > 0 { preparation = .checking(0, count) }
        let previous = connection.recentScan
        let checks = try await VPNServerHealth.scan(candidates: pool, policy: policy, engine: engine,
            resolver: resolver, endpoint: VPNReachability.carrierHealthEndpoint, target: inputs.echo,
            settings: settings, allowBootstrap: inputs.allowBootstrap, splitIDs: splitIDs,
            recent: previous, isRunning: { await self.isCurrent(key, token) },
            progress: { check, done, count in
                await MainActor.run {
                    guard self.isCurrent(key, token) else { return }
                    self.connection.recordServerCheck(check)
                    self.preparation = .checking(done, count)
                }
            })
        try Task.checkCancellation()
        guard isCurrent(key, token) else { return }
        if checks.isEmpty {
            preparation = .failed("No eligible servers · review profile routes")
            return
        }
        // A partial refresh cannot renew the lifetime of reused checks.
        let compatible = previous?.settings == settings && previous?.resolver == resolver && previous?.engine == engine
        let stamp = compatible ? previous?.completed : nil
        connection.recentScan = .init(checks: checks, engine: engine, resolver: resolver,
                                      settings: settings, completed: stamp ?? .now)
        scannedSplitIDs = splitIDs
        preparation = torFailure ?? .assess(checks, policy: policy,
                                            preferences: serverOptions?.preferences ?? library.preferences, splitIDs: splitIDs)
    }

    private static func torReadiness(_ profile: ConnectionProfile, bridges: [TorBridge]) -> Preparation? {
        guard profile.policy.tcp.usesTor else { return nil }
        guard let tor = TorDirectRuntime.preferredTor() else { return .failed("Tor runtime unavailable") }
        if profile.bridges == .manual {
            let plan = TorProfileCheck(profile: profile, bridges: bridges, tor: tor,
                                       endpoint: VPNReachability.carrierHealthEndpoint)
            if bridges.isEmpty || !bridges.allSatisfy(plan.supports) {
                return .failed("Add a compatible Tor bridge or choose Automatic.")
            }
        }
        return nil
    }

    private func isCurrent(_ key: PreparationKey, _ token: UUID) -> Bool {
        !Task.isCancelled && preparationRun == token && preparationKey == key
    }

    func selectIdentity(_ id: UUID) {
        guard id != identity.id, let selected = preferences.identities.first(where: { $0.id == id }) else { return }
        if connection.active {
            connection.requestSwitch(to: selected) { self.activateIdentity(id) }
        } else if !connection.busy && !connection.switchingIdentity {
            activateIdentity(id)
        }
    }

    private func activateIdentity(_ id: UUID) {
        subscriptionRefreshErrors.removeAll()
        serverOptions = nil
        connection.clearServerEvidence()
        preferences.activeID = id
        forUDP = false
    }

    func addIdentity(_ name: String, profile: ConnectionProfile) {
        let identity = Identity(name: name, profile: profile)
        preferences.identities.append(identity)
        selectIdentity(identity.id)
    }

    func renameIdentity(_ id: UUID, to name: String) -> Bool {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.count <= 64,
              !preferences.identities.contains(where: {
                  $0.id != id && $0.name.localizedCaseInsensitiveCompare(trimmed) == .orderedSame
              }),
              let index = preferences.identities.firstIndex(where: { $0.id == id }) else { return false }
        preferences.identities[index].name = trimmed
        return true
    }

    func removeIdentity(_ id: UUID) async throws {
        guard !removingIdentity, preferences.identities.count > 1,
              preferences.identities.contains(where: { $0.id == id }) else { return }
        removingIdentity = true
        defer { removingIdentity = false }
        try await IdentityVault.perform {
            try GeoRouteStore.save(nil, server: nil, identity: id)
            for secret in IdentitySecret.allCases where secret != .geoRoutes {
                try IdentityVault.remove(secret, identity: id)
            }
        }
        preferences.identities.removeAll { $0.id == id }
        if preferences.activeID == id {
            serverOptions = nil
            connection.clearServerEvidence()
            preferences.activeID = preferences.identities.first?.id
        }
        forUDP = false
    }

    func apply(_ profile: ConnectionProfile, to id: UUID? = nil) {
        let target = id ?? identity.id
        guard let index = preferences.identities.firstIndex(where: { $0.id == target }) else { return }
        preferences.identities[index].profile = profile
        if target == identity.id { forUDP = false }
    }
}

extension Workspace {
    func applyPreset(_ preset: Preset) {
        var profile = identity.profile
        profile.policy = preset.policy
        apply(profile)
    }
}
