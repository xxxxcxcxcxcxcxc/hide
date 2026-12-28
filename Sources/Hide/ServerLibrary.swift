import Foundation

struct VPNSubscription: Codable, Identifiable, Equatable, Sendable {
    var id = UUID()
    var name: String
    var address: String
    var deviceBinding = true
    var nodeIDs: [UUID] = []
    var lastUpdated: Date?
    var usage: SubscriptionUsage?
    var providerRouting: ProviderRoutingPolicy?
    // A flat legacy list has no ownership information. Adopt only matching nodes on refresh.
    var legacyCandidates: [UUID] = []
    // Missing in older libraries. Existing subscriptions stay manual.
    var dailyRefresh: Bool?

    func isDue(at date: Date) -> Bool {
        dailyRefresh == true && (lastUpdated.map { date.timeIntervalSince($0) >= 86400 } ?? true)
    }

    var displayName: String { Self.safeName(name, address: address) }

    // Some older subscriptions used the entire secret URL as the list title.
    static func safeName(_ name: String, address: String = "") -> String {
        guard let title = ImportedNode.normalizedName(name), !title.contains("://"),
              !title.contains("/"), !title.contains("?"), title != address else {
            return defaultName(for: address)
        }
        return title
    }

    static func defaultName(for address: String) -> String {
        (try? SubscriptionDownload.validatedURL(address).host).flatMap { ImportedNode.normalizedName($0) } ?? "Subscription"
    }
}

struct ServerLibrary: Codable, Equatable, Sendable {
    static let maximumServers = 1024
    var nodes: [ImportedNode] = []
    var subscriptions: [VPNSubscription] = []
    var preferences = VPNPreferences()

    private static let lock = NSLock()
    private static let legacySecrets: [IdentitySecret] = [.nodes, .subscription, .subscriptionDeviceBinding, .vpnPreferences]

    var subscriptionsByName: [VPNSubscription] {
        subscriptions.sorted { $0.displayName.localizedStandardCompare($1.displayName) == .orderedAscending }
    }

    var manualNodes: [ImportedNode] {
        let owned = Set(subscriptions.flatMap(\.nodeIDs))
        return nodes.filter { !owned.contains($0.id) }
    }

    func nodes(in subscription: UUID) -> [ImportedNode] {
        let owned = Set(subscriptions.first { $0.id == subscription }?.nodeIDs ?? [])
        return nodes.filter { owned.contains($0.id) }
    }

    static func load(_ identity: UUID) throws -> Self {
        try lock.withLock { try loadUnlocked(identity) }
    }

    @discardableResult static func update(_ identity: UUID, _ change: (inout Self) throws -> Void) throws -> Self {
        try lock.withLock {
            var library = try loadUnlocked(identity)
            try change(&library)
            try library.validate()
            try IdentityVault.save(library, secret: .serverLibrary, identity: identity)
            return library
        }
    }

    private static func loadUnlocked(_ identity: UUID) throws -> Self {
        if let saved = try IdentityVault.load(Self.self, secret: .serverLibrary, identity: identity) {
            try saved.validate()
            return saved
        }
        let nodes = try IdentityVault.load([ImportedNode].self, secret: .nodes, identity: identity) ?? []
        let address = try IdentityVault.load(String.self, secret: .subscription, identity: identity)
        let preferences = try IdentityVault.load(VPNPreferences.self, secret: .vpnPreferences, identity: identity) ?? .init()
        var library = Self(nodes: nodes, preferences: preferences)
        if let address {
            library.subscriptions = [.init(name: VPNSubscription.defaultName(for: address), address: address,
                                           legacyCandidates: nodes.map(\.id))]
        }
        try library.validate()
        // Publish the complete replacement first. A failed migration leaves every legacy item readable.
        if !nodes.isEmpty || address != nil || preferences != VPNPreferences() {
            try IdentityVault.save(library, secret: .serverLibrary, identity: identity)
            for key in legacySecrets { try? IdentityVault.remove(key, identity: identity) }
        }
        return library
    }

    mutating func importManual(_ incoming: [ImportedNode], replace: Bool) throws {
        let previous = manualNodes
        let imported = try ImportedNode.merging(previous, with: incoming, replace: replace)
        replaceNodes(owned: Set(previous.map(\.id)), with: imported)
    }

    mutating func refresh(_ snapshot: VPNSubscription, incoming: [ImportedNode],
                          usage: SubscriptionUsage? = nil, providerRouting: ProviderRoutingPolicy? = nil,
                          date: Date = .now) throws {
        guard let index = subscriptions.firstIndex(where: { $0.id == snapshot.id }),
              subscriptions[index].address == snapshot.address,
              subscriptions[index].deviceBinding == snapshot.deviceBinding,
              subscriptions[index].dailyRefresh == snapshot.dailyRefresh,
              subscriptions[index].lastUpdated == snapshot.lastUpdated else {
            throw Failure.changedSubscription
        }
        let owned = Set(subscriptions[index].nodeIDs)
        let legacy = Set(subscriptions[index].legacyCandidates)
        let unowned = Set(manualNodes.map(\.id))
        let previous = nodes.filter { owned.contains($0.id) || (legacy.contains($0.id) && unowned.contains($0.id)) }
        let imported = try ImportedNode.merging(previous, with: incoming, replace: true)
        replaceNodes(owned: owned, with: imported)
        subscriptions[index].nodeIDs = imported.map(\.id)
        subscriptions[index].legacyCandidates = []
        subscriptions[index].lastUpdated = date
        subscriptions[index].usage = usage
        subscriptions[index].providerRouting = providerRouting
    }

    mutating func removeSubscription(_ id: UUID) {
        let owned = Set(subscriptions.first { $0.id == id }?.nodeIDs ?? [])
        subscriptions.removeAll { $0.id == id }
        nodes.removeAll { owned.contains($0.id) }
    }

    mutating func removeNode(_ id: UUID) {
        nodes.removeAll { $0.id == id }
        for index in subscriptions.indices {
            subscriptions[index].nodeIDs.removeAll { $0 == id }
            subscriptions[index].legacyCandidates.removeAll { $0 == id }
        }
    }

    mutating func removeManualServers() {
        let ids = Set(manualNodes.map(\.id))
        nodes.removeAll { ids.contains($0.id) }
        for index in subscriptions.indices {
            subscriptions[index].legacyCandidates.removeAll { ids.contains($0) }
        }
    }

    private mutating func replaceNodes(owned: Set<UUID>, with incoming: [ImportedNode]) {
        // Keep the relative fallback order of surviving IDs and unrelated groups.
        let fresh = Dictionary(incoming.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        let existing = Set(nodes.map(\.id))
        nodes = nodes.compactMap { fresh[$0.id] ?? (owned.contains($0.id) ? nil : $0) }
        nodes += incoming.filter { !existing.contains($0.id) }
    }

    func validate() throws {
        guard subscriptions.count <= 32 else { throw Failure.tooManySubscriptions }
        guard nodes.count <= Self.maximumServers else { throw Failure.tooManyServers }
        guard manualNodes.count <= MihomoImport.maxEntries,
              subscriptions.allSatisfy({ $0.nodeIDs.count <= MihomoImport.maxEntries }) else {
            throw MihomoImportError.tooManyEntries
        }
        let ids = Set(nodes.map(\.id))
        let members = subscriptions.flatMap(\.nodeIDs)
        guard ids.count == nodes.count, Set(members).count == members.count,
              Set(members).isSubset(of: ids), Set(subscriptions.map(\.id)).count == subscriptions.count else {
            throw Failure.invalidLibrary
        }
        guard Set(subscriptions.map(\.address)).count == subscriptions.count else { throw Failure.duplicateSubscription }
        for subscription in subscriptions { try subscription.providerRouting?.validate() }
    }

    enum Failure: LocalizedError {
        case changedSubscription, invalidLibrary, duplicateSubscription, tooManySubscriptions, tooManyServers
        var errorDescription: String? {
            switch self {
            case .tooManyServers: "This identity would exceed 1,024 servers. Remove a list or use another identity."
            case .tooManySubscriptions: "This identity can hold up to 32 subscriptions."
            case .changedSubscription: "The subscription changed during the request. Refresh it again."
            case .invalidLibrary: "The saved server library could not be updated safely."
            case .duplicateSubscription: "This subscription link is already saved. Choose its tab to refresh it."
            }
        }
    }
}
