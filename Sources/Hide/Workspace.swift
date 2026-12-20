import SwiftUI

enum Destination: String, Identifiable, CaseIterable {
    case overview = "Overview", identities = "Identities", profiles = "Profiles"
    case servers = "Servers", routing = "Routing", bridges = "Tor Bridges"
    case inspector = "Inspector", settings = "Settings"

    var id: Self { self }

    var icon: String {
        switch self {
        case .overview: "house"
        case .identities: "person"
        case .profiles: "square.3.layers.3d"
        case .servers: "server.rack"
        case .routing: "point.3.connected.trianglepath.dotted"
        case .bridges: "network"
        case .inspector: "magnifyingglass"
        case .settings: "gearshape"
        }
    }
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
    var destination: Destination? = .overview
    var sheet: EditorSheet?
    var subscriptionDraft: (identity: UUID, address: String)?
    var serverRevision = 0
    let connection: SystemConnection
    var forUDP = false

    init(preferences: Preferences? = nil, connection: SystemConnection? = nil) {
        self.connection = connection ?? SystemConnection()
        if let preferences {
            self.preferences = preferences
        } else if let data = UserDefaults.standard.data(forKey: Self.key),
           let saved = try? JSONDecoder().decode(Preferences.self, from: data),
           !saved.identities.isEmpty {
            self.preferences = saved
        } else {
            self.preferences = Preferences()
        }
    }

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

    var identityBinding: Binding<UUID> {
        Binding(get: { self.identity.id }, set: { self.selectIdentity($0) })
    }

    func selectIdentity(_ id: UUID) {
        guard id != identity.id, let selected = preferences.identities.first(where: { $0.id == id }) else { return }
        if connection.active {
            connection.requestSwitch(to: selected) {
                self.preferences.activeID = id
                self.forUDP = false
            }
        } else if !connection.busy && !connection.switchingIdentity {
            preferences.activeID = id
            forUDP = false
        }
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
        if preferences.activeID == id { preferences.activeID = preferences.identities.first?.id }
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
