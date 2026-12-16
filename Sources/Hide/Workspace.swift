import SwiftUI

enum Destination: String, Identifiable, CaseIterable {
    case overview = "Overview", identities = "Identities", profiles = "Profiles"
    case servers = "Servers", routing = "Routing", bridges = "Tor Bridges"
    case inspector = "Inspector", settings = "Settings"

    var id: Self { self }

    var icon: String {
        switch self {
        case .overview: "house"
        case .identities: "person.crop.circle"
        case .profiles: "square.stack"
        case .servers: "server.rack"
        case .routing: "point.topleft.down.to.point.bottomright.curvepath"
        case .bridges: "link"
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

    var preferences: Preferences {
        didSet {
            if let data = try? JSONEncoder().encode(preferences) {
                UserDefaults.standard.set(data, forKey: Self.key)
            }
        }
    }
    var destination: Destination? = .overview
    var sheet: EditorSheet?
    var forUDP = false

    init() {
        if let data = UserDefaults.standard.data(forKey: Self.key),
           let saved = try? JSONDecoder().decode(Preferences.self, from: data),
           !saved.identities.isEmpty {
            preferences = saved
        } else {
            preferences = Preferences()
        }
    }

    var identity: Identity {
        preferences.activeIndex.map { preferences.identities[$0] } ?? Identity(name: "Personal")
    }

    var identityBinding: Binding<UUID> {
        Binding(get: { self.identity.id }, set: { self.selectIdentity($0) })
    }

    func selectIdentity(_ id: UUID) {
        guard preferences.identities.contains(where: { $0.id == id }) else { return }
        preferences.activeID = id
        forUDP = false
    }

    func addIdentity(_ name: String, profile: ConnectionProfile) {
        let identity = Identity(name: name, profile: profile)
        preferences.identities.append(identity)
        selectIdentity(identity.id)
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
