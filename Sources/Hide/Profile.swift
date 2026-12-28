import Foundation

enum TCP: String, CaseIterable, Codable {
    case vpn = "VPN", tor = "Tor", chained = "Tor over VPN"

    var usesTor: Bool { self != .vpn }
}

enum Preset: String, CaseIterable {
    case vpn = "VPN", tor = "Tor only", chained = "Tor over VPN", hybrid = "Hybrid"

    var policy: Policy {
        switch self {
        case .vpn: Policy(tcp: .vpn, udp: true)
        case .tor: Policy(tcp: .tor, udp: false)
        case .chained: Policy(tcp: .chained, udp: false)
        case .hybrid: Policy(tcp: .tor, udp: true)
        }
    }

    var summary: String {
        switch self {
        case .vpn: "TCP and UDP through VPN"
        case .tor: "TCP through Tor · UDP blocked"
        case .chained: "TCP through Tor via VPN · UDP blocked"
        case .hybrid: "TCP through Tor · UDP through VPN"
        }
    }
}

enum Bridges: String, CaseIterable, Codable {
    case off = "Off", automatic = "Automatic", manual = "Manual"
}

struct Policy: Codable, Equatable {
    var tcp: TCP
    var udp: Bool

    @MainActor var summary: String {
        "TCP · " + tr(tcp.rawValue) + "     UDP · " + (udp ? "VPN" : tr("Blocked"))
    }

    var title: String {
        Preset.allCases.first { $0.policy == self }?.rawValue ?? "Custom"
    }

}

struct ConnectionProfile: Codable, Equatable {
    var policy = Preset.chained.policy
    var bridges = Bridges.automatic

    static func decodeImport(_ source: Data) throws -> Self {
        guard source.count <= 16_384 else { throw ProfileImportError.tooLarge }
        let profile = try JSONDecoder().decode(Self.self, from: source)
        guard try fields(in: source) == fields(in: JSONEncoder().encode(profile)) else {
            throw ProfileImportError.unsupportedFields
        }
        return profile
    }

    private static func fields(in data: Data) throws -> Set<String> {
        guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let policy = object["policy"] as? [String: Any] else {
            throw ProfileImportError.unsupportedFields
        }
        var keys = Set(object.keys).union(policy.keys.map { "policy." + $0 })
        // Older exports included an illustrative city. It has no routing effect.
        if let legacy = object["server"] as? String, ["London", "Paris"].contains(legacy) {
            keys.remove("server")
        }
        return keys
    }
}

enum ProfileImportError: LocalizedError {
    case tooLarge, unsupportedFields

    var errorDescription: String? {
        switch self {
        case .tooLarge: "The profile must be smaller than 16 KB."
        case .unsupportedFields: "The file contains fields outside the Hide! profile format."
        }
    }
}

struct TunnelSettings: Codable, Equatable {
    enum Stack: String, Codable, CaseIterable {
        case gvisor = "gVisor", system = "System", mixed = "Mixed"
    }

    enum MTU: Int, Codable, CaseIterable {
        case minimum = 1280, standard = 1380, medium = 1400, large = 1500
    }

    var stack = Stack.gvisor
    var mtu = MTU.standard
    // Older identities omit this field.
    var auditMode: Bool? = nil

    var auditEnabled: Bool {
        get { auditMode ?? false }
        set { auditMode = newValue ? true : nil }
    }

    func effective(for tcp: TCP) -> Self {
        guard auditEnabled else { return self }
        var settings = self
        settings.stack = .gvisor
        settings.mtu = tcp.usesTor ? .minimum : .medium
        return settings
    }
}

struct ServerScanSettings: Codable, Equatable, Sendable {
    enum Mode: String, Codable, CaseIterable {
        case parallel = "Parallel", sequential = "One at a time"
    }

    enum TimeLimit: Int, Codable, CaseIterable {
        case seconds15 = 15, seconds30 = 30, minute = 60, minutes2 = 120, minutes5 = 300

        @MainActor var title: String {
            rawValue < 60 ? tr("%@ sec", rawValue) : tr("%@ min", rawValue / 60)
        }
    }

    var mode = Mode.parallel
    var timeLimit = TimeLimit.minute
    var concurrency: Int { mode == .parallel ? .max : 1 }
    var timeout: Duration? { mode == .parallel ? .seconds(timeLimit.rawValue) : nil }

    @MainActor var summary: String {
        mode == .parallel ? tr("All eligible servers · %@ per server", timeLimit.title) : tr("One server at a time")
    }
}

struct Identity: Identifiable, Codable, Equatable {
    var id = UUID()
    var name: String
    var profile = ConnectionProfile()
    // Older identities omit this local preference. Imported profiles cannot change it.
    var tunnel: TunnelSettings? = nil
    var scan: ServerScanSettings? = nil
    var scanSettings: ServerScanSettings { scan ?? ServerScanSettings() }
    var tunnelSettings: TunnelSettings { (tunnel ?? TunnelSettings()).effective(for: profile.policy.tcp) }
}

struct Preferences: Codable {
    var identities = [Identity(name: "Personal")]
    var activeID: UUID?
    var appearance = Appearance.system
    var dockIcon: AppIcon?
    var seasonalThemes: Bool?

    var activeIndex: Int? {
        identities.firstIndex { $0.id == activeID } ?? identities.indices.first
    }
}

enum Appearance: String, Codable, CaseIterable {
    case system = "System", light = "Light", dark = "Dark"
    case spring = "Spring", summer = "Summer", autumn = "Autumn", winter = "Winter"

    static let baseThemes: [Self] = [.system, .light, .dark]

    static func season(on date: Date) -> Self {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = .autoupdatingCurrent
        return season(month: calendar.component(.month, from: date))
    }

    static func season(month: Int) -> Self {
        switch month {
        case 3...5: .spring
        case 6...8: .summer
        case 9...11: .autumn
        default: .winter
        }
    }

    var title: String {
        switch self {
        case .system: "Alias"
        case .light: "Pearl"
        case .dark: "Midnight"
        case .spring, .summer, .autumn, .winter: rawValue
        }
    }
}
