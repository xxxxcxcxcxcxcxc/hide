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

enum Server: String, CaseIterable, Codable {
    case london = "London", paris = "Paris"
}

enum Bridges: String, CaseIterable, Codable {
    case off = "Off", automatic = "Automatic", manual = "Manual"
}

struct Policy: Codable, Equatable {
    var tcp: TCP
    var udp: Bool

    var title: String {
        Preset.allCases.first { $0.policy == self }?.rawValue ?? "Custom"
    }

    func cities(forUDP: Bool, server: Server) -> [String] {
        let plan = RoutePlan(policy: self)
        switch forUDP ? plan.udp : plan.tcp {
        case .vpn: return [server.rawValue]
        case .tor: return ["Frankfurt", "Stockholm"]
        case .torOverVPN: return [server.rawValue, "Frankfurt", "Stockholm"]
        case .block: return []
        }
    }
}

struct ConnectionProfile: Codable, Equatable {
    var policy = Preset.chained.policy
    var server = Server.london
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
        return Set(object.keys).union(policy.keys.map { "policy." + $0 })
    }
}

enum ProfileImportError: LocalizedError {
    case tooLarge, unsupportedFields

    var errorDescription: String? {
        switch self {
        case .tooLarge: "The profile must be smaller than 16 KB."
        case .unsupportedFields: "The file contains fields outside the Hide! preview format."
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

struct Identity: Identifiable, Codable, Equatable {
    var id = UUID()
    var name: String
    var profile = ConnectionProfile()
    // Older identities omit this local preference. Imported profiles cannot change it.
    var tunnel: TunnelSettings? = nil
    var tunnelSettings: TunnelSettings { (tunnel ?? TunnelSettings()).effective(for: profile.policy.tcp) }
}

struct Preferences: Codable {
    var identities = [Identity(name: "Personal")]
    var activeID: UUID?
    var appearance = Appearance.system

    var activeIndex: Int? {
        identities.firstIndex { $0.id == activeID } ?? identities.indices.first
    }
}

enum Appearance: String, Codable, CaseIterable {
    case system = "System", light = "Light", dark = "Dark"

    var title: String {
        switch self {
        case .system: "Monochrome"
        case .light: "White"
        case .dark: "Black"
        }
    }
}
