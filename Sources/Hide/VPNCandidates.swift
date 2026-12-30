import Foundation
import HideEngine

enum Transport {
    case tcp, udp
}

struct VerifiedVPNTransports: Sendable {
    var tcp: Set<UUID> = []
    var udp: Set<UUID> = []

    func servers(for transport: Transport) -> Set<UUID> {
        switch transport {
        case .tcp: tcp
        case .udp: udp
        }
    }
}

struct VPNPreferences: Codable, Equatable, Sendable {
    var tcp: UUID?
    var udp: UUID?
    // Older libraries had no way to distinguish the default from an explicit Auto choice.
    var autoTCP: Bool?
    var autoUDP: Bool?

    func needsChoice(for policy: Policy) -> Bool {
        (policy.tcp != .tor && tcp == nil && autoTCP != true) ||
        (policy.udp && udp == nil && autoUDP != true)
    }

    subscript(transport: Transport) -> UUID? {
        get { transport == .tcp ? tcp : udp }
        set {
            if transport == .tcp { tcp = newValue } else { udp = newValue }
        }
    }

}

struct VPNCandidates: Sendable {
    var nodes: [ImportedNode]
    var preferences = VPNPreferences()

    static func load(_ identity: UUID) throws -> Self {
        let library = try ServerLibrary.load(identity)
        return Self(nodes: library.nodes, preferences: library.preferences)
    }

    static func forConnection(_ identity: Identity) throws -> Self {
        let pool = try load(identity.id)
        guard !pool.preferences.needsChoice(for: identity.profile.policy) else { throw Unavailable.choose }
        return pool
    }

    enum Unavailable: LocalizedError {
        case choose
        case selection(Transport)

        var errorDescription: String? {
            switch self {
            case .choose: "Choose a server or Auto on Overview before connecting."
            case .selection(.tcp): "The saved TCP server is unavailable. Choose another server or Auto in Servers."
            case .selection(.udp): "The saved UDP server is missing or UDP is disabled. Review Servers."
            }
        }
    }

    /// Reject stale choices for every required path before any network activity.
    func validate(_ policy: Policy, resolver: CustomDNS?, allowNamedSelection: Bool = false) throws {
        for transport in [Transport.tcp, .udp] {
            if transport == .tcp && policy.tcp != .vpn && policy.tcp != .chained { continue }
            if transport == .udp && !policy.udp { continue }
            guard let id = preferences[transport] else { continue }
            let matches = nodes.filter { $0.id == id }
            guard matches.count == 1, let node = matches.first,
                  transport != .udp || node.supportsUDP else { throw Unavailable.selection(transport) }
            if resolver != nil && !allowNamedSelection && !TransportRoute.isNumeric(node.server) {
                throw ServerDNS.Failure.missingBootstrap
            }
        }
    }

    func eligible(for transport: Transport) -> [ImportedNode] {
        switch transport {
        case .tcp: nodes
        case .udp: nodes.filter(\.supportsUDP)
        }
    }

    /// The caller supplies results from end-to-end checks for each transport.
    func route(for transport: Transport, verified: VerifiedVPNTransports) -> VPNSelection {
        let verifiedServers = verified.servers(for: transport)
        return eligible(for: transport).first { verifiedServers.contains($0.id) &&
            (preferences[transport] == nil || preferences[transport] == $0.id) }
            .map(VPNSelection.server) ?? .block
    }
}

enum VPNSelection: Equatable {
    case server(ImportedNode)
    case block

    var outbound: String {
        switch self {
        case .server(let node): "Hide-node-" + node.id.uuidString
        case .block: Route.block.rawValue
        }
    }
}

extension ImportedNode {
    var supportsUDP: Bool {
        kind == .hysteria2 || options["udp"] == .flag(true)
    }
}

extension VPNCandidates {
    /// Operation overrides take precedence over the identity preference.
    /// Only Auto may try another provider.
    func attempts(for transport: Transport, selected: UUID?, limit: Int = 3) -> [ImportedNode] {
        let eligible = eligible(for: transport)
        if let selected = selected ?? preferences[transport] { return Array(eligible.filter { $0.id == selected }.prefix(1)) }
        return Array(eligible.prefix(max(0, limit)))
    }

    func firstSuccess<Value: Sendable>(
        for transport: Transport, selected: UUID?, limit: Int = 3,
        isolation: isolated (any Actor)? = #isolation,
        perform: (ImportedNode) async throws -> Value?
    ) async throws -> (node: ImportedNode, value: Value)? {
        try Task.checkCancellation()
        for node in attempts(for: transport, selected: selected, limit: limit) {
            do {
                let value = try await perform(node)
                try Task.checkCancellation()
                if let value { return (node, value) }
            } catch MihomoTorUpstreamError.processExited, MihomoTorUpstreamError.listenerUnavailable,
                    VPNReachabilityError.upstreamStopped, UDPProbeError.failed,
                    SubscriptionDownloadError.upstreamUnavailable {
                try Task.checkCancellation()
            }
        }
        return nil
    }
}
