import Foundation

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

struct VPNCandidates: Sendable {
    var nodes: [ImportedNode]

    func eligible(for transport: Transport) -> [ImportedNode] {
        switch transport {
        case .tcp: nodes
        case .udp: nodes.filter(\.supportsUDP)
        }
    }

    /// The caller supplies results from end-to-end checks for each transport.
    func route(for transport: Transport, verified: VerifiedVPNTransports) -> VPNSelection {
        let verifiedServers = verified.servers(for: transport)
        return eligible(for: transport).first { verifiedServers.contains($0.id) }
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
    /// A nil selection explicitly opts into ordered fallback. A missing manual
    /// selection must never silently change which provider sees the request.
    func attempts(for transport: Transport, selected: UUID?) -> [ImportedNode] {
        let eligible = eligible(for: transport)
        if let selected { return Array(eligible.filter { $0.id == selected }.prefix(1)) }
        return Array(eligible.prefix(3))
    }

    func firstSuccess<Value: Sendable>(
        for transport: Transport, selected: UUID?,
        isolation: isolated (any Actor)? = #isolation,
        perform: (ImportedNode) async throws -> Value?
    ) async throws -> (node: ImportedNode, value: Value)? {
        try Task.checkCancellation()
        for node in attempts(for: transport, selected: selected) {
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
