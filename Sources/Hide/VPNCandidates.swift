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
