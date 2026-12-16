import Foundation

enum Transport {
    case tcp, udp
}

struct VPNCandidates {
    var nodes: [ImportedNode]

    func eligible(for transport: Transport) -> [ImportedNode] {
        switch transport {
        case .tcp: nodes
        case .udp: nodes.filter(\.supportsUDP)
        }
    }

    /// The caller supplies results from end-to-end checks for the requested transport.
    func route(for transport: Transport, verified: Set<UUID>) -> VPNSelection {
        eligible(for: transport).first { verified.contains($0.id) }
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
