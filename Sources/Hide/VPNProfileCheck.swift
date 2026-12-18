import Foundation

/// Evidence belongs to one run. Never persist it as permission for a later connection.
struct VPNProfileCheck {
    enum Failure: Error {
        case requiresTor, noTCP, noUDP, invalidDNS, duplicateServer
    }

    let vpn: MihomoVPNConfiguration
    let dns: ProtectedDNS?
    let tcp: String
    let udp: String?

    static func prepare(policy: Policy, candidates: VPNCandidates, resolver: CustomDNS?,
                        isolation: isolated (any Actor)? = #isolation,
                        probe: (Transport, ImportedNode) async throws -> Bool) async throws -> Self {
        guard policy.tcp == .vpn else { throw Failure.requiresTor }
        guard Set(candidates.nodes.map(\.id)).count == candidates.nodes.count else {
            throw Failure.duplicateServer
        }
        guard let tcp = try await candidates.firstSuccess(for: .tcp, selected: nil, perform: { node in
            try await probe(.tcp, node) ? true : nil
        }) else { throw Failure.noTCP }
        var verified = VerifiedVPNTransports(tcp: [tcp.node.id])
        let dns: ProtectedDNS?
        do {
            dns = try resolver.map {
                try ProtectedDNS(address: $0.address, outbound: VPNSelection.server(tcp.node).outbound)
            }
        } catch { throw Failure.invalidDNS }
        var udpName: String?
        if policy.udp {
            guard let udp = try await candidates.firstSuccess(for: .udp, selected: nil, perform: { node in
                try await probe(.udp, node) ? true : nil
            }) else { throw Failure.noUDP }
            verified.udp.insert(udp.node.id)
            udpName = udp.node.name
        }
        try Task.checkCancellation()
        return Self(vpn: .init(policy: policy, candidates: candidates, verified: verified),
                    dns: dns, tcp: tcp.node.name, udp: udpName)
    }

    struct Report {
        let tcp: String
        let udp: String?
        let includesDNS: Bool
        let filter: MihomoNativeTUNPreflight.FilterCheck
    }

    func validate(engine: URL, tunnel: TunnelSettings) async throws -> Report {
        try await MihomoNativeTUNPreflight.validate(binary: engine, vpn: vpn, protectedDNS: dns, tunnel: tunnel)
        let filter = try await MihomoNativeTUNPreflight.validateFilter(vpn: vpn)
        try Task.checkCancellation()
        return Report(tcp: tcp, udp: udp, includesDNS: dns != nil, filter: filter)
    }
}
