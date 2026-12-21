import Darwin
import Foundation
import HideEngine

/// A separate HTTPS witness for each destination. Domain groups describe the
/// requested names, while the returned addresses describe observed exits.
struct EgressTarget: Identifiable, Hashable, Sendable {
    let url: URL
    let region: String
    var id: URL { url }
    var domain: String { url.host ?? "" }

    static let all = [
        Self(url: URL(string: "https://whatismyip.ru/api/ip")!, region: "Russian domain"),
        Self(url: URL(string: "https://lezhitli.ru/api/myip")!, region: "Russian domain"),
        Self(url: URL(string: "https://api64.ipify.org")!, region: "International domain"),
        Self(url: URL(string: "https://ident.me")!, region: "International domain")
    ]

    static func address(from data: Data) -> String? {
        guard (1...64).contains(data.count), let text = String(data: data, encoding: .utf8) else { return nil }
        let address = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard TransportRoute.isNumeric(address) else { return nil }
        if address.contains(":") {
            var bytes = [UInt8](repeating: 0, count: 16)
            guard inet_pton(AF_INET6, address, &bytes) == 1, bytes[0] & 0xe0 == 0x20,
                  !(bytes[0] == 0x20 && bytes[1] == 0x01 && bytes[2] <= 0x01),
                  !bytes.prefix(4).elementsEqual([0x20, 0x01, 0x0d, 0xb8]),
                  !(bytes[0] == 0x3f && bytes[1] == 0xff && bytes[2] & 0xf0 == 0) else { return nil }
            var normalized = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            guard inet_ntop(AF_INET6, &bytes, &normalized, socklen_t(INET6_ADDRSTRLEN)) != nil else { return nil }
            return normalized.withUnsafeBufferPointer { String(cString: $0.baseAddress!) }
        }
        let octets = address.split(separator: ".").compactMap { UInt8($0) }
        guard octets.count == 4 else { return nil }
        let a = octets[0], b = octets[1], c = octets[2]
        guard a > 0, a < 224, a != 10, a != 127,
              !(a == 100 && (64...127).contains(b)), !(a == 169 && b == 254),
              !(a == 172 && (16...31).contains(b)), !(a == 192 && b == 168),
              !(a == 192 && b == 0 && (c == 0 || c == 2)),
              !(a == 192 && b == 88 && c == 99),
              !(a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100))),
              !(a == 203 && b == 0 && c == 113) else { return nil }
        return address
    }
}

struct EgressObservation: Equatable, Sendable {
    let target: EgressTarget
    let address: String?
}

enum EgressProbe {
    static func observe(targets: [EgressTarget] = EgressTarget.all,
                        request: @escaping @Sendable (EgressTarget) async throws -> Data) async throws -> [EgressObservation] {
        let results = try await withThrowingTaskGroup(of: EgressObservation.self) { group in
            for target in targets {
                group.addTask {
                    do {
                        try Task.checkCancellation()
                        try VPNReachability.validate(target.url)
                        let response = try await request(target)
                        try Task.checkCancellation()
                        return EgressObservation(target: target, address: EgressTarget.address(from: response))
                    } catch {
                        try Task.checkCancellation()
                        return EgressObservation(target: target, address: nil)
                    }
                }
            }
            var observations = [EgressObservation]()
            for try await observation in group { observations.append(observation) }
            return observations
        }
        try Task.checkCancellation()
        return targets.compactMap { target in results.first { $0.target == target } }
    }

    static func check(node: ImportedNode, engine: URL, resolver: CustomDNS,
                      allowBootstrap: Bool) async throws -> [EgressObservation] {
        let candidates = VPNCandidates(nodes: [node], preferences: .init(tcp: node.id))
        let observations = try await candidates.withServerRoute(node: node, selected: node.id,
            resolver: resolver, engine: engine, allowBootstrap: allowBootstrap) { server, route -> [EgressObservation]? in
            guard let route else { throw TransportRoute.Failure.unavailable }
            let dns = try ProtectedDNS(address: resolver.address, outbound: VPNSelection.server(server).outbound)
            let runtime = try MihomoTorUpstreamRuntime(probeNode: server, port: LocalListenerPort.reserve(), route: route, probeDNS: dns)
            try await runtime.launch(binary: engine)
            do {
                // Preserve the request's hostname for destination-specific VPN routing.
                // Any local destination DNS resolution by Mihomo follows its protected resolver.
                let result = try await observe { target in
                    return try await SubscriptionDownload.request(url: target.url, port: runtime.port,
                        username: runtime.username, password: runtime.password, isRunning: { await runtime.isRunning })
                }
                try await runtime.stop()
                return result
            } catch {
                try await runtime.stop()
                throw error
            }
        }
        guard let observations else { throw TransportRoute.Failure.unavailable }
        return observations
    }
}
