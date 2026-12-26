import Foundation

struct TorBridgeCandidates {
    static let maximumAttemptsPerSource = 4
    let bridges: [TorBridge]

    init(saved: [TorBridge], bundled: [TorBridge], managedTransportsAvailable: Bool,
         webTunnelAvailable: Bool = false) throws {
        let saved = try TorBridge.parseList(saved.map(\.line).joined(separator: "\n"))
        let bundled = try TorBridge.parseList(bundled.map(\.line).joined(separator: "\n"))
        guard !saved.isEmpty || !bundled.isEmpty else { throw TorConfigurationError.bridgesUnavailable }
        var seen = Set<String>()
        func select(_ entries: [TorBridge]) -> [TorBridge] {
            var result = [TorBridge]()
            for bridge in entries where bridge.transport == .vanilla ||
                (managedTransportsAvailable && bridge.transport == .obfs4) ||
                (webTunnelAvailable && bridge.transport == .webtunnel) {
                if seen.insert(bridge.line).inserted { result.append(bridge) }
                if result.count == Self.maximumAttemptsPerSource { break }
            }
            return result
        }
        bridges = select(saved) + select(bundled)
        guard !bridges.isEmpty else { throw TorConfigurationError.transportUnavailable }
    }

    /// Each attempt must use the chosen entry path, enforce its own deadline and clean up before returning false.
    /// A true result means Tor completed bootstrap with this bridge.
    func firstBootstrapped(using attempt: (TorBridge) async throws -> Bool) async throws -> TorBridge {
        for bridge in bridges {
            try Task.checkCancellation()
            let bootstrapped = try await attempt(bridge)
            try Task.checkCancellation()
            if bootstrapped { return bridge }
        }
        throw TorConfigurationError.bootstrapFailed
    }
}
