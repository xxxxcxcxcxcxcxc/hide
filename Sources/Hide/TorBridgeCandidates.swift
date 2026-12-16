import Foundation

struct TorBridgeCandidates {
    private static let maximumAttempts = 4
    let bridges: [TorBridge]

    init(saved: [TorBridge], bundled: [TorBridge], managedTransportsAvailable: Bool) throws {
        let saved = try TorBridge.parseList(saved.map(\.line).joined(separator: "\n"))
        let bundled = try TorBridge.parseList(bundled.map(\.line).joined(separator: "\n"))
        let all = saved + bundled
        guard !all.isEmpty else { throw TorConfigurationError.bridgesUnavailable }
        var seen = Set<String>()
        let eligible = all.filter { bridge in
            (managedTransportsAvailable || bridge.transport == .vanilla) && seen.insert(bridge.line).inserted
        }
        bridges = Array(eligible.prefix(Self.maximumAttempts))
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
