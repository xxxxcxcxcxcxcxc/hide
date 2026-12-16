import Foundation

struct TorClientConfiguration {
    let bridgePolicy: Bridges
    let savedBridges: [TorBridge]
    let bundledBridges: [TorBridge]
    let transportExecutable: URL?

    func render(dataDirectory: URL, socksPort: UInt16) throws -> String {
        guard dataDirectory.isFileURL, dataDirectory.path.hasPrefix("/") else {
            throw TorConfigurationError.invalidPath
        }
        let bridges: [TorBridge]
        switch bridgePolicy {
        case .off:
            bridges = []
        case .manual:
            bridges = try validated(savedBridges)
        case .automatic:
            bridges = try TorBridgeCandidates(
                saved: savedBridges, bundled: bundledBridges,
                managedTransportsAvailable: usableTransportExecutable != nil
            ).bridges
        }

        var lines = [
            "ClientOnly 1",
            "DataDirectory \(try quoted(dataDirectory.path))",
            "SocksPort \(socksPort == 0 ? "0" : "127.0.0.1:\(socksPort)")",
            "UseBridges \(bridges.isEmpty ? 0 : 1)"
        ]
        if socksPort == 0 { lines.append("DisableNetwork 1") }

        let transports = Set(bridges.map(\.transport)).subtracting([.vanilla])
        if !transports.isEmpty {
            guard let executable = usableTransportExecutable else {
                throw TorConfigurationError.transportUnavailable
            }
            let names = transports.map(\.rawValue).sorted().joined(separator: ",")
            lines.append("ClientTransportPlugin \(names) exec \(executable.path)")
        }
        lines.append(contentsOf: bridges.map { "Bridge \($0.line)" })
        return lines.joined(separator: "\n") + "\n"
    }

    private var usableTransportExecutable: URL? {
        guard let executable = transportExecutable, executable.isFileURL,
              executable.path.hasPrefix("/"),
              !executable.path.contains(where: { $0.isWhitespace || $0 == "#" || $0 == "\"" || $0 == "\\" }),
              !executable.path.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains) else {
            return nil
        }
        return executable
    }

    private func validated(_ bridges: [TorBridge]) throws -> [TorBridge] {
        let parsed = try TorBridge.parseList(bridges.map(\.line).joined(separator: "\n"))
        guard !parsed.isEmpty else { throw TorConfigurationError.bridgesUnavailable }
        return parsed
    }

    private func quoted(_ path: String) throws -> String {
        guard !path.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains) else {
            throw TorConfigurationError.invalidPath
        }
        let escaped = path.replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        return "\"\(escaped)\""
    }
}

enum TorConfigurationError: Error, Equatable {
    case invalidPath
    case bridgesUnavailable
    case transportUnavailable
    case bootstrapFailed
}
