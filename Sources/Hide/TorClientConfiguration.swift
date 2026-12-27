import Foundation

struct TorClientConfiguration {
    let bridgePolicy: Bridges
    let savedBridges: [TorBridge]
    let bundledBridges: [TorBridge]
    let transportExecutable: URL?
    var bundledTransport: TorBridgeDirectory.BundledTransport? = nil

    func render(dataDirectory: URL, socksPort: UInt16, upstream: TorSOCKSUpstream? = nil,
                socket: URL? = nil, catalog: URL? = nil) throws -> String {
        guard dataDirectory.isFileURL, dataDirectory.path.hasPrefix("/") else {
            throw TorConfigurationError.invalidPath
        }
        if let upstream, upstream.port == socksPort { throw TorConfigurationError.proxyLoop }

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

        let listener: String
        if let socket {
            guard socksPort == 0, socket.isFileURL, socket.path.hasPrefix("/"), socket.path.utf8.count < 104,
                  !socket.path.contains(where: { $0.isWhitespace || $0 == "#" || $0 == "\"" || $0 == "\\" }),
                  !socket.path.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains)
            else { throw TorConfigurationError.invalidPath }
            listener = "unix:" + socket.path
        } else {
            listener = socksPort == 0 ? "0" : "127.0.0.1:\(socksPort)"
        }
        var bridgeLines = bridges.map(\.line)
        var transports = Set(bridges.map(\.transport).filter { $0 != .vanilla }.map(\.rawValue))
        if let bundledTransport {
            guard bridges.isEmpty, bridgePolicy == .off,
                  bundledTransport == .meek ? upstream != nil : upstream == nil && socket != nil else {
                throw TorConfigurationError.transportUnavailable
            }
            bridgeLines = try TorBridgeDirectory.managedLines(bundledTransport, catalog: catalog)
            transports.insert(bundledTransport.rawValue)
        }
        var lines = [
            "ClientOnly 1",
            "DataDirectory \(try quoted(dataDirectory.path))",
            "SocksPort " + listener,
            "UseBridges \(bridgeLines.isEmpty ? 0 : 1)"
        ]
        if socksPort == 0 && socket == nil { lines.append("DisableNetwork 1") }

        if !transports.isEmpty {
            // WebTunnel may advertise a dummy bridge address. Only the VPN
            // entry can carry its actual HTTPS destination without an extra allowance.
            guard !transports.contains("webtunnel") || upstream != nil else {
                throw TorConfigurationError.upstreamRequiresNativeTor
            }
            guard let executable = usableTransportExecutable else {
                throw TorConfigurationError.transportUnavailable
            }
            let names = transports.sorted().joined(separator: ",")
            lines.append("ClientTransportPlugin \(names) exec \(executable.path)")
        }
        if let upstream { lines.append(contentsOf: upstream.directives) }
        lines.append(contentsOf: bridgeLines.map { "Bridge \($0)" })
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

struct TorSOCKSUpstream: Sendable {
    let port: UInt16
    private let username: String
    private let password: String

    init(port: UInt16, username: String, password: String) throws {
        guard port != 0, Self.isCredential(username), Self.isCredential(password) else {
            throw TorConfigurationError.invalidUpstream
        }
        self.port = port
        self.username = username
        self.password = password
    }

    fileprivate var directives: [String] {
        [
            "Socks5Proxy 127.0.0.1:\(port)",
            "Socks5ProxyUsername \(username)",
            "Socks5ProxyPassword \(password)"
        ]
    }

    private static func isCredential(_ value: String) -> Bool {
        (1...255).contains(value.utf8.count) && value.utf8.allSatisfy {
            (48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0) ||
                $0 == 45 || $0 == 95
        }
    }
}

enum TorConfigurationError: Error, Equatable {
    case invalidPath
    case bridgesUnavailable
    case transportUnavailable
    case bootstrapFailed
    case invalidUpstream
    case proxyLoop
    case upstreamRequiresNativeTor
}
