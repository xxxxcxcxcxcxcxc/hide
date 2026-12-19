import CryptoKit
import Darwin
import Foundation

/// Strict text lists only. A file cannot supply a provider URL, a rule action
/// or a proxy name. The identity supplies the action separately.
struct GeoRoutes: Sendable {
    static let limit = 12 * 1024 * 1024
    let networks: [String]
    let domains: [String]
    let serverID: UUID?

    enum Failure: LocalizedError, Equatable {
        case invalidLine(Int), empty, tooLarge, unavailable, missingServer, checkFailed, tooManyCarriers
        var errorDescription: String? {
            switch self {
            case .invalidLine(let line): "Unsupported network or domain at line \(line)."
            case .empty: "Choose a nonempty GeoIP or GeoSite text list."
            case .tooLarge: "Use up to 12 MiB and 500,000 entries across all lists."
            case .unavailable: "Cannot read the saved routing list. Replace or clear it in Routing."
            case .missingServer: "Choose an available split VPN server in Routing."
            case .checkFailed: "The split VPN server failed a required transport check."
            case .tooManyCarriers: "The system guard supports two carrier endpoints. Use the same default server for TCP and UDP."
            }
        }
    }

    init(data: Data, serverID: UUID?) throws {
        guard data.count <= Self.limit else { throw Failure.tooLarge }
        guard let text = String(data: data, encoding: .utf8) else { throw Failure.invalidLine(1) }
        var ip = [String](), names = [String]()
        var remaining = text[...]
        var index = -1
        while !remaining.isEmpty {
            let end = remaining.firstIndex(where: \.isNewline) ?? remaining.endIndex
            let raw = remaining[..<end]
            remaining = remaining[end...].dropFirst()
            index += 1
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") { continue }
            guard ip.count + names.count < 500_000 else { throw Failure.tooLarge }
            guard line.utf8.count <= 255 else { throw Failure.invalidLine(index + 1) }
            if line.contains("/") {
                let parts = line.split(separator: "/", omittingEmptySubsequences: false)
                let v6 = line.contains(":")
                var address = in6_addr()
                guard parts.count == 2, let length = UInt8(parts[1]), length <= (v6 ? 128 : 32),
                      !line.utf8.contains(0), String(length) == parts[1],
                      inet_pton(v6 ? AF_INET6 : AF_INET, String(parts[0]), &address) == 1 else {
                    throw Failure.invalidLine(index + 1)
                }
                ip.append(line)
            } else {
                let name = line.hasPrefix("+.") ? line.dropFirst(2) : line[...]
                let labels = name.split(separator: ".", omittingEmptySubsequences: false)
                guard name.utf8.count <= 253, labels.count >= 2, labels.allSatisfy({ label in
                    (1...63).contains(label.utf8.count) && label.first != "-" && label.last != "-" &&
                    label.utf8.allSatisfy { (65...90).contains($0) || (97...122).contains($0) ||
                        (48...57).contains($0) || $0 == 45 }
                }), labels.last?.contains(where: \.isLetter) == true else { throw Failure.invalidLine(index + 1) }
                names.append(line.lowercased())
            }
        }
        guard !ip.isEmpty || !names.isEmpty else { throw Failure.empty }
        networks = ip
        domains = names
        self.serverID = serverID
    }

    func node(in candidates: VPNCandidates, udp: Bool) throws -> ImportedNode? {
        guard let serverID else { return nil }
        guard let node = candidates.nodes.first(where: { $0.id == serverID }),
              !udp || node.supportsUDP else { throw Failure.missingServer }
        return node
    }

    func apply(to config: inout [String: Any], outbound: String, udp: Bool) {
        var providers = [String: Any]()
        var rules = [String]()
        for (tag, behavior, entries) in [("HideSites", "domain", domains), ("HideIPs", "ipcidr", networks)] where !entries.isEmpty {
            providers[tag] = ["type": "inline", "behavior": behavior, "payload": entries] as [String: Any]
            let match = "RULE-SET," + tag + (behavior == "ipcidr" ? ",no-resolve" : "")
            for transport in (udp ? ["tcp", "udp"] : ["tcp"]) {
                rules.append("AND,((NETWORK,\(transport)),(\(match))),\(outbound)")
            }
        }
        config["rule-providers"] = providers
        config["rules"] = rules + (config["rules"] as? [String] ?? ["MATCH,REJECT"])
    }
}

/// Public datasets can be large. Only the file reference, digest and server
/// choice go in Keychain. A lost or edited file must never disable a rule.
enum GeoRouteStore {
    private struct Reference: Codable {
        let file: UUID
        let digest: Data
        let server: UUID?
    }

    private static func path(_ file: UUID) throws -> URL {
        let root = try FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask,
                                              appropriateFor: nil, create: true)
            .appendingPathComponent("org.hideclient.preview/Lists", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true,
                                               attributes: [.posixPermissions: 0o700])
        return root.appendingPathComponent(file.uuidString)
    }

    static func load(_ identity: UUID) throws -> GeoRoutes? {
        guard let ref = try IdentityVault.load(Reference.self, secret: .geoRoutes, identity: identity) else { return nil }
        guard let data = try? read(path(ref.file)), Data(SHA256.hash(data: data)) == ref.digest else {
            throw GeoRoutes.Failure.unavailable
        }
        return try GeoRoutes(data: data, serverID: ref.server)
    }

    static func read(_ url: URL) throws -> Data {
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        var info = stat()
        guard fstat(handle.fileDescriptor, &info) == 0, info.st_mode & S_IFMT == S_IFREG,
              info.st_size <= GeoRoutes.limit else { throw GeoRoutes.Failure.tooLarge }
        return try handle.read(upToCount: GeoRoutes.limit + 1) ?? Data()
    }

    static func save(_ data: Data?, server: UUID?, identity: UUID) throws {
        let previous = try IdentityVault.load(Reference.self, secret: .geoRoutes, identity: identity)
        if let data {
            _ = try GeoRoutes(data: data, serverID: server)
            let ref = Reference(file: UUID(), digest: Data(SHA256.hash(data: data)), server: server)
            let url = try path(ref.file)
            try data.write(to: url, options: .withoutOverwriting)
            do {
                try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
                try IdentityVault.save(ref, secret: .geoRoutes, identity: identity)
            } catch {
                try? FileManager.default.removeItem(at: url)
                throw error
            }
        } else {
            try IdentityVault.remove(.geoRoutes, identity: identity)
        }
        if let previous { try? FileManager.default.removeItem(at: path(previous.file)) }
    }
}
