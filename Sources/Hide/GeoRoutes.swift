import CryptoKit
import Darwin
import Foundation
import HideEngine
import Yams

/// Local literal lists and explicitly assigned subscription rules. The identity
/// supplies every engine outbound; provider labels never become engine actions.
struct GeoRoutes: Sendable {
    static let limit = 12 * 1024 * 1024
    let networks: [String]
    let domains: [String]
    let serverID: UUID?
    let provider: ProviderSelection?
    let usesTor: Bool

    struct ProviderSelection: Codable, Sendable {
        let name: String
        let policy: ProviderRoutingPolicy
        let assignments: [String: UUID]
        var torTargets: Set<String>? = nil
    }

    var serverIDs: Set<UUID> {
        if let provider { return Set(provider.assignments.values) }
        return Set([serverID].compactMap { $0 })
    }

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
            case .tooManyCarriers: "The system guard supports two carrier endpoints. Use fewer split servers or the same default server for TCP and UDP."
            }
        }
    }

    /// Accept a local Mihomo payload file. Only literal destination selectors
    /// survive; provider URLs, actions, aliases and other YAML are rejected.
    static func localList(_ data: Data, yaml: Bool) throws -> Data {
        guard yaml else { return data }
        guard data.count <= limit, let text = String(data: data, encoding: .utf8) else { throw Failure.tooLarge }
        try MihomoImport.preflight(data)
        guard let root = try Yams.compose(yaml: text), case .mapping(let fields) = root,
              fields.count == 1, fields[0].key.string == "payload", case .sequence(let payload) = fields[0].value else {
            throw Failure.invalidLine(1)
        }
        let entries = try payload.enumerated().map { index, item -> String in
            guard let value = item.string, !value.contains(where: \.isNewline), !value.hasPrefix("#") else {
                throw Failure.invalidLine(index + 1)
            }
            let parts = value.split(separator: ",", omittingEmptySubsequences: false)
            if parts.count == 1 { return value }
            guard parts.count == 2 || (parts.count == 3 && parts[2] == "no-resolve" && ["IP-CIDR", "IP-CIDR6"].contains(parts[0])) else {
                throw Failure.invalidLine(index + 1)
            }
            switch parts[0] {
            case "DOMAIN" where !parts[1].contains("/") && !parts[1].hasPrefix("+."): return String(parts[1])
            case "DOMAIN-SUFFIX" where !parts[1].contains("/"): return "+." + parts[1]
            case "IP-CIDR" where parts[1].contains("/") && !parts[1].contains(":"): return String(parts[1])
            case "IP-CIDR6" where parts[1].contains("/") && parts[1].contains(":"): return String(parts[1])
            default: throw Failure.invalidLine(index + 1)
            }
        }
        let normalized = Data(entries.joined(separator: "\n").utf8)
        _ = try GeoRoutes(data: normalized, serverID: nil)
        return normalized
    }

    static func destinationList(_ text: String) throws -> Data {
        guard text.utf8.count <= limit else { throw Failure.tooLarge }
        let entries = text.split(whereSeparator: \.isNewline).map { line in
            let value = line.trimmingCharacters(in: .whitespaces)
            guard TransportRoute.isNumeric(value) else { return value }
            return value + (value.contains(":") ? "/128" : "/32")
        }
        return Data(entries.joined(separator: "\n").utf8)
    }

    init(data: Data, serverID: UUID?, tor: Bool = false) throws {
        guard !tor || serverID == nil else { throw Failure.unavailable }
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
        provider = nil
        usesTor = tor
    }

    init(provider selection: ProviderSelection) throws {
        try selection.policy.validate()
        guard !selection.policy.rules.isEmpty else { throw Failure.empty }
        let tor = selection.torTargets ?? []
        guard tor.isSubset(of: Set(selection.policy.targets)), tor.isDisjoint(with: selection.assignments.keys),
              Set(selection.assignments.keys).isSubset(of: Set(selection.policy.targets)),
              ImportedNode.normalizedName(selection.name) == selection.name else { throw Failure.unavailable }
        let entries = selection.policy.rules.flatMap(\.entries)
        let parsed = try GeoRoutes(data: Data(entries.joined(separator: "\n").utf8), serverID: nil)
        networks = parsed.networks
        domains = parsed.domains
        serverID = nil
        provider = selection
        usesTor = !tor.isEmpty
    }

    func node(in candidates: VPNCandidates, udp: Bool) throws -> ImportedNode? {
        guard let serverID else { return nil }
        guard let node = candidates.nodes.first(where: { $0.id == serverID }),
              !udp || node.supportsUDP else { throw Failure.missingServer }
        return node
    }

    func selectedNodes(in candidates: VPNCandidates, udp: Bool) throws -> [ImportedNode] {
        try serverIDs.sorted { $0.uuidString < $1.uuidString }.map { id in
            guard let node = candidates.nodes.first(where: { $0.id == id }),
                  !udp || node.supportsUDP else { throw Failure.missingServer }
            return node
        }
    }

    func apply(to config: inout [String: Any], udp: Bool) {
        var providers = [String: Any]()
        var rules = [String]()
        func append(prefix: String, domains: [String], networks: [String], server: UUID?, tor: Bool) {
            let outbound = tor ? Route.torOverVPN.rawValue : server.map { "Hide-node-" + $0.uuidString } ?? Route.block.rawValue
            for (tag, behavior, entries) in [(prefix + "Sites", "domain", domains), (prefix + "IPs", "ipcidr", networks)] where !entries.isEmpty {
                providers[tag] = ["type": "inline", "behavior": behavior, "payload": entries] as [String: Any]
                let match = "RULE-SET," + tag + (behavior == "ipcidr" ? ",no-resolve" : "")
                for transport in (udp ? ["tcp", "udp"] : ["tcp"]) {
                    let destination = tor && transport == "udp" ? Route.block.rawValue : outbound
                    rules.append("AND,((NETWORK,\(transport)),(\(match))),\(destination)")
                }
            }
        }
        if let provider {
            for (index, group) in provider.policy.rules.enumerated() {
                append(prefix: "HideProvider\(index)", domains: group.entries.filter { !$0.contains("/") },
                       networks: group.entries.filter { $0.contains("/") }, server: provider.assignments[group.target],
                       tor: provider.torTargets?.contains(group.target) == true)
            }
        } else {
            append(prefix: "Hide", domains: domains, networks: networks, server: serverID, tor: usesTor)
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
        var provider: Bool? = nil
        var tor: Bool? = nil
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
        if ref.provider == true {
            return try GeoRoutes(provider: JSONDecoder().decode(GeoRoutes.ProviderSelection.self, from: data))
        }
        return try GeoRoutes(data: data, serverID: ref.server, tor: ref.tor == true)
    }

    static func read(_ url: URL) throws -> Data {
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        var info = stat()
        guard fstat(handle.fileDescriptor, &info) == 0, info.st_mode & S_IFMT == S_IFREG,
              info.st_size <= GeoRoutes.limit else { throw GeoRoutes.Failure.tooLarge }
        return try handle.read(upToCount: GeoRoutes.limit + 1) ?? Data()
    }

    static func save(_ data: Data?, server: UUID?, tor: Bool = false, identity: UUID) throws {
        if let data { _ = try GeoRoutes(data: data, serverID: server, tor: tor) }
        try publish(data, server: server, provider: nil, tor: tor, identity: identity)
    }

    static func saveProvider(_ selection: GeoRoutes.ProviderSelection, identity: UUID) throws {
        _ = try GeoRoutes(provider: selection)
        try publish(JSONEncoder().encode(selection), server: nil, provider: true, identity: identity)
    }

    private static func publish(_ data: Data?, server: UUID?, provider: Bool?, tor: Bool = false, identity: UUID) throws {
        let previous = try IdentityVault.load(Reference.self, secret: .geoRoutes, identity: identity)
        if let data {
            guard data.count <= GeoRoutes.limit else { throw GeoRoutes.Failure.tooLarge }
            let ref = Reference(file: UUID(), digest: Data(SHA256.hash(data: data)), server: server, provider: provider, tor: tor)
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
