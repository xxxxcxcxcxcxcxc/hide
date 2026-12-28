import Foundation
import Yams

enum WireGuardImport {
    static func decode(_ source: Data, extra: [String: String] = [:]) throws -> MihomoImport {
        guard source.count <= MihomoImport.smallPayloadBytes else { throw MihomoImportError.smallPayloadTooLarge }
        guard let text = String(data: source, encoding: .utf8) else { throw WireGuardImportError.invalid }
        let sections = try parse(text)
        var endpoint = try peer(sections.peer)
        var local = sections.interface
        for (key, value) in extra {
            guard local[key] == nil || local[key] == value else { throw WireGuardImportError.invalid }
            local[key] = value
        }
        let (interface, omitted) = try localInterface(local)
        endpoint.merge(interface) { first, _ in first }
        let node = try MihomoImport.makeEndpoint(Node(endpoint.map { (Node($0.key), $0.value) }))
        return MihomoImport(nodes: [node], rejected: 0, omittedSections: omitted)
    }

    private typealias Fields = [String: String]

    private static func parse(_ text: String) throws -> (interface: Fields, peer: Fields) {
        enum Section: String { case interface = "[interface]", peer = "[peer]" }
        var active: Section?
        var values: [Section: Fields] = [:]
        for line in text.split(whereSeparator: \.isNewline) {
            let value = line.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false)[0]
                .trimmingCharacters(in: .whitespaces)
            if value.isEmpty { continue }
            if value.hasPrefix("[") {
                guard let section = Section(rawValue: value.lowercased()), values[section] == nil else {
                    throw WireGuardImportError.invalid
                }
                values[section] = [:]
                active = section
            } else {
                let pieces = value.split(separator: "=", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
                guard let active, pieces.count == 2, !pieces[1].isEmpty,
                      values[active]?[pieces[0].lowercased()] == nil else { throw WireGuardImportError.invalid }
                values[active]?[pieces[0].lowercased()] = pieces[1]
            }
        }
        guard let local = values[.interface], let peer = values[.peer] else { throw WireGuardImportError.invalid }
        return (local, peer)
    }

    private static func localInterface(_ fields: Fields) throws -> ([String: Node], Int) {
        let aliases = AWGFields.aliases
        let known = Set(aliases.keys).union(["address", "privatekey", "mtu", "dns"])
        guard Set(fields.keys).isSubset(of: known),
              let addresses = fields["address"], let key = fields["privatekey"] else {
            throw WireGuardImportError.invalid
        }
        var result: [String: Node] = ["private-key": Node(key)]
        if let mtu = fields["mtu"] { result["mtu"] = Node(mtu) }
        for address in commaSeparated(addresses) {
            let field = address.contains(":") ? "ipv6" : "ip"
            guard result[field] == nil else { throw WireGuardImportError.invalid }
            result[field] = Node(address)
        }
        var amnezia: Fields = [:]
        for (field, raw) in fields {
            guard let key = aliases[field] else { continue }
            guard amnezia[key] == nil else { throw WireGuardImportError.invalid }
            if AWGFields.flags.contains(key) && (raw == "1" || raw == "0") {
                amnezia[key] = raw == "1" ? "true" : "false"
            } else {
                amnezia[key] = raw
            }
        }
        if amnezia["version"] == nil && !Set(amnezia.keys).isDisjoint(with: AWGFields.modern) {
            amnezia["version"] = "3"
        }
        if !amnezia.isEmpty {
            result["amnezia-wg-option"] = Node(amnezia.map { (Node($0.key), Node($0.value)) })
        }
        return (result, fields["dns"] == nil ? 0 : 1)
    }

    private static func peer(_ fields: Fields) throws -> [String: Node] {
        let known: Set<String> = ["endpoint", "publickey", "presharedkey", "allowedips", "persistentkeepalive"]
        guard Set(fields.keys).isSubset(of: known),
              let endpoint = fields["endpoint"], let split = endpoint.lastIndex(of: ":"),
              let key = fields["publickey"], let allowed = fields["allowedips"] else {
            throw WireGuardImportError.invalid
        }
        var server = endpoint[..<split]
        let port = String(endpoint[endpoint.index(after: split)...])
        if server.first == "[", server.last == "]" { server = server.dropFirst().dropLast() }
        var result: [String: Node] = [
            "type": Node("wireguard"), "name": Node("WireGuard peer"),
            "server": Node(String(server)), "port": Node(port),
            "public-key": Node(key), "allowed-ips": Node(commaSeparated(allowed).map { Node($0) }),
            "udp": Node("true")
        ]
        if let key = fields["presharedkey"] { result["pre-shared-key"] = Node(key) }
        if let interval = fields["persistentkeepalive"] { result["persistent-keepalive"] = Node(interval) }
        return result
    }

    private static func commaSeparated(_ value: String) -> [String] {
        value.split(separator: ",", omittingEmptySubsequences: false).map { $0.trimmingCharacters(in: .whitespaces) }
    }
}

enum WireGuardImportError: LocalizedError {
    case invalid

    var errorDescription: String? {
        "This format requires one Interface and one Peer. Commands and unrecognized options cannot be imported."
    }
}
