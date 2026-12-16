import Foundation
import Yams
internal import CYaml

struct ImportedNode: Codable, Equatable, Identifiable {
    var id = UUID()
    let name: String
    let kind: Kind
    let server: String
    let port: Int
    let options: [String: Value]

    enum Kind: String, Codable {
        case vless, hysteria2
    }

    enum Value: Codable, Equatable {
        case text(String), flag(Bool), group([String: Value])

        var configValue: Any {
            switch self {
            case .text(let value): value
            case .flag(let value): value
            case .group(let value): value.mapValues(\.configValue)
            }
        }
    }

    func config(named localName: String) -> [String: Any] {
        var config = options.mapValues(\.configValue)
        config["name"] = localName
        config["type"] = kind.rawValue
        config["server"] = server
        config["port"] = port
        return config
    }
}

struct MihomoImport {
    static let maxBytes = 131_072
    let nodes: [ImportedNode]
    let rejected: Int
    let omittedSections: Int

    static func decode(_ source: Data) throws -> Self {
        guard source.count <= maxBytes else { throw MihomoImportError.tooLarge }
        guard let yaml = String(data: source, encoding: .utf8) else { throw MihomoImportError.invalidYAML }
        try preflight(source)
        let root: Node
        do {
            guard let node = try Yams.compose(yaml: yaml) else { throw MihomoImportError.invalidYAML }
            root = node
        } catch { throw MihomoImportError.invalidYAML }

        let document = try mapping(root)
        guard case .sequence(let proxies) = document["proxies"], !proxies.isEmpty, proxies.count <= 128 else {
            throw MihomoImportError.missingProxies
        }

        let nodes = proxies.compactMap { try? makeEndpoint($0) }
        guard !nodes.isEmpty else { throw MihomoImportError.noSupportedNodes }
        return Self(nodes: nodes, rejected: proxies.count - nodes.count, omittedSections: document.count - 1)
    }

    // Yams builds its tree recursively. Bound depth and forbid aliases at the event layer first.
    private static func preflight(_ source: Data) throws {
        try source.withUnsafeBytes { bytes in
            var parser = yaml_parser_t()
            guard let start = bytes.bindMemory(to: UInt8.self).baseAddress,
                  yaml_parser_initialize(&parser) != 0 else { throw MihomoImportError.invalidYAML }
            defer { yaml_parser_delete(&parser) }
            yaml_parser_set_input_string(&parser, start, bytes.count)
            var depth = 0
            var documents = 0
            for _ in 0..<12_000 {
                var event = yaml_event_t()
                guard yaml_parser_parse(&parser, &event) != 0 else { throw MihomoImportError.invalidYAML }
                defer { yaml_event_delete(&event) }
                if event.type == YAML_STREAM_END_EVENT { return }
                switch event.type {
                case YAML_DOCUMENT_START_EVENT:
                    documents += 1
                    guard documents == 1 else { throw MihomoImportError.invalidYAML }
                case YAML_SEQUENCE_START_EVENT:
                    depth += 1
                    guard event.data.sequence_start.anchor == nil else { throw MihomoImportError.unsupportedStructure }
                case YAML_MAPPING_START_EVENT:
                    depth += 1
                    guard event.data.mapping_start.anchor == nil else { throw MihomoImportError.unsupportedStructure }
                case YAML_SEQUENCE_END_EVENT, YAML_MAPPING_END_EVENT:
                    depth -= 1
                case YAML_ALIAS_EVENT:
                    throw MihomoImportError.unsupportedStructure
                case YAML_SCALAR_EVENT:
                    guard event.data.scalar.anchor == nil else { throw MihomoImportError.unsupportedStructure }
                default:
                    break
                }
                guard depth <= 12 else { throw MihomoImportError.unsupportedStructure }
            }
            throw MihomoImportError.unsupportedStructure
        }
    }

    private static func mapping(_ node: Node?) throws -> [String: Node] {
        guard case .mapping(let pairs) = node else { throw MihomoImportError.unsupportedStructure }
        var values: [String: Node] = [:]
        for (key, value) in pairs {
            guard let name = key.string, values[name] == nil else { throw MihomoImportError.unsupportedStructure }
            values[name] = value
        }
        return values
    }

    private static func makeEndpoint(_ node: Node) throws -> ImportedNode {
        let fields = try mapping(node)
        guard let kind = fields["type"]?.string.flatMap(ImportedNode.Kind.init(rawValue:)),
              let name = fields["name"]?.string, isPlain(name, max: 80),
              let server = fields["server"]?.string, isAddress(server),
              let port = fields["port"]?.int, (1...65535).contains(port) else {
            throw MihomoImportError.unsupportedNode
        }
        let options: [String: ImportedNode.Value]
        switch kind {
        case .vless: options = try vless(fields)
        case .hysteria2: options = try hysteria2(fields)
        }
        return ImportedNode(name: name, kind: kind, server: server, port: port, options: options)
    }

    private static let common: Set<String> = ["name", "type", "server", "port", "skip-cert-verify"]

    private static func vless(_ fields: [String: Node]) throws -> [String: ImportedNode.Value] {
        let supported = common.union(["uuid", "udp", "tls", "servername", "flow", "client-fingerprint",
                                      "network", "reality-opts", "ws-opts", "grpc-opts"])
        try checkKeys(fields, allowed: supported)
        guard let uuid = fields["uuid"]?.string, UUID(uuidString: uuid) != nil,
              fields["tls"]?.bool == true else { throw MihomoImportError.unsupportedNode }
        let network = fields["network"]?.string ?? "tcp"
        guard ["tcp", "ws", "grpc"].contains(network) else { throw MihomoImportError.unsupportedNode }
        var options: [String: ImportedNode.Value] = [
            "uuid": .text(uuid), "tls": .flag(true), "network": .text(network)
        ]
        if let udp = fields["udp"] {
            guard let enabled = udp.bool else { throw MihomoImportError.unsupportedNode }
            options["udp"] = .flag(enabled)
        }
        try copyText(["servername", "client-fingerprint", "flow"], from: fields, to: &options)
        try copyGroup("reality-opts", keys: ["public-key", "short-id"], from: fields, to: &options)
        if fields["ws-opts"] != nil {
            guard network == "ws" else { throw MihomoImportError.unsupportedNode }
            try copyGroup("ws-opts", keys: ["path"], from: fields, to: &options)
        }
        if fields["grpc-opts"] != nil {
            guard network == "grpc" else { throw MihomoImportError.unsupportedNode }
            try copyGroup("grpc-opts", keys: ["grpc-service-name"], from: fields, to: &options)
        }
        return options
    }

    private static func hysteria2(_ fields: [String: Node]) throws -> [String: ImportedNode.Value] {
        try checkKeys(fields, allowed: common.union(["password", "sni", "obfs", "obfs-password"]))
        guard let password = fields["password"]?.string, isPlain(password, max: 1024) else {
            throw MihomoImportError.unsupportedNode
        }
        guard (fields["obfs"] == nil && fields["obfs-password"] == nil) ||
                (fields["obfs"]?.string == "salamander" && fields["obfs-password"] != nil) else {
            throw MihomoImportError.unsupportedNode
        }
        var options: [String: ImportedNode.Value] = ["password": .text(password)]
        try copyText(["sni", "obfs", "obfs-password"], from: fields, to: &options)
        return options
    }

    private static func checkKeys(_ fields: [String: Node], allowed: Set<String>) throws {
        guard Set(fields.keys).isSubset(of: allowed),
              fields["skip-cert-verify"].map({ $0.bool == false }) ?? true else {
            throw MihomoImportError.unsupportedNode
        }
    }

    private static func copyText(_ keys: Set<String>, from fields: [String: Node],
                                 to result: inout [String: ImportedNode.Value]) throws {
        for key in keys {
            if let node = fields[key] {
                guard let value = node.string, isPlain(value, max: 1024) else { throw MihomoImportError.unsupportedNode }
                result[key] = .text(value)
            }
        }
    }

    private static func copyGroup(_ name: String, keys: Set<String>, from fields: [String: Node],
                                  to result: inout [String: ImportedNode.Value]) throws {
        guard let node = fields[name] else { return }
        let values = try mapping(node)
        guard Set(values.keys).isSubset(of: keys) else { throw MihomoImportError.unsupportedNode }
        var group: [String: ImportedNode.Value] = [:]
        try copyText(keys, from: values, to: &group)
        result[name] = .group(group)
    }

    private static func isPlain(_ value: String, max: Int) -> Bool {
        !value.isEmpty && value.utf8.count <= max && !value.unicodeScalars.contains {
            CharacterSet.controlCharacters.contains($0)
        }
    }

    private static func isAddress(_ value: String) -> Bool {
        guard !value.isEmpty, value.utf8.count <= 253 else { return false }
        if value.contains(":") {
            var address = in6_addr()
            return value.withCString { inet_pton(AF_INET6, $0, &address) } == 1
        }
        let hostname = value.hasSuffix(".") ? value.dropLast() : value[...]
        return hostname.split(separator: ".", omittingEmptySubsequences: false).allSatisfy { label in
            !label.isEmpty && label.utf8.count <= 63 && label.first != "-" && label.last != "-" &&
                label.utf8.allSatisfy { byte in
                    (48...57).contains(byte) || (65...90).contains(byte) || (97...122).contains(byte) || byte == 45
                }
        }
    }
}

enum MihomoImportError: LocalizedError {
    case tooLarge, invalidYAML, unsupportedStructure, missingProxies, noSupportedNodes, unsupportedNode

    var errorDescription: String? {
        switch self {
        case .tooLarge: "The file exceeds the 128 KB import limit."
        case .invalidYAML: "The file is not a valid single YAML document."
        case .unsupportedStructure: "Duplicate keys, aliases, anchors and deeply nested configurations are unsupported."
        case .missingProxies: "The file must contain between 1 and 128 entries in a proxies list."
        case .noSupportedNodes, .unsupportedNode:
            "No supported VLESS or Hysteria2 nodes were found. Check the Preview import formats in the README."
        }
    }
}
