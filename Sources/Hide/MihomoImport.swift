import Foundation
import Yams
internal import CYaml

/// Shared allowlist for the Mihomo and single-peer configuration importers.
enum AWGFields {
    static let aliases: [String: String] = {
        var aliases = Dictionary(uniqueKeysWithValues: AWGFields.all.map { ($0, $0) })
        for name in AWGFields.modern {
            aliases[name.replacingOccurrences(of: "-", with: "")] = name
            aliases[name.replacingOccurrences(of: "-", with: "_")] = name
        }
        return aliases
    }()
    static let sizes: Set<String> = ["jmin", "jmax", "s1", "s2", "s3", "s4"]
    static let flags: Set<String> = ["random-trailers", "disable-cookies"]
    static let modern = flags.union(["header-protection-key", "content-padding-addition",
        "rekey-after-time", "rekey-timeout", "reject-after-time", "keepalive-timeout",
        "max-handshake-attempts"])
    static let legacy: Set<String> = ["j1", "j2", "j3", "itime"]
    static let text = modern.subtracting(flags).union(legacy.subtracting(["itime"]))
        .union(["h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4", "i5"])
    static let all = sizes.union(text).union(flags).union(["jc", "version", "itime"])
}

struct ImportedNode: Codable, Equatable, Identifiable, Sendable {
    var id = UUID()
    var name: String
    let kind: Kind
    let server: String
    let port: Int
    var options: [String: Value]
    var sourceTag: String? = nil

    static func normalizedName(_ value: String?, limit: Int = 160) -> String? {
        guard let value = value?.trimmingCharacters(in: .whitespacesAndNewlines), !value.isEmpty,
              !value.unicodeScalars.contains(where: {
                  CharacterSet.controlCharacters.contains($0) && $0.value != 0x200C && $0.value != 0x200D
              }) else { return nil }
        var title = ""
        for character in value {
            guard title.utf8.count + String(character).utf8.count <= limit else { break }
            title.append(character)
        }
        return title.isEmpty ? nil : title
    }

    static func merging(_ existing: [ImportedNode], with incoming: [ImportedNode],
                        replace: Bool = false) throws -> [ImportedNode] {
        var merged = replace ? [] : existing
        for node in incoming {
            func matches(_ other: ImportedNode) -> Bool {
                let sameName = other.name == node.name || node.sourceTag.map {
                    other.name == $0 || other.sourceTag == $0
                } == true
                guard sameName, other.kind == node.kind, other.server == node.server,
                      other.port == node.port else { return false }
                if node.kind == .vless {
                    var old = other.options, new = node.options
                    old["udp"] = nil; new["udp"] = nil
                    // Older Xray imports omitted the default XUDP encoding.
                    if old["packet-encoding"] == nil, new["packet-encoding"] == .text("xudp") {
                        old["packet-encoding"] = .text("xudp")
                    } else if new["packet-encoding"] == nil, old["packet-encoding"] == .text("xudp") {
                        new["packet-encoding"] = .text("xudp")
                    }
                    return old == new
                }
                return other.options == node.options
            }
            if let index = merged.firstIndex(where: matches) {
                if let tag = node.sourceTag {
                    merged[index].name = node.name
                    merged[index].sourceTag = tag
                }
                // An older URI import did not advertise UDP. Enable it for the next
                // network check, while keeping a deliberate local disable intact.
                if node.kind == .vless {
                    if merged[index].options["udp"] == nil, node.options["udp"] == .flag(true) {
                        merged[index].options["udp"] = .flag(true)
                    }
                    if merged[index].options["packet-encoding"] == nil, node.options["packet-encoding"] == .text("xudp") {
                        merged[index].options["packet-encoding"] = .text("xudp")
                    }
                }
                continue
            }
            var imported = node
            if replace, let prior = existing.first(where: matches) {
                imported.id = prior.id
                if node.kind == .vless {
                    if prior.options["udp"] == .flag(false) || node.options["udp"] == .flag(false) {
                        imported.options["udp"] = .flag(false)
                    } else if node.options["udp"] == nil {
                        imported.options["udp"] = prior.options["udp"]
                    }
                    if node.options["packet-encoding"] == nil {
                        imported.options["packet-encoding"] = prior.options["packet-encoding"]
                    }
                }
            }
            merged.append(imported)
        }
        guard merged.count <= MihomoImport.maxEntries else { throw MihomoImportError.tooManyEntries }
        return merged
    }

    enum Kind: String, Codable, Sendable {
        case vless, hysteria2, wireguard
    }

    enum Value: Codable, Equatable, Sendable {
        case text(String), flag(Bool), integer(Int), list([String]), group([String: Value])

        var configValue: Any {
            switch self {
            case .text(let value): value
            case .flag(let value): value
            case .integer(let value): value
            case .list(let value): value
            case .group(let value): value.mapValues(\.configValue)
            }
        }
    }

    var protocolName: String {
        switch kind {
        case .vless:
            let transport = (options["network"]?.configValue as? String ?? "tcp").uppercased()
            let security = options["reality-opts"] == nil ? "TLS" : "Reality"
            return "VLESS · \(transport) · \(security)"
        case .hysteria2: return "Hysteria2"
        case .wireguard: return options["amnezia-wg-option"] == nil ? "WireGuard" : "AmneziaWG"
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
    static let maxBytes = 32 * 1024 * 1024
    static let maxEntries = 512
    static let smallPayloadBytes = 128 * 1024
    let nodes: [ImportedNode]
    let rejected: Int
    let omittedSections: Int
    var providerRouting: ProviderRoutingPolicy? = nil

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
        guard case .sequence(let proxies) = document["proxies"], !proxies.isEmpty else {
            throw MihomoImportError.missingProxies
        }

        guard proxies.count <= maxEntries else { throw MihomoImportError.tooManyEntries }
        let nodes = proxies.compactMap { try? makeEndpoint($0) }
        guard !nodes.isEmpty else { throw MihomoImportError.noSupportedNodes }
        return Self(nodes: nodes, rejected: proxies.count - nodes.count, omittedSections: document.count - 1,
                    providerRouting: ProviderRoutingPolicy.mihomo(document))
    }

    // Yams builds its tree recursively. Bound depth and forbid aliases at the event layer first.
    static func preflight(_ source: Data) throws {
        try source.withUnsafeBytes { bytes in
            var parser = yaml_parser_t()
            guard let start = bytes.bindMemory(to: UInt8.self).baseAddress,
                  yaml_parser_initialize(&parser) != 0 else { throw MihomoImportError.invalidYAML }
            defer { yaml_parser_delete(&parser) }
            yaml_parser_set_input_string(&parser, start, bytes.count)
            var depth = 0
            var documents = 0
            for _ in 0..<65_536 {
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

    static func makeEndpoint(_ node: Node) throws -> ImportedNode {
        let fields = try mapping(node)
        guard let kind = fields["type"]?.string.flatMap(ImportedNode.Kind.init(rawValue:)),
              let name = ImportedNode.normalizedName(fields["name"]?.string),
              let server = fields["server"]?.string, isAddress(server),
              let port = fields["port"]?.int, (1...65535).contains(port) else {
            throw MihomoImportError.unsupportedNode
        }
        let options: [String: ImportedNode.Value]
        switch kind {
        case .vless: options = try vless(fields)
        case .hysteria2: options = try hysteria2(fields)
        case .wireguard: options = try wireguard(fields)
        }
        return ImportedNode(name: name, kind: kind, server: server, port: port, options: options)
    }

    private static let common: Set<String> = ["name", "type", "server", "port", "skip-cert-verify"]

    private static func vless(_ fields: [String: Node]) throws -> [String: ImportedNode.Value] {
        let supported = common.union(["uuid", "udp", "tls", "servername", "flow", "client-fingerprint",
                                      "network", "alpn", "packet-encoding", "reality-opts", "ws-opts", "grpc-opts", "xhttp-opts"])
        try checkKeys(fields, allowed: supported)
        guard let uuid = fields["uuid"]?.string, UUID(uuidString: uuid) != nil,
              fields["tls"]?.bool == true else { throw MihomoImportError.unsupportedNode }
        let network = fields["network"]?.string ?? "tcp"
        guard ["tcp", "ws", "grpc", "xhttp"].contains(network) else { throw MihomoImportError.unsupportedNode }
        var options: [String: ImportedNode.Value] = [
            "uuid": .text(uuid), "tls": .flag(true), "network": .text(network)
        ]
        if let udp = fields["udp"] {
            guard let enabled = udp.bool else { throw MihomoImportError.unsupportedNode }
            options["udp"] = .flag(enabled)
        }
        if let encoding = fields["packet-encoding"] {
            guard let value = encoding.string, ["", "xudp", "packetaddr"].contains(value) else {
                throw MihomoImportError.unsupportedNode
            }
            options["packet-encoding"] = .text(value)
        }
        if let alpn = fields["alpn"] {
            guard case .sequence(let sequence) = alpn, !sequence.isEmpty else { throw MihomoImportError.unsupportedNode }
            let values = sequence.compactMap(\.string)
            guard values.count == sequence.count, Set(values).count == values.count,
                  values.allSatisfy({ ["h2", "http/1.1", "h3"].contains($0) }),
                  !values.contains("h3") || (network == "xhttp" && values == ["h3"]) else {
                throw MihomoImportError.unsupportedNode
            }
            options["alpn"] = .list(values)
        }
        try copyText(["servername", "client-fingerprint", "flow"], from: fields, to: &options)
        try copyGroup("reality-opts", keys: ["public-key", "short-id"], from: fields, to: &options)
        if let websocket = fields["ws-opts"] {
            guard network == "ws" else { throw MihomoImportError.unsupportedNode }
            let values = try mapping(websocket)
            guard Set(values.keys).isSubset(of: ["path", "headers"]) else { throw MihomoImportError.unsupportedNode }
            var group: [String: ImportedNode.Value] = [:]
            try copyText(["path"], from: values, to: &group)
            if let headers = values["headers"] {
                let headerFields = try mapping(headers)
                guard Set(headerFields.keys).isSubset(of: ["Host"]) else { throw MihomoImportError.unsupportedNode }
                var imported: [String: ImportedNode.Value] = [:]
                try copyText(["Host"], from: headerFields, to: &imported)
                group["headers"] = .group(imported)
            }
            options["ws-opts"] = .group(group)
        }
        if fields["grpc-opts"] != nil {
            guard network == "grpc" else { throw MihomoImportError.unsupportedNode }
            try copyGroup("grpc-opts", keys: ["grpc-service-name"], from: fields, to: &options)
        }
        if let xhttp = fields["xhttp-opts"] {
            guard network == "xhttp" else { throw MihomoImportError.unsupportedNode }
            let values = try mapping(xhttp)
            if let mode = values["mode"] {
                guard let value = mode.string, ["auto", "stream-one", "stream-up", "packet-up"].contains(value) else {
                    throw MihomoImportError.unsupportedNode
                }
            }
            try copyGroup("xhttp-opts", keys: ["host", "path", "mode"], from: fields, to: &options)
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

    private static func wireguard(_ fields: [String: Node]) throws -> [String: ImportedNode.Value] {
        let allowed: Set<String> = ["name", "type", "server", "port", "ip", "ipv6", "private-key", "public-key",
                                    "pre-shared-key", "allowed-ips", "udp", "mtu",
                                    "persistent-keepalive", "amnezia-wg-option"]
        try checkKeys(fields, allowed: allowed)
        guard fields["ip"] != nil || fields["ipv6"] != nil else { throw MihomoImportError.unsupportedNode }
        var options: [String: ImportedNode.Value] = [:]
        for (field, family) in [("ip", AF_INET), ("ipv6", AF_INET6)] {
            if let node = fields[field] {
                guard let address = node.string, isIPPrefix(address, family: family) else {
                    throw MihomoImportError.unsupportedNode
                }
                options[field] = .text(address)
            }
        }
        for field in ["private-key", "public-key", "pre-shared-key"] {
            if field == "pre-shared-key" && fields[field] == nil { continue }
            guard let key = fields[field]?.string, Data(base64Encoded: key)?.count == 32 else {
                throw MihomoImportError.unsupportedNode
            }
            options[field] = .text(key)
        }
        if let node = fields["allowed-ips"] {
            guard case .sequence(let prefixes) = node, !prefixes.isEmpty, prefixes.count <= 64 else {
                throw MihomoImportError.unsupportedNode
            }
            let values = try prefixes.map {
                guard let value = $0.string, value.contains("/"),
                      isIPPrefix(value, family: value.contains(":") ? AF_INET6 : AF_INET) else {
                    throw MihomoImportError.unsupportedNode
                }
                return value
            }
            options["allowed-ips"] = .list(values)
        }
        if let node = fields["udp"] {
            guard let enabled = node.bool else { throw MihomoImportError.unsupportedNode }
            options["udp"] = .flag(enabled)
        }
        try copyInteger("mtu", range: 576...9000, from: fields, to: &options)
        try copyInteger("persistent-keepalive", range: 0...65535, from: fields, to: &options)
        if let node = fields["amnezia-wg-option"] {
            let amnezia = try mapping(node)
            let keys = Set(amnezia.keys)
            let version = amnezia["version"]?.int
            guard !keys.isEmpty, keys.isSubset(of: AWGFields.all),
                  version == 3 || keys.isDisjoint(with: AWGFields.modern),
                  (version ?? 1) == 1 || keys.isDisjoint(with: AWGFields.legacy) else {
                throw MihomoImportError.unsupportedNode
            }
            var projected: [String: ImportedNode.Value] = [:]
            try copyInteger("version", range: 1...3, from: amnezia, to: &projected)
            try copyInteger("jc", range: 0...128, from: amnezia, to: &projected)
            try copyInteger("itime", range: 0...Int.max, from: amnezia, to: &projected)
            for field in AWGFields.sizes {
                try copyInteger(field, range: 0...65535, from: amnezia, to: &projected)
            }
            if let min = amnezia["jmin"]?.int, let max = amnezia["jmax"]?.int, min > max {
                throw MihomoImportError.unsupportedNode
            }
            for field in AWGFields.flags where keys.contains(field) {
                guard let enabled = amnezia[field]?.bool else { throw MihomoImportError.unsupportedNode }
                projected[field] = .flag(enabled)
            }
            try copyText(AWGFields.text, from: amnezia, to: &projected)
            options["amnezia-wg-option"] = .group(projected)
        }
        return options
    }

    private static func copyInteger(_ key: String, range: ClosedRange<Int>, from fields: [String: Node],
                                    to result: inout [String: ImportedNode.Value]) throws {
        if let node = fields[key] {
            guard let value = node.int, range.contains(value) else { throw MihomoImportError.unsupportedNode }
            result[key] = .integer(value)
        }
    }

    private static func isIPPrefix(_ value: String, family: Int32) -> Bool {
        guard isPlain(value, max: 64) else { return false }
        let components = value.split(separator: "/", omittingEmptySubsequences: false)
        guard let address = components.first, components.count <= 2 else { return false }
        if components.count == 2 {
            guard let prefix = Int(components[1]), (0...(family == AF_INET ? 32 : 128)).contains(prefix) else {
                return false
            }
        }
        var buffer = in6_addr()
        return String(address).withCString { inet_pton(family, $0, &buffer) } == 1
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
    case tooLarge, smallPayloadTooLarge, tooManyEntries, invalidYAML, unsupportedStructure, missingProxies, noSupportedNodes, unsupportedNode

    var errorDescription: String? {
        switch self {
        case .tooLarge: "The server list exceeds 32 MiB."
        case .smallPayloadTooLarge: "The individual configuration exceeds 128 KiB."
        case .tooManyEntries: "A server list can contain up to 512 entries."
        case .invalidYAML: "The file is not a valid single YAML document."
        case .unsupportedStructure: "Duplicate keys, aliases, anchors and deeply nested configurations are unsupported."
        case .missingProxies: "The file must contain a nonempty proxies list."
        case .noSupportedNodes, .unsupportedNode:
            "No supported proxies were found. Check the supported import formats in the README."
        }
    }
}
