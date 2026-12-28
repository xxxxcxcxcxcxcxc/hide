import Foundation

enum ProxyLinkSubscription {
    static func decode(_ data: Data) throws -> MihomoImport {
        guard data.count <= MihomoImport.maxBytes else { throw MihomoImportError.tooLarge }
        guard let source = String(data: data, encoding: .utf8) else {
            throw MihomoImportError.invalidYAML
        }
        let trimmed = source.trimmingCharacters(in: .whitespacesAndNewlines.union(CharacterSet(charactersIn: "\u{feff}")))
        let text: String
        if trimmed.contains("://") {
            text = trimmed
        } else {
            let compact = trimmed.filter { !$0.isWhitespace }
            let normalized = compact.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
            let padded = normalized + String(repeating: "=", count: (4 - normalized.utf8.count % 4) % 4)
            guard let decoded = Data(base64Encoded: padded), decoded.count <= MihomoImport.maxBytes,
                  let value = String(data: decoded, encoding: .utf8) else {
                throw MihomoImportError.invalidYAML
            }
            text = value
        }

        let lines = text.split(whereSeparator: \.isNewline).map {
            $0.trimmingCharacters(in: .whitespacesAndNewlines.union(CharacterSet(charactersIn: "\u{feff}")))
        }.filter { !$0.isEmpty }
        let routingLinks = lines.filter { $0.hasPrefix("happ://routing/") }
        let proxyLines = lines.filter { !$0.hasPrefix("happ://routing/") }
        guard proxyLines.count <= MihomoImport.maxEntries else { throw MihomoImportError.tooManyEntries }
        guard !proxyLines.isEmpty, routingLinks.count <= 4 else { throw MihomoImportError.missingProxies }
        let routingPolicies = routingLinks.compactMap(ProviderRoutingPolicy.happ)
        // Independent profiles cannot be merged without changing their rule priorities.
        let routing = routingPolicies.first.flatMap { first in
            routingPolicies.allSatisfy { $0 == first } ? first : nil
        }
        var entries: [[String: Any]] = []
        for line in proxyLines {
            guard let uri = URLComponents(string: line), let scheme = uri.scheme?.lowercased(),
                  let host = uri.host, !host.isEmpty, uri.path.isEmpty || uri.path == "/" else { continue }
            let entry: [String: Any]?
            switch scheme {
            case "vless": entry = vless(uri, host: host)
            case "hysteria2", "hy2": entry = hysteria(uri, host: host)
            default: entry = nil
            }
            if let entry { entries.append(entry) }
        }
        guard !entries.isEmpty else { throw MihomoImportError.noSupportedNodes }
        let encoded = try JSONSerialization.data(withJSONObject: ["proxies": entries])
        let imported = try MihomoImport.decode(encoded)
        return MihomoImport(nodes: imported.nodes, rejected: proxyLines.count - imported.nodes.count,
                            omittedSections: routingLinks.count - (routing == nil ? 0 : routingLinks.count), providerRouting: routing)
    }

    private static func parameters(_ uri: URLComponents, allowed: Set<String>) -> [String: String]? {
        var values: [String: String] = [:]
        for item in uri.queryItems ?? [] {
            guard allowed.contains(item.name), values[item.name] == nil, let value = item.value else { return nil }
            values[item.name] = value
        }
        for key in ["insecure", "allowInsecure"] {
            if let value = values[key], value != "0", value.lowercased() != "false" { return nil }
        }
        return values
    }

    private static func title(_ uri: URLComponents, host: String) -> String {
        guard let fragment = uri.percentEncodedFragment else { return host }
        let parts = fragment.split(separator: "?", maxSplits: 1, omittingEmptySubsequences: false)
        let encodedTitle = parts.count == 2 && parts[1].contains("=") ? String(parts[0]) : fragment
        return ImportedNode.normalizedName(encodedTitle.removingPercentEncoding) ?? host
    }

    private static func vless(_ uri: URLComponents, host: String) -> [String: Any]? {
        let allowed: Set<String> = ["security", "type", "sni", "fp", "flow", "pbk", "sid", "path", "serviceName",
                                    "encryption", "headerType", "host", "spx", "packetEncoding", "insecure", "allowInsecure"]
        guard let uuid = uri.user, UUID(uuidString: uuid) != nil, uri.password == nil,
              let port = uri.port, (1...65535).contains(port),
              let values = parameters(uri, allowed: allowed),
              let security = values["security"], ["tls", "reality"].contains(security),
              values["encryption"].map({ $0 == "none" }) ?? true,
              values["headerType"].map({ $0 == "none" }) ?? true,
              values["spx"].map({ $0.isEmpty || $0 == "/" }) ?? true else { return nil }
        let transport = values["type"] ?? "tcp"
        let network = transport == "raw" ? "tcp" : transport
        guard ["tcp", "ws", "grpc"].contains(network) else { return nil }
        if security == "reality" && (values["pbk"]?.isEmpty != false || values["sni"]?.isEmpty != false) { return nil }
        if security != "reality" && (values["pbk"] != nil || values["sid"] != nil || values["spx"] != nil) { return nil }
        if values["host"]?.isEmpty == false { return nil }
        if network != "ws", let path = values["path"], !path.isEmpty, !(network == "tcp" && path == "/") { return nil }
        if network != "grpc" && values["serviceName"]?.isEmpty == false { return nil }
        var item: [String: Any] = ["name": title(uri, host: host),
                                  "type": "vless", "server": host, "port": port, "uuid": uuid,
                                  "tls": true, "network": network, "udp": true]
        if let encoding = values["packetEncoding"] {
            guard ["xudp", "packetaddr", "", "none"].contains(encoding) else { return nil }
            item["packet-encoding"] = encoding == "none" ? "" : encoding
        }
        if let value = values["sni"], !value.isEmpty { item["servername"] = value }
        if let value = values["fp"], !value.isEmpty { item["client-fingerprint"] = value }
        if let value = values["flow"], !value.isEmpty { item["flow"] = value }
        if let value = values["pbk"] {
            var reality = ["public-key": value]
            if let sid = values["sid"], !sid.isEmpty { reality["short-id"] = sid }
            item["reality-opts"] = reality
        }
        if network == "ws", let value = values["path"], !value.isEmpty { item["ws-opts"] = ["path": value] }
        if let value = values["serviceName"], !value.isEmpty { item["grpc-opts"] = ["grpc-service-name": value] }
        return item
    }

    private static func hysteria(_ uri: URLComponents, host: String) -> [String: Any]? {
        let port = uri.port ?? 443
        guard (1...65535).contains(port), let user = uri.user, !user.isEmpty,
              let values = parameters(uri, allowed: ["sni", "obfs", "obfs-password", "insecure", "allowInsecure"]) else { return nil }
        let password = uri.password.map { user + ":" + $0 } ?? user
        var item: [String: Any] = ["name": title(uri, host: host),
                                  "type": "hysteria2", "server": host, "port": port, "password": password]
        if let sni = values["sni"], !sni.isEmpty { item["sni"] = sni }
        if let obfs = values["obfs"] { item["obfs"] = obfs }
        if let secret = values["obfs-password"] { item["obfs-password"] = secret }
        return item
    }
}
