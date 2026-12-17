import Foundation

enum VLESSSubscription {
    static func decode(_ data: Data) throws -> MihomoImport {
        guard data.count <= MihomoImport.maxBytes, let source = String(data: data, encoding: .utf8) else {
            throw MihomoImportError.invalidYAML
        }
        let trimmed = source.trimmingCharacters(in: .whitespacesAndNewlines)
        let text: String
        if trimmed.hasPrefix("vless://") {
            text = trimmed
        } else {
            let compact = trimmed.filter { !$0.isWhitespace }
            let normalized = compact.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
            let padded = normalized + String(repeating: "=", count: (4 - normalized.utf8.count % 4) % 4)
            guard let decoded = Data(base64Encoded: padded), decoded.count <= MihomoImport.maxBytes,
                  let value = String(data: decoded, encoding: .utf8), value.hasPrefix("vless://") else {
                throw MihomoImportError.invalidYAML
            }
            text = value
        }

        let lines = text.split(whereSeparator: \.isNewline).filter { !$0.isEmpty }
        guard !lines.isEmpty, lines.count <= 128 else { throw MihomoImportError.missingProxies }
        var entries: [[String: Any]] = []
        for line in lines {
            guard let uri = URLComponents(string: String(line)), uri.scheme == "vless",
                  let uuid = uri.user, UUID(uuidString: uuid) != nil, uri.password == nil,
                  let host = uri.host, !host.isEmpty, let port = uri.port, (1...65535).contains(port),
                  uri.path.isEmpty, let query = uri.queryItems else { continue }
            let allowed = Set(["security", "type", "sni", "fp", "flow", "pbk", "sid", "path", "serviceName"])
            var values: [String: String] = [:]
            var valid = true
            for item in query {
                guard allowed.contains(item.name), values[item.name] == nil, let value = item.value, !value.isEmpty else {
                    valid = false
                    break
                }
                values[item.name] = value
            }
            guard valid, let security = values["security"], ["tls", "reality"].contains(security) else { continue }
            let network = values["type"] ?? "tcp"
            guard ["tcp", "ws", "grpc"].contains(network) else { continue }
            if security == "reality" && (values["pbk"] == nil || values["sni"] == nil) { continue }
            if security != "reality" && (values["pbk"] != nil || values["sid"] != nil) { continue }
            if network != "ws" && values["path"] != nil { continue }
            if network != "grpc" && values["serviceName"] != nil { continue }
            var item: [String: Any] = ["name": uri.fragment?.isEmpty == false ? uri.fragment! : host,
                                      "type": "vless", "server": host, "port": port, "uuid": uuid,
                                      "tls": true, "network": network]
            if let value = values["sni"] { item["servername"] = value }
            if let value = values["fp"] { item["client-fingerprint"] = value }
            if let value = values["flow"] { item["flow"] = value }
            if let value = values["pbk"] {
                var reality = ["public-key": value]
                if let sid = values["sid"] { reality["short-id"] = sid }
                item["reality-opts"] = reality
            }
            if let value = values["path"] { item["ws-opts"] = ["path": value] }
            if let value = values["serviceName"] { item["grpc-opts"] = ["grpc-service-name": value] }
            entries.append(item)
        }
        guard !entries.isEmpty else { throw MihomoImportError.noSupportedNodes }
        let encoded = try JSONSerialization.data(withJSONObject: ["proxies": entries])
        let imported = try MihomoImport.decode(encoded)
        return MihomoImport(nodes: imported.nodes, rejected: lines.count - imported.nodes.count, omittedSections: 0)
    }
}
