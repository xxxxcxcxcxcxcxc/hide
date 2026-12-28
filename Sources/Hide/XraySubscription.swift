import Foundation

/// Extract compatible endpoint fields from Xray/Happ JSON. The provider's
/// routing selectors are projected separately. Provider listeners, scripts and resolver settings stay inactive.
enum XraySubscription {
    enum Failure: LocalizedError, Equatable {
        case deviceBindingRequired

        var errorDescription: String? {
            "The provider requires device binding before it will return usable servers."
        }
    }

    private typealias Object = [String: Any]

    static func decodeIfPresent(_ data: Data) throws -> MihomoImport? {
        guard data.count <= MihomoImport.maxBytes else { throw MihomoImportError.tooLarge }
        guard let root = try? JSONSerialization.jsonObject(with: data) else { return nil }
        let configs: [Object]
        if let object = root as? Object, object["outbounds"] != nil {
            configs = [object]
        } else if let array = root as? [Object], array.contains(where: { $0["outbounds"] != nil }) {
            configs = array
        } else {
            return nil
        }
        guard configs.count <= MihomoImport.maxEntries else { throw MihomoImportError.tooManyEntries }

        var nodes: [ImportedNode] = []
        var rejected = 0
        var omitted = 0
        var placeholders = 0
        for config in configs {
            let firstNode = nodes.count
            let remarks = ImportedNode.normalizedName(config["remarks"] as? String)
            omitted += config.keys.filter { $0 != "outbounds" && $0 != "remarks" }.count
            guard let outbounds = config["outbounds"] as? [Object] else {
                rejected += 1
                continue
            }
            for outbound in outbounds {
                guard let kind = outbound["protocol"] as? String else {
                    rejected += 1
                    continue
                }
                guard kind == "vless" else {
                    if ["freedom", "blackhole", "dns"].contains(kind) { omitted += 1 }
                    else { rejected += 1 }
                    continue
                }
                guard let settings = outbound["settings"] as? Object else {
                    rejected += 1
                    continue
                }
                let endpoints = credentials(settings)
                if endpoints.isEmpty { rejected += 1 }
                for (server, user) in endpoints {
                    if isPlaceholder(server, user: user) {
                        placeholders += 1
                        rejected += 1
                        continue
                    }
                    let tag = ImportedNode.normalizedName(outbound["tag"] as? String)
                    let name = remarks ?? tag ?? "Imported VLESS"
                    guard let entry = proxy(outbound, server: server, user: user, name: name),
                          let encoded = try? JSONSerialization.data(withJSONObject: ["proxies": [entry]]),
                          var node = try? MihomoImport.decode(encoded).nodes.first else {
                        rejected += 1
                        continue
                    }
                    if nodes.contains(where: {
                        $0.kind == node.kind && $0.server == node.server && $0.port == node.port && $0.options == node.options
                    }) { continue }
                    node.sourceTag = tag
                    nodes.append(node)
                    guard nodes.count <= MihomoImport.maxEntries else { throw MihomoImportError.tooManyEntries }
                }
            }
            if let remarks, nodes.count - firstNode > 1 {
                let base = ImportedNode.normalizedName(remarks, limit: 150) ?? remarks
                for index in firstNode..<nodes.count {
                    nodes[index].name = "\(base) · \(index - firstNode + 1)"
                }
            }
        }
        if nodes.isEmpty {
            if placeholders > 0 { throw Failure.deviceBindingRequired }
            throw MihomoImportError.noSupportedNodes
        }
        return MihomoImport(nodes: nodes, rejected: rejected, omittedSections: omitted,
                            providerRouting: ProviderRoutingPolicy.xray(configs))
    }

    private static func credentials(_ settings: Object) -> [(Object, Object)] {
        if let servers = settings["vnext"] as? [Object] {
            return servers.flatMap { server in
                (server["users"] as? [Object] ?? []).map { (server, $0) }
            }
        }
        return settings["address"] == nil ? [] : [(settings, settings)]
    }

    private static func isPlaceholder(_ server: Object, user: Object) -> Bool {
        let address = server["address"] as? String
        let id = user["id"] as? String
        return (address == "0.0.0.0" || address == "::") &&
            id == "00000000-0000-0000-0000-000000000000"
    }

    private static func proxy(_ outbound: Object, server: Object, user: Object,
                              name: String) -> Object? {
        guard outbound["proxySettings"] == nil,
              let address = server["address"] as? String,
              address != "0.0.0.0", address != "::",
              let port = server["port"] as? NSNumber,
              let uuid = user["id"] as? String, UUID(uuidString: uuid) != nil,
              uuid != "00000000-0000-0000-0000-000000000000",
              user["encryption"] == nil || (user["encryption"] as? String) == "none",
              let stream = outbound["streamSettings"] as? Object,
              let security = stream["security"] as? String, ["tls", "reality"].contains(security) else { return nil }

        let transport = stream["network"] as? String ?? "tcp"
        let network = transport == "raw" ? "tcp" : transport
        guard ["tcp", "ws", "grpc", "xhttp"].contains(network) else { return nil }
        var entry: Object = ["name": name, "type": "vless",
                             "server": address, "port": port, "uuid": uuid.lowercased(),
                             "tls": true, "network": network, "udp": true, "packet-encoding": "xudp"]
        if let flow = user["flow"] as? String, !flow.isEmpty { entry["flow"] = flow }

        let tls = stream[security == "reality" ? "realitySettings" : "tlsSettings"] as? Object ?? [:]
        if tls["allowInsecure"] != nil && (tls["allowInsecure"] as? Bool) != false { return nil }
        if let sni = tls["serverName"] as? String, !sni.isEmpty { entry["servername"] = sni }
        if let fingerprint = tls["fingerprint"] as? String, !fingerprint.isEmpty {
            entry["client-fingerprint"] = fingerprint
        }
        if security == "reality" {
            guard let key = tls["publicKey"] as? String, !key.isEmpty,
                  let sni = tls["serverName"] as? String, !sni.isEmpty,
                  tls["spiderX"].map({ ($0 as? String) == "" || ($0 as? String) == "/" }) ?? true else { return nil }
            var reality = ["public-key": key]
            if let shortID = tls["shortId"] as? String, !shortID.isEmpty { reality["short-id"] = shortID }
            entry["reality-opts"] = reality
        }
        if let rawALPN = tls["alpn"] {
            guard let alpn = rawALPN as? [String],
                  alpn.allSatisfy({ ["h2", "http/1.1", "h3"].contains($0) }) else { return nil }
            if !alpn.isEmpty { entry["alpn"] = alpn }
        }

        switch network {
        case "tcp":
            let tcp = (stream["tcpSettings"] ?? stream["rawSettings"]) as? Object ?? [:]
            if let header = tcp["header"] as? Object, (header["type"] as? String) != "none" { return nil }
        case "ws":
            let ws = stream["wsSettings"] as? Object ?? [:]
            var options: Object = [:]
            if let path = ws["path"] as? String, !path.isEmpty { options["path"] = path }
            var host = ws["host"] as? String
            if let rawHeaders = ws["headers"] {
                guard let headers = rawHeaders as? Object, headers.count <= 1 else { return nil }
                if let (key, value) = headers.first {
                    guard key.lowercased() == "host", let header = value as? String,
                          !header.isEmpty, host == nil || host == "" || host == header else { return nil }
                    host = header
                }
            }
            if let host, !host.isEmpty { options["headers"] = ["Host": host] }
            if !options.isEmpty { entry["ws-opts"] = options }
        case "grpc":
            let grpc = stream["grpcSettings"] as? Object ?? [:]
            if (grpc["multiMode"] as? Bool) == true || (grpc["authority"] as? String)?.isEmpty == false { return nil }
            if let service = grpc["serviceName"] as? String, !service.isEmpty {
                entry["grpc-opts"] = ["grpc-service-name": service]
            }
        case "xhttp":
            guard let xhttp = stream["xhttpSettings"] as? Object,
                  Set(xhttp.keys).isSubset(of: ["host", "path", "mode", "extra"]) else { return nil }
            if let extra = xhttp["extra"] {
                guard let fields = extra as? Object, fields.isEmpty else { return nil }
            }
            var options: [String: String] = [:]
            for key in ["host", "path", "mode"] {
                if let raw = xhttp[key] {
                    guard let value = raw as? String else { return nil }
                    if !value.isEmpty { options[key] = value }
                }
            }
            if let mode = options["mode"], !["auto", "stream-up", "stream-one", "packet-up"].contains(mode) { return nil }
            if !options.isEmpty { entry["xhttp-opts"] = options }
        default:
            return nil
        }
        return entry
    }
}
