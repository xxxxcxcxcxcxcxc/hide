import Foundation
import HideEngine
import Darwin

/// A one-shot DoH query for an imported server. No resolver cache or system fallback.
struct ServerDNS {
    enum Failure: Error { case invalid, missingBootstrap, noAnswer }
    enum Record: UInt8 { case a = 1, aaaa = 28 }
    let type: Record
    let question: [UInt8]
    let url: URL

    init(host: String, type: Record, resolver: ProtectedDNS) throws {
        let name = host.lowercased()
        guard name.utf8.count <= 253 else { throw Failure.invalid }
        var question = [UInt8]()
        for label in name.split(separator: ".", omittingEmptySubsequences: false) {
            guard (1...63).contains(label.utf8.count), !label.hasPrefix("-"), !label.hasSuffix("-"),
                  label.utf8.allSatisfy({ (97...122).contains($0) || (48...57).contains($0) || $0 == 45 })
            else { throw Failure.invalid }
            question += [UInt8(label.utf8.count)] + label.utf8
        }
        question += [0, 0, type.rawValue, 0, 1]
        let header: [UInt8] = [0,0, 1,0, 0,1, 0,0, 0,0, 0,0]
        let query = Data(header + question).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
        guard let parts = URLComponents(string: resolver.address),
              parts.queryItems?.contains(where: { $0.name.lowercased() == "dns" }) != true,
              let url = URL(string: resolver.address + (parts.query == nil ? "?" : "&") + "dns=" + query)
        else { throw Failure.invalid }
        self.url = url
        self.question = question
        self.type = type
    }

    func addresses(_ data: Data) throws -> [String] {
        let bytes = [UInt8](data)
        let start = 12 + question.count
        guard (start...65535).contains(bytes.count), bytes.prefix(2) == [0, 0],
              bytes[2] & 0xfa == 0x80, bytes[3] & 0x4f == 0, bytes[4] == 0, bytes[5] == 1,
              bytes[12..<start].elementsEqual(question) else { throw Failure.invalid }
        func word(_ i: Int) -> Int { Int(bytes[i]) * 256 + Int(bytes[i+1]) }
        let count = word(6)
        guard count <= 128 else { throw Failure.invalid }
        func name(_ offset: inout Int) throws -> String {
            var labels = [String]()
            var cursor = offset
            var jumped = false
            for _ in 0..<128 {
                guard cursor < bytes.count else { throw Failure.invalid }
                let length = Int(bytes[cursor])
                if length == 0 {
                    if !jumped { offset = cursor + 1 }
                    return labels.joined(separator: ".").lowercased()
                }
                if length >= 192 {
                    guard cursor + 1 < bytes.count else { throw Failure.invalid }
                    let pointer = word(cursor) & 0x3fff
                    guard pointer >= 12, pointer < cursor else { throw Failure.invalid }
                    if !jumped { offset = cursor + 2 }
                    cursor = pointer
                    jumped = true
                    continue
                }
                guard length <= 63, cursor + length < bytes.count,
                      let label = String(bytes: bytes[(cursor+1)...(cursor+length)], encoding: .ascii),
                      !label.contains(".") else { throw Failure.invalid }
                labels.append(label)
                cursor += length + 1
            }
            throw Failure.invalid
        }
        var index = 12
        var owner = try name(&index)
        index = start
        var result = [String]()
        for _ in 0..<count {
            let record = try name(&index)
            guard index + 10 <= bytes.count else { throw Failure.invalid }
            let kind = word(index), cls = word(index+2), length = word(index+8)
            index += 10
            let end = index + length
            guard end <= bytes.count else { throw Failure.invalid }
            defer { index = end }
            guard record == owner, cls == 1 else { continue }
            if kind == 5 {
                guard result.isEmpty else { throw Failure.invalid }
                owner = try name(&index)
                guard index == end else { throw Failure.invalid }
            } else if kind == Int(type.rawValue) {
                guard length == (type == .a ? 4 : 16) else { throw Failure.invalid }
                var text = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
                let address = bytes.withUnsafeBytes { raw -> String? in
                    guard let ip = inet_ntop(type == .a ? AF_INET : AF_INET6,
                                             raw.baseAddress?.advanced(by: index), &text,
                                             socklen_t(INET6_ADDRSTRLEN)) else { return nil }
                    return String(cString: ip)
                }
                guard let address else { throw Failure.invalid }
                result.append(address)
            }
        }
        return result
    }
}

extension ServerDNS {
    static func resolveForConnection(host: String, resolver: CustomDNS, candidates: VPNCandidates,
                                     engine: URL, allowBootstrap: Bool, bootstrap: Bootstrap? = nil) async throws -> String {
        do {
            return try await resolve(host: host, resolver: resolver, candidates: candidates, engine: engine, bootstrap: bootstrap)
        } catch Failure.missingBootstrap where allowBootstrap {
            // Only initial carrier hostname resolution may use the current network.
            // A failed TLS request or failed VPN resolver never triggers this path.
            return try await resolveOnCurrentNetwork(host: host, resolver: resolver)
        }
    }

    private final class NoRedirects: NSObject, URLSessionTaskDelegate {
        func urlSession(_ session: URLSession, task: URLSessionTask,
                        willPerformHTTPRedirection response: HTTPURLResponse,
                        newRequest request: URLRequest,
                        completionHandler: @escaping @Sendable (URLRequest?) -> Void) {
            completionHandler(nil)
        }
    }

    static func resolveOnCurrentNetwork(host: String, resolver: CustomDNS) async throws -> String {
        guard ProtectedDNS.supports(resolver.address) else { throw Failure.invalid }
        let dns = try ProtectedDNS(address: resolver.address, outbound: Route.tor.rawValue)
        let settings = URLSessionConfiguration.ephemeral
        settings.httpShouldSetCookies = false
        settings.httpCookieStorage = nil
        settings.urlCredentialStorage = nil
        settings.urlCache = nil
        settings.timeoutIntervalForResource = 10
        let session = URLSession(configuration: settings, delegate: NoRedirects(), delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        for type in [Record.a, .aaaa] {
            try Task.checkCancellation()
            let query = try ServerDNS(host: host, type: type, resolver: dns)
            var request = URLRequest(url: query.url)
            request.setValue("application/dns-message", forHTTPHeaderField: "Accept")
            let (bytes, response) = try await session.bytes(for: request)
            guard let http = response as? HTTPURLResponse, http.statusCode == 200,
                  http.mimeType == "application/dns-message" else { throw Failure.invalid }
            var data = Data()
            for try await byte in bytes {
                guard data.count < 65_535 else { throw Failure.invalid }
                data.append(byte)
            }
            for address in try query.addresses(data).prefix(8) {
                do {
                    let route = try await TransportRoute.lookup(address)
                    if PacketFilterPolicy.supportsUplink(route.interface) { return address }
                } catch TransportRoute.Failure.unavailable { continue }
            }
        }
        throw Failure.noAnswer
    }

    /// Share the numeric DNS carriers across all hostname lookups in a scan.
    struct Bootstrap: Sendable {
        let runtime: MihomoTorUpstreamRuntime
        let probes: [UUID: VPNServerHealth.Probe]
    }

    private static func numericPool(_ candidates: VPNCandidates) -> VPNCandidates {
        VPNCandidates(nodes: candidates.nodes.filter {
            TransportRoute.isNumeric($0.server) && (candidates.preferences.tcp == nil || candidates.preferences.tcp == $0.id)
        })
    }

    static func startBootstrap(candidates: VPNCandidates, engine: URL) async throws -> Bootstrap? {
        var probes = [VPNServerHealth.Probe]()
        for node in numericPool(candidates).nodes {
            let route: TransportRoute
            do { route = try await TransportRoute.lookup(node.server) }
            catch TransportRoute.Failure.unavailable { continue }
            guard PacketFilterPolicy.supportsUplink(route.interface) else { continue }
            let request = VPNServerHealth.Request(node: node, tcp: true, udp: false)
            probes.append(.init(request: request, node: node, route: route, port: try LocalListenerPort.reserve()))
        }
        guard !probes.isEmpty else { return nil }
        let runtime = try MihomoTorUpstreamRuntime(scan: probes, target: nil)
        try await runtime.launch(binary: engine)
        return Bootstrap(runtime: runtime, probes: Dictionary(uniqueKeysWithValues: probes.map { ($0.node.id, $0) }))
    }

    static func resolve(host: String, resolver: CustomDNS, candidates: VPNCandidates,
                        engine: URL, bootstrap: Bootstrap? = nil) async throws -> String {
        let pool = numericPool(candidates)
        guard !pool.nodes.isEmpty else { throw Failure.missingBootstrap }
        let result = try await pool.firstSuccess(for: .tcp, selected: nil, limit: pool.nodes.count) { node -> String? in
            let dns = try ProtectedDNS(address: resolver.address, outbound: VPNSelection.server(node).outbound)
            let route: TransportRoute
            let runtime: MihomoTorUpstreamRuntime
            let port: UInt16
            if let bootstrap {
                guard let probe = bootstrap.probes[node.id] else { return nil }
                route = probe.route
                runtime = bootstrap.runtime
                port = probe.port
            } else {
                do { route = try await TransportRoute.lookup(node.server) }
                catch TransportRoute.Failure.unavailable { return nil }
                guard PacketFilterPolicy.supportsUplink(route.interface) else { return nil }
                port = try LocalListenerPort.reserve()
                runtime = try MihomoTorUpstreamRuntime(probeNode: node, port: port, route: route)
                try await runtime.launch(binary: engine)
            }
            do {
                for type in [Record.a, .aaaa] {
                    let query = try ServerDNS(host: host, type: type, resolver: dns)
                    let data = try await SubscriptionDownload.request(
                        url: query.url, port: port, username: runtime.username, password: runtime.password,
                        dnsMessage: true, isRunning: { await runtime.isRunning })
                    for address in try query.addresses(data).prefix(8) {
                        do {
                            let path = try await TransportRoute.lookup(address)
                            guard PacketFilterPolicy.supportsUplink(path.interface) else { continue }
                        } catch TransportRoute.Failure.unavailable { continue }
                        if bootstrap == nil { try await runtime.stop() }
                        guard try await TransportRoute.lookup(node.server) == route else {
                            throw TransportRoute.Failure.changed
                        }
                        return address
                    }
                }
                if bootstrap == nil { try await runtime.stop() }
                return nil
            } catch {
                if bootstrap == nil { try await runtime.stop() }
                throw error
            }
        }
        guard let result else { throw Failure.noAnswer }
        return result.value
    }
}

extension ImportedNode {
    /// Retain the logical TLS and WebSocket host when dialing a numeric address.
    func pinningServer(to address: String) throws -> Self {
        guard TransportRoute.isNumeric(address) else { throw ServerDNS.Failure.invalid }
        var values = options
        switch kind {
        case .vless:
            if values["servername"] == nil { values["servername"] = .text(server) }
            if values["network"] == .text("ws") {
                var ws: [String: Value] = [:]
                if case .group(let existing) = values["ws-opts"] { ws = existing }
                if ws["headers"] == nil { ws["headers"] = .group(["Host": .text(server)]) }
                values["ws-opts"] = .group(ws)
            }
        case .hysteria2:
            if values["sni"] == nil { values["sni"] = .text(server) }
        case .wireguard: break
        }
        return Self(id: id, name: name, kind: kind, server: address, port: port, options: values, sourceTag: sourceTag)
    }
}

extension ServerDNS {
    /// Keep the original URL for TLS and HTTP. Only the SOCKS destination changes.
    static func connectionOverride(url: URL, resolver: ProtectedDNS?, port: UInt16,
                                   username: String, password: String, certificateAuthority: URL?,
                                   isRunning: @Sendable () async -> Bool) async throws -> String {
        guard let resolver else { return "" }
        guard let host = url.host, !host.isEmpty else { throw Failure.invalid }
        if TransportRoute.isNumeric(host) { return "" }
        if host.first == "[", host.last == "]", TransportRoute.isNumeric(String(host.dropFirst().dropLast())) {
            return ""
        }
        for type in [Record.a, .aaaa] {
            let query = try ServerDNS(host: host, type: type, resolver: resolver)
            let data = try await SubscriptionDownload.request(
                url: query.url, port: port, username: username, password: password,
                certificateAuthority: certificateAuthority, dnsMessage: true, isRunning: isRunning)
            if let address = try query.addresses(data).first {
                let target = type == .aaaa ? "[\(address)]" : address
                return "\nconnect-to = \"::\(target):\""
            }
        }
        throw Failure.noAnswer
    }
}

extension VPNCandidates {
    /// A manual choice never borrows another provider for bootstrap DNS.
    func withServerRoute<Value: Sendable>(
        node: ImportedNode, selected: UUID?, resolver: CustomDNS?, engine: URL,
        allowBootstrap: Bool = false, lookup: (String) async throws -> TransportRoute = TransportRoute.lookup,
        isolation: isolated (any Actor)? = #isolation,
        perform: (ImportedNode, TransportRoute?) async throws -> Value?
    ) async throws -> Value? {
        guard selected == nil || selected == node.id else { throw ServerDNS.Failure.invalid }
        var pinned = node
        if let resolver {
            guard ProtectedDNS.supports(resolver.address) else { throw ServerDNS.Failure.invalid }
            if !TransportRoute.isNumeric(node.server) {
                guard selected == nil || allowBootstrap else { throw ServerDNS.Failure.missingBootstrap }
                let ip = try await ServerDNS.resolveForConnection(host: node.server, resolver: resolver,
                    candidates: self, engine: engine, allowBootstrap: allowBootstrap)
                pinned = try node.pinningServer(to: ip)
            }
        }
        guard TransportRoute.isNumeric(pinned.server) else { return try await perform(pinned, nil) }
        let route: TransportRoute
        do { route = try await lookup(pinned.server) }
        catch TransportRoute.Failure.unavailable { return nil }
        guard PacketFilterPolicy.supportsUplink(route.interface) else { return nil }
        try Task.checkCancellation()
        let value = try await perform(pinned, route)
        try Task.checkCancellation()
        guard try await lookup(pinned.server) == route else { throw TransportRoute.Failure.changed }
        return value
    }
}
