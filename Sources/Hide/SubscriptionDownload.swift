import HideEngine
import Darwin
import Foundation

enum SubscriptionDownload {
    struct Result: Sendable {
        let configuration: MihomoImport
        let usage: SubscriptionUsage?
    }

    struct Response {
        let data: Data
        let usage: SubscriptionUsage?
        let providerRouting: ProviderRoutingPolicy?
    }

    private static let maximumRedirects = 4
    private static let userAgent = "mihomo/1.19.35"
    private static let accept = "application/yaml, text/yaml, text/plain, application/json, */*"

    static func redirectTarget(_ location: String, from url: URL, device: SubscriptionDevice? = nil) throws -> URL {
        guard location.utf8.count <= 4096,
              !location.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains),
              let absolute = URL(string: location, relativeTo: url)?.absoluteURL else {
            throw SubscriptionDownloadError.invalidURL
        }
        let next = try validatedURL(absolute.absoluteString)
        if device != nil && (next.host?.lowercased() != url.host?.lowercased() || (next.port ?? 443) != (url.port ?? 443)) {
            throw SubscriptionDownloadError.deviceRedirect
        }
        if next.host?.lowercased() != url.host?.lowercased() {
            // A shortened link can move to another named HTTPS host, but not a local or numeric target.
            guard let host = next.host?.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: ".")),
                  host.contains("."), let suffix = host.split(separator: ".").last,
                  !["local", "localhost", "internal", "lan"].contains(String(suffix)),
                  !TransportRoute.isNumeric(host), suffix.contains(where: { $0.isLetter }) else {
                throw SubscriptionDownloadError.invalidURL
            }
        }
        return next
    }

    private final class NoRedirects: NSObject, URLSessionTaskDelegate {
        func urlSession(_ session: URLSession, task: URLSessionTask,
                        willPerformHTTPRedirection response: HTTPURLResponse,
                        newRequest request: URLRequest,
                        completionHandler: @escaping @Sendable (URLRequest?) -> Void) {
            completionHandler(nil)
        }
    }

    /// An explicit initial import is possible before any VPN node exists.
    /// Never call this as a fallback from a failed protected refresh.
    static func initialImport(address: String, device: SubscriptionDevice? = nil) async throws -> Result {
        var url = try validatedURL(address)
        let settings = URLSessionConfiguration.ephemeral
        settings.httpShouldSetCookies = false
        settings.httpCookieStorage = nil
        settings.urlCredentialStorage = nil
        settings.urlCache = nil
        settings.httpAdditionalHeaders = ["User-Agent": device == nil ? userAgent : SubscriptionDevice.userAgent, "Accept": accept]
        settings.timeoutIntervalForResource = 20
        let session = URLSession(configuration: settings, delegate: NoRedirects(), delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        var visited = Set<URL>()
        for hop in 0...maximumRedirects {
            guard visited.insert(url).inserted else { throw SubscriptionDownloadError.failed }
            var request = URLRequest(url: url)
            for (name, value) in device?.headers ?? [:] { request.setValue(value, forHTTPHeaderField: name) }
            let (bytes, response) = try await session.bytes(for: request)
            guard let http = response as? HTTPURLResponse else { throw SubscriptionDownloadError.failed }
            if [301, 302, 303, 307, 308].contains(http.statusCode) {
                guard hop < maximumRedirects, let location = http.value(forHTTPHeaderField: "Location") else {
                    throw SubscriptionDownloadError.failed
                }
                bytes.task.cancel()
                url = try redirectTarget(location, from: url, device: device)
                continue
            }
            guard http.statusCode == 200 else { throw SubscriptionDownloadError.httpStatus(http.statusCode) }
            guard http.expectedContentLength <= MihomoImport.maxBytes else { throw SubscriptionDownloadError.tooLarge }
            // The server can omit Content-Length or report a compressed size.
            // Count decoded bytes and never write the subscription to disk.
            var data = Data()
            if http.expectedContentLength > 0 { data.reserveCapacity(Int(http.expectedContentLength)) }
            var chunk = [UInt8]()
            chunk.reserveCapacity(32_768)
            for try await byte in bytes {
                guard data.count + chunk.count < MihomoImport.maxBytes else {
                    bytes.task.cancel()
                    throw SubscriptionDownloadError.tooLarge
                }
                chunk.append(byte)
                if chunk.count == 32_768 {
                    try Task.checkCancellation()
                    data.append(contentsOf: chunk)
                    chunk.removeAll(keepingCapacity: true)
                }
            }
            data.append(contentsOf: chunk)
            try Task.checkCancellation()
            let routing = http.value(forHTTPHeaderField: "Routing").flatMap(ProviderRoutingPolicy.happ)
            return try result(data: data, usage: SubscriptionUsage(header: http.value(forHTTPHeaderField: "Subscription-Userinfo")), routing: routing)
        }
        throw SubscriptionDownloadError.failed
    }

    static func fetch(address: String, node: ImportedNode, engine: URL,
                      route: TransportRoute?, resolver: CustomDNS?, device: SubscriptionDevice? = nil) async throws -> Result {
        let url = try validatedURL(address)
        let port = try LocalListenerPort.reserve()
        let dns = try resolver.map {
            try ProtectedDNS(address: $0.address, outbound: VPNSelection.server(node).outbound)
        }
        let runtime = try MihomoTorUpstreamRuntime(probeNode: node, port: port, route: route)
        try await runtime.launch(binary: engine)
        do {
            let response = try await requestResponse(url: url, port: runtime.port, username: runtime.username,
                                         password: runtime.password, resolver: dns, subscription: true, device: device, isRunning: { await runtime.isRunning })
            try await runtime.stop()
            return try result(data: response.data, usage: response.usage, routing: response.providerRouting)
        } catch {
            try await runtime.stop()
            throw error
        }
    }

    static func decode(_ data: Data) throws -> MihomoImport {
        guard data.count <= MihomoImport.maxBytes else { throw MihomoImportError.tooLarge }
        if data.drop(while: { [9, 10, 13, 32].contains($0) }).starts(with: "vpn://".utf8) {
            return try AmneziaLink.decode(data)
        }
        if let xray = try XraySubscription.decodeIfPresent(data) { return xray }
        do { return try MihomoImport.decode(data) }
        catch MihomoImportError.tooManyEntries { throw MihomoImportError.tooManyEntries }
        catch { return try ProxyLinkSubscription.decode(data) }
    }

    private static func result(data: Data, usage: SubscriptionUsage?, routing: ProviderRoutingPolicy?) throws -> Result {
        var configuration = try decode(data)
        // A body with supported rules has its own precedence. Use the Happ
        // routing header for link subscriptions or bodies without usable rules.
        if configuration.providerRouting?.rules.isEmpty != false, let routing {
            configuration.providerRouting = routing
        }
        return Result(configuration: configuration, usage: usage)
    }

    static func validatedURL(_ address: String) throws -> URL {
        let value = address.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !value.isEmpty, value.utf8.count <= 4096,
              !value.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains),
              let components = URLComponents(string: value), components.scheme?.lowercased() == "https",
              let host = components.host, !host.isEmpty,
              components.user == nil, components.password == nil, components.fragment == nil,
              components.port.map({ (1...65535).contains($0) }) ?? true,
              let url = components.url else {
            throw SubscriptionDownloadError.invalidURL
        }
        return url
    }

    /// This layer accepts an injected trust root only for local tests.
    static func request(url: URL, port: UInt16, username: String, password: String,
                        certificateAuthority: URL? = nil, dnsMessage: Bool = false,
                        resolver: ProtectedDNS? = nil, subscription: Bool = false, device: SubscriptionDevice? = nil,
                        isRunning: @Sendable () async -> Bool) async throws -> Data {
        try await requestResponse(url: url, port: port, username: username, password: password,
                                  certificateAuthority: certificateAuthority, dnsMessage: dnsMessage, resolver: resolver,
                                  subscription: subscription, device: device, isRunning: isRunning).data
    }

    static func requestResponse(url: URL, port: UInt16, username: String, password: String,
                                certificateAuthority: URL? = nil, dnsMessage: Bool = false,
                                resolver: ProtectedDNS? = nil, subscription: Bool = false, device: SubscriptionDevice? = nil,
                                isRunning: @Sendable () async -> Bool) async throws -> Response {
        guard device == nil || (subscription && !dnsMessage) else { throw SubscriptionDownloadError.failed }
        var next = url
        var visited = Set<URL>()
        for hop in 0...(subscription ? maximumRedirects : 0) {
            guard visited.insert(next).inserted else { throw SubscriptionDownloadError.failed }
            let response: (data: Data, redirect: String?, usage: SubscriptionUsage?, routing: ProviderRoutingPolicy?)
            do {
                response = try await requestOnce(url: next, port: port, username: username, password: password,
                                                 certificateAuthority: certificateAuthority, dnsMessage: dnsMessage,
                                                 resolver: resolver, subscription: subscription, device: device, isRunning: isRunning)
            } catch SubscriptionDownloadError.upstreamUnavailable where hop > 0 {
                throw SubscriptionDownloadError.failed
            }
            guard let redirect = response.redirect else {
                return Response(data: response.data, usage: response.usage, providerRouting: response.routing)
            }
            guard subscription, hop < maximumRedirects else { throw SubscriptionDownloadError.failed }
            next = try redirectTarget(redirect, from: next, device: device)
        }
        throw SubscriptionDownloadError.failed
    }

    private static func requestOnce(url: URL, port: UInt16, username: String, password: String,
                                    certificateAuthority: URL?, dnsMessage: Bool, resolver: ProtectedDNS?,
                                    subscription: Bool, device: SubscriptionDevice?, isRunning: @Sendable () async -> Bool) async throws -> (data: Data, redirect: String?, usage: SubscriptionUsage?, routing: ProviderRoutingPolicy?) {
        func escaped(_ value: String) -> String {
            value.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
        }
        var config = """
        url = "\(escaped(url.absoluteString))"
        proxy = "socks5h://127.0.0.1:\(port)"
        proxy-user = "\(username):\(password)"
        noproxy = ""
        globoff
        max-time = "20"
        connect-timeout = "5"
        write-out = "%{stderr}%{http_code}\(subscription ? "\\n%{redirect_url}\\n%header{subscription-userinfo}\\n%header{routing}" : "")"
        silent
        fail
        """
        if dnsMessage { config += "\nheader = \"Accept: application/dns-message\"" }
        if subscription {
            // curl decompresses into the bounded pipe, including chunked responses.
            config += "\ncompressed"
            config += "\nuser-agent = \"\(device == nil ? userAgent : SubscriptionDevice.userAgent)\"\nheader = \"Accept: \(accept)\""
            for (name, value) in device?.headers ?? [:] { config += "\nheader = \"\(name): \(escaped(value))\"" }
        }
        config += try await ServerDNS.connectionOverride(
            url: url, resolver: resolver, port: port, username: username, password: password,
            certificateAuthority: certificateAuthority, isRunning: isRunning)
        if let certificateAuthority {
            config += "\ncacert = \"\(escaped(certificateAuthority.path))\""
        }
        try Task.checkCancellation()
        let process = Process()
        let input = Pipe()
        let output = Pipe()
        let status = Pipe()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/curl")
        process.arguments = ["-q", "--config", "-"]
        process.environment = ["PATH": "/usr/bin:/bin"]
        process.standardInput = input
        process.standardOutput = output
        process.standardError = status

        try process.run()
        defer {
            try? input.fileHandleForWriting.close()
            try? output.fileHandleForReading.close()
            try? status.fileHandleForReading.close()
            if process.isRunning {
                _ = kill(process.processIdentifier, SIGKILL)
            }
        }
        try output.fileHandleForWriting.close()
        try status.fileHandleForWriting.close()
        try input.fileHandleForWriting.write(contentsOf: Data((config + "\n").utf8))
        try input.fileHandleForWriting.close()

        let deadline = ContinuousClock.now.advanced(by: .seconds(22))
        let descriptor = output.fileHandleForReading.fileDescriptor
        let statusDescriptor = status.fileHandleForReading.fileDescriptor
        guard fcntl(descriptor, F_SETFL, O_NONBLOCK) != -1,
              fcntl(statusDescriptor, F_SETFL, O_NONBLOCK) != -1 else { throw SubscriptionDownloadError.failed }
        let responseLimit = subscription ? MihomoImport.maxBytes : MihomoImport.smallPayloadBytes
        var body = Data()
        var httpData = Data()
        var buffer = [UInt8](repeating: 0, count: 32_768)
        func drainStatus() throws {
            while true {
                let count = read(statusDescriptor, &buffer, buffer.count)
                if count > 0 {
                    guard httpData.count + count <= 65_536 else { throw SubscriptionDownloadError.failed }
                    httpData.append(contentsOf: buffer.prefix(count))
                } else if count == 0 || errno == EAGAIN { return }
                else if errno != EINTR { throw SubscriptionDownloadError.failed }
            }
        }
        while true {
            try Task.checkCancellation()
            guard ContinuousClock.now < deadline, await isRunning() else { throw SubscriptionDownloadError.upstreamUnavailable }
            try drainStatus()
            let count = read(descriptor, &buffer, buffer.count)
            if count > 0 {
                guard body.count + count <= responseLimit else { throw SubscriptionDownloadError.tooLarge }
                body.append(contentsOf: buffer.prefix(count))
            } else if count == 0 {
                break
            } else if errno == EAGAIN || errno == EINTR {
                if errno == EAGAIN && !process.isRunning { break }
                try await Task.sleep(for: .milliseconds(subscription ? 2 : 25))
            } else {
                throw SubscriptionDownloadError.failed
            }
        }
        while process.isRunning {
            try Task.checkCancellation()
            guard ContinuousClock.now < deadline, await isRunning() else { throw SubscriptionDownloadError.upstreamUnavailable }
            try drainStatus()
            try await Task.sleep(for: .milliseconds(subscription ? 2 : 25))
        }
        try Task.checkCancellation()
        guard await isRunning() else { throw SubscriptionDownloadError.upstreamUnavailable }
        try drainStatus()
        let statusText = String(decoding: httpData, as: UTF8.self)
        let statusParts = statusText.split(separator: "\n", maxSplits: 3, omittingEmptySubsequences: false)
        let http = statusParts.first ?? ""
        // Retry only connection, timeout or SOCKS handshake failures before a response.
        if process.terminationReason == .exit, [7, 28, 52, 56, 97].contains(process.terminationStatus),
           http == "000", body.isEmpty {
            throw SubscriptionDownloadError.upstreamUnavailable
        }
        if subscription, let code = Int(http), (400...599).contains(code) {
            throw SubscriptionDownloadError.httpStatus(code)
        }
        guard process.terminationStatus == 0 else { throw SubscriptionDownloadError.failed }
        if subscription, ["301", "302", "303", "307", "308"].contains(http),
           statusParts.count == 4, !statusParts[1].isEmpty {
            return (Data(), String(statusParts[1]), nil, nil)
        }
        guard http == "200" else { throw SubscriptionDownloadError.failed }
        let usage = subscription && statusParts.count == 4 ? SubscriptionUsage(header: String(statusParts[2])) : nil
        let routing = subscription && statusParts.count == 4 ? ProviderRoutingPolicy.happ(String(statusParts[3])) : nil
        return (body, nil, usage, routing)
    }
}

enum SubscriptionDownloadError: Error, Equatable {
    case invalidURL
    case deviceRedirect
    case httpStatus(Int)
    case upstreamUnavailable
    case tooLarge
    case failed
}
