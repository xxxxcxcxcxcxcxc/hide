import HideEngine
import Darwin
import Foundation

enum SubscriptionDownload {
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
    static func initialImport(address: String) async throws -> MihomoImport {
        let url = try validatedURL(address)
        let settings = URLSessionConfiguration.ephemeral
        settings.httpShouldSetCookies = false
        settings.httpCookieStorage = nil
        settings.urlCredentialStorage = nil
        settings.urlCache = nil
        settings.timeoutIntervalForResource = 20
        let session = URLSession(configuration: settings, delegate: NoRedirects(), delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        let (bytes, response) = try await session.bytes(for: URLRequest(url: url))
        guard let http = response as? HTTPURLResponse, http.statusCode == 200,
              http.expectedContentLength <= MihomoImport.maxBytes else {
            throw SubscriptionDownloadError.upstreamUnavailable
        }
        var data = Data()
        for try await byte in bytes {
            guard data.count < MihomoImport.maxBytes else { throw MihomoImportError.tooLarge }
            data.append(byte)
        }
        return try decode(data)
    }

    static func fetch(address: String, node: ImportedNode, engine: URL,
                      route: TransportRoute?, resolver: CustomDNS?) async throws -> MihomoImport {
        let url = try validatedURL(address)
        let port = try LocalListenerPort.reserve()
        let dns = try resolver.map {
            try ProtectedDNS(address: $0.address, outbound: VPNSelection.server(node).outbound)
        }
        let runtime = try MihomoTorUpstreamRuntime(probeNode: node, port: port, route: route)
        try await runtime.launch(binary: engine)
        do {
            let data = try await request(url: url, port: runtime.port, username: runtime.username,
                                         password: runtime.password, resolver: dns, isRunning: { await runtime.isRunning })
            try await runtime.stop()
            return try decode(data)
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
        do { return try MihomoImport.decode(data) }
        catch { return try VLESSSubscription.decode(data) }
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
                        resolver: ProtectedDNS? = nil, isRunning: @Sendable () async -> Bool) async throws -> Data {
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
        write-out = "%{stderr}%{http_code}"
        silent
        fail
        """
        if dnsMessage { config += "\nheader = \"Accept: application/dns-message\"" }
        config += try await ServerDNS.connectionOverride(
            url: url, resolver: resolver, port: port, username: username, password: password,
            certificateAuthority: certificateAuthority, isRunning: isRunning)
        if let certificateAuthority {
            config += "\ncacert = \"\(escaped(certificateAuthority.path))\""
        }
        try Task.checkCancellation()
        try process.run()
        defer {
            try? input.fileHandleForWriting.close()
            try? output.fileHandleForReading.close()
            try? status.fileHandleForReading.close()
            if process.isRunning {
                _ = kill(process.processIdentifier, SIGKILL)
                process.waitUntilExit()
            }
        }
        try output.fileHandleForWriting.close()
        try status.fileHandleForWriting.close()
        try input.fileHandleForWriting.write(contentsOf: Data((config + "\n").utf8))
        try input.fileHandleForWriting.close()

        let descriptor = output.fileHandleForReading.fileDescriptor
        guard fcntl(descriptor, F_SETFL, O_NONBLOCK) != -1 else { throw SubscriptionDownloadError.failed }
        var body = Data()
        var buffer = [UInt8](repeating: 0, count: 8192)
        while true {
            try Task.checkCancellation()
            guard await isRunning() else { throw SubscriptionDownloadError.upstreamUnavailable }
            let count = read(descriptor, &buffer, buffer.count)
            if count > 0 {
                guard body.count + count <= MihomoImport.maxBytes else { throw SubscriptionDownloadError.tooLarge }
                body.append(contentsOf: buffer.prefix(count))
            } else if count == 0 {
                break
            } else if errno == EAGAIN || errno == EINTR {
                try await Task.sleep(for: .milliseconds(25))
            } else {
                throw SubscriptionDownloadError.failed
            }
        }
        while process.isRunning {
            try Task.checkCancellation()
            guard await isRunning() else { throw SubscriptionDownloadError.upstreamUnavailable }
            try await Task.sleep(for: .milliseconds(25))
        }
        try Task.checkCancellation()
        guard await isRunning() else { throw SubscriptionDownloadError.upstreamUnavailable }
        let http = try status.fileHandleForReading.readToEnd()
        // Retry only connection, timeout or SOCKS handshake failures before a response.
        if process.terminationReason == .exit, [7, 28, 97].contains(process.terminationStatus),
           http == Data("000".utf8), body.isEmpty {
            throw SubscriptionDownloadError.upstreamUnavailable
        }
        guard process.terminationStatus == 0, http == Data("200".utf8) else {
            throw SubscriptionDownloadError.failed
        }
        return body
    }
}

enum SubscriptionDownloadError: Error, Equatable {
    case invalidURL
    case upstreamUnavailable
    case tooLarge
    case failed
}
