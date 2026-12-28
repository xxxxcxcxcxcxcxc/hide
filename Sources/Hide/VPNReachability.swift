import HideEngine
import Darwin
import Foundation

/// Tests a single candidate against an HTTPS endpoint without installing any system routes.
enum VPNReachability {
    static let carrierHealthEndpoint = URL(string: "https://www.gstatic.com/generate_204")!
    static func validate(_ endpoint: URL) throws {
        guard let components = URLComponents(url: endpoint, resolvingAgainstBaseURL: false),
              components.scheme?.lowercased() == "https", components.host?.isEmpty == false,
              components.user == nil, components.password == nil, components.fragment == nil,
              components.port.map({ (1...65535).contains($0) }) ?? true,
              endpoint.absoluteString.utf8.count <= 2048,
              !endpoint.absoluteString.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains) else {
            throw VPNReachabilityError.invalidEndpoint
        }
    }

    static func verifyTCP(node: ImportedNode, engine: URL, port: UInt16, endpoint: URL,
                          route: TransportRoute? = nil, resolver: CustomDNS? = nil) async throws -> Bool {
        try validate(endpoint)
        let dns = try resolver.map {
            try ProtectedDNS(address: $0.address, outbound: VPNSelection.server(node).outbound)
        }
        let runtime = try MihomoTorUpstreamRuntime(probeNode: node, port: port, route: route)
        try await runtime.launch(binary: engine)
        do {
            let passed = try await request(endpoint: endpoint, port: runtime.port, username: runtime.username,
                                           password: runtime.password, resolver: dns, isRunning: { await runtime.isRunning })
            try await runtime.stop()
            return passed
        } catch SubscriptionDownloadError.failed {
            try await runtime.stop()
            return false
        } catch ServerDNS.Failure.noAnswer {
            try await runtime.stop()
            return false
        } catch {
            try await runtime.stop()
            throw error
        }
    }

    static func request(endpoint: URL, port: UInt16, username: String, password: String,
                        certificateAuthority: URL? = nil,
                        resolver: ProtectedDNS? = nil, isRunning: @Sendable () async -> Bool) async throws -> Bool {
        let override = try await ServerDNS.connectionOverride(
            url: endpoint, resolver: resolver, port: port, username: username, password: password,
            certificateAuthority: certificateAuthority, isRunning: isRunning)
        let settings = """
        proxy = "socks5h://127.0.0.1:\(port)"
        proxy-user = "\(username):\(password)"
        """ + override
        return try await https(endpoint, settings: settings, certificateAuthority: certificateAuthority,
                               isRunning: isRunning)
    }

    static func throughTor(_ endpoint: URL, socket: URL, certificateAuthority: URL? = nil,
                           isRunning: @Sendable () async -> Bool) async throws -> Bool {
        try validate(endpoint)
        let settings = try await torProxy(socket, isRunning: isRunning)
        return try await https(endpoint, settings: settings, certificateAuthority: certificateAuthority,
                               tor: true, isRunning: isRunning)
    }

    private static func torProxy(_ socket: URL, isRunning: @Sendable () async -> Bool) async throws -> String {
        var info = stat()
        guard socket.isFileURL, socket.path.hasPrefix("/private/tmp/Hide-Tor-"),
              socket.path.utf8.allSatisfy({ (48...57).contains($0) || (65...90).contains($0) ||
                  (97...122).contains($0) || $0 == 45 || $0 == 47 }),
              lstat(socket.path, &info) == 0, info.st_mode & S_IFMT == S_IFSOCK, info.st_uid == geteuid(),
              await isRunning() else { throw VPNReachabilityError.upstreamStopped }
        return "proxy = \"socks5h://localhost\(socket.path)\""
    }

    struct Download: Sendable {
        let bytes: Int
        let seconds: Double
        var host: String?
        var mbps: Double { Double(bytes) * 8 / seconds / 1_000_000 }
    }

    enum DownloadFailure: LocalizedError {
        case http(Int), timeout, tls, interrupted, unexpected
        var errorDescription: String? {
            switch self {
            case .http(let code): "The speed service returned HTTP \(code). Try a new Tor circuit."
            case .timeout: "No download data arrived within 10 seconds. Try another bridge."
            case .tls: "Could not verify the speed service’s TLS connection."
            case .interrupted: "The download stopped before a measurement was available."
            case .unexpected: "The speed service did not return a test file."
            }
        }
    }

    static func torDownload(socket: URL, endpoints: [URL] = [
                                URL(string: "https://speedtest1.serverius.net/files/10mb.bin")!,
                                URL(string: "https://proof.ovh.net/files/10Mb.dat")!
                            ],
                            certificateAuthority: URL? = nil, isRunning: @Sendable () async -> Bool) async throws -> Download {
        guard !endpoints.isEmpty else { throw VPNReachabilityError.invalidEndpoint }
        try endpoints.forEach(validate)
        let proxy = try await torProxy(socket, isRunning: isRunning)
        var service = 0
        let start = ContinuousClock.now
        let deadline = start.advanced(by: .seconds(10))
        var bytes = 0
        // Bounded transfers share a single wall-clock budget. Keep completed
        // chunks if the last request runs out of time during the handshake.
        while bytes < 100_000_000 {
            let endpoint = endpoints[service]
            let time = ContinuousClock.now.duration(to: deadline).components
            let remaining = Double(time.seconds) + Double(time.attoseconds) / 1e18
            guard remaining > 0.1 else { break }
            let size = min(10_000_000, 100_000_000 - bytes)
            let canRetry = bytes == 0 && service + 1 < endpoints.count
            // Leave time for the second host if the first stalls. A working
            // stream can continue for the entire ten seconds.
            var settings = proxy + "\nrange = \"0-\(size - 1)\""
            if canRetry { settings += "\nspeed-limit = 1\nspeed-time = 5" }
            let result = try await transfer(endpoint, settings: settings, certificateAuthority: certificateAuthority,
                                            tor: true, benchmark: true, remaining: remaining, isRunning: isRunning)
            do {
                let sample = try parseDownload(status: result.0, output: result.1, limit: remaining)
                guard sample.bytes <= size else { throw DownloadFailure.unexpected }
                bytes += sample.bytes
                if result.0 != 28 && sample.bytes < size { break }
            } catch DownloadFailure.http(let code) where canRetry &&
                      ([403, 429].contains(code) || (500...599).contains(code)) {
                // Some services reject Tor exits. Keep the same Tor socket and deadline.
                service += 1
            } catch DownloadFailure.timeout where canRetry {
                service += 1
            } catch DownloadFailure.timeout where bytes > 0 { break }
        }
        let elapsed = start.duration(to: .now).components
        guard bytes > 0 else { throw DownloadFailure.timeout }
        return Download(bytes: bytes, seconds: Double(elapsed.seconds) + Double(elapsed.attoseconds) / 1e18,
                        host: endpoints[service].host)
    }

    static func parseDownload(status: Int32, output: String, limit: Double) throws -> Download {
        let fields = output.split(separator: " ")
        if let code = fields.first.flatMap({ Int($0) }), code >= 300 { throw DownloadFailure.http(code) }
        if [35, 51, 60].contains(status) { throw DownloadFailure.tls }
        guard status == 0 || status == 28 else { throw DownloadFailure.interrupted }
        guard fields.count >= 3, fields[0] == "200" || fields[0] == "206",
              let bytes = Int(fields[1]), (1...10_000_000).contains(bytes),
              let seconds = Double(fields[2]), seconds.isFinite, seconds > 0,
              status == 0 || seconds >= limit - 0.1 else {
            if status == 28 { throw DownloadFailure.timeout }
            throw DownloadFailure.unexpected
        }
        if fields.count > 3 && !fields[3].lowercased().hasPrefix("application/octet-stream") {
            throw DownloadFailure.unexpected
        }
        return Download(bytes: bytes, seconds: seconds)
    }

    private static func https(_ endpoint: URL, settings: String, certificateAuthority: URL?, tor: Bool = false,
                              isRunning: @Sendable () async -> Bool) async throws -> Bool {
        let result = try await transfer(endpoint, settings: settings, certificateAuthority: certificateAuthority,
                                        tor: tor, benchmark: false, isRunning: isRunning)
        return result.0 == 0 && result.1 == "204"
    }

    private static func transfer(_ endpoint: URL, settings: String, certificateAuthority: URL?, tor: Bool,
                                 benchmark: Bool, remaining: Double = 10, isRunning: @Sendable () async -> Bool) async throws -> (Int32, String) {
        let process = Process()
        let pipe = Pipe()
        let output = Pipe()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/curl")
        process.arguments = ["-q", "--config", "-"]
        process.environment = ["PATH": "/usr/bin:/bin"]
        process.standardInput = pipe
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice

        func escaped(_ value: String) -> String {
            value.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
        }
        var config = """
        url = "\(escaped(endpoint.absoluteString))"
        \(settings)
        noproxy = ""
        globoff
        max-time = "\(benchmark ? remaining : tor ? 30 : 10)"
        connect-timeout = "\(benchmark ? remaining : tor ? 20 : 5)"
        max-filesize = "\(benchmark ? 10000000 : 65536)"
        output = "/dev/null"
        write-out = "%{http_code}\(benchmark ? " %{size_download} %{time_total} %{content_type}" : "")"
        silent
        fail
        """
        if let certificateAuthority {
            config += "\ncacert = \"\(escaped(certificateAuthority.path))\""
        }
        try Task.checkCancellation()
        try process.run()
        defer {
            try? pipe.fileHandleForWriting.close()
            if process.isRunning {
                _ = kill(process.processIdentifier, SIGKILL)
            }
        }
        try output.fileHandleForWriting.close()
        let deadline = ContinuousClock.now.advanced(by: .seconds(tor && !benchmark ? 32 : 12))
        try pipe.fileHandleForWriting.write(contentsOf: Data(config.utf8))
        try pipe.fileHandleForWriting.close()
        while process.isRunning {
            try Task.checkCancellation()
            guard ContinuousClock.now < deadline, await isRunning() else { throw VPNReachabilityError.upstreamStopped }
            try await Task.sleep(for: .milliseconds(50))
        }
        try Task.checkCancellation()
        guard await isRunning() else { throw VPNReachabilityError.upstreamStopped }
        // curl writes only a short status line. Never wait for pipe EOF
        // after termination when concurrent children still hold descriptors.
        let fd = output.fileHandleForReading.fileDescriptor
        guard fcntl(fd, F_SETFL, O_NONBLOCK) != -1 else { throw VPNReachabilityError.upstreamStopped }
        var status = [UInt8](repeating: 0, count: 128)
        let count = read(fd, &status, status.count)
        return (process.terminationStatus, String(decoding: status.prefix(max(0, count)), as: UTF8.self))
    }
}

enum VPNReachabilityError: Error, Equatable {
    case invalidEndpoint
    case upstreamStopped
}
