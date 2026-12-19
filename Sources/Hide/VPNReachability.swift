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
        var info = stat()
        guard socket.isFileURL, socket.path.hasPrefix("/private/tmp/Hide-Tor-"),
              socket.path.utf8.allSatisfy({ (48...57).contains($0) || (65...90).contains($0) ||
                  (97...122).contains($0) || $0 == 45 || $0 == 47 }),
              lstat(socket.path, &info) == 0, info.st_mode & S_IFMT == S_IFSOCK, info.st_uid == geteuid(),
              await isRunning() else { throw VPNReachabilityError.upstreamStopped }
        return try await https(endpoint, settings: "proxy = \"socks5h://localhost\(socket.path)\"",
                               certificateAuthority: certificateAuthority, isRunning: isRunning)
    }

    private static func https(_ endpoint: URL, settings: String, certificateAuthority: URL?,
                              isRunning: @Sendable () async -> Bool) async throws -> Bool {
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
        max-time = "10"
        connect-timeout = "5"
        max-filesize = "65536"
        output = "/dev/null"
        write-out = "%{http_code}"
        silent
        fail
        """
        if let certificateAuthority {
            config += "\ncacert = \"\(escaped(certificateAuthority.path))\""
        }
        try Task.checkCancellation()
        try process.run()
        try output.fileHandleForWriting.close()
        defer {
            try? pipe.fileHandleForWriting.close()
            if process.isRunning {
                _ = kill(process.processIdentifier, SIGKILL)
                process.waitUntilExit()
            }
        }
        try pipe.fileHandleForWriting.write(contentsOf: Data(config.utf8))
        try pipe.fileHandleForWriting.close()
        while process.isRunning {
            try Task.checkCancellation()
            guard await isRunning() else { throw VPNReachabilityError.upstreamStopped }
            try await Task.sleep(for: .milliseconds(50))
        }
        try Task.checkCancellation()
        guard await isRunning() else { throw VPNReachabilityError.upstreamStopped }
        let status = output.fileHandleForReading.readDataToEndOfFile()
        return process.terminationStatus == 0 && status == Data("204".utf8)
    }
}

enum VPNReachabilityError: Error, Equatable {
    case invalidEndpoint
    case upstreamStopped
}
