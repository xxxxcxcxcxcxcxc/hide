import HideEngine
import Darwin
import Foundation

/// Tests a single candidate against an HTTPS endpoint without installing any system routes.
enum VPNReachability {
    static func verifyTCP(node: ImportedNode, engine: URL, port: UInt16, endpoint: URL,
                          route: TransportRoute? = nil, resolver: CustomDNS? = nil) async throws -> Bool {
        guard let components = URLComponents(url: endpoint, resolvingAgainstBaseURL: false),
              components.scheme?.lowercased() == "https", components.host?.isEmpty == false,
              components.user == nil, components.password == nil, components.fragment == nil,
              endpoint.absoluteString.utf8.count <= 2048,
              !endpoint.absoluteString.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains) else {
            throw VPNReachabilityError.invalidEndpoint
        }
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
        } catch {
            try await runtime.stop()
            throw error
        }
    }

    static func request(endpoint: URL, port: UInt16, username: String, password: String,
                        certificateAuthority: URL? = nil,
                        resolver: ProtectedDNS? = nil, isRunning: @Sendable () async -> Bool) async throws -> Bool {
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
        proxy = "socks5h://127.0.0.1:\(port)"
        proxy-user = "\(username):\(password)"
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
        config += try await ServerDNS.connectionOverride(
            url: endpoint, resolver: resolver, port: port, username: username, password: password,
            certificateAuthority: certificateAuthority, isRunning: isRunning)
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
