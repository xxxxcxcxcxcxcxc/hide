import Darwin
import Foundation

/// Discard destination addresses, process details and connection identifiers.
package struct TrafficSnapshot: Sendable, Equatable {
    package struct Route: Sendable, Equatable {
        package let outbound: String
        package let tcp: Int
        package let udp: Int
        package let other: Int
    }

    package let download: UInt64
    package let upload: UInt64
    package let routes: [Route]

    package static func decode(_ data: Data) throws -> Self {
        let report = try JSONDecoder().decode(Report.self, from: data)
        var counts = [String: (tcp: Int, udp: Int, other: Int)]()
        for connection in report.connections ?? [] {
            let route = connection.chains.first(where: {
                $0 == "Hide-Tor" || $0 == "Hide-Tor-Over-VPN" ||
                ($0.hasPrefix("Hide-node-") && UUID(uuidString: String($0.dropFirst(10))) != nil)
            }) ?? "Unclassified"
            var count = counts[route, default: (0, 0, 0)]
            switch connection.metadata.network.lowercased() {
            case "tcp": count.tcp += 1
            case "udp": count.udp += 1
            default: count.other += 1
            }
            counts[route] = count
        }
        return .init(download: report.downloadTotal, upload: report.uploadTotal,
                     routes: counts.keys.sorted().compactMap { name in
                         counts[name].map { Route(outbound: name, tcp: $0.tcp, udp: $0.udp, other: $0.other) }
                     })
    }

    private struct Report: Decodable {
        let downloadTotal: UInt64
        let uploadTotal: UInt64
        let connections: [Connection]?
    }
    private struct Connection: Decodable {
        struct Metadata: Decodable { let network: String }
        let metadata: Metadata
        let chains: [String]
    }

    /// The generated socket is private to the user and never accepts TCP.
    package static func read(socket: URL) async -> Self? {
        guard let data = await connectionData(socket: socket) else { return nil }
        return try? decode(data)
    }

    /// A private controller snapshot. Callers must discard unrelated metadata.
    package static func connectionData(socket: URL) async -> Data? {
        await Task.detached { () -> Data? in
            var info = stat()
            guard lstat(socket.path, &info) == 0, info.st_mode & S_IFMT == S_IFSOCK,
                  info.st_uid == geteuid() else { return nil }
            let task = Process()
            let output = Pipe()
            task.executableURL = URL(fileURLWithPath: "/usr/bin/curl")
            task.arguments = ["-q", "--silent", "--fail", "--noproxy", "*", "--max-time", "1",
                              "--max-filesize", "1048576", "--unix-socket", socket.path, "http://localhost/connections"]
            task.environment = ["PATH": "/usr/bin:/bin"]
            task.standardInput = FileHandle.nullDevice
            task.standardError = FileHandle.nullDevice
            task.standardOutput = output
            do {
                try task.run()
                try output.fileHandleForWriting.close()
                let data = output.fileHandleForReading.readDataToEndOfFile()
                task.waitUntilExit()
                guard task.terminationStatus == 0, data.count <= 1_048_576 else { return nil }
                return data
            } catch { return nil }
        }.value
    }
}
