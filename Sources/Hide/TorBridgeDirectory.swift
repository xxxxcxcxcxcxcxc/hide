import HideEngine
import Foundation

/// Only public obfs4 entries. Never execute plugin instructions from the catalog.
enum TorBridgeDirectory {
    enum BundledTransport: String {
        case meek = "meek_lite", snowflake
    }

    /// Only the packaged catalog may supply these managed transport parameters.
    /// Downloaded catalogs and pasted bridges use the strict obfs4/WebTunnel parser.
    static func managedLines(_ transport: BundledTransport, catalog: URL? = nil) throws -> [String] {
        guard let url = catalog ?? Bundle.main.resourceURL?.appendingPathComponent("Engines/Tor/tor/pluggable_transports/pt_config.json") else {
            throw TorConfigurationError.transportUnavailable
        }
        let data = try Data(contentsOf: url)
        guard data.count <= limit,
              let root = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let bridges = root["bridges"] as? [String: [String]],
              let lines = bridges[transport == .meek ? "meek" : "snowflake"],
              (1...4).contains(lines.count),
              lines.allSatisfy({ line in
                  line.hasPrefix(transport.rawValue + " ") && line.utf8.count <= 4096 &&
                  line.utf8.allSatisfy { (32...126).contains($0) && ![34, 35, 92].contains($0) }
              }) else { throw TorConfigurationError.bridgesUnavailable }
        return lines
    }

    static let source = URL(string: "https://gitlab.torproject.org/api/v4/projects/473/repository/files/projects%2Ftor-expert-bundle%2Fpt_config.json/raw?ref=maint-16.0")!
    private static let limit = 64 * 1024

    private final class NoRedirects: NSObject, URLSessionTaskDelegate {
        func urlSession(_ session: URLSession, task: URLSessionTask,
                        willPerformHTTPRedirection response: HTTPURLResponse,
                        newRequest request: URLRequest,
                        completionHandler: @escaping @Sendable (URLRequest?) -> Void) {
            completionHandler(nil)
        }
    }

    static func bundled() -> [TorBridge] {
        guard let url = Bundle.main.resourceURL?.appendingPathComponent("Engines/Tor/tor/pluggable_transports/pt_config.json"),
              let data = try? Data(contentsOf: url), let result = try? decode(data) else { return [] }
        return result
    }

    static func fetch() async throws -> [TorBridge] {
        let settings = URLSessionConfiguration.ephemeral
        settings.httpShouldSetCookies = false
        settings.httpCookieStorage = nil
        settings.urlCredentialStorage = nil
        settings.urlCache = nil
        settings.timeoutIntervalForResource = 12
        let session = URLSession(configuration: settings, delegate: NoRedirects(), delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        var request = URLRequest(url: source)
        request.setValue("Hide-macOS/1.0 (Tor bridge catalog)", forHTTPHeaderField: "User-Agent")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        let (stream, response) = try await session.bytes(for: request)
        guard let http = response as? HTTPURLResponse, http.statusCode == 200, http.url == source,
              http.expectedContentLength <= limit else { throw TorConfigurationError.bridgesUnavailable }
        var data = Data()
        for try await byte in stream {
            guard data.count < limit else { throw BridgeInputError.tooLarge }
            data.append(byte)
        }
        try Task.checkCancellation()
        return try decode(data)
    }

    /// For Tor over VPN the catalog must travel through the already selected carrier.
    static func fetchThroughVPN(node: ImportedNode, engine: URL, route: TransportRoute?, resolver: ProtectedDNS?) async throws -> [TorBridge] {
        let runtime = try MihomoTorUpstreamRuntime(probeNode: node, port: LocalListenerPort.reserve(), route: route)
        try await runtime.launch(binary: engine)
        do {
            let response = try await SubscriptionDownload.request(url: source, port: runtime.port,
                username: runtime.username, password: runtime.password, resolver: resolver,
                isRunning: { await runtime.isRunning })
            try await runtime.stop()
            return try decode(response)
        } catch {
            try await runtime.stop()
            throw error
        }
    }

    static func decode(_ data: Data) throws -> [TorBridge] {
        struct Catalog: Decodable {
            struct Entries: Decodable { let obfs4: [String] }
            let bridges: Entries
        }
        guard data.count <= limit else { throw BridgeInputError.tooLarge }
        let lines = try JSONDecoder().decode(Catalog.self, from: data).bridges.obfs4
        guard (1...32).contains(lines.count), lines.allSatisfy({ !$0.contains(where: \.isNewline) }) else {
            throw TorConfigurationError.bridgesUnavailable
        }
        let parsed = try TorBridge.parseList(lines.joined(separator: "\n"))
        guard !parsed.isEmpty, parsed.allSatisfy({ $0.transport == .obfs4 }) else {
            throw TorConfigurationError.bridgesUnavailable
        }
        return parsed
    }
}
