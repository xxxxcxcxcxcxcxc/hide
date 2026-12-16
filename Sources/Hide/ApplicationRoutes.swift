import Foundation

struct ApplicationRoute {
    let executablePath: String
    let route: RoutePlan

    init(executablePath: String, policy: Policy) throws {
        guard executablePath.hasPrefix("/"),
              executablePath == executablePath.trimmingCharacters(in: .whitespacesAndNewlines),
              executablePath.utf8.count <= 4096,
              !executablePath.unicodeScalars.contains(where: {
                  CharacterSet.controlCharacters.contains($0) || ",()".unicodeScalars.contains($0)
              }) else {
            throw ApplicationRouteError.invalidExecutablePath
        }
        self.executablePath = executablePath
        route = RoutePlan(policy: policy)
    }

    var rules: [String] {
        let match = "PROCESS-PATH,\(executablePath)"
        return [
            "AND,((\(match)),(NETWORK,udp)),\(route.udp.rawValue)",
            "AND,((\(match)),(NETWORK,tcp)),\(route.tcp.rawValue)",
            "\(match),REJECT"
        ]
    }
}

struct ApplicationRoutes {
    let applications: [ApplicationRoute]

    init(_ applications: [ApplicationRoute]) throws {
        // Mihomo's process rules compare paths case-insensitively.
        let paths = applications.map {
            $0.executablePath.folding(options: [.caseInsensitive], locale: Locale(identifier: "en_US_POSIX"))
        }
        guard Set(paths).count == paths.count else { throw ApplicationRouteError.duplicateExecutablePath }
        self.applications = applications
    }

    var rules: [String] {
        applications.flatMap(\.rules) + ["MATCH,REJECT"]
    }

    var requiredOutbounds: Set<Route> {
        applications.reduce(into: Set<Route>()) { $0.formUnion($1.route.requiredOutbounds) }
    }
}

enum ApplicationRouteError: Error, Equatable {
    case invalidExecutablePath
    case duplicateExecutablePath
}
