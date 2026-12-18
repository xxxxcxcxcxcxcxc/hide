import Foundation

/// Only documentation addresses and a loopback relay are valid in the packet lab.
struct PacketScope {
    let v4: String
    let v6: String
    let port: UInt16
    let executable: String

    init(_ args: [String]) throws {
        guard args.count == 5, args[0] == "--scoped",
              let port = UInt16(args[1]), port >= 1024,
              ["192.0.2.14", "192.0.2.23", "198.51.100.87", "203.0.113.42"].contains(args[2]),
              ["2001:db8:14::14", "2001:db8:23::23", "2001:db8:87::87"].contains(args[3]),
              args[4].hasPrefix("/"), args[4].utf8.count <= 1024,
              args[4].utf8.allSatisfy({ (32...126).contains($0) }),
              args[4].rangeOfCharacter(from: CharacterSet(charactersIn: ",()\\")) == nil else {
            throw WorkerFailure.invalidRequest
        }
        self.port = port
        v4 = args[2]
        v6 = args[3]
        executable = args[4]
    }

    func apply(to settings: inout [String: Any]) throws {
        guard var tun = settings["tun"] as? [String: Any] else { throw WorkerFailure.invalidRequest }
        // Never omit an enabled family. An empty list can generate broad routes.
        tun["auto-route"] = true
        tun["route-address"] = ["\(v4)/32", "\(v6)/128"]
        settings["tun"] = tun
        settings["find-process-mode"] = "always"
        settings["log-level"] = "info"
        settings["proxies"] = [[
            "name": "Hide-TUN-Lab", "type": "socks5", "server": "127.0.0.1",
            "port": Int(port), "udp": true, "interface-name": "lo0"
        ]]
        let scope = "(OR,((IP-CIDR,\(v4)/32),(IP-CIDR6,\(v6)/128)))"
        settings["rules"] = [
            "AND,(\(scope),(DST-PORT,48407)),Hide-TUN-Lab",
            "AND,(\(scope),(DST-PORT,48406),(PROCESS-PATH,/usr/bin/curl),(NETWORK,tcp)),Hide-TUN-Lab",
            "AND,(\(scope),(DST-PORT,48406),(PROCESS-PATH,\(executable)),(NETWORK,udp)),Hide-TUN-Lab",
            "MATCH,REJECT"
        ]
    }

    func checkRoutes() throws {
        for (family, address) in [("-inet", v4), ("-inet6", v6)] {
            let route = Process()
            route.executableURL = URL(fileURLWithPath: "/sbin/route")
            route.arguments = ["-n", "get", family, address]
            route.environment = ["LC_ALL": "C"]
            let pipe = Pipe()
            route.standardOutput = pipe
            route.standardError = pipe
            route.standardInput = FileHandle.nullDevice
            try route.run()
            let deadline = ContinuousClock.now.advanced(by: .seconds(3))
            while route.isRunning && ContinuousClock.now < deadline { usleep(10_000) }
            if route.isRunning {
                route.terminate()
                throw WorkerFailure.invalidRequest
            }
            let output = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            if route.terminationStatus != 0 && output.contains("not in table") { continue }
            let lines = output.split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) }
            guard route.terminationStatus == 0,
                  let destination = lines.first(where: { $0.hasPrefix("destination:") }),
                  destination.dropFirst("destination:".count).trimmingCharacters(in: .whitespaces) != address,
                  !lines.contains(where: { $0.hasPrefix("flags:") && $0.contains("HOST") }) else {
                throw WorkerFailure.invalidRequest
            }
        }
    }
}
