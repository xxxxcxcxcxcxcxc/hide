import Foundation
import HideEngine

/// Only documentation addresses and a loopback relay are valid in the packet lab.
struct PacketScope {
    let v4: String
    let v6: String
    let port: UInt16
    let executable: String

    init(_ args: [String]) throws {
        guard args.count == 5, args[0] == "--scoped",
              let port = UInt16(args[1]), port >= 1024,
              args[4].hasPrefix("/"), args[4].utf8.count <= 1024,
              args[4].utf8.allSatisfy({ (32...126).contains($0) }),
              args[4].rangeOfCharacter(from: CharacterSet(charactersIn: ",()\\")) == nil else {
            throw WorkerFailure.invalidRequest
        }
        try LabInterface.validate(Array(args[2...3]))
        self.port = port
        v4 = args[2]
        v6 = args[3]
        executable = args[4]
    }

    func apply(to settings: inout [String: Any]) {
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
}

enum LabInterface {
    static func requireUnusedHideAddresses() throws {
        let words = try run("/sbin/ifconfig", ["-a"]).split(whereSeparator: { $0.isWhitespace })
        guard !words.contains("198.18.25.1"), !words.contains("fd7d:25ca:3510:90::1") else {
            throw SystemHelper.Failure.tunnelAddressConflict
        }
    }

    static func validate(_ targets: [String]) throws {
        guard targets.count == 2,
              ["192.0.2.14", "192.0.2.23", "198.51.100.87", "203.0.113.42"].contains(targets[0]),
              ["2001:db8:14::14", "2001:db8:23::23", "2001:db8:87::87"].contains(targets[1]) else {
            throw WorkerFailure.invalidRequest
        }
    }

    static func lend(_ targets: [String]) throws {
        if !targets.isEmpty { try validate(targets) }
        try lendConfigured(mtu: 1380, targets: targets, requireGuard: nil)
    }

    // Only the authorized guard can supply this session.
    static func lendSystem(mtu: Int, session: SystemGuard, control: Int32, configureCarrierRoutes: () throws -> Void) throws -> UInt32 {
        guard [1280, 1380, 1400, 1500].contains(mtu) else { throw WorkerFailure.invalidRequest }
        do {
            try session.requireStarting()
            return try lendConfigured(mtu: mtu, targets: [], requireGuard: session.requireStarting, control: control,
                                      configureCarrierRoutes: configureCarrierRoutes)
        } catch {
            try session.block()
            throw error
        }
    }

    @discardableResult
    private static func lendConfigured(mtu: Int, targets: [String],
                                       requireGuard: (() throws -> Void)?, control: Int32 = STDIN_FILENO,
                                       configureCarrierRoutes: () throws -> Void = {}) throws -> UInt32 {
        var leasedIndex: UInt32 = 0
        var phase = "utun descriptor creation"
        var systemFailure = SystemHelper.Failure.descriptorTransferFailed
        do {
            try PacketHandoff.sendNewTunnel(channel: control) { index in
                phase = "utun interface name"
                var buffer = [CChar](repeating: 0, count: Int(IFNAMSIZ))
                guard index > 0, if_indextoname(UInt32(index), &buffer) != nil else {
                    throw WorkerFailure.invalidRequest
                }
                leasedIndex = UInt32(index)
                let name = buffer.withUnsafeBufferPointer { String(cString: $0.baseAddress!) }
                guard name.hasPrefix("utun"), UInt32(name.dropFirst(4)) != nil else {
                    throw WorkerFailure.invalidRequest
                }
                phase = "reserved interface address collision check"
                systemFailure = .tunnelAddressConflict
                try requireUnusedHideAddresses()
                phase = "IPv4 interface address"
                systemFailure = .tunnelConfigurationFailed
                try run("/sbin/ifconfig", [name, "inet", "198.18.25.1", "198.18.25.1",
                                           "netmask", "255.255.255.252", "mtu", String(mtu), "up"])
                phase = "IPv6 interface address"
                try run("/sbin/ifconfig", [name, "inet6", "fd7d:25ca:3510:90::1", "prefixlen", "126", "alias"])
                if let requireGuard {
                    phase = "system split routes"
                    systemFailure = .splitRoutesFailed
                    try SystemRoutes.install(index: UInt32(index), name: name, requireGuard: requireGuard) { arguments in
                        phase = arguments.contains("-inet6") ? "IPv6 split route" : "IPv4 split route"
                        try run("/sbin/route", arguments)
                    }
                    phase = "carrier host routes"
                    systemFailure = .carrierRouteInstallFailed
                    try configureCarrierRoutes()
                } else {
                    // Add only. A privileged route lookup can create a cloned host route;
                    // the kernel rejects conflicting additions without changing an existing route.
                    for (family, address) in zip(["-inet", "-inet6"], targets) {
                        phase = family == "-inet" ? "IPv4 host route" : "IPv6 host route"
                        try run("/sbin/route", ["-n", "add", family, "-host", address, "-interface", name])
                    }
                }
                phase = "utun descriptor transfer"
                systemFailure = .descriptorTransferFailed
            }
        } catch {
            let detail: String
            if let failure = error as? CommandFailure { detail = failure.message }
            else if let failure = error as? PacketHandoff.Failure { detail = String(describing: failure) }
            else { detail = "validation or launch failed" }
            if requireGuard == nil {
                FileHandle.standardError.write(Data("Worker: lab interface setup failed at \(phase) (\(detail)).\n".utf8))
            } else {
                FileHandle.standardError.write(Data("Worker: system interface setup failed at \(phase) (\(detail)).\n".utf8))
                if let failure = error as? SystemHelper.Failure { throw failure }
                throw systemFailure
            }
            throw error
        }
        return leasedIndex
    }

    struct CommandFailure: Error {
        let message: String
    }

    @discardableResult
    static func run(_ path: String, _ arguments: [String],
                    input: String? = nil) throws -> String {
        let task = Process()
        task.executableURL = URL(fileURLWithPath: path)
        task.arguments = arguments
        task.environment = ["LC_ALL": "C"]
        let pipe = Pipe()
        task.standardOutput = pipe
        if path == "/sbin/pfctl" { task.standardError = FileHandle.nullDevice }
        else { task.standardError = pipe }
        let source = Pipe()
        if let input {
            // Two IPv6 carriers plus the active tunnel can exceed 1 KiB.
            guard input.utf8.count <= 4096 else { throw WorkerFailure.invalidRequest }
            try source.fileHandleForWriting.write(contentsOf: Data(input.utf8))
            try source.fileHandleForWriting.close()
            task.standardInput = source
        } else { task.standardInput = FileHandle.nullDevice }
        try task.run()
        let deadline = ContinuousClock.now.advanced(by: .seconds(2))
        var bytes = Data()
        let fd = pipe.fileHandleForReading.fileDescriptor
        var item = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        while ContinuousClock.now < deadline {
            if poll(&item, 1, 25) > 0 {
                let chunk = pipe.fileHandleForReading.availableData
                if chunk.isEmpty { break }
                bytes.append(chunk)
            }
        }
        while task.isRunning && ContinuousClock.now < deadline { usleep(10_000) }
        if task.isRunning {
            task.terminate()
            throw CommandFailure(message: "command timed out")
        }
        let output = String(decoding: bytes, as: UTF8.self)
        guard task.terminationReason == .exit, task.terminationStatus == 0 else {
            let reasons = ["File exists", "Invalid argument", "Network is unreachable", "No such process",
                           "Operation not permitted", "Permission denied", "Can't assign requested address",
                           "Address already in use", "Device busy", "Network is down", "not in table"]
            let reason = reasons.first(where: { output.contains($0) }) ?? "unclassified command error"
            throw CommandFailure(message: "exit \(task.terminationStatus): \(reason)")
        }
        return output
    }

}
