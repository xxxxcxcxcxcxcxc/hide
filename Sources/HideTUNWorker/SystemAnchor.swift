import Darwin
import Foundation
import HideEngine

/// One private anchor. The blocked phase invalidates prior PF state entries.
final class SystemAnchor {
    private static let systemName = "com.apple/000-hide.system"
    private static let legacyName = "com.apple/hide.system"
    private static let marker = "label \"hide-system-block\""
    private let anchor: String
    private let offline: Bool
    private var simulated = ""
    private var requiresStateFree = false

    private init(offline: Bool, adopting: Bool) throws {
        guard (geteuid() != 0) == offline else { throw WorkerFailure.invalidRequest }
        self.offline = offline
        anchor = offline ? "com.apple/hide." + UUID().uuidString.prefix(16) : Self.systemName
        let existing = try inspect()
        if !existing.isEmpty {
            guard adopting, !offline else { throw SystemHelper.Failure.recoveryRequired }
            let blocked = try PacketFilterPolicy.render(.blocked, uplink: "", uid: 0, endpoints: [])
            let expected = try pf(["-n", "-v", "-a", anchor, "-f", "-"], input: Self.mark(blocked))
            guard existing == expected else { throw SystemHelper.Failure.recoveryRequired }
        }
        if !offline {
            guard !SystemDNSLease.recoveryPending, !CarrierRouteLease.recoveryPending,
                  try pf(["-a", Self.legacyName, "-s", "rules"]).isEmpty else {
                throw SystemHelper.Failure.recoveryRequired
            }
        }
    }

    private func pf(_ arguments: [String], input: String? = nil) throws -> String {
        do { return try LabInterface.run("/sbin/pfctl", arguments, input: input) }
        catch { throw SystemHelper.Failure.firewallCommandFailed }
    }

    private func inspect() throws -> String {
        if offline { return simulated }
        guard try pf(["-s", "info"]).contains("Status: Enabled") else {
            throw SystemHelper.Failure.firewallDisabled
        }
        guard try PacketFilterPolicy.hasUnconditionalFirstAnchor(pf(["-s", "rules"])) else {
            throw SystemHelper.Failure.firewallAnchorOrderConflict
        }
        let interfaces = try pf(["-s", "Interfaces", "-v"])
        for line in interfaces.split(separator: "\n") where line.contains("(skip)") {
            let name = line.trimmingCharacters(in: .whitespaces).split(separator: " ").first
            guard name == "lo0" else {
                if let name, name.utf8.count < IFNAMSIZ, name.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber) }) {
                    FileHandle.standardError.write(Data("Worker: PF skip interface: \(name).\n".utf8))
                }
                throw SystemHelper.Failure.firewallSkippedInterface
            }
        }
        if requiresStateFree {
            guard try pf(["-s", "states"]).isEmpty else { throw SystemHelper.Failure.firewallStateConflict }
        }
        let siblings = try pf(["-a", "com.apple", "-s", "Anchors"])
        for line in siblings.split(separator: "\n") {
            let name = line.trimmingCharacters(in: .whitespaces)
            let qualified = name.hasPrefix("com.apple/") ? name : "com.apple/" + name
            if qualified < anchor, try !PacketFilterPolicy.filterRules(pf(["-a", qualified, "-s", "rules"])).isEmpty {
                if qualified.utf8.count <= 120, qualified.utf8.allSatisfy({ (48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0) || [45, 46, 47, 95].contains($0) }) {
                    FileHandle.standardError.write(Data("Worker: earlier PF anchor: \(qualified).\n".utf8))
                }
                throw SystemHelper.Failure.firewallEarlierAnchor
            }
        }
        return try pf(["-a", anchor, "-s", "rules"])
    }

    private static func mark(_ rules: String) -> String {
        rules.replacingOccurrences(of: "block drop quick all\n", with: "block drop quick all " + marker + "\n")
    }

    /// Read-only prerequisite check. The actual session still verifies every transition.
    static func diagnose() throws {
        _ = try SystemAnchor(offline: false, adopting: false)
    }

    private func replace(_ rules: String) throws -> String {
        let args = ["-a", String(anchor), "-f", "-"]
        let marked = Self.mark(rules)
        let canonical = try pf(["-n", "-v"] + args, input: marked)
        guard rules.isEmpty || canonical.contains(Self.marker) else { throw WorkerFailure.invalidRequest }
        if offline { simulated = canonical }
        else {
            _ = try pf(args, input: marked)
            let blocked = try PacketFilterPolicy.render(.blocked, uplink: "", uid: 0, endpoints: [])
            if rules == blocked {
                // PF state lookup precedes filter rule evaluation. Drop prior
                // connection state only after the blocking rules are installed.
                _ = try pf(["-F", "states"])
                requiresStateFree = true
            } else if rules.isEmpty {
                requiresStateFree = false
            }
        }
        return canonical
    }

    /// Explicit administrator recovery after a crash. The directory lock
    /// excludes a second live owner. Never clear an unmarked or foreign anchor.
    static func recover() throws {
        for name in [systemName, legacyName] {
            let args = ["-a", name]
            let report = try LabInterface.run("/sbin/pfctl", args + ["-s", "rules"])
            if report.isEmpty { continue }
            guard report.split(separator: "\n").last?.hasSuffix(marker) == true else {
                throw SystemHelper.Failure.recoveryRequired
            }
            try LabInterface.run("/sbin/pfctl", args + ["-f", "-"], input: "")
            guard try LabInterface.run("/sbin/pfctl", args + ["-s", "rules"]).isEmpty else {
                throw SystemHelper.Failure.recoveryRequired
            }
        }
    }

    static func prepare(uplink: String, uid: uid_t, endpoints: Set<PacketFilterPolicy.Endpoint>,
                        offline: Bool = false, adopting: Bool = false) throws -> SystemGuard {
        let anchor = try SystemAnchor(offline: offline, adopting: adopting)
        let session = try SystemGuard(uplink: uplink, uid: uid, endpoints: endpoints,
                                      replace: anchor.replace, inspect: anchor.inspect)
        try session.block()
        return session
    }

    /// The index comes from the descriptor owner. The client cannot nominate
    /// an interface. A lost lease always retires exceptions before returning.
    static func supervise(session: SystemGuard, index: UInt32, lease: Int32,
                          control: Int32, offline: Bool, profile: Bool = false,
                          carrierRoutes: CarrierRouteLease? = nil) throws {
        var dnsLease: SystemDNSLease?
        defer { try? dnsLease?.close() }
        var events = [pollfd(fd: lease, events: Int16(POLLIN), revents: 0),
                      pollfd(fd: control, events: Int16(POLLIN), revents: 0)]
        func verify() throws {
            guard poll(&events, 2, 0) == 0 else { throw WorkerFailure.lostClient }
            if !offline { try SystemRoutes.read().verify(index: index) }
            try carrierRoutes?.verify()
        }
        do {
            guard lease >= 0, control >= 0, (geteuid() != 0) == offline else {
                throw WorkerFailure.invalidRequest
            }
            let name: String
            if offline { name = "utun7" }
            else {
                var buffer = [CChar](repeating: 0, count: Int(IFNAMSIZ))
                guard let pointer = if_indextoname(index, &buffer) else { throw WorkerFailure.invalidRequest }
                name = String(cString: pointer)
            }
            try EngineLease.notify(1, on: control)
            try EngineLease.expect(2, on: control, timeout: profile && !offline ? 12000 : 6000)
            try session.activate(index: index, name: name, verify: verify)
            if profile && !offline { dnsLease = try SystemDNSLease(index: index, interface: name) }
            try verify()
            try EngineLease.notify(3, on: control)
            while poll(&events, 2, 500) == 0 {
                try session.monitor(index: index, verify: verify)
                try dnsLease?.verify()
            }
        } catch {
            try session.block()
            throw error
        }
        try session.block()
        try dnsLease?.close()
        if profile {
            // Engine loss or owner EOF leaves the block in place. Only an
            // explicit stop followed by verified teardown allows release.
            guard events[0].revents == 0 else { throw WorkerFailure.engineExited }
            try EngineLease.expect(4, on: control)
        }
        try EngineLease.notify(5, on: control)
        if profile {
            let action = try EngineLease.receiveByte(on: control)
            guard action == 6 || action == 8 else { throw WorkerFailure.invalidRequest }
            let verifyStopped = {
                var event = pollfd(fd: lease, events: Int16(POLLIN), revents: 0)
                var byte: UInt8 = 0
                guard poll(&event, 1, 1000) == 1, event.revents & Int16(POLLHUP) != 0,
                      read(lease, &byte, 1) == 0 else { throw WorkerFailure.invalidRequest }
                if !offline {
                    var name = [CChar](repeating: 0, count: Int(IFNAMSIZ))
                    let deadline = ContinuousClock.now.advanced(by: .seconds(3))
                    while if_indextoname(index, &name) != nil {
                        guard ContinuousClock.now < deadline else { throw WorkerFailure.invalidRequest }
                        usleep(50_000)
                    }
                    guard try SystemRoutes.read().warning == nil else { throw TransportRoute.Failure.changed }
                    try carrierRoutes?.close()
                }
            }
            if action == 8 { try session.hold(verifyStopped: verifyStopped) }
            else { try session.disconnect(verifyStopped: verifyStopped) }
            try EngineLease.notify(7, on: control)
        }
    }

    private static func prepareCarrier(session: SystemGuard, offline: Bool, carrierRoutes: CarrierRouteLease?) throws {
        try EngineLease.notify(8, on: STDOUT_FILENO)
        let deadline = ContinuousClock.now.advanced(by: .seconds(420))
        var events = [pollfd(fd: STDIN_FILENO, events: Int16(POLLIN), revents: 0),
                      pollfd(fd: STDOUT_FILENO, events: Int16(POLLIN), revents: 0)]
        while ContinuousClock.now < deadline {
            let ready = poll(&events, 2, 500)
            guard ready >= 0, events[0].revents == 0 else { throw WorkerFailure.lostClient }
            if events[1].revents != 0 {
                try EngineLease.expect(9, on: STDOUT_FILENO)
                try session.requireStarting()
                if !offline { guard try SystemRoutes.read().warning == nil else { throw TransportRoute.Failure.changed } }
                try carrierRoutes?.verify()
                return
            }
            try session.requireStarting()
            try carrierRoutes?.verify()
        }
        throw WorkerFailure.invalidRequest
    }

    static func serveProfile(uid: uid_t, offline: Bool) throws {
        signal(SIGPIPE, SIG_IGN)
        var info = stat()
        guard uid != 0, uid != uid_t.max, (geteuid() != 0) == offline,
              fstat(STDIN_FILENO, &info) == 0, info.st_mode & S_IFMT == S_IFIFO else {
            throw WorkerFailure.invalidRequest
        }
        let request = try TunnelRequest.receive(from: STDOUT_FILENO)
        if !offline {
            guard request.uplink.hasPrefix("en"), if_nametoindex(request.uplink) != 0,
                  try SystemRoutes.read().warning == nil else { throw SystemHelper.Failure.conflict }
        }
        let session = try prepare(uplink: request.uplink, uid: uid, endpoints: request.endpoints, offline: offline, adopting: request.staged)
        var carrierRoutes: CarrierRouteLease?
        defer { try? carrierRoutes?.close() }
        do {
            try session.start()
            if !offline {
                carrierRoutes = try CarrierRouteLease(request: request, requireGuard: session.requireStarting)
            }
            if request.staged { try prepareCarrier(session: session, offline: offline, carrierRoutes: carrierRoutes) }
            let index: UInt32
            var peer: FileHandle?
            defer { try? peer?.close() }
            if offline {
                peer = try PacketHandoff.lendFixture(channel: STDOUT_FILENO)
                index = 17
            } else {
                index = try LabInterface.lendSystem(mtu: request.mtu, session: session)
                try carrierRoutes?.verify(effective: true)
            }
            try supervise(session: session, index: index, lease: STDIN_FILENO,
                          control: STDOUT_FILENO, offline: offline, profile: true, carrierRoutes: carrierRoutes)
        } catch {
            if session.state != .released { try session.block() }
            try carrierRoutes?.close()
            throw error
        }
    }

    static func offlineEngineGuard() throws {
        signal(SIGPIPE, SIG_IGN)
        var info = stat()
        guard geteuid() != 0, fstat(STDIN_FILENO, &info) == 0, info.st_mode & S_IFMT == S_IFIFO else {
            throw WorkerFailure.invalidRequest
        }
        let session = try prepare(uplink: "en0", uid: geteuid(), endpoints: [
            try .init(address: "192.0.2.23", port: 443, carrier: .tcp)
        ], offline: true)
        try session.start()
        try supervise(session: session, index: 17, lease: STDIN_FILENO, control: STDOUT_FILENO, offline: true)
    }

    static func check() throws {
        let session = try prepare(uplink: "en0", uid: geteuid(), endpoints: [
            try .init(address: "192.0.2.23", port: 443, carrier: .tcp),
            try .init(address: "2001:db8::1", port: 8443, carrier: .udp)
        ], offline: true)
        try session.start()
        try session.requireStarting()
        try session.activate(index: 17, name: "utun7") {}
        do {
            try session.monitor(index: 17) { throw WorkerFailure.engineExited }
            throw WorkerFailure.invalidRequest
        } catch WorkerFailure.engineExited {}
        guard session.state == .blocked else { throw WorkerFailure.invalidRequest }
        try session.disconnect {}
        print("PF parsed system guard transitions and simulated engine loss. No rules installed.")
    }
}
