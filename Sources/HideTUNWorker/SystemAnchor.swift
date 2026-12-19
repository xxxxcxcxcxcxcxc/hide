import Darwin
import Foundation
import HideEngine

/// One private anchor. Never enable PF, replace the main rules or flush states.
final class SystemAnchor {
    private let anchor = "com.apple/hide." + UUID().uuidString.prefix(16)
    private let offline: Bool
    private var simulated = ""

    private init(offline: Bool) throws {
        guard (geteuid() != 0) == offline else { throw WorkerFailure.invalidRequest }
        self.offline = offline
        guard try inspect().isEmpty else { throw WorkerFailure.invalidRequest }
    }

    private func pf(_ arguments: [String], input: String? = nil) throws -> String {
        try LabInterface.run("/sbin/pfctl", arguments, input: input)
    }

    private func inspect() throws -> String {
        if offline { return simulated }
        guard try pf(["-s", "info"]).contains("Status: Enabled"),
              try pf(["-s", "rules"]).split(separator: "\n").first == "anchor \"com.apple/*\" all" else {
            throw SystemGuard.Failure.protectionUnverified
        }
        return try pf(["-a", anchor, "-s", "rules"])
    }

    private func replace(_ rules: String) throws -> String {
        let args = ["-a", String(anchor), "-f", "-"]
        let canonical = try pf(["-n", "-v"] + args, input: rules)
        if offline { simulated = canonical }
        else { _ = try pf(args, input: rules) }
        return canonical
    }

    static func prepare(uplink: String, uid: uid_t, endpoints: Set<PacketFilterPolicy.Endpoint>,
                        offline: Bool = false) throws -> SystemGuard {
        let anchor = try SystemAnchor(offline: offline)
        let session = try SystemGuard(uplink: uplink, uid: uid, endpoints: endpoints,
                                      replace: anchor.replace, inspect: anchor.inspect)
        try session.block()
        return session
    }

    /// The index comes from the descriptor owner. The client cannot nominate
    /// an interface. A lost lease always retires exceptions before returning.
    static func supervise(session: SystemGuard, index: UInt32, lease: Int32,
                          control: Int32, offline: Bool, profile: Bool = false) throws {
        var events = [pollfd(fd: lease, events: Int16(POLLIN), revents: 0),
                      pollfd(fd: control, events: Int16(POLLIN), revents: 0)]
        func verify() throws {
            guard poll(&events, 2, 0) == 0 else { throw WorkerFailure.lostClient }
            if !offline { try SystemRoutes.read().verify(index: index) }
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
            try EngineLease.expect(2, on: control)
            try session.activate(index: index, name: name, verify: verify)
            try EngineLease.notify(3, on: control)
            while poll(&events, 2, 500) == 0 {
                try session.monitor(index: index, verify: verify)
            }
        } catch {
            try session.block()
            throw error
        }
        try session.block()
        if profile {
            // Engine loss or owner EOF leaves the block in place. Only an
            // explicit stop followed by verified teardown allows release.
            guard events[0].revents == 0 else { throw WorkerFailure.engineExited }
            try EngineLease.expect(4, on: control)
        }
        try EngineLease.notify(5, on: control)
        if profile {
            try EngineLease.expect(6, on: control)
            try session.disconnect {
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
                }
            }
            try EngineLease.notify(7, on: control)
        }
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
            guard try SystemRoutes.read().warning == nil else { throw TransportRoute.Failure.changed }
        }
        let session = try prepare(uplink: request.uplink, uid: uid, endpoints: request.endpoints, offline: offline)
        do {
            try session.start()
            let index: UInt32
            var peer: FileHandle?
            defer { try? peer?.close() }
            if offline {
                peer = try PacketHandoff.lendFixture(channel: STDOUT_FILENO)
                index = 17
            } else {
                index = try LabInterface.lendSystem(mtu: request.mtu, session: session)
            }
            try supervise(session: session, index: index, lease: STDIN_FILENO,
                          control: STDOUT_FILENO, offline: offline, profile: true)
        } catch {
            if session.state != .released { try session.block() }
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
