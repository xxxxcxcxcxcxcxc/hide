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
    static func supervise(session: SystemGuard, index: UInt32, lease: Int32) throws {
        func verify() throws {
            var event = pollfd(fd: lease, events: Int16(POLLIN), revents: 0)
            guard lease >= 0, poll(&event, 1, 0) == 0 else { throw WorkerFailure.lostClient }
            try SystemRoutes.read().verify(index: index)
        }
        do {
            var buffer = [CChar](repeating: 0, count: Int(IFNAMSIZ))
            guard let pointer = if_indextoname(index, &buffer) else { throw WorkerFailure.invalidRequest }
            try session.activate(index: index, name: String(cString: pointer), verify: verify)
            var event = pollfd(fd: lease, events: Int16(POLLIN), revents: 0)
            while poll(&event, 1, 500) == 0 {
                try session.monitor(index: index, verify: verify)
            }
        } catch {
            try session.block()
            throw error
        }
        try session.block()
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
