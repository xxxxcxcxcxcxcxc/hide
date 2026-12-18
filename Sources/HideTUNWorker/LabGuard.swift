import Darwin
import Foundation
import HideEngine

/// Only two documentation hosts. Never enable PF, reload the main ruleset,
/// flush states or add a pass rule that could override another VPN's policy.
struct LabGuard {
    let targets: [String]
    let offline: Bool
    private let anchor: String = "com.apple/hide." + UUID().uuidString.prefix(16)

    private func pf(_ arguments: [String], input: String? = nil) throws -> String {
        try LabInterface.run("/sbin/pfctl", arguments, input: input)
    }

    private func checkParent() throws {
        let status = try pf(["-s", "info"])
        let main = try pf(["-s", "rules"])
        guard status.contains("Status: Enabled"),
              main.split(separator: "\n").contains(where: { $0.hasPrefix("anchor \"com.apple/*\"") })
        else { throw WorkerFailure.invalidRequest }
    }

    private func replace(tunnel: String?) throws {
        let scope = tunnel.map { " on ! " + $0 } ?? ""
        let rules = """
        block drop out quick\(scope) inet to \(targets[0])/32 label "hide-lab-4"
        block drop out quick\(scope) inet6 to \(targets[1])/128 label "hide-lab-6"

        """
        let args = ["-a", anchor, "-f", "-"]
        let parsed = try pf(["-n", "-v"] + args, input: rules)
        if !offline { _ = try pf(args, input: rules) }
        let output = try offline ? parsed : pf(["-a", anchor, "-s", "rules"])
        let actual = output.split(separator: "\n")
        guard actual.count == 2 else { throw WorkerFailure.invalidRequest }
        for (i, family) in ["inet", "inet6"].enumerated() {
            guard actual[i].hasPrefix("block drop out quick\(scope) \(family) "),
                  actual[i].contains(" to " + targets[i] + " "),
                  actual[i].contains(i == 0 ? "hide-lab-4" : "hide-lab-6") else {
                throw WorkerFailure.invalidRequest
            }
        }
        if !offline { try checkParent() }
    }

    private func packets(_ family: Int32) throws -> UInt64 {
        let output = try pf(["-a", anchor, "-s", "labels"])
        guard let count = PacketFilterPolicy.outboundPackets(output, label: "hide-lab-" + String(family))
        else { throw WorkerFailure.invalidRequest }
        return count
    }

    private func clear() throws {
        if offline { return }
        _ = try pf(["-a", anchor, "-f", "-"], input: "")
        guard try pf(["-a", anchor, "-s", "rules"]).trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        else { throw WorkerFailure.invalidRequest }
    }

    // The launcher owns this pipe independently of the engine. An index
    // activates the scoped exception, zero retires it, EOF ends the lease.
    func run() async throws {
        var info = stat()
        guard (geteuid() != 0) == offline, fstat(STDIN_FILENO, &info) == 0,
              info.st_mode & S_IFMT == S_IFIFO else { throw WorkerFailure.invalidRequest }
        try LabInterface.validate(targets)
        signal(SIGPIPE, SIG_IGN)
        // Let pipe closure drive cleanup when the terminal interrupts the group.
        signal(SIGINT, SIG_IGN)
        signal(SIGHUP, SIG_IGN)
        if !offline {
            do { try checkParent() }
            catch {
                FileHandle.standardError.write(Data("Worker: scoped checks require active PF and the wildcard anchor. No PF changes.\n".utf8))
                throw error
            }
            guard try pf(["-a", anchor, "-s", "rules"]).isEmpty else { throw WorkerFailure.invalidRequest }
            FileHandle.standardError.write(Data("Worker: temporary PF anchor \(anchor)\n".utf8))
        }
        do {
            try replace(tunnel: nil)
            try FileHandle.standardOutput.write(contentsOf: Data("B".utf8))
            try await supervise()
        } catch {
            if !offline {
                // Keep both destinations blocked while the launcher closes
                // the engine lease, including on an unsuccessful transition.
                try? replace(tunnel: nil)
                try? FileHandle.standardOutput.write(contentsOf: Data("F".utf8))
                var pipe = pollfd(fd: STDIN_FILENO, events: Int16(POLLIN), revents: 0)
                let end = ContinuousClock.now.advanced(by: .seconds(12))
                while ContinuousClock.now < end {
                    if poll(&pipe, 1, 100) <= 0 { continue }
                    var discard: Int32 = 0
                    if read(STDIN_FILENO, &discard, 4) <= 0 { break }
                }
            }
            try clear()
            throw error
        }
        try clear()
    }

    private func supervise() async throws {
        var input = pollfd(fd: STDIN_FILENO, events: Int16(POLLIN), revents: 0)
        let deadline = ContinuousClock.now.advanced(by: .seconds(60))
        var active: Int32?
        var retired = false
        var baseline: [Int32: UInt64] = [:]
        var witnessed = false
        while ContinuousClock.now < deadline {
            let ready = poll(&input, 1, 500)
            if ready < 0 && errno == EINTR { continue }
            guard ready >= 0 else { throw WorkerFailure.lostClient }
            if ready == 0 {
                if let current = active, !offline {
                    do { try await verify(current) }
                    catch {
                        try replace(tunnel: nil)
                        active = nil
                        retired = true
                        try FileHandle.standardOutput.write(contentsOf: Data("F".utf8))
                    }
                }
                continue
            }
            var raw: Int32 = 0
            let count = read(STDIN_FILENO, &raw, MemoryLayout<Int32>.size)
            if count == 0 { return }
            guard count == 4 else { throw WorkerFailure.invalidRequest }
            let index = Int32(bigEndian: raw)
            if index == -4 || index == -6 {
                guard !offline, active == nil else { throw WorkerFailure.invalidRequest }
                let count = try packets(-index)
                if let previous = baseline.removeValue(forKey: index) {
                    guard count > previous else { throw WorkerFailure.invalidRequest }
                    witnessed = true
                    try FileHandle.standardOutput.write(contentsOf: Data("D".utf8))
                } else {
                    baseline[index] = count
                    try FileHandle.standardOutput.write(contentsOf: Data("C".utf8))
                }
            } else if index == 0 {
                try replace(tunnel: nil)
                active = nil
                retired = true
                try FileHandle.standardOutput.write(contentsOf: Data("B".utf8))
            } else {
                guard !retired, active == nil, index > 0, baseline.isEmpty, offline || witnessed else {
                    throw WorkerFailure.invalidRequest
                }
                let name: String
                if offline { name = "utun7" }
                else {
                    try await verify(index)
                    var buffer = [CChar](repeating: 0, count: Int(IFNAMSIZ))
                    guard let pointer = if_indextoname(UInt32(index), &buffer) else {
                        throw WorkerFailure.invalidRequest
                    }
                    name = String(cString: pointer)
                    guard name.hasPrefix("utun"), PacketFilterPolicy.supportsUplink(name) else {
                        throw WorkerFailure.invalidRequest
                    }
                }
                try replace(tunnel: name)
                active = index
                try FileHandle.standardOutput.write(contentsOf: Data("T".utf8))
            }
        }
        throw WorkerFailure.lostClient
    }

    private func verify(_ index: Int32) async throws {
        try await TransportRoute.verifyTunnel(index: index, ipv4: targets[0], ipv6: targets[1])
    }
}
