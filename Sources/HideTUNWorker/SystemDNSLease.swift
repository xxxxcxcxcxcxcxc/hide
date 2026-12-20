import Darwin
import Foundation
import SystemConfiguration
import HideEngine

/// Temporary Dynamic Store values are owned by this root guard's store session.
/// They disappear when the guard exits, including abnormal termination. If
/// configd ignores the temporary service, journal the primary DNS override.
final class SystemDNSLease {
    private let store: SCDynamicStore
    private let ipv4Key: String
    private let dnsKey: String
    private let index: UInt32
    private let interface: String
    private var ownsIPv4 = false
    private var ownsDNS = false
    private var usesPersistent = false
    private var nextCheck = ContinuousClock.now

    init(index: UInt32, interface: String) throws {
        guard let store = SCDynamicStoreCreate(nil, "Hide System DNS" as CFString, nil, nil) else {
            throw SystemGuard.Failure.protectionUnverified
        }
        self.store = store
        self.index = index
        self.interface = interface
        let service = "State:/Network/Service/" + UUID().uuidString
        ipv4Key = service + "/IPv4"
        dnsKey = service + "/DNS"
        let ipv4: [String: Any] = [
            "Addresses": ["198.18.25.1"], "SubnetMasks": ["255.255.255.252"],
            "InterfaceName": interface
        ]
        let dns: [String: Any] = [
            "ServerAddresses": [SystemDNSPolicy.loopbackAddress], "ServerPort": SystemDNSPolicy.loopbackPort,
            "SupplementalMatchDomains": [""],
            "SupplementalMatchOrders": [0], "SupplementalMatchDomainsNoSearch": 1,
            "SearchOrder": 0, "InterfaceName": interface
        ]
        guard try routeMatches() else { throw SystemGuard.Failure.protectionUnverified }
        ownsIPv4 = SCDynamicStoreAddTemporaryValue(store, ipv4Key as CFString, ipv4 as CFDictionary)
        guard ownsIPv4 else { throw SystemGuard.Failure.protectionUnverified }
        ownsDNS = SCDynamicStoreAddTemporaryValue(store, dnsKey as CFString, dns as CFDictionary)
        guard ownsDNS else {
            try? close()
            throw SystemGuard.Failure.protectionUnverified
        }
        if try !waitForResolver() {
            // Some macOS configurations ignore a synthetic supplemental
            // service. Preserve the primary service's original DNS addresses
            // before temporarily applying the tunnel resolver there.
            try close()
            usesPersistent = true
            do {
                try applyPersistent()
                guard try waitForResolver() else { throw SystemGuard.Failure.protectionUnverified }
            } catch {
                try close()
                throw error
            }
        }
        try verify(force: true)
    }

    func verify(force: Bool = false) throws {
        if !force && ContinuousClock.now < nextCheck { return }
        nextCheck = ContinuousClock.now.advanced(by: .seconds(2))
        if !usesPersistent {
            guard let dns = SCDynamicStoreCopyValue(store, dnsKey as CFString) as? [String: Any],
                  dns["ServerAddresses"] as? [String] == [SystemDNSPolicy.loopbackAddress],
                  dns["ServerPort"] as? Int == SystemDNSPolicy.loopbackPort else {
                throw SystemGuard.Failure.protectionUnverified
            }
        }
        guard try routeMatches(), try Self.defaultResolverIsLocal() else {
            throw SystemGuard.Failure.protectionUnverified
        }
    }

    func close() throws {
        if ownsDNS {
            SCDynamicStoreRemoveValue(store, dnsKey as CFString)
            ownsDNS = false
        }
        if ownsIPv4 {
            SCDynamicStoreRemoveValue(store, ipv4Key as CFString)
            ownsIPv4 = false
        }
        if usesPersistent {
            try Self.restorePersistentIfNeeded()
            usesPersistent = false
        }
    }

    deinit { try? close() }

    private func waitForResolver() throws -> Bool {
        let deadline = ContinuousClock.now.advanced(by: .seconds(5))
        while ContinuousClock.now < deadline {
            if try Self.defaultResolverIsLocal() { return true }
            usleep(100_000)
        }
        return false
    }

    private struct Recovery: Codable {
        let serviceID: String
        let originalAddresses: [String]?
        let hadConfiguration: Bool
        // Optional fields allow recovery of a previously installed helper's lease.
        let originalPort: Int?
        let appliedPort: Int?
    }

    private static let recoveryPath = SystemHelper.directory + "/DNSRecovery.json"

    static var recoveryPending: Bool {
        var info = stat()
        return lstat(recoveryPath, &info) == 0 || errno != ENOENT
    }

    private static func withPreferences<T>(_ operation: (SCPreferences) throws -> T) throws -> T {
        guard let prefs = SCPreferencesCreate(nil, "Hide DNS" as CFString, nil),
              SCPreferencesLock(prefs, false) else { throw SystemGuard.Failure.protectionUnverified }
        defer { SCPreferencesUnlock(prefs) }
        SCPreferencesSynchronize(prefs)
        return try operation(prefs)
    }

    private func applyPersistent() throws {
        guard let global = SCDynamicStoreCopyValue(store, "State:/Network/Global/IPv4" as CFString) as? [String: Any],
              let id = global["PrimaryService"] as? String, UUID(uuidString: id) != nil,
              let primary = global["PrimaryInterface"] as? String, primary.hasPrefix("en"),
              !Self.recoveryPending else { throw SystemGuard.Failure.protectionUnverified }
        try Self.withPreferences { prefs in
            guard let service = SCNetworkServiceCopy(prefs, id as CFString),
                  let dns = SCNetworkServiceCopyProtocol(service, kSCNetworkProtocolTypeDNS) else {
                throw SystemGuard.Failure.protectionUnverified
            }
            let original = SCNetworkProtocolGetConfiguration(dns) as? [String: Any]
            let addresses = original?["ServerAddresses"] as? [String]
            let port = original?["ServerPort"] as? Int
            guard original?["ServerAddresses"] == nil || addresses != nil,
                  original?["ServerPort"] == nil || port != nil else {
                throw SystemGuard.Failure.protectionUnverified
            }
            try Self.saveRecovery(.init(serviceID: id, originalAddresses: addresses, hadConfiguration: original != nil,
                                        originalPort: port, appliedPort: SystemDNSPolicy.loopbackPort))
            var applied = original ?? [:]
            applied["ServerAddresses"] = [SystemDNSPolicy.loopbackAddress]
            applied["ServerPort"] = SystemDNSPolicy.loopbackPort
            guard SCNetworkProtocolSetConfiguration(dns, applied as CFDictionary),
                  SCPreferencesCommitChanges(prefs), SCPreferencesApplyChanges(prefs) else {
                throw SystemGuard.Failure.protectionUnverified
            }
        }
    }

    private static func saveRecovery(_ record: Recovery) throws {
        let fd = open(recoveryPath, O_CREAT | O_EXCL | O_NOFOLLOW | O_WRONLY | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw SystemHelper.Failure.recoveryRequired }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        defer { try? handle.close() }
        do {
            try handle.write(contentsOf: JSONEncoder().encode(record))
            try handle.synchronize()
        } catch {
            _ = unlink(recoveryPath)
            throw error
        }
    }

    static func restorePersistentIfNeeded() throws {
        guard recoveryPending else { return }
        let fd = open(recoveryPath, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
        guard fd >= 0 else { throw SystemHelper.Failure.recoveryRequired }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        defer { try? handle.close() }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_uid == 0, info.st_mode & S_IFMT == S_IFREG,
              info.st_mode & 0o077 == 0, (1...16_384).contains(info.st_size),
              let data = try handle.read(upToCount: 16_385),
              data.count == info.st_size,
              let record = try? JSONDecoder().decode(Recovery.self, from: data),
              UUID(uuidString: record.serviceID) != nil else { throw SystemHelper.Failure.recoveryRequired }
        try withPreferences { prefs in
            guard let service = SCNetworkServiceCopy(prefs, record.serviceID as CFString),
                  let dns = SCNetworkServiceCopyProtocol(service, kSCNetworkProtocolTypeDNS) else { return }
            var current = SCNetworkProtocolGetConfiguration(dns) as? [String: Any] ?? [:]
            // Do not overwrite a resolver the maintainer changed independently.
            let appliedAddress = record.appliedPort == nil ? SystemDNSPolicy.address : SystemDNSPolicy.loopbackAddress
            let ownsAddress = current["ServerAddresses"] as? [String] == [appliedAddress]
            var changed = ownsAddress
            if ownsAddress { current["ServerAddresses"] = record.originalAddresses }
            if let port = record.appliedPort {
                guard port == SystemDNSPolicy.loopbackPort else { throw SystemHelper.Failure.recoveryRequired }
                if current["ServerPort"] as? Int == port {
                    current["ServerPort"] = record.originalPort
                    changed = true
                }
            }
            guard changed else { return }
            let configuration: CFDictionary? = current.isEmpty && !record.hadConfiguration ? nil : current as CFDictionary
            guard SCNetworkProtocolSetConfiguration(dns, configuration),
                  SCPreferencesCommitChanges(prefs), SCPreferencesApplyChanges(prefs) else {
                throw SystemHelper.Failure.recoveryRequired
            }
        }
        guard unlink(recoveryPath) == 0 else { throw SystemHelper.Failure.recoveryRequired }
    }

    private func routeMatches() throws -> Bool {
        func routeInterface(_ address: String) throws -> String? {
            let report = try LabInterface.run("/sbin/route", ["-n", "get", address])
            return report.split(separator: "\n").compactMap { line -> String? in
                let fields = line.split(separator: ":", maxSplits: 1)
                guard fields.count == 2, fields[0].trimmingCharacters(in: .whitespaces) == "interface" else { return nil }
                return fields[1].trimmingCharacters(in: .whitespaces)
            }.first
        }
        return try routeInterface(SystemDNSPolicy.address) == interface && if_nametoindex(interface) == index &&
            routeInterface(SystemDNSPolicy.loopbackAddress) == "lo0"
    }

    private static func defaultResolverIsLocal() throws -> Bool {
        let report = try LabInterface.run("/usr/sbin/scutil", ["--dns"])
        return SystemDNSPolicy.hasLoopbackDefault(report)
    }
}
