import Darwin
import Foundation
import HideEngine

/// Hold exact physical carrier routes above the utun split prefixes. PF still
/// grants transport access only to the selected endpoints and authorized UID.
final class CarrierRouteLease {
    private static let recoveryPath = SystemHelper.directory + "/CarrierRouteRecovery.json"
    private let pins: [CarrierRoutePin]
    private var owned = Set<String>()
    private var closed = false

    static var recoveryPending: Bool {
        var info = stat()
        return lstat(recoveryPath, &info) == 0 || errno != ENOENT
    }

    init(request: TunnelRequest, requireGuard: () throws -> Void) throws {
        let destinations = Set(request.endpoints.compactMap { CarrierRoutePin.canonical($0.address) })
        let index = if_nametoindex(request.uplink)
        guard geteuid() == 0, !Self.recoveryPending, (1...2).contains(destinations.count), index > 0 else {
            throw SystemHelper.Failure.carrierRouteFailed
        }
        pins = try destinations.sorted().map {
            try requireGuard()
            return try Self.lookup($0, interface: request.uplink, index: index, allowScopedBaseline: true)
        }
    }

    /// Adding the split prefixes can discard cloned host entries created by
    /// preflight traffic. Decide ownership only after that change, while PF
    /// still blocks ordinary traffic and the descriptor has not been lent.
    func install(requireGuard: () throws -> Void) throws {
        let destinations = Set(pins.map(\.destination))
        let initial = try Self.snapshot(destinations)
        for pin in pins where !initial.contains(where: { $0.destination == pin.destination }) {
            try requireGuard()
            try pin.verifyNextHop()
        }
        // Take ownership decisions after all route lookups that can clone entries.
        let records = try Self.snapshot(destinations)
        var planned = [CarrierRoutePin]()
        for pin in pins {
            let existing = records.filter { $0.destination == pin.destination }
            if existing.isEmpty { planned.append(pin) }
            else {
                guard existing.count == 1, existing[0].matches(pin), !existing[0].tagged else {
                    throw SystemHelper.Failure.carrierRouteConflict
                }
            }
        }
        owned = Set(planned.map(\.destination))
        if !planned.isEmpty { try Self.save(planned) }
        do {
            for pin in planned {
                try requireGuard()
                guard try Self.snapshot([pin.destination]).isEmpty else { throw SystemHelper.Failure.carrierRouteConflict }
                do { try LabInterface.run("/sbin/route", pin.arguments(add: true)) }
                catch let error as LabInterface.CommandFailure {
                    FileHandle.standardError.write(Data("Worker: carrier route add failed (\(error.message)).\n".utf8))
                    throw SystemHelper.Failure.carrierRouteInstallFailed
                }
            }
            try requireGuard()
            try verify(effective: true)
        } catch {
            try Self.restorePersistentIfNeeded()
            throw error
        }
    }

    private static func lookup(_ destination: String, interface: String, index: UInt32,
                               allowScopedBaseline: Bool = false) throws -> CarrierRoutePin {
        guard if_nametoindex(interface) == index else { throw SystemHelper.Failure.carrierRouteLookupFailed }
        guard let result = try? TransportRoute.lookupNow(destination) else {
            throw SystemHelper.Failure.carrierRouteLookupFailed
        }
        guard result.route.interface == interface, result.route.index == index else {
            throw SystemHelper.Failure.carrierRouteConflict
        }
        if let pin = try? CarrierRoutePin.fromLookup(result, destination: destination, interface: interface, index: index) {
            return pin
        }
        // The app already selected this physical interface. Some gateway
        // routes are available only with an interface scope. Never use this
        // fallback to override an observed conflicting unscoped route.
        if allowScopedBaseline, let result = try? TransportRoute.lookupNow(destination, scope: index),
           let pin = try? CarrierRoutePin.fromLookup(result, destination: destination, interface: interface, index: index) {
            return pin
        }
        FileHandle.standardError.write(Data("Worker: carrier route socket lookup or gateway validation failed.\n".utf8))
        throw SystemHelper.Failure.carrierRouteLookupFailed
    }

    private static func snapshot(_ destinations: Set<String>) throws -> [CarrierRoutePin.Record] {
        guard let result = try? CarrierRoutePin.exactHosts(SystemRoutes.readTable(), destinations: destinations) else {
            throw SystemHelper.Failure.carrierRouteReadbackFailed
        }
        return result
    }

    func verify(effective: Bool = false) throws {
        let records = try Self.snapshot(Set(pins.map(\.destination)))
        for pin in pins {
            let entries = records.filter { $0.destination == pin.destination }
            guard if_nametoindex(pin.interface) == pin.index, entries.count == 1,
                  owned.contains(pin.destination) ? entries[0].owned(pin) : entries[0].matches(pin) && !entries[0].tagged else {
                throw SystemHelper.Failure.carrierRouteReadbackFailed
            }
            if effective, (try? Self.lookup(pin.destination, interface: pin.interface, index: pin.index)) != pin {
                throw SystemHelper.Failure.carrierEffectiveRouteFailed
            }
        }
    }

    func close() throws {
        guard !closed else { return }
        try Self.restorePersistentIfNeeded()
        closed = true
    }

    private static func save(_ pins: [CarrierRoutePin]) throws {
        let data = try JSONEncoder().encode(pins)
        // A crash before publishing this temporary file cannot leave a partial
        // recovery record: no route is added until the atomic rename returns.
        let staging = recoveryPath + ".pending"
        guard unlink(staging) == 0 || errno == ENOENT else { throw SystemHelper.Failure.recoveryRequired }
        let fd = open(staging, O_CREAT | O_EXCL | O_NOFOLLOW | O_WRONLY | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw SystemHelper.Failure.recoveryRequired }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        defer {
            try? handle.close()
            _ = unlink(staging)
        }
        do {
            try handle.write(contentsOf: data)
            try handle.synchronize()
            guard renamex_np(staging, recoveryPath, UInt32(RENAME_EXCL)) == 0 else {
                throw SystemHelper.Failure.recoveryRequired
            }
        } catch { throw SystemHelper.Failure.recoveryRequired }
    }

    /// The directory lock excludes another helper session. Never delete an
    /// existing borrowed route or any entry whose ownership cannot be proved.
    static func restorePersistentIfNeeded() throws {
        guard recoveryPending else { return }
        do { try removeOwnedRoutes() }
        catch { throw SystemHelper.Failure.recoveryRequired }
    }

    private static func removeOwnedRoutes() throws {
        guard geteuid() == 0 else { throw SystemHelper.Failure.recoveryRequired }
        let fd = open(recoveryPath, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
        guard fd >= 0 else { throw SystemHelper.Failure.recoveryRequired }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        defer { try? handle.close() }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_uid == 0, info.st_nlink == 1, info.st_mode & S_IFMT == S_IFREG,
              info.st_mode & 0o077 == 0, (1...4096).contains(info.st_size),
              let data = try handle.read(upToCount: 4097), data.count == info.st_size,
              let records = try? JSONDecoder().decode([CarrierRoutePin].self, from: data),
              (1...2).contains(records.count), Set(records.map(\.destination)).count == records.count else {
            throw SystemHelper.Failure.recoveryRequired
        }
        guard records.allSatisfy({ pin in
            (try? CarrierRoutePin(destination: pin.destination, interface: pin.interface, index: pin.index,
                                  gateway: pin.gateway, gatewayScope: pin.gatewayScope)) == pin
        }) else { throw SystemHelper.Failure.recoveryRequired }
        for pin in records {
            let entries = try snapshot([pin.destination])
            guard try pin.requiresRemoval(entries) else { continue }
            guard if_nametoindex(pin.interface) == pin.index else {
                throw SystemHelper.Failure.recoveryRequired
            }
            _ = try LabInterface.run("/sbin/route", pin.arguments(add: false))
            guard try !pin.requiresRemoval(snapshot([pin.destination])) else {
                throw SystemHelper.Failure.recoveryRequired
            }
        }
        guard unlink(recoveryPath) == 0 else { throw SystemHelper.Failure.recoveryRequired }
    }
}
