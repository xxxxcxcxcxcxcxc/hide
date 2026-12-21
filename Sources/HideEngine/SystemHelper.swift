import Darwin
import Foundation

/// The installed binary is never setuid. Authorization belongs to the
/// administrator's terminal session and cannot be requested over the app IPC.
package enum SystemHelper {
    package static let directory = "/Library/PrivilegedHelperTools/org.hideclient.system"
    package static let path = directory + "/HideTUNWorker"
    package enum Failure: Int32, Error {
        case unavailable = 80, conflict, unauthorized, busy, recoveryRequired
        case firewallDisabled, firewallLayoutConflict, firewallStateConflict, firewallCommandFailed
        case firewallRuleVerificationFailed, tunnelAddressConflict, tunnelConfigurationFailed
        case splitRoutesFailed, descriptorTransferFailed, controlChannelUnavailable
        case firewallAnchorOrderConflict, firewallSkippedInterface, firewallEarlierAnchor
        case carrierRouteFailed
        case carrierRouteLookupFailed, carrierRouteConflict, carrierRouteInstallFailed, carrierRouteReadbackFailed
        case carrierNextHopFailed, carrierEffectiveRouteFailed

        package var message: String {
            switch self {
            case .unavailable: "Install the matching helper with the system lab launcher."
            case .conflict: "Another VPN or conflicting route is active. Hide! preserved the existing routes."
            case .unauthorized: "Administrator authorization is unavailable. Restart Hide! with the system lab launcher."
            case .busy: "Another Hide! system session is running. Close it before reconnecting."
            case .recoveryRequired: "A previous firewall, DNS or carrier route session needs recovery. Use Unlock Internet before retrying."
            case .firewallDisabled: "The macOS packet firewall (PF) is disabled. Enable it before starting system protection."
            case .firewallLayoutConflict: "Existing PF rules or skipped interfaces prevent verified system-wide blocking."
            case .firewallStateConflict: "PF connection states remained after the blocking rules were installed."
            case .firewallCommandFailed: "The system helper could not read or apply the PF firewall rules."
            case .firewallRuleVerificationFailed: "The installed firewall rules could not be verified."
            case .tunnelAddressConflict: "A tunnel already uses Hide!’s reserved local interface addresses."
            case .tunnelConfigurationFailed: "macOS rejected the new tunnel interface address or configuration."
            case .splitRoutesFailed: "macOS rejected or changed the system-wide IPv4/IPv6 tunnel routes."
            case .descriptorTransferFailed: "The helper could not create or transfer the native tunnel descriptor."
            case .controlChannelUnavailable: "The administrator helper did not receive Hide!’s private control socket."
            case .firewallAnchorOrderConflict: "The active PF filter rules do not start with the unrestricted macOS wildcard anchor."
            case .firewallSkippedInterface: "PF skips filtering on a non-loopback network interface. System-wide blocking cannot be verified."
            case .firewallEarlierAnchor: "Another populated PF filter anchor runs before Hide!’s firewall anchor."
            case .carrierRouteFailed: "The system helper could not verify the physical route to the selected server. Check your network connection and retry."
            case .carrierRouteLookupFailed: "Hide! could not locate a physical gateway for the selected VPN server. Check the current network and reconnect."
            case .carrierRouteConflict: "An existing host route conflicts with the selected VPN server. Hide! has preserved that route."
            case .carrierRouteInstallFailed: "macOS rejected the protected carrier host route. Unlock Internet and try another server."
            case .carrierRouteReadbackFailed: "The carrier route changed or did not match the physical gateway after installation. Unlock Internet and retry."
            case .carrierNextHopFailed: "The previously verified physical gateway became unreachable after installing the tunnel routes. Unlock Internet and retry."
            case .carrierEffectiveRouteFailed: "The installed carrier host route did not select the physical interface. Unlock Internet and retry."
            }
        }
    }

    package static func installed() -> Bool {
        for name in ["/Library/PrivilegedHelperTools", directory, path] {
            var info = stat()
            guard lstat(name, &info) == 0, info.st_uid == 0, info.st_mode & 0o6022 == 0,
                  info.st_mode & S_IFMT == (name == path ? S_IFREG : S_IFDIR) else { return false }
        }
        return true
    }

    package static func check(worker: URL) throws {
        guard geteuid() != 0, installed(),
              FileManager.default.contentsEqual(atPath: path, andPath: worker.path) else {
            throw Failure.unavailable
        }
        guard try SystemRoutes.read().warning == nil else { throw Failure.conflict }
    }

    package static func checkAuthorization() throws {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/sudo")
        process.arguments = ["-n", "-v"]
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        process.environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin"]
        try process.run()
        process.waitUntilExit()
        guard process.terminationReason == .exit, process.terminationStatus == 0 else { throw Failure.unauthorized }
    }
}
