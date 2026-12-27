import Darwin
import CryptoKit
import Foundation

/// The GUI keeps an authenticated channel to one root-owned worker per app launch.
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
        case authorizationCancelled

        package var message: String {
            switch self {
            case .unavailable: "The bundled system helper is unavailable or could not be installed. Reopen an up-to-date Hide! application."
            case .conflict: "Another VPN or conflicting route is active. Hide! preserved the existing routes."
            case .unauthorized: "Administrator authorization is required to start or restore system networking. Try again and approve the macOS prompt."
            case .authorizationCancelled: "Administrator authorization was cancelled."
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
        var info = stat()
        guard geteuid() != 0, worker.isFileURL, lstat(worker.path, &info) == 0,
              info.st_mode & S_IFMT == S_IFREG, (1...67_108_864).contains(info.st_size) else {
            throw Failure.unavailable
        }
        guard try SystemRoutes.read().warning == nil else { throw Failure.conflict }
    }

    package static func matches(worker: URL) -> Bool {
        installed() && FileManager.default.contentsEqual(atPath: path, andPath: worker.path)
    }

    static var usesTerminalAuthorization: Bool {
        ProcessInfo.processInfo.arguments.contains("--system-lab")
    }

    private static func quote(_ value: String) -> String {
        "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    /// Only fixed root actions and a checksum-verified bundled helper are
    /// passed to the administrator shell. User profile content stays outside.
    static func administratorCommand(worker: URL, action: String, socket: String? = nil) throws -> AdministratorCommand {
        try AdministratorCommand(administratorShell(worker: worker, action: action, socket: socket))
    }

    package static func administratorShell(worker: URL, action: String, socket: String? = nil) throws -> String {
        guard action == "--gui-session", let socket, geteuid() != 0 else { throw Failure.unauthorized }
        var command = "set -eu\n"
        if !matches(worker: worker) {
            var info = stat()
            guard worker.isFileURL, lstat(worker.path, &info) == 0, info.st_mode & S_IFMT == S_IFREG,
                  (1...67_108_864).contains(info.st_size) else { throw Failure.unavailable }
            let bytes = try Data(contentsOf: worker)
            let digest = SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined()
            command += """
            umask 022
            root=/Library/PrivilegedHelperTools
            dir=\(quote(directory))
            helper=\(quote(path))
            safe_owner() {
                [ ! -L "$1" ] && [ "$(/usr/bin/stat -f %u "$1")" = 0 ] || exit 80
                mode=$(/usr/bin/stat -f %Lp "$1")
                [ "$((0$mode & 06022))" -eq 0 ] || exit 80
            }
            if [ ! -e "$root" ] && [ ! -L "$root" ]; then /bin/mkdir -m 755 "$root"; fi
            safe_owner "$root"; [ -d "$root" ] || exit 80
            if [ ! -e "$dir" ] && [ ! -L "$dir" ]; then /bin/mkdir -m 755 "$dir"; fi
            safe_owner "$dir"; [ -d "$dir" ] || exit 80
            if [ -e "$helper" ] || [ -L "$helper" ]; then
                safe_owner "$helper"; [ -f "$helper" ] || exit 80
            fi
            staged=$(/usr/bin/mktemp "$dir/HideTUNWorker.update.XXXXXX")
            trap '/bin/rm -f "$staged"' EXIT
            /usr/bin/install -o root -g wheel -m 755 \(quote(worker.path)) "$staged"
            [ "$(/usr/bin/shasum -a 256 "$staged" | /usr/bin/awk '{print $1}')" = \(quote(digest)) ] || exit 80
            /usr/bin/codesign --verify --strict "$staged" || exit 80
            /bin/mv -f "$staged" "$helper"
            trap - EXIT

            """
        }
        command += "exec " + quote(path) + " " + action + " " + String(geteuid())
        command += " " + quote(socket)
        return command
    }

    static let session = AdministratorSession()

    actor AdministratorSession {
        private var current: (command: AdministratorCommand, channel: FileHandle, lifetime: Pipe)?
        private var authorizing = false

        func authorize(worker: URL) async throws {
            guard !authorizing else { throw Failure.busy }
            authorizing = true
            defer { authorizing = false }
            if current?.command.process.isRunning != true {
                let rendezvous = try SystemAuthorizationChannel()
                let lifetime = Pipe()
                let command = try administratorCommand(worker: worker, action: "--gui-session", socket: rendezvous.path)
                let channel = try await rendezvous.accept(command: command, lifetime: lifetime)
                current = (command, channel, lifetime)
            }
            try await perform(.diagnose, worker: worker)
        }

        func request(_ action: SystemAuthorizationChannel.Action, worker: URL, lifetime: Pipe? = nil) throws -> (FileHandle, Process) {
            guard let current, current.command.process.isRunning else { throw Failure.unauthorized }
            guard matches(worker: worker) else { throw Failure.unavailable }
            let channel = try SystemAuthorizationChannel.request(action, on: current.channel.fileDescriptor, lifetime: lifetime)
            return (channel, current.command.process)
        }

        func perform(_ action: SystemAuthorizationChannel.Action, worker: URL) async throws {
            let (channel, _) = try request(action, worker: worker)
            let deadline = ContinuousClock.now.advanced(by: .seconds(20))
            while ContinuousClock.now < deadline {
                try Task.checkCancellation()
                var event = pollfd(fd: channel.fileDescriptor, events: Int16(POLLIN), revents: 0)
                if poll(&event, 1, 0) == 1 {
                    let status = try EngineLease.receiveByte(on: channel.fileDescriptor)
                    guard status == 0 else { throw Failure(rawValue: Int32(status)) ?? .unauthorized }
                    return
                }
                try await Task.sleep(for: .milliseconds(50))
            }
            throw Failure.unauthorized
        }
    }

    package static func authorizeStartup(worker: URL) async throws {
        if usesTerminalAuthorization, matches(worker: worker), (try? checkAuthorization()) != nil {
            try check(worker: worker)
            return
        }
        try await session.authorize(worker: worker)
    }

    package static func recover(worker: URL) async throws {
        if usesTerminalAuthorization, matches(worker: worker), (try? checkAuthorization()) != nil {
            let process = Process()
            process.executableURL = URL(fileURLWithPath: "/usr/bin/sudo")
            process.arguments = ["-n", path, "--recover-system"]
            process.standardInput = FileHandle.nullDevice
            process.standardOutput = FileHandle.nullDevice
            process.standardError = FileHandle.nullDevice
            try process.run()
            defer { if process.isRunning { process.terminate() } }
            let deadline = ContinuousClock.now.advanced(by: .seconds(15))
            while process.isRunning && ContinuousClock.now < deadline { try await Task.sleep(for: .milliseconds(50)) }
            guard !process.isRunning else { throw Failure.recoveryRequired }
            guard process.terminationStatus == 0 else { throw Failure(rawValue: process.terminationStatus) ?? .recoveryRequired }
        } else {
            try await session.perform(.recover, worker: worker)
        }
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
