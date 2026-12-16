#if HIDE_PACKET_LAB
import SwiftUI
@preconcurrency import NetworkExtension
@preconcurrency import SystemExtensions
import os

struct PacketLabView: View {
    @State private var lab = PacketLabController()

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("System packet lab").font(.headline)
            Text("Captures test UDP packets for 192.0.2.14 and 2001:db8:14::14.")
                .foregroundStyle(.secondary)
            Text(lab.status)
                .accessibilityAddTraits(.updatesFrequently)
            HStack {
                Button("Activate test extension") { lab.activate() }
                    .disabled(lab.installed || lab.installing || lab.running)
                Button("Run IPv4 and IPv6 checks") {
                    Task { await lab.run() }
                }
                .buttonStyle(.borderedProminent)
                .disabled(!lab.installed || lab.running)
                if lab.running {
                    Button("Stop") { lab.cancel() }
                }
            }
        }
        .onDisappear { lab.cancel() }
    }
}

@MainActor @Observable
private final class PacketLabController: NSObject, @preconcurrency OSSystemExtensionRequestDelegate {
    var status = "Activate the signed extension to run the test."
    var installed = false
    var installing = false
    var running = false
    private var cancelled = false
    private var activeSession: NETunnelProviderSession?

    func activate() {
        guard !installing else { return }
        guard Bundle.main.bundleURL.path.hasPrefix("/Applications/") else {
            status = "Move the signed Hide! Packet Lab to Applications before activation."
            return
        }
        let request = OSSystemExtensionRequest.activationRequest(
            forExtensionWithIdentifier: PacketProbe.providerID, queue: .main
        )
        request.delegate = self
        installing = true
        status = "Requesting system extension activation…"
        OSSystemExtensionManager.shared.submitRequest(request)
    }

    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        status = "Allow the Hide! extension in System Settings to continue."
    }

    func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        installing = false
        installed = result == .completed
        status = installed ? "Extension active. Ready to capture the test packets." : "Restart macOS to finish activation."
    }

    func request(_ request: OSSystemExtensionRequest, didFailWithError error: any Error) {
        installing = false
        status = "Extension activation failed. \(error.localizedDescription)"
    }

    func request(_ request: OSSystemExtensionRequest,
                 actionForReplacingExtension existing: OSSystemExtensionProperties,
                 withExtension ext: OSSystemExtensionProperties) -> OSSystemExtensionRequest.ReplacementAction {
        .replace
    }

    func cancel() {
        guard running else { return }
        cancelled = true
        activeSession?.stopVPNTunnel()
    }

    func run() async {
        guard installed, !running else { return }
        running = true
        cancelled = false
        var temporaryManager: NETunnelProviderManager?
        var outcome = "Packet capture did not complete."
        defer { running = false }

        do {
            // A temporary lab configuration never replaces an existing VPN.
            let manager = NETunnelProviderManager()
            manager.localizedDescription = "Hide! Packet Lab"
            manager.protocolConfiguration = PacketProbe.configuration()
            manager.isEnabled = true
            try await manager.saveToPreferences()
            temporaryManager = manager
            try checkCancellation()
            try await manager.loadFromPreferences()
            guard let session = manager.connection as? NETunnelProviderSession else { throw LabError.session }
            activeSession = session
            status = "Starting the scoped lab tunnel…"
            try session.startTunnel()
            try await waitForConnection(session)
            try checkCancellation()
            try sendProbe(family: AF_INET, address: PacketProbe.ipv4)
            try sendProbe(family: AF_INET6, address: PacketProbe.ipv6)
            let counts = try await waitForCounts(session)
            let summary = counts.ipv4 > 0 && counts.ipv6 > 0 ? "Both test packets observed" : "Capture incomplete"
            outcome = "\(summary) · IPv4 \(counts.ipv4) · IPv6 \(counts.ipv6)"
        } catch is CancellationError {
            outcome = "Packet test cancelled."
        } catch {
            outcome = "Packet check incomplete. \(error.localizedDescription)"
        }

        activeSession?.stopVPNTunnel()
        activeSession = nil
        if let temporaryManager {
            do {
                try await temporaryManager.removeFromPreferences()
            } catch {
                outcome += " Remove the Hide! Packet Lab VPN entry in System Settings."
            }
        }
        status = outcome
    }

    private func checkCancellation() throws {
        if cancelled || Task.isCancelled { throw CancellationError() }
    }

    private func waitForConnection(_ session: NETunnelProviderSession) async throws {
        for _ in 0..<120 {
            try checkCancellation()
            if session.status == .connected { return }
            if session.status == .invalid { break }
            try await Task.sleep(for: .milliseconds(200))
        }
        throw LabError.session
    }

    private func waitForCounts(_ session: NETunnelProviderSession) async throws -> PacketProbe.Counts {
        var last = PacketProbe.Counts()
        for _ in 0..<15 {
            try checkCancellation()
            guard session.status == .connected else { throw LabError.session }
            let data = try await requestCounts(session)
            if let data { last = try JSONDecoder().decode(PacketProbe.Counts.self, from: data) }
            if last.ipv4 > 0 && last.ipv6 > 0 { return last }
            try await Task.sleep(for: .milliseconds(200))
        }
        return last
    }

    private func requestCounts(_ session: NETunnelProviderSession) async throws -> Data? {
        try await withCheckedThrowingContinuation { continuation in
            let replied = OSAllocatedUnfairLock(initialState: false)
            let complete: @Sendable (Result<Data?, any Error>) -> Void = { result in
                let first = replied.withLock { state in
                    let first = !state
                    state = true
                    return first
                }
                if first { continuation.resume(with: result) }
            }
            do {
                try session.sendProviderMessage(PacketProbe.request) { complete(.success($0)) }
                DispatchQueue.main.asyncAfter(deadline: .now() + .seconds(2)) {
                    complete(.failure(LabError.noReply))
                }
            } catch {
                complete(.failure(error))
            }
        }
    }

    private func sendProbe(family: Int32, address: String) throws {
        let handle = socket(family, SOCK_DGRAM, IPPROTO_UDP)
        guard handle >= 0 else { throw LabError.send }
        defer { close(handle) }
        let sent: Int = try PacketProbe.payload.withUnsafeBytes { bytes in
            if family == AF_INET {
                var socketAddress = sockaddr_in()
                socketAddress.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
                socketAddress.sin_family = sa_family_t(family)
                socketAddress.sin_port = PacketProbe.udpPort.bigEndian
                guard inet_pton(family, address, &socketAddress.sin_addr) == 1 else { throw LabError.send }
                return withUnsafePointer(to: &socketAddress) {
                    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        sendto(handle, bytes.baseAddress, bytes.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                    }
                }
            }
            var socketAddress = sockaddr_in6()
            socketAddress.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
            socketAddress.sin6_family = sa_family_t(family)
            socketAddress.sin6_port = PacketProbe.udpPort.bigEndian
            guard inet_pton(family, address, &socketAddress.sin6_addr) == 1 else { throw LabError.send }
            return withUnsafePointer(to: &socketAddress) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    sendto(handle, bytes.baseAddress, bytes.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in6>.size))
                }
            }
        }
        guard sent == PacketProbe.payload.count else { throw LabError.send }
    }
}

private enum LabError: LocalizedError {
    case session, send, noReply

    var errorDescription: String? {
        switch self {
        case .session: "The test tunnel could not connect."
        case .send: "A synthetic packet could not be sent."
        case .noReply: "The test provider did not respond."
        }
    }
}
#endif
