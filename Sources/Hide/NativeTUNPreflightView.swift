import SwiftUI
import UniformTypeIdentifiers

struct NativeTUNPreflightView: View {
    let identity: Identity
    private enum Result {
        case idle, running, passed, failed(String)

        var description: String {
            switch self {
            case .idle: "Choose the pinned Mihomo binary to validate a TUN configuration."
            case .running: "Checking the binary and configuration…"
            case .passed: "Mihomo accepted the configuration. System routing is still unverified."
            case .failed(let reason): reason
            }
        }
    }

    @State private var choosingBinary = false
    @State private var binary: URL?
    @State private var result: Result = .idle
    @State private var servers: [ImportedNode] = []
    @State private var selected: UUID?
    @State private var useServer = false
    @State private var useDNS = false
    @State private var resolver: CustomDNS?
    @State private var loadError = false

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Label("Mihomo configuration check", systemImage: "checkmark.shield").font(.headline)
            Text(result.description).font(.callout).foregroundStyle(.secondary)
            if loadError {
                Text("Unable to load saved servers from Keychain.").foregroundStyle(.secondary)
            } else if !servers.isEmpty {
                Toggle("Check a saved VPN server configuration", isOn: $useServer)
                    .disabled(binary != nil)
                if useServer {
                    Picker("Server", selection: $selected) {
                        ForEach(servers) { server in Text(server.name).tag(Optional(server.id)) }
                    }
                    .disabled(binary != nil)
                    Text("Syntax check only. No server connection or system routes are tested.")
                        .font(.callout).foregroundStyle(.secondary)
                    if resolver != nil {
                        Toggle("Include saved DNS (numeric address only)", isOn: $useDNS)
                            .disabled(binary != nil)
                        Text("System DNS and resolver reachability remain untested.")
                            .font(.callout).foregroundStyle(.secondary)
                    }
                }
            }
            if case .running = result {
                Button("Cancel") {
                    binary = nil
                    result = .idle
                }
            } else {
                Button("Choose Mihomo binary…") { choosingBinary = true }
            }
        }
        .task(id: identity.id) {
            do {
                servers = try IdentityVault.load([ImportedNode].self, secret: .nodes, identity: identity.id) ?? []
                resolver = try IdentityVault.load(CustomDNS.self, secret: .dns, identity: identity.id)
                selected = servers.first?.id
                loadError = false
            } catch {
                servers = []
                selected = nil
                loadError = true
            }
        }
        .fileImporter(isPresented: $choosingBinary, allowedContentTypes: [.item]) { selection in
            if case .success(let url) = selection {
                binary = url
                result = .running
            }
        }
        .task(id: binary) {
            guard let binary else { return }
            let accessed = binary.startAccessingSecurityScopedResource()
            defer {
                if accessed { binary.stopAccessingSecurityScopedResource() }
                if !Task.isCancelled { self.binary = nil }
            }

            do {
                let configuration: MihomoVPNConfiguration?
                var dns: ProtectedDNS?
                if useServer, let node = servers.first(where: { $0.id == selected }) {
                    // This evidence is scoped to syntax checking, never to a running session.
                    let evidence = VerifiedVPNTransports(tcp: [node.id], udp: node.supportsUDP ? [node.id] : [])
                    configuration = MihomoVPNConfiguration(policy: Preset.vpn.policy,
                        candidates: VPNCandidates(nodes: [node]), verified: evidence)
                    if useDNS, let resolver {
                        dns = try ProtectedDNS(address: resolver.address, outbound: VPNSelection.server(node).outbound)
                    }
                } else {
                    configuration = nil
                }
                try await MihomoNativeTUNPreflight.validate(binary: binary, vpn: configuration, protectedDNS: dns)
                try Task.checkCancellation()
                result = .passed
            } catch {
                guard !Task.isCancelled else { return }
                result = .failed(message(for: error))
            }
        }
    }

    private func message(for error: Error) -> String {
        switch error {
        case MihomoPreflightError.unverifiedBinary:
            "Select the pinned Mihomo v1.19.35 Apple Silicon binary."
        case MihomoPreflightError.timedOut:
            "Mihomo did not finish the configuration check in time."
        case MihomoPreflightError.configurationRejected:
            "Mihomo rejected the configuration."
        default:
            "The binary could not be opened or checked."
        }
    }
}
