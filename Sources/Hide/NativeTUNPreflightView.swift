import SwiftUI
import UniformTypeIdentifiers

struct NativeTUNPreflightView: View {
    let identity: Identity
    private enum Result {
        case idle, running, passed(MihomoNativeTUNPreflight.FilterCheck), failed(String)

        var description: String {
            switch self {
            case .idle: "Choose the pinned Mihomo binary to validate a TUN configuration."
            case .running: "Checking the binary and configuration…"
            case .passed(let filter): "Mihomo accepted the configuration. \(filter.rawValue) No rules were installed."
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
            Text("\(identity.tunnelSettings.stack.rawValue) · MTU \(identity.tunnelSettings.mtu.rawValue) bytes")
                .font(.callout.monospacedDigit())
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
                    if identity.profile.policy.tcp.usesTor {
                        Text("Only the VPN component is checked. This check excludes Tor and its bridges.")
                            .font(.callout).foregroundStyle(.secondary)
                    }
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
        .onChange(of: selected) { result = .idle }
        .onChange(of: useServer) { result = .idle }
        .onChange(of: useDNS) { result = .idle }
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
                if useServer {
                    guard let node = servers.first(where: { $0.id == selected }) else {
                        throw MihomoPreflightError.configurationRejected
                    }
                    // This evidence is scoped to syntax checking, never to a running session.
                    let evidence = VerifiedVPNTransports(tcp: [node.id], udp: node.supportsUDP ? [node.id] : [])
                    let policy = Policy(tcp: .vpn, udp: identity.profile.policy.udp)
                    configuration = MihomoVPNConfiguration(policy: policy,
                        candidates: VPNCandidates(nodes: [node]), verified: evidence)
                    if useDNS {
                        guard let resolver else { throw MihomoPreflightError.configurationRejected }
                        dns = try ProtectedDNS(address: resolver.address, outbound: VPNSelection.server(node).outbound)
                    }
                } else {
                    configuration = nil
                }
                try await MihomoNativeTUNPreflight.validate(binary: binary, vpn: configuration, protectedDNS: dns,
                                                            tunnel: identity.tunnelSettings)
                try Task.checkCancellation()
                do {
                    let filter = try await MihomoNativeTUNPreflight.validateFilter(vpn: configuration)
                    try Task.checkCancellation()
                    result = .passed(filter)
                } catch {
                    guard !Task.isCancelled else { return }
                    result = .failed("Mihomo accepted the configuration. PF validation failed. No rules were installed.")
                }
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
