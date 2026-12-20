import HideEngine
import SwiftUI
import UniformTypeIdentifiers

struct NativeTUNPreflightView: View {
    let identity: Identity
    private enum Result {
        case idle, running, passed(MihomoNativeTUNPreflight.FilterCheck, String?), failed(String)

        var description: String {
            switch self {
            case .idle: "Choose the pinned Mihomo binary to validate a TUN configuration."
            case .running: "Checking configuration and local engine shutdown…"
            case .passed(let filter, let warning):
                ["Mihomo configuration and local shutdown checks passed. \(filter.description) No rules were installed.", warning]
                    .compactMap { $0 }.joined(separator: " ")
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
    @State private var loading = true

    var body: some View {
        let locations = GeoLocation.lookup(servers.map(\.server))
        VStack(alignment: .leading, spacing: 10) {
            Label("Mihomo configuration check", systemImage: "checkmark.shield").font(.headline)
            Text("\(identity.tunnelSettings.stack.rawValue) · MTU \(identity.tunnelSettings.mtu.rawValue) bytes")
                .font(.callout.monospacedDigit())
            Text(result.description).font(.callout).foregroundStyle(.secondary)
            if loading {
                ProgressView("Reading Keychain…")
            } else if loadError {
                Text("Unable to load saved servers from Keychain.").foregroundStyle(.secondary)
            } else if !servers.isEmpty {
                Toggle("Check a saved VPN server configuration", isOn: $useServer)
                    .disabled(binary != nil)
                if useServer {
                    Picker("Server", selection: $selected) {
                        ForEach(servers) { server in Text(server.presentation(in: locations).summary).tag(Optional(server.id)) }
                    }
                    .disabled(binary != nil)
                    if identity.profile.policy.tcp.usesTor {
                        Text("Only the VPN component is checked. This check excludes Tor and its bridges.")
                            .font(.callout).foregroundStyle(.secondary)
                    }
                    Text("Tests engine shutdown on a local socket. No VPN connection or route changes.")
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
                Button(PinnedMihomo.bundled == nil ? "Choose Mihomo binary…" : "Check packet engine") {
                    if let bundled = PinnedMihomo.bundled { binary = bundled; result = .running }
                    else { choosingBinary = true }
                }.disabled(loading)
            }
        }
        .onChange(of: selected) { result = .idle }
        .onChange(of: useServer) { result = .idle }
        .onChange(of: useDNS) { result = .idle }
        .task(id: identity.id) {
            defer { loading = false }
            do {
                let (loadedServers, loadedResolver) = try await IdentityVault.perform { [id = identity.id] in
                    (try ServerLibrary.load(id).nodes, try IdentityVault.load(CustomDNS.self, secret: .dns, identity: id))
                }
                try Task.checkCancellation()
                servers = loadedServers
                resolver = loadedResolver
                selected = servers.first?.id
                loadError = false
            } catch {
                guard !Task.isCancelled else { return }
                servers = []
                resolver = nil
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
                let filter = try await MihomoNativeTUNPreflight.validateProfile(
                    binary: binary, vpn: configuration, dns: dns, tunnel: identity.tunnelSettings)
                try Task.checkCancellation()
                let routes = try await Task.detached { try SystemRoutes.read() }.value
                try Task.checkCancellation()
                result = .passed(filter, routes.warning)
            } catch {
                guard !Task.isCancelled else { return }
                result = .failed(message(for: error))
            }
        }
    }

    private func message(for error: Error) -> String {
        switch error {
        case let route as TransportRoute.Failure: route.localizedDescription
        case MihomoPreflightError.unverifiedBinary:
            "Select the pinned Mihomo v1.19.35 Apple Silicon binary."
        case MihomoPreflightError.timedOut:
            "Mihomo did not finish the configuration check in time."
        case MihomoPreflightError.configurationRejected:
            "Mihomo or PF rejected the configuration."
        default:
            "The binary could not be opened or checked."
        }
    }
}
