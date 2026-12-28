import Darwin
import HideEngine
import SwiftUI
import UniformTypeIdentifiers

struct VPNReachabilityView: View {
    let identity: Identity
    @State private var servers: [ImportedNode] = []
    @State private var preferences = VPNPreferences()
    @State private var selected: UUID?
    @State private var endpoint = VPNReachability.carrierHealthEndpoint.absoluteString
    @State private var udp = false
    @State private var host = ""
    @State private var echoPort = ""

    private var target: UDPEchoTarget? {
        guard let port = UInt16(echoPort) else { return nil }
        return try? UDPEchoTarget(host: host, port: port)
    }

    private var attempts: [ImportedNode] {
        VPNCandidates(nodes: servers).attempts(for: udp ? .udp : .tcp, selected: selected)
    }

    @State private var choosing = false
    @State private var request: URL?
    @State private var status = tr("Not tested")
    @State private var loadError = false
    @State private var loading = true

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            LabeledContent(tr("Optional route test")) {
                Text(status).lineLimit(1).truncationMode(.middle).help(status)
            }.font(.headline)
            Text(selected == nil
                 ? tr("Optional diagnostic only. Connect checks routes automatically. Auto tries up to three servers.")
                 : tr("Test only the selected server. This does not start the tunnel or change the profile."))
                .font(.callout).foregroundStyle(.secondary)
            if loading {
                ProgressView(tr("Reading Keychain…"))
            } else if loadError {
                Text(tr("Unable to load saved servers from Keychain.")).foregroundStyle(.secondary)
            } else if servers.isEmpty {
                Text(tr("Import a server first.")).foregroundStyle(.secondary)
            } else {
                Group {
                    ServerChoice(title: tr("Server"), nodes: udp ? servers.filter(\.supportsUDP) : servers, selection: $selected)
                    Picker(tr("Protocol"), selection: $udp) {
                        Text("TCP · HTTPS").tag(false)
                        Text(tr("UDP · Echo")).tag(true)
                    }
                    .pickerStyle(.segmented)
                    if udp {
                        if !attempts.isEmpty {
                            Text(tr("Use an IPv4 or IPv6 echo server you control. It must return the same random message."))
                                .font(.callout).foregroundStyle(.secondary)
                            HStack {
                                TextField(tr("IPv4 or IPv6 address"), text: $host)
                                TextField(tr("Port"), text: $echoPort).frame(width: 82)
                            }
                        } else {
                            Text(tr("Choose a server with UDP enabled.")).foregroundStyle(.secondary)
                        }
                    } else {
                        TextField(tr("HTTPS endpoint returning 204"), text: $endpoint)
                    }
                    Button(PinnedMihomo.bundled == nil ? tr("Choose Mihomo and check…") : tr("Check route")) {
                        if let bundled = PinnedMihomo.bundled { status = tr("Checking"); request = bundled } else { choosing = true }
                    }
                        .disabled(attempts.isEmpty || (udp ? target == nil : endpoint.isEmpty))
                }
                .disabled(request != nil)
                if request != nil {
                    Button(tr("Cancel")) { request = nil; status = tr("Cancelled") }
                }
            }
        }
        .onChange(of: selected) { status = tr("Not tested") }
        .onChange(of: udp) { selected = preferences[udp ? .udp : .tcp]; status = tr("Not tested") }
        .onChange(of: [endpoint, host, echoPort]) { status = tr("Not tested") }
        .task(id: identity.id) {
            defer { loading = false }
            do {
                let pool = try await IdentityVault.perform { [id = identity.id] in try VPNCandidates.load(id) }
                try Task.checkCancellation()
                servers = pool.nodes
                preferences = pool.preferences
                selected = preferences[udp ? .udp : .tcp]
                loadError = false
            } catch {
                guard !Task.isCancelled else { return }
                servers = []
                selected = nil
                loadError = true
            }
        }
        .fileImporter(isPresented: $choosing, allowedContentTypes: [.item]) { result in
            if case .success(let url) = result { status = tr("Checking"); request = url }
        }
        .task(id: request) {
            guard let binary = request else { return }
            let accessed = binary.startAccessingSecurityScopedResource()
            defer {
                if accessed { binary.stopAccessingSecurityScopedResource() }
                if !Task.isCancelled { request = nil }
            }
            do {
                let resolver = try await IdentityVault.perform { [id = identity.id] in
                    try CustomDNS.effective(identity: id)
                }
                try Task.checkCancellation()
                let candidates = VPNCandidates(nodes: servers)
                let result = try await candidates.firstSuccess(for: udp ? .udp : .tcp, selected: selected) { node -> Bool? in
                    try await candidates.withServerRoute(node: node, selected: selected,
                                                         resolver: resolver, engine: binary, allowBootstrap: true) { server, route in
                        let passed: Bool
                        if udp {
                            guard let target else { throw UDPProbeError.invalidAddress }
                            passed = try await UDPReachability.verify(node: server, engine: binary, target: target, route: route)
                        } else {
                            guard let url = URL(string: endpoint) else { throw VPNReachabilityError.invalidEndpoint }
                            passed = try await VPNReachability.verifyTCP(node: server, engine: binary,
                                port: LocalListenerPort.reserve(), endpoint: url, route: route, resolver: resolver)
                        }
                        return passed ? true : nil
                    }
                }
                try Task.checkCancellation()
                if let result {
                    status = (udp ? tr("Echo received") : tr("HTTP 204 received")) + " · " + result.node.displayName
                } else {
                    status = tr("No server passed")
                }
            } catch ServerDNS.Failure.missingBootstrap {
                if !Task.isCancelled { status = tr("Custom DNS needs a numeric VPN server or Auto.") }
            } catch {
                if !Task.isCancelled { status = tr("Failed") }
            }
        }
    }


}
