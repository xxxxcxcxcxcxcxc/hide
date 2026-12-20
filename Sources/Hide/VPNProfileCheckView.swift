import HideEngine
import SwiftUI
import UniformTypeIdentifiers

struct VPNProfileCheckView: View {
    let identity: Identity
    let connection: SystemConnection
    @State private var prepared: (plan: VPNProfileCheck, binary: URL, expires: ContinuousClock.Instant)?
    @State private var confirming = false
    @Environment(\.dismiss) private var dismiss
    @State private var inputs = ProfileCheckInputs.standard
    @State private var choosing = false
    @State private var engine: URL?
    @State private var report: VPNProfileCheck.Report?
    @State private var message = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 12) {
                Image(systemName: "network")
                    .font(.system(size: 22)).foregroundStyle(.tint)
                    .frame(width: 42, height: 42)
                    .background(.tint.opacity(0.10), in: RoundedRectangle(cornerRadius: 10))
                VStack(alignment: .leading, spacing: 3) {
                    Text("Check VPN profile").font(.title2.bold())
                    Text(identity.name).lineLimit(1).truncationMode(.middle).foregroundStyle(.secondary)
                }
                Spacer()
                VStack(alignment: .trailing, spacing: 3) {
                    Text(identity.tunnelSettings.stack.rawValue).font(.headline)
                    Text("MTU \(String(identity.tunnelSettings.mtu.rawValue))")
                        .font(.callout.monospacedDigit()).foregroundStyle(.secondary)
                }.fixedSize()
            }
            Text("Use saved TCP and UDP choices. Auto checks saved servers in order until one works. Automatic DNS uses Cloudflare unless a custom resolver is saved. Checks leave system routing unchanged.")
                .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            ProfileCheckFields(inputs: $inputs, udp: identity.profile.policy.udp)
                .disabled(engine != nil)
                .onChange(of: inputs) { report = nil; prepared = nil; message = "" }
            Divider()
            if let report {
                Group {
                    LabeledContent("HTTPS 204", value: report.tcp)
                    LabeledContent(report.udp == nil ? "UDP policy" : "UDP reply",
                                   value: report.udp ?? "Block · no probe sent")
                    if let standby = report.standby {
                        LabeledContent("Automatic fallback", value: standby)
                    }
                    if let split = report.splitRoute {
                        LabeledContent("GeoIP & GeoSite", value: split)
                    }
                    if report.resolvedCount > 0 {
                        LabeledContent("Names resolved via VPN", value: String(report.resolvedCount))
                    }
                    LabeledContent("Saved DNS", value: report.verifiedPreparedDNS ? "Packet reply verified" : report.includesDNS ? "Syntax checked" : "None")
                }.lineLimit(2)
                Text((report.startedProfile ? "Core started and stopped on a local packet socket. " : "Mihomo accepted the configuration. ") + report.filter.description)
                    .font(.callout).fixedSize(horizontal: false, vertical: true)
            }
            if SystemConnection.enabled, let report {
                if report.startedProfile && report.verifiedPreparedDNS {
                    Button("Connect system tunnel…") { confirming = true }
                        .buttonStyle(.borderedProminent)
                        .disabled(prepared == nil || connection.busy)
                } else {
                    Text("System lab requires gVisor, numeric VPN endpoints and numeric HTTPS DNS.")
                        .font(.callout).foregroundStyle(.secondary)
                }
            }
            if !message.isEmpty {
                Text(message).font(.callout).lineLimit(3).truncationMode(.middle)
            }
            HStack {
                if engine != nil {
                    ProgressView().controlSize(.small)
                    Spacer()
                    Button("Cancel") { engine = nil; message = "Cancelled" }
                } else {
                    Button("Close") { dismiss() }.keyboardShortcut(.cancelAction)
                    Spacer()
                    Button(connection.phase == .blocked || connection.phase == .failed ? "Connect while blocked" :
                           (PinnedMihomo.bundled == nil ? "Choose Mihomo and check…" : "Check connection")) {
                        if let bundled = PinnedMihomo.bundled { chooseEngine(bundled) } else { choosing = true }
                    }
                        .buttonStyle(.borderedProminent)
                        .disabled(!inputs.ready(udp: identity.profile.policy.udp))
                }
            }
        }
        .padding(24).frame(width: 460)
        .confirmationDialog("Route this Mac through the VPN?", isPresented: $confirming) {
            Button("Connect") {
                guard let prepared, ContinuousClock.now < prepared.expires else {
                    message = "Results expired. Check the profile again."
                    self.prepared = nil
                    return
                }
                connection.connect(plan: prepared.plan, engine: prepared.binary, identity: identity,
                                   endpoint: URL(string: inputs.endpoint) ?? VPNReachability.carrierHealthEndpoint)
                dismiss()
            }
        } message: {
            Text("Experimental. Changes IPv4, IPv6 and firewall rules. Existing network connections will be interrupted while firewall state is cleared. A failure can block internet access until administrator recovery.")
        }
        .fileImporter(isPresented: $choosing, allowedContentTypes: [.item]) {
            if case .success(let url) = $0 { chooseEngine(url) }
        }
        .task(id: engine) {
            guard let engine else { return }
            let accessed = engine.startAccessingSecurityScopedResource()
            defer {
                if accessed { engine.stopAccessingSecurityScopedResource() }
                if !Task.isCancelled { self.engine = nil }
            }
            do {
                guard let url = URL(string: inputs.endpoint) else { throw VPNReachabilityError.invalidEndpoint }
                message = "Reading saved credentials from Keychain…"
                let (candidates, dns, geo) = try await IdentityVault.perform { [id = identity.id] in
                    (try VPNCandidates.load(id), try CustomDNS.effective(identity: id), try GeoRouteStore.load(id))
                }
                try Task.checkCancellation()
                guard !candidates.nodes.isEmpty else { message = "Import a VPN server in Servers first."; return }
                let target = inputs.echo
                let plan = try await VPNProfileCheck.prepare(policy: identity.profile.policy,
                    candidates: candidates, resolver: dns, geoRoutes: geo, failoverEndpoint: url, allowBootstrap: inputs.allowBootstrap, lookup: TransportRoute.lookup,
                    resolve: { name, resolver in
                        message = "Resolving the server through a saved VPN…"
                        return try await ServerDNS.resolveForConnection(host: name, resolver: resolver,
                            candidates: candidates, engine: engine, allowBootstrap: inputs.allowBootstrap)
                    }) { transport, node, route in
                    try Task.checkCancellation()
                    switch transport {
                    case .tcp:
                        message = "Checking HTTPS through " + node.displayName
                        return try await VPNReachability.verifyTCP(node: node, engine: engine,
                            port: LocalListenerPort.reserve(), endpoint: url, route: route, resolver: dns)
                    case .udp:
                        message = "Checking a UDP packet through " + node.displayName
                        guard let target else { throw VPNProfileCheck.Failure.noUDP }
                        return try await UDPReachability.verifyPacket(node: node, engine: engine,
                            target: target, route: route, tunnel: identity.tunnelSettings)
                    }
                }
                message = "Checking the packet engine and firewall rules…"
                let result = try await plan.validate(engine: engine, tunnel: identity.tunnelSettings, verifyPreparedDNS: SystemConnection.enabled)
                try Task.checkCancellation()
                if SystemConnection.enabled && result.startedProfile && result.verifiedPreparedDNS {
                    prepared = (plan, engine, ContinuousClock.now.advanced(by: .seconds(60)))
                }
                report = result
                message = ""
            } catch {
                guard !Task.isCancelled else { return }
                message = switch error {
                case let error as VPNCandidates.Unavailable: error.localizedDescription
                case let error as GeoRoutes.Failure: error.localizedDescription
                case let route as TransportRoute.Failure: route.localizedDescription
                case ServerDNS.Failure.missingBootstrap: "Custom DNS needs a saved VPN server with a numeric address."
                case is ServerDNS.Failure, is SubscriptionDownloadError: "The VPN DNS lookup failed. No system DNS retry."
                case VPNProfileCheck.Failure.noTCP: "No server returned HTTPS 204."
                case VPNProfileCheck.Failure.noUDP: "No eligible server returned the UDP probe."
                case VPNProfileCheck.Failure.invalidDNS: "Saved DNS requires a numeric HTTPS address."
                case VPNProfileCheck.Failure.preparedDNSUnavailable: "The prepared packet profile did not return a protected DNS reply. System routing is unchanged."
                case VPNReachabilityError.invalidEndpoint: "Enter a valid HTTPS endpoint."
                case MihomoPreflightError.unverifiedBinary: "Choose the pinned Mihomo v1.19.35 Apple Silicon binary."
                case is VaultError: "Unable to read this identity from Keychain."
                default: "The profile check failed. System routing is unchanged."
                }
            }
        }
    }
    private func chooseEngine(_ url: URL) {
        if connection.phase == .blocked || connection.phase == .failed {
            connection.connectHeld(identity: identity, engine: url, inputs: inputs)
            dismiss()
        } else {
            report = nil
            prepared = nil
            engine = url
        }
    }

}

struct ProfileCheckInputs: Equatable {
    var endpoint = ""
    var host = ""
    var port = ""
    var mode = UDPEchoTarget.Mode.echo
    var allowBootstrap = false

    static var standard: Self {
        .init(endpoint: VPNReachability.carrierHealthEndpoint.absoluteString, host: "1.1.1.1", port: "53", mode: .dns, allowBootstrap: true)
    }

    var echo: UDPEchoTarget? {
        guard let port = UInt16(port) else { return nil }
        return try? UDPEchoTarget(host: host, port: port, mode: mode)
    }

    func ready(udp: Bool) -> Bool {
        guard let url = URL(string: endpoint), (try? VPNReachability.validate(url)) != nil else { return false }
        return !udp || echo != nil
    }
}

struct ProfileCheckFields: View {
    @Binding var inputs: ProfileCheckInputs
    let udp: Bool
    var needsVPN = true

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("TCP · HTTPS").font(.callout.weight(.semibold))
            TextField("HTTPS endpoint returning 204", text: $inputs.endpoint)
            if needsVPN {
                Toggle("Allow encrypted VPN server bootstrap", isOn: $inputs.allowBootstrap)
                Text("If no numeric VPN server is available, DNS queries for VPN server names use the selected DoH resolver over your current network before connection.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            if udp {
                HStack {
                    Text("UDP · Packet check").font(.callout.weight(.semibold))
                    Spacer()
                    Picker("Probe", selection: $inputs.mode) {
                        ForEach(UDPEchoTarget.Mode.allCases, id: \.self) { mode in
                            Text(mode.rawValue).tag(mode)
                        }
                    }.labelsHidden().frame(maxWidth: 180)
                        .onChange(of: inputs.mode) {
                            if inputs.mode == .dns { inputs.host = "1.1.1.1"; inputs.port = "53" }
                            else { inputs.host = ""; inputs.port = "" }
                        }
                }.padding(.top, 4)
                Text(inputs.mode == .dns ? "Send an example.com DNS query through the chosen VPN." : "Use an echo server you control.")
                    .font(.caption).foregroundStyle(.secondary)
                HStack {
                    TextField("IPv4 or IPv6 address", text: $inputs.host)
                    TextField("Port", text: $inputs.port).frame(width: 85)
                }
            }
        }
        .textFieldStyle(.roundedBorder)
    }
}
