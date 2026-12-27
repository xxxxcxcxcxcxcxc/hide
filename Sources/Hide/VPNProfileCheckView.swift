import HideEngine
import SwiftUI
import UniformTypeIdentifiers

struct VPNProfileCheckView: View {
    let identity: Identity
    let connection: SystemConnection
    var startImmediately = false
    @State private var started = false
    @Environment(\.dismiss) private var dismiss
    @State private var inputs = ProfileCheckInputs.standard
    @State private var choosing = false
    @State private var engine: URL?
    @State private var checked = 0
    @State private var total = 0
    @State private var advanced = false
    @State private var message = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 12) {
                Image(systemName: "network")
                    .font(.system(size: 22)).foregroundStyle(.tint)
                    .frame(width: 42, height: 42)
                    .background(.tint.opacity(0.10), in: RoundedRectangle(cornerRadius: 10))
                VStack(alignment: .leading, spacing: 3) {
                    Text("Connect VPN").font(.title2.bold())
                    Text(identity.name).lineLimit(1).truncationMode(.middle).foregroundStyle(.secondary)
                }
                Spacer()
                VStack(alignment: .trailing, spacing: 3) {
                    Text(identity.tunnelSettings.stack.rawValue).font(.headline)
                    Text("MTU \(String(identity.tunnelSettings.mtu.rawValue))")
                        .font(.callout.monospacedDigit()).foregroundStyle(.secondary)
                }.fixedSize()
            }
            ConnectionCheckContent {
                if connection.phase == .idle {
                    Text(identity.scanSettings.summary).font(.callout.weight(.medium))
                }
                Text("Checks from Servers are reused for two minutes. Hide! verifies the selected tunnel before connecting.")
                    .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                if connection.phase == .blocked || connection.phase == .failed {
                    Label("The retained firewall block stays active. Reconnect uses only permitted carriers.", systemImage: "lock.shield")
                        .font(.callout).foregroundStyle(.secondary)
                } else {
                    Label("Existing network connections may be interrupted when the system tunnel starts.", systemImage: "info.circle")
                        .font(.callout).foregroundStyle(.secondary)
                }
                DisclosureGroup("Advanced connection checks", isExpanded: $advanced) {
                    ProfileCheckFields(inputs: $inputs, udp: identity.profile.policy.udp)
                        .padding(.top, 8)
                }.disabled(engine != nil)
                if engine != nil && total > 0 {
                    ProgressView(value: Double(checked), total: Double(total)) {
                        Text("Preparing routes")
                    } currentValueLabel: {
                        Text("\(checked) of \(total)").monospacedDigit()
                    }
                }
                if !message.isEmpty {
                    Text(message).font(.callout).fixedSize(horizontal: false, vertical: true)
                }
            }
            Divider()
            HStack {
                if engine != nil {
                    ProgressView().controlSize(.small)
                    Spacer()
                    Button("Cancel") { engine = nil; message = "Cancelled" }
                } else {
                    Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                    Spacer()
                    Button(connection.phase == .blocked || connection.phase == .failed ? "Connect while blocked" :
                           (PinnedMihomo.bundled == nil ? "Choose Mihomo and connect…" : "Connect")) {
                        if let bundled = PinnedMihomo.bundled { chooseEngine(bundled) } else { choosing = true }
                    }
                        .buttonStyle(.borderedProminent)
                        .disabled(!inputs.ready(udp: identity.profile.policy.udp) || connection.busy)
                }
            }
        }
        .padding(24).frame(width: 460)
        .fileImporter(isPresented: $choosing, allowedContentTypes: [.item]) {
            if case .success(let url) = $0 { chooseEngine(url) }
        }
        .onAppear {
            guard startImmediately, !started, connection.phase == .idle, let bundled = PinnedMihomo.bundled else { return }
            started = true
            chooseEngine(bundled)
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
                guard identity.tunnelSettings.stack == .gvisor else {
                    message = "Choose the gVisor stack in Settings to use system routing."
                    return
                }
                try SystemHelper.check(worker: MihomoNativeTUNPreflight.workerURL)
                message = "Reading saved credentials from Keychain…"
                let (candidates, dns, geo) = try await IdentityVault.perform { [id = identity.id] in
                    (try VPNCandidates.load(id), try CustomDNS.effective(identity: id), try GeoRouteStore.load(id))
                }
                try Task.checkCancellation()
                guard !candidates.nodes.isEmpty else { message = "Import a VPN server in Servers first."; return }
                total = VPNServerHealth.requests(candidates: candidates, policy: identity.profile.policy, splitIDs: geo?.serverIDs ?? []).count
                checked = 0
                message = "Using recent results and checking any remaining servers…"
                let plan = try await VPNProfileCheck.prepareRanked(policy: identity.profile.policy,
                    candidates: candidates, resolver: dns, geoRoutes: geo, failoverEndpoint: url,
                    allowBootstrap: inputs.allowBootstrap, engine: engine, endpoint: url,
                    target: inputs.echo, tunnel: identity.tunnelSettings, settings: identity.scanSettings,
                    recent: connection.recentScan,
                    progress: { check, done, count in
                        await MainActor.run {
                            connection.recordExits(check)
                            checked = done
                            total = count
                        }
                    })
                if let geo, geo.serverIDs.contains(where: { connection.exitComparisons[$0]?.warning == true }) {
                    message = "A split server matched your original IP or showed different exits. Choose another server, Tor or Block in Routing."
                    return
                }
                if plan.vpn.geoRoutes?.usesTor != true {
                    message = "Verifying the selected packet routes and protected DNS…"
                    let result = try await plan.validate(engine: engine, tunnel: identity.tunnelSettings, verifyPreparedDNS: true)
                    guard result.startedProfile && result.verifiedPreparedDNS else {
                        throw VPNProfileCheck.Failure.preparedDNSUnavailable
                    }
                }
                try Task.checkCancellation()
                guard connection.phase == .idle else { return }
                connection.connect(plan: plan, engine: engine, identity: identity, endpoint: url)
                dismiss()
            } catch {
                guard !Task.isCancelled else { return }
                message = switch error {
                case let error as SystemHelper.Failure: error.message
                case let error as VPNCandidates.Unavailable: error.localizedDescription
                case let error as GeoRoutes.Failure: error.localizedDescription
                case let route as TransportRoute.Failure: route.localizedDescription
                case ServerDNS.Failure.missingBootstrap: "Custom DNS needs a saved VPN server with a numeric address."
                case is ServerDNS.Failure, is SubscriptionDownloadError: "The VPN DNS lookup failed. No system DNS retry."
                case VPNServerHealth.ScanFailure.insufficientDescriptors: "macOS limited open files. Choose One at a time in Settings."
                case MihomoTorUpstreamError.listenerUnavailable: "Mihomo could not open the local test ports. Retry Connect."
                case MihomoTorUpstreamError.processExited: "Mihomo stopped during route checks."
                case VPNProfileCheck.Failure.noTCP: "No server passed the HTTPS check. Review server availability and DNS."
                case VPNProfileCheck.Failure.noUDP: "UDP verification failed. Choose a working UDP server or set UDP to Block in the profile."
                case VPNProfileCheck.Failure.invalidDNS: "Saved DNS requires a numeric HTTPS address."
                case VPNProfileCheck.Failure.preparedDNSUnavailable: "The prepared packet profile did not return a protected DNS reply. System routing is unchanged."
                case VPNReachabilityError.invalidEndpoint: "Enter a valid HTTPS endpoint."
                case MihomoPreflightError.unverifiedBinary: "Choose the pinned Mihomo v1.19.35 Apple Silicon binary."
                case is VaultError: "Unable to read this identity from Keychain."
                default: "Unable to verify an eligible route. System routing is unchanged."
                }
            }
        }
    }
    private func chooseEngine(_ url: URL) {
        if connection.phase == .blocked || connection.phase == .failed {
            connection.connectHeld(identity: identity, engine: url, inputs: inputs)
            dismiss()
        } else {
            checked = 0
            total = 0
            engine = url
        }
    }

}

struct ConnectionCheckContent<Content: View>: View {
    @ViewBuilder let content: Content
    @State private var contentHeight: CGFloat = 290

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                content
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.trailing, 12)
            .onGeometryChange(for: CGFloat.self, of: { $0.size.height }) { contentHeight = $0 }
        }
        .frame(height: min(contentHeight, 290))
    }
}

struct ProfileCheckInputs: Equatable {
    var endpoint = VPNReachability.carrierHealthEndpoint.absoluteString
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
