import HideEngine
import SwiftUI
import UniformTypeIdentifiers

struct TorProfileCheckView: View {
    let identity: Identity
    var connection: SystemConnection? = nil
    @State private var connectRequested = false
    @State private var confirmingSystem = false
    @Environment(\.dismiss) private var dismiss
    @State private var inputs = ProfileCheckInputs()
    @State private var report: TorProfileCheck.Report?
    @State private var choosing = false
    @State private var engine: URL?
    @State private var request: UUID?
    @State private var message = ""
    @State private var publicBridges = false
    private var canDiscover: Bool {
        !chained && identity.profile.bridges == .automatic && TorDirectRuntime.homebrewObfs4() != nil
    }
    private var chained: Bool { identity.profile.policy.tcp == .chained }

    private var udp: Bool { identity.profile.policy.udp }
    private var needsEngine: Bool { chained || udp }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 12) {
                Image(systemName: "point.3.connected.trianglepath.dotted")
                    .font(.system(size: 22)).foregroundStyle(.tint)
                    .frame(width: 42, height: 42)
                    .background(.tint.opacity(0.10), in: RoundedRectangle(cornerRadius: 10))
                VStack(alignment: .leading, spacing: 3) {
                    Text(udp ? "Check both routes" : "Check Tor route").font(.title2.bold())
                    Text(identity.name).lineLimit(1).truncationMode(.middle).foregroundStyle(.secondary)
                }
                Spacer()
                VStack(alignment: .trailing, spacing: 3) {
                    Text(identity.profile.policy.tcp.rawValue).font(.headline)
                    if udp { Text("UDP · VPN").font(.callout).foregroundStyle(.secondary) }
                }.fixedSize()
            }
            Text(chained
                 ? "Tor connects through a saved VPN server. Auto tries up to three servers. There is no direct retry."
                 : "Tor connects over your current network. Your provider may see Tor traffic.")
                .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            LabeledContent("Bridges", value: identity.profile.bridges.rawValue)
            if identity.profile.bridges != .off {
                Text(chained ? "Tor over VPN uses saved vanilla bridges only." :
                     "Use saved vanilla or obfs4 bridges. Automatic tries up to four entries.")
                    .font(.callout).foregroundStyle(.secondary)
                if canDiscover {
                    Toggle("Include public obfs4 bridges", isOn: $publicBridges)
                        .disabled(request != nil)
                        .onChange(of: publicBridges) { report = nil; message = "" }
                    if publicBridges {
                        Text("Fetch Tor Project’s public list over your current network before Tor starts. Saved bridges take priority.")
                            .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    }
                } else if !chained && TorDirectRuntime.homebrewObfs4() == nil {
                    Text("Install obfs4proxy with Homebrew for obfs4 support.").font(.callout)
                }
            }
            Divider()
            ProfileCheckFields(inputs: $inputs, udp: udp)
                .disabled(request != nil)
                .onChange(of: inputs) { report = nil; message = "" }
            Text(udp
                 ? "HTTPS uses Tor. UDP uses a separate VPN path. The two services may see different IPs. System routes stay unchanged."
                 : "This checks one HTTPS request through Tor. UDP and system routes stay unchanged. The session closes after the check.")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            if let report {
                Divider()
                LabeledContent("HTTPS 204 · Tor entry", value: report.entry).lineLimit(1)
                if let server = report.udp {
                    LabeledContent("UDP echo · VPN", value: server).lineLimit(1)
                }
            }
            if let connection, SystemConnection.enabled {
                Button("Connect system tunnel…") { confirmingSystem = true }
                    .disabled(connection.busy || request != nil || !inputs.ready(udp: udp) || (!chained && identity.profile.bridges == .off))
                Text(chained ? "The system lab uses the Tor entry VPN and the selected UDP VPN if enabled. DNS goes through Tor." : "Direct system Tor requires a saved vanilla bridge. DNS goes through Tor. Hybrid uses the selected VPN for UDP.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            if !message.isEmpty {
                Text(message).font(.callout.weight(.medium)).lineLimit(4).truncationMode(.middle)
            }
            HStack {
                if request != nil {
                    ProgressView().controlSize(.small)
                    Text("Checking routes…").foregroundStyle(.secondary)
                    Spacer()
                    Button("Cancel") { request = nil; message = "Cancelled" }
                } else {
                    Button("Close") { dismiss() }.keyboardShortcut(.cancelAction)
                    Spacer()
                    Button(needsEngine ? "Choose Mihomo and check…" : "Check Tor route") {
                        message = ""
                        report = nil
                        connectRequested = false
                        if needsEngine { choosing = true } else { request = UUID() }
                    }
                    .buttonStyle(.borderedProminent).disabled(!inputs.ready(udp: udp))
                }
            }
        }
        .padding(24).frame(width: 460)
        .confirmationDialog(chained ? "Route this Mac through Tor over VPN?" : "Route this Mac through Tor?", isPresented: $confirmingSystem) {
            Button("Choose Mihomo and connect") { connectRequested = true; choosing = true }
        } message: {
            Text("The experimental system tunnel requires the installed helper, gVisor, numeric HTTPS DNS and a physical uplink. The connection verifies required routes before applying the system guard.")
        }
        .fileImporter(isPresented: $choosing, allowedContentTypes: [.item]) { selection in
            guard case .success(let url) = selection else { return }
            if connectRequested {
                connectRequested = false
                do {
                    guard let connection, let tor = TorDirectRuntime.homebrewTor(),
                          let endpoint = URL(string: inputs.endpoint),
                          let resolver = try IdentityVault.load(CustomDNS.self, secret: .dns, identity: identity.id),
                          identity.tunnelSettings.stack == .gvisor,
                          ProtectedDNS.supports(resolver.address) else {
                        message = "Install Tor and choose gVisor and numeric HTTPS DNS before connecting."
                        return
                    }
                    let candidates = try VPNCandidates.load(identity.id)
                    let bridges = identity.profile.bridges == .off ? [] :
                        try IdentityVault.load([TorBridge].self, secret: .bridges, identity: identity.id) ?? []
                    let check = TorProfileCheck(profile: identity.profile, bridges: bridges, tor: tor, endpoint: endpoint)
                    if chained {
                        _ = try check.configurations()
                    } else {
                        guard identity.profile.bridges != .off, bridges.contains(where: { $0.transport == .vanilla }) else {
                            message = "Save a vanilla bridge for direct system Tor."
                            return
                        }
                    }
                    connection.connectTor(check: check, engine: url, identity: identity, candidates: candidates,
                                          resolver: resolver, echo: inputs.echo)
                    dismiss()
                } catch {
                    message = "Cannot prepare Tor over VPN. Review saved servers, DNS and bridges."
                }
            } else {
                engine = url
                request = UUID()
            }
        }
        .task(id: request) {
            guard let token = request else { return }
            let binary = engine
            let accessed = binary?.startAccessingSecurityScopedResource() == true
            defer {
                if accessed { binary?.stopAccessingSecurityScopedResource() }
                if request == token { request = nil; engine = nil }
            }
            do {
                guard let tor = TorDirectRuntime.homebrewTor() else { throw TorRuntimeError.invalidBinary }
                guard let url = URL(string: inputs.endpoint) else { throw VPNReachabilityError.invalidEndpoint }
                let bridges = identity.profile.bridges == .off ? [] :
                    try IdentityVault.load([TorBridge].self, secret: .bridges, identity: identity.id) ?? []
                let candidates = needsEngine ? try VPNCandidates.load(identity.id) : VPNCandidates(nodes: [])
                let resolver = needsEngine ? try IdentityVault.load(CustomDNS.self, secret: .dns, identity: identity.id) : nil
                try Task.checkCancellation()
                var plan = TorProfileCheck(profile: identity.profile, bridges: bridges, tor: tor, endpoint: url)
                if publicBridges && canDiscover {
                    message = "Fetching public obfs4 bridges…"
                    try await plan.addPublicBridges()
                }
                let result = try await plan.run(engine: binary, candidates: candidates, resolver: resolver,
                                                echo: inputs.echo, tunnel: identity.tunnelSettings) { stage in
                    if request == token && !Task.isCancelled { message = stage }
                }
                try Task.checkCancellation()
                report = result
                message = ""
            } catch {
                guard !Task.isCancelled, request == token else { return }
                message = switch error {
                case let error as VPNCandidates.Unavailable: error.localizedDescription
                case TorRuntimeError.invalidBinary: "Install Tor with Homebrew to run this check."
                case TorConfigurationError.bridgesUnavailable: "No usable bridges. Add one in Tor Bridges or change the policy."
                case TorConfigurationError.transportUnavailable:
                    chained ? "Tor over VPN requires vanilla bridges." : "Use vanilla or install obfs4proxy for obfs4."
                case TorProfileCheck.Failure.directoryUnavailable: "Cannot load the public list. Add a saved bridge or retry."
                case TorProfileCheck.Failure.missingVPN: "Import a VPN server in Servers first."
                case TorProfileCheck.Failure.noUDP: "No eligible VPN server returned the UDP echo."
                case TorProfileCheck.Failure.missingEcho: "Enter an IPv4 or IPv6 echo server and port."
                case TorProfileCheck.Failure.torStopped: "Tor stopped during the check. Results discarded."
                case TorProfileCheck.Failure.rejected: "The HTTPS endpoint did not return 204 through Tor."
                case VPNReachabilityError.invalidEndpoint: "Enter a valid HTTPS endpoint."
                case MihomoPreflightError.unverifiedBinary: "Choose the pinned Mihomo v1.19.35 Apple Silicon binary."
                case is VaultError: "Unable to read this identity from Keychain."
                case is ServerDNS.Failure: "Cannot resolve the VPN server through the saved DNS path."
                default: "Could not verify the Tor route. System routing is unchanged."
                }
            }
        }
    }
}
