import HideEngine
import SwiftUI
import UniformTypeIdentifiers

struct TorProfileCheckView: View {
    let identity: Identity
    var connection: SystemConnection? = nil
    var snowflakeDiagnostic = false
    var singleBridge: TorBridge?
    var measureSpeed = false
    var startImmediately = false
    @State private var started = false
    @State private var connectRequested = false
    @State private var systemEngine: URL?
    @State private var confirmingSystem = false
    @Environment(\.dismiss) private var dismiss
    @State private var inputs = ProfileCheckInputs.standard
    @State private var report: TorProfileCheck.Report?
    @State private var choosing = false
    @State private var engine: URL?
    @State private var request: UUID?
    @State private var message = ""
    @State private var publicBridges = true
    @State private var advanced = false
    @State private var measurementStart: Date?
    private var systemMode: Bool { connection != nil }
    private var canDiscover: Bool {
        connection?.phase != .blocked && connection?.phase != .failed &&
        identity.profile.bridges == .automatic && TorDirectRuntime.preferredObfs4() != nil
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
                    Text(measureSpeed ? tr("Tor speed test") : snowflakeDiagnostic ? tr("Check Snowflake") : systemMode ? tr("Connect to Tor") : (udp ? tr("Check both routes") : tr("Check Tor route"))).font(.title2.bold())
                    Text(identity.name).lineLimit(1).truncationMode(.middle).foregroundStyle(.secondary)
                }
                Spacer()
                VStack(alignment: .trailing, spacing: 3) {
                    Text(tr(identity.profile.policy.tcp.rawValue)).font(.headline)
                    if udp { Text("UDP · VPN").font(.callout).foregroundStyle(.secondary) }
                }.fixedSize()
            }
            ConnectionCheckContent {
                if connection?.phase == .idle && needsEngine {
                    Text(identity.scanSettings.summary).font(.callout.weight(.medium))
                }
                if measureSpeed {
                    speedPanel
                } else {
                    Text(chained
                         ? tr("Tor connects through a verified VPN server. Automatic selection checks available servers before connecting.")
                         : tr("Tor connects over your current network. Your provider may see Tor entry traffic."))
                        .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    LabeledContent(tr("Bridges"), value: snowflakeDiagnostic ? "Snowflake" : tr(identity.profile.bridges.rawValue))
                }
                if !measureSpeed && identity.profile.bridges != .off {
                    Text(identity.profile.bridges == .automatic
                         ? (chained ? tr("Automatic tries saved bridges, public obfs4 and bundled meek over VPN.") : tr("Automatic tries saved bridges first, then discovered or bundled public obfs4 bridges."))
                         : chained ? tr("Manual uses saved vanilla, obfs4 and WebTunnel bridges.") : tr("Manual uses saved numeric vanilla and obfs4 bridges."))
                        .font(.callout).foregroundStyle(.secondary)
                    if canDiscover {
                        Toggle(tr("Automatically discover public obfs4 bridges"), isOn: $publicBridges)
                            .disabled(request != nil || systemEngine != nil)
                            .onChange(of: publicBridges) { report = nil; message = "" }
                        if publicBridges {
                            Text(chained ? tr("Fetch Tor Project’s public list through the selected VPN before Tor starts. Saved bridges take priority.") : tr("Fetch Tor Project’s public list over your current network before Tor starts. Saved bridges take priority."))
                                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                        }
                    } else if connection?.phase == .blocked || connection?.phase == .failed {
                        Text(tr("Reconnect uses saved and bundled bridges while internet access remains blocked."))
                            .font(.callout).foregroundStyle(.secondary)
                    } else if !chained && TorDirectRuntime.preferredObfs4() == nil {
                        Text(tr("The bundled transport is unavailable. Homebrew obfs4proxy also works.")).font(.callout)
                    }
                }
                if !measureSpeed { Divider() }
                if systemMode {
                    Text(udp ? tr("TCP and DNS use Tor. UDP uses the selected VPN.") : tr("TCP and DNS use Tor. UDP is blocked."))
                        .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    DisclosureGroup(tr("Advanced connection checks"), isExpanded: $advanced) {
                        ProfileCheckFields(inputs: $inputs, udp: udp, needsVPN: needsEngine)
                            .padding(.top, 6)
                    }
                    .disabled(systemEngine != nil)
                } else if measureSpeed {
                    DisclosureGroup(tr("Test settings"), isExpanded: $advanced) {
                        ProfileCheckFields(inputs: $inputs, udp: udp, needsVPN: needsEngine)
                        if canDiscover {
                            Toggle(tr("Fetch public bridges"), isOn: $publicBridges)
                        }
                    }
                    .disabled(request != nil)
                    .onChange(of: inputs) { report = nil; message = "" }
                    .onChange(of: publicBridges) { report = nil; message = "" }
                } else {
                    ProfileCheckFields(inputs: $inputs, udp: udp, needsVPN: needsEngine)
                        .disabled(request != nil)
                        .onChange(of: inputs) { report = nil; message = "" }
                    Text(udp ? tr("HTTPS uses Tor and UDP uses a separate VPN. System routes stay unchanged.") : tr("The HTTPS check uses Tor and closes the temporary session when finished."))
                        .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
                if let report, !measureSpeed {
                    Divider()
                    LabeledContent(tr("HTTPS 204 · Tor entry"), value: report.entry).lineLimit(2)
                    if let server = report.udp {
                        LabeledContent(tr("UDP reply · VPN"), value: server).lineLimit(2)
                    }
                }
                if !message.isEmpty {
                    Text(tr(message)).font(.callout.weight(.medium)).lineLimit(4).truncationMode(.middle)
                }
            }
            Divider()
            HStack {
                if request != nil || systemEngine != nil {
                    ProgressView().controlSize(.small)
                    Text(systemMode ? tr("Preparing connection…") : tr("Checking routes…")).foregroundStyle(.secondary)
                    Spacer()
                    Button(tr("Cancel")) { measurementStart = nil; request = nil; systemEngine = nil; message = tr("Cancelled") }
                } else {
                    Button(tr("Close")) { dismiss() }.keyboardShortcut(.cancelAction)
                    Spacer()
                    if let connection {
                        Button(connection.phase == .blocked || connection.phase == .failed ? tr("Reconnect") : tr("Connect")) {
                            confirmingSystem = true
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(connection.busy || !inputs.ready(udp: udp))
                    } else {
                        Button(needsEngine && PinnedMihomo.bundled == nil ? tr("Choose Mihomo and check…") : measureSpeed ? (report == nil ? tr("Start speed test") : tr("Test again")) : tr("Check Tor route")) {
                            message = ""
                            report = nil
                            connectRequested = false
                            if needsEngine {
                                if let bundled = PinnedMihomo.bundled { engine = bundled; request = UUID() } else { choosing = true }
                            } else { request = UUID() }
                        }
                        .buttonStyle(.borderedProminent).disabled(!inputs.ready(udp: udp))
                    }
                }
            }
        }
        .padding(24).frame(width: 460)
        .confirmationDialog(chained ? tr("Route this Mac through Tor over VPN?") : tr("Route this Mac through Tor?"), isPresented: $confirmingSystem) {
            Button(PinnedMihomo.bundled == nil ? tr("Choose Mihomo and connect") : tr("Connect")) {
                if let bundled = PinnedMihomo.bundled { systemEngine = bundled }
                else { connectRequested = true; choosing = true }
            }
        } message: {
            Text(tr("Hide! will verify the routes using the authorized helper. Existing connections will be interrupted while the firewall applies the system tunnel."))
        }
        .fileImporter(isPresented: $choosing, allowedContentTypes: [.item]) { selection in
            guard case .success(let url) = selection else { return }
            if connectRequested {
                connectRequested = false
                systemEngine = url
            } else {
                engine = url
                request = UUID()
            }
        }
        .onAppear {
            guard startImmediately, !started, connection?.phase == .idle, let bundled = PinnedMihomo.bundled else { return }
            started = true
            systemEngine = bundled
        }
        .task(id: systemEngine) {
            guard let systemEngine else { return }
            await connectSystem(using: systemEngine)
            if !Task.isCancelled { self.systemEngine = nil }
        }
        .task(id: request) {
            guard let token = request else { return }
            let binary = engine
            let accessed = binary?.startAccessingSecurityScopedResource() == true
            defer {
                if accessed { binary?.stopAccessingSecurityScopedResource() }
                if request == token { request = nil; engine = nil; measurementStart = nil }
            }
            do {
                guard let tor = TorDirectRuntime.preferredTor() else { throw TorRuntimeError.invalidBinary }
                guard let url = URL(string: inputs.endpoint) else { throw VPNReachabilityError.invalidEndpoint }
                message = tr("Reading saved credentials from Keychain…")
                let (bridges, candidates, resolver) = try await IdentityVault.perform { [identity, needsEngine, singleBridge] in
                    let bridges: [TorBridge]
                    if let singleBridge { bridges = [singleBridge] }
                    else if identity.profile.bridges == .off { bridges = [] }
                    else { bridges = try IdentityVault.load([TorBridge].self, secret: .bridges, identity: identity.id) ?? [] }
                    let candidates = needsEngine ? try VPNCandidates.load(identity.id) : VPNCandidates(nodes: [])
                    let resolver = needsEngine ? try CustomDNS.effective(identity: identity.id) : nil
                    return (bridges, candidates, resolver)
                }
                try Task.checkCancellation()
                let plan = TorProfileCheck(profile: identity.profile, bridges: bridges, tor: tor, endpoint: url,
                                           snowflakeDiagnostic: snowflakeDiagnostic, measureSpeed: measureSpeed)
                let result = try await plan.run(engine: binary, candidates: candidates, resolver: resolver,
                                                echo: inputs.echo, tunnel: identity.tunnelSettings, allowBootstrap: inputs.allowBootstrap,
                                                includePublicBridges: publicBridges && canDiscover) { stage in
                    if request == token && !Task.isCancelled {
                        message = stage
                        if stage == TorProfileCheck.measuring { measurementStart = .now }
                    }
                }
                try Task.checkCancellation()
                report = result
                message = ""
            } catch {
                guard !Task.isCancelled, request == token else { return }
                message = switch error {
                case let error as VPNCandidates.Unavailable: error.localizedDescription
                case TorRuntimeError.invalidBinary: tr("Bundled Tor is unavailable. Install Tor with Homebrew for development.")
                case TorConfigurationError.bridgesUnavailable: tr("No usable bridges. Add one in Tor Bridges or change the policy.")
                case TorConfigurationError.transportUnavailable:
                    tr("Use vanilla or obfs4 for direct Tor. WebTunnel requires Tor over VPN with bundled Lyrebird.")
                case TorProfileCheck.Failure.directoryUnavailable: tr("Cannot load the public list. Add a saved bridge or retry.")
                case TorProfileCheck.Failure.missingVPN: tr("Import a VPN server in Servers first.")
                case TorProfileCheck.Failure.noUDP: tr("No eligible VPN server returned the UDP probe.")
                case TorProfileCheck.Failure.missingEcho: tr("Enter an IPv4 or IPv6 UDP probe server and port.")
                case TorProfileCheck.Failure.torStopped: tr("Tor stopped during the check. Results discarded.")
                case TorProfileCheck.Failure.rejected: tr("The HTTPS endpoint did not return 204 through Tor.")
                case TorProfileCheck.Failure.noRoute: tr("No Tor entry passed the check. Try another bridge or HTTPS endpoint.")
                case TorRuntimeError.bootstrapTimedOut: tr("Tor did not finish bootstrapping before the deadline.")
                case TorRuntimeError.processExited: tr("Tor exited during startup. Check the selected bridge and transport.")
                case TorRuntimeError.managedTransportRequiresSupervisor: tr("The selected transport could not be supervised. Use the bundled Lyrebird.")
                case VPNReachabilityError.upstreamStopped: tr("The Tor listener stopped during the HTTPS check.")
                case VPNReachabilityError.invalidEndpoint: tr("Enter a valid HTTPS endpoint.")
                case MihomoPreflightError.unverifiedBinary: tr("Choose the pinned Mihomo v1.19.35 Apple Silicon binary.")
                case is VaultError: tr("Unable to read this identity from Keychain.")
                case is ServerDNS.Failure: tr("Cannot resolve the VPN server through the saved DNS path.")
                default: tr("Could not verify the Tor route. System routing is unchanged.")
                }
            }
        }
    }

    private var speedPanel: some View {
        VStack(alignment: .leading, spacing: 12) {
            Label(tr("Tor download"), systemImage: "speedometer").font(.headline)
            if let report {
                if let sample = report.download {
                    HStack(alignment: .firstTextBaseline, spacing: 6) {
                        Text(sample.mbps, format: .number.precision(.fractionLength(2)))
                            .font(.system(size: 32, weight: .semibold, design: .rounded)).monospacedDigit()
                        Text(tr("Mbps")).foregroundStyle(.secondary)
                    }
                    if let host = sample.host { Text(host).font(.callout) }
                    Text(tr("%@ in %@ s", ByteCountFormatter.string(fromByteCount: Int64(sample.bytes), countStyle: .file), sample.seconds.formatted(.number.precision(.fractionLength(1)))))
                        .foregroundStyle(.secondary)
                } else if let problem = report.downloadIssue {
                    Label(problem, systemImage: "exclamationmark.triangle")
                        .fixedSize(horizontal: false, vertical: true)
                }
                Divider()
                Label(tr("HTTPS verified through Tor"), systemImage: "checkmark.circle")
                Text(report.entry).font(.callout).foregroundStyle(.secondary).textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
            } else if let measurementStart {
                ProgressView(timerInterval: measurementStart...measurementStart.addingTimeInterval(10), countsDown: false)
            } else {
                Text(chained ? tr("This Mac → VPN → Tor → Speed test") : tr("This Mac → Tor → Speed test"))
                    .font(.body.weight(.medium))
                Text(tr("Downloads from Serverius or OVHcloud through Tor for up to 10 seconds or 100 MB. The temporary session closes automatically."))
                    .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
        }.padding(14).hidePanel()
    }

    private func connectSystem(using url: URL) async {
        do {
            if let connection, connection.phase == .blocked || connection.phase == .failed {
                connection.connectHeld(identity: identity, engine: url, inputs: inputs)
                dismiss()
                return
            }
            guard let connection, let tor = TorDirectRuntime.preferredTor(),
                  let endpoint = URL(string: inputs.endpoint),
                  identity.tunnelSettings.stack == .gvisor else {
                message = tr("Tor and gVisor are required for this system session.")
                return
            }
            try SystemHelper.check(worker: MihomoNativeTUNPreflight.workerURL)
            message = tr("Reading saved credentials from Keychain…")
            let (resolver, candidates, bridges) = try await IdentityVault.perform { [identity] in
                let resolver = try CustomDNS.effective(identity: identity.id)
                let candidates = try VPNCandidates.forConnection(identity)
                let bridges = identity.profile.bridges == .off ? [] :
                    try IdentityVault.load([TorBridge].self, secret: .bridges, identity: identity.id) ?? []
                return (resolver, candidates, bridges)
            }
            try Task.checkCancellation()
            let check = TorProfileCheck(profile: identity.profile, bridges: bridges, tor: tor, endpoint: endpoint)
            if chained && !(publicBridges && canDiscover) {
                _ = try check.configurations()
            } else if !chained && identity.profile.bridges != .off {
                let plugin = TorDirectRuntime.preferredObfs4(tor: tor)
                let saved = bridges.contains { $0.transport == .vanilla || ($0.transport == .obfs4 && plugin != nil) }
                let automatic = identity.profile.bridges == .automatic && plugin != nil && (!TorBridgeDirectory.bundled().isEmpty || (publicBridges && canDiscover))
                guard identity.profile.bridges != .off, saved || automatic else {
                    message = tr("Choose Automatic or save a supported bridge for direct system Tor.")
                    return
                }
            }
            connection.connectTor(check: check, engine: url, identity: identity, candidates: candidates,
                                  resolver: resolver, echo: inputs.echo, allowBootstrap: inputs.allowBootstrap, includePublicBridges: publicBridges && canDiscover)
            dismiss()
        } catch let error as VPNCandidates.Unavailable {
            if !Task.isCancelled { message = tr(error.localizedDescription) }
        } catch let error as SystemHelper.Failure {
            if !Task.isCancelled { message = error.message }
        } catch {
            if !Task.isCancelled { message = tr("Cannot prepare Tor. Review Keychain access, saved servers, DNS and bridges.") }
        }
    }
}
