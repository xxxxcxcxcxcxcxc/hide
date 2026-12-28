import HideEngine
import SwiftUI
import UniformTypeIdentifiers

/// A list-scoped, cancellable observation. Share completed results for short-lived connection ranking.
struct ServerHealthView: View {
    let identity: Identity
    let connection: SystemConnection?
    let originalIP: String?
    let listName: String
    let nodes: [ImportedNode]
    @Binding var exitComparisons: [UUID: EgressProbe.Comparison]

    private struct Run {
        let id = UUID()
        let started = Date()
        let engine: URL
    }

    @Environment(\.dismiss) private var dismiss
    @State private var run: Run?
    @State private var choosingEngine = false
    @State private var results: [UUID: VPNServerHealth.Check] = [:]
    @State private var finished = false
    @State private var message = ""

    init(identity: Identity, listName: String, nodes: [ImportedNode], exitComparisons: Binding<[UUID: EgressProbe.Comparison]>, originalIP: String? = nil, connection: SystemConnection? = nil) {
        self.connection = connection
        self.originalIP = originalIP
        self.identity = identity
        self.listName = listName
        self.nodes = nodes
        _exitComparisons = exitComparisons
        _run = State(initialValue: PinnedMihomo.bundled.map { Run(engine: $0) })
    }

    private var bestTCP: VPNServerHealth.Check? {
        VPNServerHealth.rankedTCP(nodes.compactMap { results[$0.id] }).first
    }

    private var bestUDP: VPNServerHealth.Check? {
        VPNServerHealth.rankedUDP(nodes.compactMap { results[$0.id] }).first
    }

    private var status: String {
        if run != nil { return tr("Checking servers") }
        if !finished { return tr("Checks paused") }
        let timeouts = results.values.filter(\.timedOut).count
        return timeouts == 0 ? tr("Checks complete") : tr("Checks complete · %@ timed out", timeouts)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Label(tr("Server checks"), systemImage: "waveform.path.ecg").font(.title2.bold())
            Text(listName).font(.headline).lineLimit(1).truncationMode(.middle)
            Text(identity.scanSettings.summary).font(.callout.weight(.medium))
            Text(tr("Checks HTTPS and UDP through each server. Exit IP comparisons are optional. Gateway names may need encrypted DNS on the current network."))
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            ProgressView(value: Double(results.count), total: Double(max(1, nodes.count))) {
                HStack {
                    Text(status)
                    if let run {
                        Text(run.started, style: .timer).monospacedDigit().foregroundStyle(.secondary)
                    }
                }
            } currentValueLabel: {
                Text(tr("%@ of %@", results.count, nodes.count)).monospacedDigit()
            }
            if run != nil, results.count == nodes.count - 1,
               let pending = nodes.first(where: { results[$0.id] == nil }) {
                Text(tr("Waiting for ") + pending.displayName).font(.caption).foregroundStyle(.secondary).lineLimit(2)
            }
            if finished {
                VStack(alignment: .leading, spacing: 8) {
                    LabeledContent(tr("Best TCP"), value: bestTCP?.node.displayName ?? tr("No verified server"))
                    LabeledContent(tr("Best UDP"), value: bestUDP?.node.displayName ?? tr("No verified server"))
                    Text(tr("Connect reuses these results for two minutes and verifies the selected route. Manual choices stay fixed."))
                        .font(.caption).foregroundStyle(.secondary)
                }
                .padding(12)
                .background(.primary.opacity(0.045), in: RoundedRectangle(cornerRadius: 10))
            }
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 0) {
                    ForEach(nodes) { node in
                        row(node)
                            .padding(.vertical, 9)
                        Divider()
                    }
                }
            }
            .frame(minHeight: 140, idealHeight: 300, maxHeight: 360)
            if !message.isEmpty {
                Text(tr(message)).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                Button(tr("Close")) { dismiss() }.keyboardShortcut(.cancelAction)
                Spacer()
                if run != nil {
                    Button(tr("Cancel checks")) {
                        run = nil
                        message = tr("Checks cancelled. Completed results are still visible.")
                    }
                } else {
                    Button(PinnedMihomo.bundled == nil ? tr("Choose Mihomo…") : tr("Check again")) {
                        if let engine = PinnedMihomo.bundled { begin(engine) }
                        else { choosingEngine = true }
                    }.buttonStyle(.borderedProminent)
                }
            }
        }
        .padding(24).frame(width: 520)
        .fileImporter(isPresented: $choosingEngine, allowedContentTypes: [.item]) { result in
            if case .success(let engine) = result { begin(engine) }
        }
        .task(id: run?.id) {
            guard let current = run else { return }
            let accessed = current.engine.startAccessingSecurityScopedResource()
            defer {
                if accessed { current.engine.stopAccessingSecurityScopedResource() }
                if run?.id == current.id { run = nil }
            }
            do {
                let resolver = try await IdentityVault.perform { [id = identity.id] in try CustomDNS.effective(identity: id) }
                let inputs = ProfileCheckInputs.standard
                connection?.recentScan = nil
                let checks = try await VPNServerHealth.scan(candidates: .init(nodes: nodes), policy: .init(tcp: .vpn, udp: true),
                    engine: current.engine, resolver: resolver, endpoint: VPNReachability.carrierHealthEndpoint,
                    target: inputs.echo, settings: identity.scanSettings, allowBootstrap: inputs.allowBootstrap,
                    progress: { check, _, _ in
                        await MainActor.run {
                            if run?.id == current.id {
                                results[check.id] = check
                                connection?.exitDetails[check.id] = check.tcp?.exits
                                exitComparisons[check.id] = EgressProbe.Comparison.assess(check.tcp?.exits ?? [], original: originalIP)
                            }
                        }
                    })
                try Task.checkCancellation()
                if run?.id == current.id {
                    connection?.recentScan = .init(checks: checks, engine: current.engine, resolver: resolver, settings: identity.scanSettings)
                    if !results.values.contains(where: \.reachable) {
                        if results.values.allSatisfy({ $0.preparationFailure == .hostname }) {
                            message = tr("Gateway DNS failed before any server could be tested. Check the DNS resolver in Settings.")
                        } else if results.values.allSatisfy({ $0.preparationFailure == .route }) {
                            message = tr("No usable route to the gateways. Check the current network and other VPN connections.")
                        } else {
                            message = tr("No probe succeeded. Check the network, DNS and test endpoints before replacing servers.")
                        }
                    }
                    finished = true
                    run = nil
                }
            } catch {
                guard !Task.isCancelled, run?.id == current.id else { return }
                message = switch error {
                case VPNServerHealth.ScanFailure.insufficientDescriptors: tr("macOS limited the number of open files. Choose One at a time in Settings.")
                case MihomoTorUpstreamError.listenerUnavailable: tr("Mihomo could not open all local listeners. Retry the scan.")
                case MihomoTorUpstreamError.processExited: tr("Mihomo stopped before the checks completed.")
                case MihomoPreflightError.unverifiedBinary: tr("Choose the pinned Mihomo application binary.")
                case VPNProfileCheck.Failure.invalidDNS: tr("Choose a numeric HTTPS DNS resolver in Settings.")
                case TransportRoute.Failure.changed: tr("The network changed. Run the checks again.")
                case is VaultError: tr("Unable to read this identity’s DNS settings from Keychain.")
                default: tr("Unable to complete all checks. Completed results are still visible.")
                }
            }
        }
    }

    private func begin(_ engine: URL) {
        results = [:]
        finished = false
        message = ""
        run = Run(engine: engine)
    }

    private func row(_ node: ImportedNode) -> some View {
        HStack(alignment: .center, spacing: 12) {
            VStack(alignment: .leading, spacing: 3) {
                Text(node.displayName).font(.callout.weight(.medium)).lineLimit(1).truncationMode(.middle)
                Text(node.protocolName).font(.caption).foregroundStyle(.secondary)
                if let tcp = results[node.id]?.tcp {
                    ForEach(tcp.exits, id: \.target) { result in
                        Text(result.target.domain + " · " + (result.address ?? tr("Unavailable")))
                            .font(.caption).foregroundStyle(.secondary).textSelection(.enabled)
                    }
                    if let evidence = exitComparisons[node.id], evidence.warning {
                        Label(tr(evidence.rawValue), systemImage: "exclamationmark.triangle")
                            .font(.caption).foregroundStyle(.orange)
                    }
                }
            }
            Spacer(minLength: 8)
            if let failure = results[node.id]?.preparationFailure {
                Text(tr(failure.rawValue)).font(.caption).foregroundStyle(.secondary)
            } else if results[node.id]?.timedOut == true {
                Text(tr("Timed out")).font(.caption).foregroundStyle(.secondary)
            } else if let result = results[node.id] {
                VStack(alignment: .trailing, spacing: 3) {
                    if let tcp = result.tcp {
                        Text(tr("TCP %@ ms · %@/2 regions", tcp.milliseconds, tcp.regionalReplies))
                            .foregroundStyle(.primary)
                    } else { Text(tr("TCP unavailable")).foregroundStyle(.secondary) }
                    if let udp = result.udpMilliseconds {
                        Text(tr("UDP %@ ms", udp)).foregroundStyle(.primary)
                    } else {
                        Text(result.request.udp ? tr("UDP unavailable") : tr("UDP not configured")).foregroundStyle(.secondary)
                    }
                }.font(.caption).monospacedDigit().fixedSize(horizontal: true, vertical: false)
            } else {
                Text(run == nil ? tr("Not checked") : identity.scanSettings.mode == .parallel ? tr("Checking…") : tr("Queued"))
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
        .accessibilityElement(children: .combine)
    }
}
