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
        if run != nil { return "Checking servers" }
        if !finished { return "Checks paused" }
        let timeouts = results.values.filter(\.timedOut).count
        return timeouts == 0 ? "Checks complete" : "Checks complete · \(timeouts) timed out"
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Label("Server checks", systemImage: "waveform.path.ecg").font(.title2.bold())
            Text(listName).font(.headline).lineLimit(1).truncationMode(.middle)
            Text(identity.scanSettings.summary).font(.callout.weight(.medium))
            Text("Checks HTTPS and UDP through each server. Exit IP comparisons are optional. Gateway names may need encrypted DNS on the current network.")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            ProgressView(value: Double(results.count), total: Double(max(1, nodes.count))) {
                HStack {
                    Text(status)
                    if let run {
                        Text(run.started, style: .timer).monospacedDigit().foregroundStyle(.secondary)
                    }
                }
            } currentValueLabel: {
                Text("\(results.count) of \(nodes.count)").monospacedDigit()
            }
            if run != nil, results.count == nodes.count - 1,
               let pending = nodes.first(where: { results[$0.id] == nil }) {
                Text("Waiting for " + pending.displayName).font(.caption).foregroundStyle(.secondary).lineLimit(2)
            }
            if finished {
                VStack(alignment: .leading, spacing: 8) {
                    LabeledContent("Best TCP", value: bestTCP?.node.displayName ?? "No verified server")
                    LabeledContent("Best UDP", value: bestUDP?.node.displayName ?? "No verified server")
                    Text("Connect reuses these results for two minutes and verifies the selected route. Manual choices stay fixed.")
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
                Text(message).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                Button("Close") { dismiss() }.keyboardShortcut(.cancelAction)
                Spacer()
                if run != nil {
                    Button("Cancel checks") {
                        run = nil
                        message = "Checks cancelled. Completed results are still visible."
                    }
                } else {
                    Button(PinnedMihomo.bundled == nil ? "Choose Mihomo…" : "Check again") {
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
                            message = "Gateway DNS failed before any server could be tested. Check the DNS resolver in Settings."
                        } else if results.values.allSatisfy({ $0.preparationFailure == .route }) {
                            message = "No usable route to the gateways. Check the current network and other VPN connections."
                        } else {
                            message = "No probe succeeded. Check the network, DNS and test endpoints before replacing servers."
                        }
                    }
                    finished = true
                    run = nil
                }
            } catch {
                guard !Task.isCancelled, run?.id == current.id else { return }
                message = switch error {
                case VPNServerHealth.ScanFailure.insufficientDescriptors: "macOS limited the number of open files. Choose One at a time in Settings."
                case MihomoTorUpstreamError.listenerUnavailable: "Mihomo could not open all local listeners. Retry the scan."
                case MihomoTorUpstreamError.processExited: "Mihomo stopped before the checks completed."
                case MihomoPreflightError.unverifiedBinary: "Choose the pinned Mihomo application binary."
                case VPNProfileCheck.Failure.invalidDNS: "Choose a numeric HTTPS DNS resolver in Settings."
                case TransportRoute.Failure.changed: "The network changed. Run the checks again."
                case is VaultError: "Unable to read this identity’s DNS settings from Keychain."
                default: "Unable to complete all checks. Completed results are still visible."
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
                        Text(result.target.domain + " · " + (result.address ?? "Unavailable"))
                            .font(.caption).foregroundStyle(.secondary).textSelection(.enabled)
                    }
                    if let evidence = exitComparisons[node.id], evidence.warning {
                        Label(evidence.rawValue, systemImage: "exclamationmark.triangle")
                            .font(.caption).foregroundStyle(.orange)
                    }
                }
            }
            Spacer(minLength: 8)
            if let failure = results[node.id]?.preparationFailure {
                Text(failure.rawValue).font(.caption).foregroundStyle(.secondary)
            } else if results[node.id]?.timedOut == true {
                Text("Timed out").font(.caption).foregroundStyle(.secondary)
            } else if let result = results[node.id] {
                VStack(alignment: .trailing, spacing: 3) {
                    if let tcp = result.tcp {
                        Text("TCP \(tcp.milliseconds) ms · \(tcp.regionalReplies)/2 regions")
                            .foregroundStyle(.primary)
                    } else { Text("TCP unavailable").foregroundStyle(.secondary) }
                    if let udp = result.udpMilliseconds {
                        Text("UDP \(udp) ms").foregroundStyle(.primary)
                    } else {
                        Text(result.request.udp ? "UDP unavailable" : "UDP not configured").foregroundStyle(.secondary)
                    }
                }.font(.caption).monospacedDigit().fixedSize(horizontal: true, vertical: false)
            } else {
                Text(run == nil ? "Not checked" : identity.scanSettings.mode == .parallel ? "Checking…" : "Queued")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
        .accessibilityElement(children: .combine)
    }
}
