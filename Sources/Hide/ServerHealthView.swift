import HideEngine
import SwiftUI
import UniformTypeIdentifiers

/// A list-scoped, cancellable observation. Results live only in this sheet.
struct ServerHealthView: View {
    let identity: Identity
    let listName: String
    let nodes: [ImportedNode]

    private struct Run {
        let id = UUID()
        let engine: URL
    }

    @Environment(\.dismiss) private var dismiss
    @State private var run: Run?
    @State private var choosingEngine = false
    @State private var results: [UUID: VPNServerHealth.Check] = [:]
    @State private var finished = false
    @State private var message = ""

    init(identity: Identity, listName: String, nodes: [ImportedNode]) {
        self.identity = identity
        self.listName = listName
        self.nodes = nodes
        _run = State(initialValue: PinnedMihomo.bundled.map { Run(engine: $0) })
    }

    private var bestTCP: VPNServerHealth.Check? {
        VPNServerHealth.rankedTCP(nodes.compactMap { results[$0.id] }).first
    }

    private var bestUDP: VPNServerHealth.Check? {
        VPNServerHealth.rankedUDP(nodes.compactMap { results[$0.id] }).first
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Label("Server checks", systemImage: "waveform.path.ecg").font(.title2.bold())
            Text(listName).font(.headline).lineLimit(1).truncationMode(.middle)
            Text("Compare HTTPS, UDP and two regional sites through up to four VPN servers at a time. Each site sees the exit IP for its request. Gateway names may need encrypted DNS on the current network.")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            ProgressView(value: Double(results.count), total: Double(max(1, nodes.count))) {
                Text(finished ? "Checks complete" : run != nil ? "Checking servers" : "Checks paused")
            } currentValueLabel: {
                Text("\(results.count) of \(nodes.count)").monospacedDigit()
            }
            if finished {
                VStack(alignment: .leading, spacing: 8) {
                    LabeledContent("Best TCP", value: bestTCP?.node.displayName ?? "No verified server")
                    LabeledContent("Best UDP", value: bestUDP?.node.displayName ?? "No verified server")
                    Text("Auto compares current results again when connecting. Saved manual choices remain in effect.")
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
                _ = try await VPNServerHealth.scan(candidates: .init(nodes: nodes), policy: .init(tcp: .vpn, udp: true),
                    engine: current.engine, resolver: resolver, endpoint: VPNReachability.carrierHealthEndpoint,
                    target: inputs.echo, tunnel: identity.tunnelSettings, allowBootstrap: inputs.allowBootstrap,
                    progress: { check, _, _ in
                        await MainActor.run {
                            if run?.id == current.id { results[check.id] = check }
                        }
                    })
                try Task.checkCancellation()
                if run?.id == current.id { finished = true }
            } catch {
                guard !Task.isCancelled, run?.id == current.id else { return }
                message = switch error {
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
            }
            Spacer(minLength: 8)
            if let result = results[node.id] {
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
                Text(run == nil ? "Not checked" : "Queued")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
        .accessibilityElement(children: .combine)
    }
}
