import HideEngine
import SwiftUI
import UniformTypeIdentifiers

struct ServerEgressView: View {
    var originalIP: String?
    var onResult: ([EgressObservation]) -> Void = { _ in }
    let node: ImportedNode
    let identity: Identity
    @Environment(\.dismiss) private var dismiss
    @State private var choosing = false
    @State private var engine: URL?
    @State private var allowBootstrap = true
    @State private var observations: [EgressObservation]?
    @State private var message = ""

    init(node: ImportedNode, identity: Identity, originalIP: String? = nil,
         onResult: @escaping ([EgressObservation]) -> Void = { _ in }) {
        self.originalIP = originalIP
        self.onResult = onResult
        self.node = node
        self.identity = identity
    }

    #if DEBUG
    init(preview node: ImportedNode, identity: Identity, observations: [EgressObservation]) {
        self.node = node
        self.identity = identity
        _observations = State(initialValue: observations)
    }
    #endif

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Label(tr("Exit IPs by destination"), systemImage: "globe").font(.title2.bold())
            VStack(alignment: .leading, spacing: 4) {
                ImportedServerLabel(presentation: node.presentation(in: GeoLocation.lookup([node.server])))
                Text(tr("Gateway: %@", node.server))
                    .font(.caption.monospaced()).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
            }
            Text(tr("Compare what Russian and international HTTPS sites see through this server. Each site receives the exit IP for its own request. These checks use a private VPN listener with system routing unchanged."))
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            if !TransportRoute.isNumeric(node.server) {
                Toggle(tr("Allow encrypted DNS bootstrap for the gateway"), isOn: $allowBootstrap)
                    .disabled(engine != nil)
                Text(tr("Gateway name resolution can use the current network. Destination requests use the selected VPN."))
                    .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            Divider()
            let locations = GeoLocation.lookup(observations?.compactMap(\.address) ?? [])
            ForEach(EgressTarget.all) { target in
                let result = observations?.first { $0.target == target }
                HStack(alignment: .firstTextBaseline, spacing: 16) {
                    VStack(alignment: .leading, spacing: 3) {
                        Text(target.domain).font(.callout.weight(.medium))
                        Text(tr(target.region)).font(.caption).foregroundStyle(.secondary)
                    }
                    Spacer(minLength: 8)
                    VStack(alignment: .trailing, spacing: 3) {
                        if let address = result?.address {
                            Text(address).font(.callout.monospaced()).textSelection(.enabled)
                            Text(locations[address]?.country ?? tr("Location unknown"))
                                .font(.caption).foregroundStyle(.secondary)
                        } else {
                            Text(result != nil ? tr("No verified reply") : engine == nil ? tr("Not tested") : tr("Checking…"))
                                .font(.callout).foregroundStyle(.secondary)
                        }
                    }.lineLimit(1).truncationMode(.middle)
                }
            }
            if let observations {
                let replies = observations.compactMap(\.address)
                let evidence = EgressProbe.Comparison.assess(observations, original: originalIP)
                Text(evidence.map { tr($0.rawValue) } ?? tr("Insufficient replies to compare"))
                    .font(.headline).foregroundStyle(evidence?.warning == true ? Color.orange : Color.primary)
                Text(tr("%@ of %@ sites returned an address. Results apply to these requests only.", replies.count, EgressTarget.all.count))
                    .font(.caption).foregroundStyle(.secondary)
            }
            if !message.isEmpty { Text(tr(message)).font(.callout).fixedSize(horizontal: false, vertical: true) }
            if !locations.isEmpty { Text(GeoLocation.attribution).font(.caption2).foregroundStyle(.secondary) }
            Divider()
            HStack {
                if engine != nil {
                    ProgressView().controlSize(.small)
                    Spacer()
                    Button(tr("Cancel")) { engine = nil; message = tr("Cancelled") }.keyboardShortcut(.cancelAction)
                } else {
                    Button(tr("Close")) { dismiss() }.keyboardShortcut(.cancelAction)
                    Spacer()
                    Button(PinnedMihomo.bundled == nil ? tr("Choose Mihomo and check…") : tr("Check exit IPs")) {
                        if let bundled = PinnedMihomo.bundled { begin(bundled) } else { choosing = true }
                    }.buttonStyle(.borderedProminent)
                }
            }
        }
        .padding(24).frame(width: 520)
        .interactiveDismissDisabled(engine != nil)
        .fileImporter(isPresented: $choosing, allowedContentTypes: [.item]) { result in
            if case .success(let url) = result { begin(url) }
        }
        .task(id: engine) {
            guard let binary = engine else { return }
            let accessed = binary.startAccessingSecurityScopedResource()
            defer {
                if accessed { binary.stopAccessingSecurityScopedResource() }
                if !Task.isCancelled { engine = nil }
            }
            do {
                let resolver = try await IdentityVault.perform { [id = identity.id] in try CustomDNS.effective(identity: id) }
                try Task.checkCancellation()
                let result = try await EgressProbe.check(node: node, engine: binary, resolver: resolver,
                                                        allowBootstrap: allowBootstrap)
                try Task.checkCancellation()
                observations = result
                onResult(result)
            } catch ServerDNS.Failure.missingBootstrap {
                if !Task.isCancelled { message = tr("A named gateway needs protected DNS bootstrap. Enable bootstrap or choose a numeric server.") }
            } catch {
                if !Task.isCancelled { message = tr("Unable to complete the selected server check.") }
            }
        }
    }

    private func begin(_ binary: URL) {
        observations = nil
        message = ""
        engine = binary
    }
}
