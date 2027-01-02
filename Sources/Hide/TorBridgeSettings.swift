import SwiftUI

struct TorBridgeSettings: View {
    let model: Workspace
    private let identityID: UUID
    @State private var saved: [TorBridge] = []
    @State private var paste = ""
    @State private var error: String?
    @State private var editing = false
    @State private var removing = false
    @State private var replaceSaved = false
    @State private var speedIndex: Int?
    @State private var bridgeToRemove: Int?
    @State private var loading = true
    @State private var loaded = false

    init(model: Workspace) {
        self.model = model
        identityID = model.identity.id
        #if DEBUG
        if model.previewLibrary != nil {
            _loading = State(initialValue: false)
            _loaded = State(initialValue: true)
        }
        #endif
    }

    private var speedIdentity: Identity {
        var copy = model.identity
        copy.profile.policy = copy.profile.policy.tcp == .tor ? Preset.tor.policy : Preset.chained.policy
        copy.profile.bridges = .manual
        return copy
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            if !saved.isEmpty {
                DisclosureGroup {
                    ForEach(Array(saved.enumerated()), id: \.offset) { index, bridge in
                        HStack {
                            Text(tr("%@ bridge %@", bridge.transport.rawValue, index + 1))
                            Spacer()
                            Button(tr("Speed test · 10 s…")) { speedIndex = index }
                                .disabled(editing || loading || model.connection.busy)
                                .sheet(isPresented: Binding(get: { speedIndex == index }, set: { if !$0 { speedIndex = nil } })) {
                                    TorProfileCheckView(identity: speedIdentity, singleBridge: bridge, measureSpeed: true)
                                }
                            Button(tr("Remove…")) { bridgeToRemove = index }
                                .disabled(editing || loading)
                        }
                    }
                    Button(tr("Remove saved bridges…"), role: .destructive) { removing = true }
                        .disabled(editing || loading)
                } label: {
                    LabeledContent(tr("Saved bridges"), value: savedTransports)
                }
            }
            if loading {
                ProgressView(tr("Accessing Keychain…"))
            } else if !loaded {
                Button(tr("Retry Keychain")) { Task { await load() } }
            } else if editing {
                Text(tr("Paste one bridge per line."))
                    .foregroundStyle(.secondary)
                if !saved.isEmpty {
                    Toggle(tr("Replace saved bridges"), isOn: $replaceSaved)
                }
                TextEditor(text: $paste)
                    .font(.system(.body, design: .monospaced))
                    .frame(height: 130)
                    .border(.secondary.opacity(0.25))
                    .accessibilityLabel(tr("Bridge lines"))
                HStack {
                    Button(tr("Save bridges")) { save() }.buttonStyle(.borderedProminent)
                        .disabled(paste.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    Button(tr("Cancel")) { resetEditor() }
                }
            } else {
                HStack(spacing: 14) {
                    Button { editing = true } label: { Label(tr("Add bridges…"), systemImage: "plus") }
                    Link(tr("Request from Tor Project"), destination: URL(string: "https://bridges.torproject.org/")!)
                }
            }
            if let error { Text(tr(error)).foregroundStyle(.red) }
        }
        .task(id: identityID) {
            if !loaded { await load() }
        }
        .confirmationDialog(tr("Remove this identity’s saved bridges?"), isPresented: $removing) {
            Button(tr("Remove bridges"), role: .destructive) {
                Task { await store([]) }
            }
        }
        .confirmationDialog(tr("Remove this bridge?"), isPresented: Binding(
            get: { bridgeToRemove != nil }, set: { if !$0 { bridgeToRemove = nil } }
        )) {
            Button(tr("Remove bridge"), role: .destructive) {
                guard let index = bridgeToRemove, saved.indices.contains(index) else { return }
                var remaining = saved
                remaining.remove(at: index)
                Task { await store(remaining) }
                bridgeToRemove = nil
            }
        }
    }

    private var savedTransports: String {
        let counts = Dictionary(grouping: saved, by: \.transport)
        return counts.keys.sorted { $0.rawValue < $1.rawValue }
            .map { "\(counts[$0]?.count ?? 0) \($0.rawValue)" }
            .joined(separator: " · ")
    }

    private func resetEditor() {
        editing = false
        replaceSaved = false
        bridgeToRemove = nil
        paste = ""
        error = nil
    }

    private func load() async {
        loading = true
        defer { loading = false }
        error = nil
        do {
            let loaded = try await IdentityVault.perform { [id = identityID] in
                try IdentityVault.load([TorBridge].self, secret: .bridges, identity: id) ?? []
            }
            try Task.checkCancellation()
            saved = loaded
            self.loaded = true
        } catch {
            guard !Task.isCancelled else { return }
            saved = []
            loaded = false
            self.error = VaultError.unavailable.errorDescription
        }
    }

    private func save() {
        do {
            let incoming = try TorBridge.parseList(paste)
            var seen = Set<String>()
            let merged = ((replaceSaved ? [] : saved) + incoming).filter { seen.insert($0.line).inserted }
            let parsed = try TorBridge.parseList(merged.map(\.line).joined(separator: "\n"))
            Task { await store(parsed) }
        } catch {
            self.error = (error as? LocalizedError)?.errorDescription ?? VaultError.unavailable.errorDescription
        }
    }

    private func store(_ bridges: [TorBridge]) async {
        guard !loading else { return }
        loading = true
        defer { loading = false }
        do {
            try await IdentityVault.perform { [id = identityID] in
                if bridges.isEmpty { try IdentityVault.remove(.bridges, identity: id) }
                else { try IdentityVault.save(bridges, secret: .bridges, identity: id) }
            }
            saved = bridges
            if identityID == model.identity.id { model.serverRevision += 1 }
            resetEditor()
        } catch {
            self.error = (error as? LocalizedError)?.errorDescription ?? VaultError.unavailable.errorDescription
        }
    }
}

struct BridgePolicySettings: View {
    let model: Workspace

    private var mode: Binding<Bridges> {
        Binding(get: { model.identity.profile.bridges }, set: { choice in
            var profile = model.identity.profile
            profile.bridges = choice
            model.apply(profile)
        })
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Label(tr("Tor bridges"), systemImage: "point.3.connected.trianglepath.dotted").font(.headline)
                Spacer()
                Picker(tr("Bridge policy"), selection: mode) {
                    ForEach(Bridges.allCases, id: \.self) { Text(tr($0.rawValue)).tag($0) }
                }.pickerStyle(.segmented).labelsHidden().fixedSize()
            }
            Text(policyDescription).font(.callout).foregroundStyle(.secondary)
            DisclosureGroup(tr("Transport details")) {
                VStack(alignment: .leading, spacing: 8) {
                    LabeledContent(tr("Tor runtime"), value: TorDirectRuntime.embeddedAvailable ? tr("Embedded Tor + Lyrebird") :
                                   TorDirectRuntime.preferredTor() == nil ? tr("Unavailable") : tr("Local Tor runtime"))
                    if mode.wrappedValue == .automatic {
                        LabeledContent(tr("Public bridge catalog"), value: tr("%@ bundled entries", TorBridgeDirectory.bundled().count))
                    }
                    if TorDirectRuntime.embeddedAvailable {
                        Text(tr("Tor over VPN supports WebTunnel and automatic meek fallback. Direct Tor uses numeric vanilla or obfs4 bridges."))
                            .font(.callout).foregroundStyle(.secondary)
                    }
                }.padding(.top, 6)
            }
        }
    }

    private var policyDescription: String {
        switch mode.wrappedValue {
        case .off: tr("Connect to Tor without bridges.")
        case .automatic: tr("Try saved bridges first, then find public bridges.")
        case .manual: tr("Use only the bridges you add here.")
        }
    }
}
