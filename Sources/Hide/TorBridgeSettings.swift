import SwiftUI

struct TorBridgeSettings: View {
    let model: Workspace
    @State private var saved: [TorBridge] = []
    @State private var paste = ""
    @State private var error: String?
    @State private var editing = false
    @State private var removing = false
    @State private var replaceSaved = false
    @State private var bridgeToRemove: Int?

    private var mode: Binding<Bridges> {
        Binding(get: { model.identity.profile.bridges }, set: { choice in
            var profile = model.identity.profile
            profile.bridges = choice
            model.apply(profile)
        })
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Picker("Bridge policy", selection: mode) {
                ForEach(Bridges.allCases, id: \.self) { Text($0.rawValue).tag($0) }
            }
            .pickerStyle(.segmented)

            Text(policyDescription).foregroundStyle(.secondary)
            LabeledContent("Tor runtime", value: TorDirectRuntime.embeddedAvailable ? "Embedded Tor + Lyrebird" :
                           TorDirectRuntime.preferredTor() == nil ? "Unavailable" : "Local Tor runtime")
            if mode.wrappedValue == .automatic {
                LabeledContent("Public bridge catalog", value: "\(TorBridgeDirectory.bundled().count) bundled entries")
                Text("Live bridge discovery runs automatically when checking or connecting a Tor profile.")
                    .font(.callout).foregroundStyle(.secondary)
            }
            Divider()
            LabeledContent("Saved bridges", value: String(saved.count))
            if !saved.isEmpty {
                Text(savedTransports).font(.callout).foregroundStyle(.secondary)
                ForEach(Array(saved.enumerated()), id: \.offset) { index, bridge in
                    HStack {
                        Text("\(bridge.transport.rawValue) bridge \(index + 1)")
                        Spacer()
                        Button("Remove…") { bridgeToRemove = index }
                            .disabled(editing)
                    }
                }
            }
            if editing {
                Text("Paste one bridge per line.")
                    .foregroundStyle(.secondary)
                if !saved.isEmpty {
                    Toggle("Replace saved bridges", isOn: $replaceSaved)
                }
                TextEditor(text: $paste)
                    .font(.system(.body, design: .monospaced))
                    .frame(height: 130)
                    .border(.secondary.opacity(0.25))
                    .accessibilityLabel("Bridge lines")
                HStack {
                    Button("Save bridges") { save() }.buttonStyle(.borderedProminent)
                        .disabled(paste.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    Button("Cancel") { resetEditor() }
                }
            } else {
                HStack {
                    Button("Add bridges…") { editing = true }
                    if !saved.isEmpty { Button("Remove saved bridges…") { removing = true } }
                    Link("Request from Tor Project", destination: URL(string: "https://bridges.torproject.org/")!)
                }
            }
            if let error { Text(error).foregroundStyle(.red) }
        }
        .task(id: model.identity.id) {
            resetEditor()
            load()
        }
        .confirmationDialog("Remove this identity’s saved bridges?", isPresented: $removing) {
            Button("Remove bridges", role: .destructive) {
                do {
                    try IdentityVault.remove(.bridges, identity: model.identity.id)
                    saved = []
                    error = nil
                } catch {
                    self.error = VaultError.unavailable.errorDescription
                }
            }
        }
        .confirmationDialog("Remove this bridge?", isPresented: Binding(
            get: { bridgeToRemove != nil }, set: { if !$0 { bridgeToRemove = nil } }
        )) {
            Button("Remove bridge", role: .destructive) {
                guard let index = bridgeToRemove, saved.indices.contains(index) else { return }
                var remaining = saved
                remaining.remove(at: index)
                do {
                    if remaining.isEmpty { try IdentityVault.remove(.bridges, identity: model.identity.id) }
                    else { try IdentityVault.save(remaining, secret: .bridges, identity: model.identity.id) }
                    saved = remaining
                    error = nil
                } catch { self.error = VaultError.unavailable.errorDescription }
                bridgeToRemove = nil
            }
        }
    }

    private var policyDescription: String {
        switch mode.wrappedValue {
        case .off: "This profile would connect to Tor without bridges."
        case .automatic: "Automatically discover public obfs4 bridges over the selected entry path. Saved bridges take priority."
        case .manual: "Use the bridges saved for this identity when Tor is available."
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

    private func load() {
        do {
            saved = try IdentityVault.load([TorBridge].self, secret: .bridges, identity: model.identity.id) ?? []
        } catch {
            saved = []
            self.error = VaultError.unavailable.errorDescription
        }
    }

    private func save() {
        do {
            let incoming = try TorBridge.parseList(paste)
            var seen = Set<String>()
            let merged = ((replaceSaved ? [] : saved) + incoming).filter { seen.insert($0.line).inserted }
            let parsed = try TorBridge.parseList(merged.map(\.line).joined(separator: "\n"))
            try IdentityVault.save(parsed, secret: .bridges, identity: model.identity.id)
            saved = parsed
            resetEditor()
        } catch {
            self.error = (error as? LocalizedError)?.errorDescription ?? VaultError.unavailable.errorDescription
        }
    }
}
