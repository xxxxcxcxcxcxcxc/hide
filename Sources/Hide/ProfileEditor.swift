import SwiftUI
import UniformTypeIdentifiers

struct ProfileEditor: View {
    var model: Workspace
    let creatingIdentity: Bool
    @State var identityID: UUID
    @State var draft: ConnectionProfile
    @State private var routing = false
    @State private var name = ""
    @Environment(\.dismiss) private var dismiss

    private var routingIdentity: Identity {
        var identity = model.identity
        identity.profile = draft
        return identity
    }

    private var trimmedName: String { name.trimmingCharacters(in: .whitespacesAndNewlines) }
    private var duplicateName: Bool {
        model.preferences.identities.contains { $0.name.localizedCaseInsensitiveCompare(trimmedName) == .orderedSame }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Label(creatingIdentity ? "New identity" : "Edit profile", systemImage: "slider.horizontal.3")
                .font(.title2.weight(.semibold))
                .accessibilityAddTraits(.isHeader)
            if creatingIdentity {
                TextField("Identity name", text: $name).textFieldStyle(.roundedBorder)
                if duplicateName { Text("An identity with that name already exists.").foregroundStyle(.secondary) }
            }
            HStack {
                Text("Profile preset").font(.headline)
                Spacer()
                Menu(draft.policy.title) {
                    ForEach(Preset.allCases, id: \.self) { preset in
                        Button(preset.rawValue) { draft.policy = preset.policy }
                    }
                }.fixedSize().accessibilityLabel("Profile preset")
            }
            Grid(alignment: .leading, horizontalSpacing: 20, verticalSpacing: 14) {
                GridRow {
                    Label("TCP", systemImage: "arrow.right")
                    Picker("TCP", selection: $draft.policy.tcp) {
                        ForEach(TCP.allCases, id: \.self) { mode in Text(mode.rawValue).tag(mode) }
                    }
                }
                GridRow {
                    Label("UDP", systemImage: "arrow.up.arrow.down")
                    Picker("UDP", selection: $draft.policy.udp) {
                        Text("Block").tag(false)
                        Text("VPN").tag(true)
                    }
                }
                if draft.policy.tcp.usesTor {
                    Divider()
                    GridRow {
                        Label("Bridges", systemImage: "point.3.connected.trianglepath.dotted")
                        Picker("Bridge policy", selection: $draft.bridges) {
                            ForEach(Bridges.allCases, id: \.self) { option in Text(option.rawValue).tag(option) }
                        }
                    }
                }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .padding(16).hidePanel()
            VStack(alignment: .leading, spacing: 6) {
                Label("Block traffic if its route fails", systemImage: "lock.shield")
                if draft.policy.tcp.usesTor && draft.policy.udp {
                    Text("UDP uses the VPN and may expose a different exit IP from Tor.")
                }
                if draft.policy.tcp != .tor || draft.policy.udp {
                    Text("Choose VPN servers in Servers → Profile routes.")
                }
            }.font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            if !creatingIdentity {
                Button("Edit destination rules…") { routing = true }
                    .help("Configure GeoIP and GeoSite routing")
                    .disabled(model.connection.busy)
                    .sheet(isPresented: $routing) {
                        let identity = routingIdentity
                        VStack(alignment: .leading, spacing: 12) {
                            Text("Destination rules · " + identity.name).font(.title2.bold())
                            Text("Rules save separately for this identity and apply to VPN profiles on the next connection.")
                                .foregroundStyle(.secondary)
                            ScrollView {
                                GeoRouteSettings(identity: identity, exitComparisons: model.exitComparisons,
                                                 details: model.connection.exitDetails).padding(.trailing, 12)
                            }
                            Button("Done") { routing = false }.keyboardShortcut(.cancelAction)
                        }.padding(22).frame(width: 590, height: 480)
                    }
            }
            Divider()
            HStack {
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Button(creatingIdentity ? "Create identity" : "Save profile") {
                    if creatingIdentity { model.addIdentity(trimmedName, profile: draft) }
                    else { model.apply(draft, to: identityID) }
                    dismiss()
                }
                .keyboardShortcut(.defaultAction)
                .disabled(creatingIdentity && (trimmedName.isEmpty || duplicateName || trimmedName.count > 64))
            }
        }
        .padding(24)
        .frame(width: 500)
    }
}

struct PolicyRows: View {
    let policy: Policy

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            row("TCP", policy.tcp.rawValue)
            Divider()
            row("UDP", policy.udp ? "VPN or blocked" : "Blocked")
            Divider()
            row("On route failure", "Block affected traffic")
        }
        if policy.tcp.usesTor && policy.udp {
            Text("TCP and UDP may reach destinations from different public IP addresses.")
                .foregroundStyle(.secondary)
                .font(.callout)
        }
    }

    private func row(_ title: String, _ value: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 16) {
            Text(title).foregroundStyle(.secondary)
            Spacer(minLength: 12)
            Text(value).multilineTextAlignment(.trailing)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

struct ImportProfile: View {
    enum Format: String, CaseIterable {
        case mihomo = "Mihomo YAML", wireguard = "WireGuard / AmneziaWG", profile = "Hide! JSON"
    }

    let model: Workspace
    @State private var identity: Identity
    @Environment(\.dismiss) private var dismiss
    @State private var format = Format.mihomo
    @State private var text = ""
    @State private var error: String?
    @State private var profile: ConnectionProfile?
    @State private var nodes: MihomoImport?
    @State private var choosing = false
    @State private var replacing = false
    @State private var saving = false

    init(model: Workspace, identity: Identity) {
        self.model = model
        _identity = State(initialValue: identity)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Import profile").font(.title2.bold())
            Picker("Format", selection: $format) {
                ForEach(Format.allCases, id: \.self) { Text($0.rawValue).tag($0) }
            }
            .pickerStyle(.segmented)
            .onChange(of: format) { _, _ in resetReview() }
            if profile == nil && nodes == nil {
                Text("Paste a configuration, HTTPS subscription link, or VLESS, Hysteria2 or Amnezia link.")
                    .font(.callout).foregroundStyle(.secondary)
                TextEditor(text: $text)
                    .font(.system(.body, design: .monospaced))
                    .frame(height: 145)
                    .border(.secondary.opacity(0.25))
                    .accessibilityLabel("Configuration text")
            }
            if let error { Text(error).foregroundStyle(.red) }
            if saving { ProgressView("Accessing Keychain…") }
            if let profile { PolicyRows(policy: profile.policy) }
            if let nodes {
                Text("\(nodes.nodes.count) supported servers · \(nodes.rejected) skipped")
                    .font(.headline)
                Text("\(nodes.omittedSections) config items ignored. Hide! keeps its own routing and DNS policy.")
                    .foregroundStyle(.secondary)
                ImportedServerPreview(nodes: nodes.nodes)
            }
            HStack {
                if profile != nil || nodes != nil { Button("Edit input") { resetReview() } }
                else { Button("Choose file…") { choosing = true } }
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
                if let profile {
                    Button("Apply to \(identity.name)") {
                        model.apply(profile, to: identity.id)
                        dismiss()
                    }
                    .buttonStyle(.borderedProminent)
                } else if let nodes {
                    Button("Save to \(identity.name)") { Task { await prepareSave(nodes) } }
                        .buttonStyle(.borderedProminent)
                } else {
                    Button("Review") { review() }.disabled(text.isEmpty)
                }
            }
        }
        .padding(24)
        .frame(width: 510)
        .disabled(saving)
        .interactiveDismissDisabled(saving)
        .fileImporter(isPresented: $choosing, allowedContentTypes: [.json, .yaml, UTType(filenameExtension: "conf") ?? .plainText]) { result in
            do {
                let url = try result.get()
                let accessed = url.startAccessingSecurityScopedResource()
                defer { if accessed { url.stopAccessingSecurityScopedResource() } }
                let handle = try FileHandle(forReadingFrom: url)
                defer { try? handle.close() }
                let data = try handle.read(upToCount: MihomoImport.maxBytes + 1) ?? Data()
                guard data.count <= MihomoImport.maxBytes else { throw MihomoImportError.tooLarge }
                guard let contents = String(data: data, encoding: .utf8) else { throw MihomoImportError.invalidYAML }
                resetReview()
                if ["yaml", "yml"].contains(url.pathExtension.lowercased()) { format = .mihomo }
                if url.pathExtension.lowercased() == "conf" { format = .wireguard }
                if url.pathExtension.lowercased() == "json" {
                    format = (try? ConnectionProfile.decodeImport(data)) != nil ? .profile : .mihomo
                }
                text = contents
            } catch {
                resetReview()
                self.error = "Unable to open the configuration."
            }
        }
        .confirmationDialog("Import servers for \(identity.name)", isPresented: $replacing) {
            Button("Add new servers") { if let nodes { Task { await save(nodes, merge: true) } } }
            Button("Replace manual servers") { if let nodes { Task { await save(nodes) } } }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Add to the manual server list or replace that list. Subscription server lists stay separate.")
        }
    }

    private func resetReview() {
        profile = nil
        nodes = nil
        error = nil
    }

    private func review() {
        resetReview()
        do {
            let source = Data(text.utf8)
            let input = text.trimmingCharacters(in: .whitespacesAndNewlines)
            if input.lowercased().hasPrefix("https://") {
                _ = try SubscriptionDownload.validatedURL(input)
                model.subscriptionDraft = (identity.id, input)
                model.destination = .servers
                dismiss()
                return
            }
            if input.hasPrefix("vpn://") {
                nodes = try AmneziaLink.decode(source)
                return
            }
            switch format {
            case .mihomo: nodes = try SubscriptionDownload.decode(source)
            case .wireguard: nodes = try WireGuardImport.decode(source)
            case .profile: profile = try ConnectionProfile.decodeImport(source)
            }
        } catch {
            self.error = (error as? LocalizedError)?.errorDescription ?? "The configuration could not be read."
        }
    }

    private func prepareSave(_ importResult: MihomoImport) async {
        saving = true
        defer { saving = false }
        do {
            if try await IdentityVault.perform({ [id = identity.id] in try ServerLibrary.load(id).manualNodes.isEmpty }) {
                await save(importResult, merge: true)
            }
            else { replacing = true }
        } catch {
            self.error = VaultError.unavailable.errorDescription
        }
    }

    private func save(_ importResult: MihomoImport, merge: Bool = false) async {
        saving = true
        defer { saving = false }
        do {
            _ = try await IdentityVault.perform { [id = identity.id, nodes = importResult.nodes] in
                try ServerLibrary.update(id) { try $0.importManual(nodes, replace: !merge) }
            }
            model.serverRevision += 1
            if model.identity.id == identity.id { model.destination = .servers }
            dismiss()
        } catch MihomoImportError.tooLarge {
            self.error = "A manual list can hold up to 128 servers, with 512 servers per identity."
        } catch {
            self.error = VaultError.unavailable.errorDescription
        }
    }
}
