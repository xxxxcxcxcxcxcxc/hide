import SwiftUI
import UniformTypeIdentifiers

struct ProfileEditor: View {
    var model: Workspace
    let creatingIdentity: Bool
    @State var draft: ConnectionProfile
    @State private var name = ""
    @Environment(\.dismiss) private var dismiss

    private var trimmedName: String { name.trimmingCharacters(in: .whitespacesAndNewlines) }
    private var duplicateName: Bool {
        model.preferences.identities.contains { $0.name.localizedCaseInsensitiveCompare(trimmedName) == .orderedSame }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            Text(creatingIdentity ? "New identity" : "Edit profile").font(.title2.bold())
            Form {
                if creatingIdentity { TextField("Identity name", text: $name) }
                Menu("Start from preset") {
                    ForEach(Preset.allCases, id: \.self) { preset in
                        Button(preset.rawValue) { draft.policy = preset.policy }
                    }
                }
                Picker("TCP", selection: $draft.policy.tcp) {
                    ForEach(TCP.allCases, id: \.self) { mode in Text(mode.rawValue).tag(mode) }
                }
                Picker("UDP", selection: $draft.policy.udp) {
                    Text("Block").tag(false)
                    Text("VPN").tag(true)
                }
                if draft.policy.tcp != .tor || draft.policy.udp {
                    Picker("Sample server", selection: $draft.server) {
                        ForEach(Server.allCases, id: \.self) { server in Text(server.rawValue).tag(server) }
                    }
                }
                if draft.policy.tcp.usesTor {
                    Picker("Bridge policy", selection: $draft.bridges) {
                        ForEach(Bridges.allCases, id: \.self) { option in Text(option.rawValue).tag(option) }
                    }
                }
            }
            if duplicateName && creatingIdentity { Text("An identity with that name already exists.").foregroundStyle(.secondary) }
            PolicyRows(policy: draft.policy)
            HStack {
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Button(creatingIdentity ? "Create identity" : "Save profile") {
                    if creatingIdentity { model.addIdentity(trimmedName, profile: draft) }
                    else { model.apply(draft) }
                    dismiss()
                }
                .keyboardShortcut(.defaultAction)
                .disabled(creatingIdentity && (trimmedName.isEmpty || duplicateName || trimmedName.count > 64))
            }
        }
        .padding(24)
        .frame(width: 475)
    }
}

struct PolicyRows: View {
    let policy: Policy

    var body: some View {
        VStack(spacing: 8) {
            LabeledContent("TCP", value: policy.tcp.rawValue)
            Divider()
            LabeledContent("UDP", value: policy.udp ? "VPN or blocked" : "Blocked")
            Divider()
            LabeledContent("On route failure", value: "Block affected traffic")
        }
        if policy.tcp.usesTor && policy.udp {
            Text("TCP and UDP may reach destinations from different public IP addresses.")
                .foregroundStyle(.secondary)
                .font(.callout)
        }
    }
}

struct ImportProfile: View {
    let model: Workspace
    @Environment(\.dismiss) private var dismiss
    @State private var text = ""
    @State private var error: String?
    @State private var draft: ConnectionProfile?
    @State private var choosing = false

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Import profile").font(.title2.bold())
            Text("Paste a Hide! preview JSON profile or choose a local file.")
                .foregroundStyle(.secondary)
            TextEditor(text: $text)
                .font(.system(.body, design: .monospaced))
                .frame(height: 145)
                .border(.secondary.opacity(0.25))
                .accessibilityLabel("Profile JSON")
                .onChange(of: text) { _, _ in draft = nil; error = nil }
            if let error { Text(error).foregroundStyle(.red) }
            if let draft { PolicyRows(policy: draft.policy) }
            HStack {
                Button("Choose file…") { choosing = true }
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
                if let draft {
                    Button("Apply to \(model.identity.name)") { model.apply(draft); dismiss() }.buttonStyle(.borderedProminent)
                } else {
                    Button("Review") { review() }.disabled(text.isEmpty)
                }
            }
        }
        .padding(24)
        .frame(width: 510)
        .fileImporter(isPresented: $choosing, allowedContentTypes: [.json]) { result in
            do {
                let url = try result.get()
                let accessed = url.startAccessingSecurityScopedResource()
                defer { if accessed { url.stopAccessingSecurityScopedResource() } }
                let handle = try FileHandle(forReadingFrom: url)
                defer { try? handle.close() }
                let data = try handle.read(upToCount: 16_385) ?? Data()
                guard data.count <= 16_384 else { throw ProfileImportError.tooLarge }
                guard let contents = String(data: data, encoding: .utf8) else { throw CocoaError(.fileReadInapplicableStringEncoding) }
                text = contents
            } catch {
                draft = nil
                self.error = "Unable to open profile. \(error.localizedDescription)"
            }
        }
    }

    private func review() {
        do {
            draft = try ConnectionProfile.decodeImport(Data(text.utf8))
            error = nil
        } catch {
            draft = nil
            self.error = (error as? ProfileImportError)?.errorDescription ?? "Invalid Hide! profile JSON."
        }
    }
}
