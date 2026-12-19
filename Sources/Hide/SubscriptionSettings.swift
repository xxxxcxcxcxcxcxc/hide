import HideEngine
import SwiftUI
import UniformTypeIdentifiers

struct SubscriptionSettings: View {
    let identity: Identity
    var prefilledAddress: String? = nil
    var onPrefillUsed: () -> Void = {}
    var onServersChanged: () -> Void = {}
    @State private var address = ""
    @State private var saved = false
    @State private var editing = false
    @State private var removing = false
    @State private var error: String?
    @State private var servers: [ImportedNode] = []
    @State private var selectedServer: UUID?
    @State private var choosingEngine = false
    @State private var engine: URL?
    @State private var downloaded: MihomoImport?
    @State private var downloadedVia = ""
    @State private var replacing = false
    @State private var importing = false
    @State private var initialRequest: UUID?
    private var busy: Bool { engine != nil || initialRequest != nil }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label("VPN subscription", systemImage: "link")
                    .font(.headline)
                Spacer()
                Text(saved ? "Saved" : "Not configured").foregroundStyle(.secondary)
            }
            Text("Import an HTTPS subscription link using the current network, or refresh it through a saved VPN. Review the supported servers before saving.")
                .font(.callout).foregroundStyle(.secondary)
            if editing {
                SecureField("HTTPS subscription URL", text: $address)
                    .textFieldStyle(.roundedBorder)
                    .accessibilityLabel("HTTPS subscription URL")
                HStack {
                    Button("Save and import…") { if save() { importing = true } }.buttonStyle(.borderedProminent)
                    Button("Save") { _ = save() }
                    Button("Cancel") { address = ""; editing = false; error = nil }
                }
            } else {
                HStack {
                    Button(saved ? "Replace subscription…" : "Add subscription…") {
                        address = ""
                        editing = true
                    }
                    if saved { Button("Remove subscription…") { removing = true } }
                }
                .disabled(busy || downloaded != nil)
            }
            if saved && !editing {
                Divider()
                if !servers.isEmpty {
                    ServerChoice(title: "Refresh through", nodes: servers, selection: $selectedServer)
                        .disabled(busy || downloaded != nil)
                    if selectedServer == nil {
                        Text("Try up to three saved VPN servers in order if a connection fails. No direct retry.")
                            .font(.callout).foregroundStyle(.secondary)
                    }
                }
                if let downloaded {
                        Text("Downloaded through \(downloadedVia)").lineLimit(1)
                        Text("\(downloaded.nodes.count) supported servers · \(downloaded.rejected) skipped")
                            .font(.headline)
                        Text("\(downloaded.omittedSections) configuration sections ignored.")
                            .font(.callout).foregroundStyle(.secondary)
                        HStack {
                            Button("Add new servers") { saveDownloaded(merge: true) }
                                .buttonStyle(.borderedProminent)
                            Button("Replace servers…") { replacing = true }
                            Button("Discard") { self.downloaded = nil }
                        }
                } else if busy {
                    HStack {
                        ProgressView().controlSize(.small)
                        Text("Downloading…").foregroundStyle(.secondary)
                        Button("Cancel") { engine = nil; initialRequest = nil }
                    }
                } else {
                    HStack {
                        if !servers.isEmpty {
                            Button("Refresh subscription…") {
                                if let bundled = PinnedMihomo.bundled { engine = bundled } else { choosingEngine = true }
                            }.disabled(selectedServer != nil && !servers.contains { $0.id == selectedServer })
                        }
                        Button("Import using current network…") { importing = true }
                    }
                }
            }
            if let error { Text(error).foregroundStyle(.red) }
        }
        .padding(18)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.primary.opacity(0.035), in: RoundedRectangle(cornerRadius: 12))
        .overlay {
            RoundedRectangle(cornerRadius: 12).strokeBorder(.primary.opacity(0.08), lineWidth: 1)
        }
        .task(id: prefilledAddress) {
            guard let prefilledAddress else { return }
            address = prefilledAddress
            editing = true
            error = nil
            onPrefillUsed()
        }
        .task(id: identity.id) {
            do {
                saved = try IdentityVault.load(String.self, secret: .subscription, identity: identity.id) != nil
                let pool = try VPNCandidates.load(identity.id)
                servers = pool.nodes
                selectedServer = pool.preferences.tcp
                error = nil
            } catch {
                saved = false
                self.error = "Unable to access the subscription in Keychain."
            }
        }
        .fileImporter(isPresented: $choosingEngine, allowedContentTypes: [.item]) { result in
            if case .success(let url) = result {
                downloaded = nil
                error = nil
                engine = url
            }
        }
        .task(id: engine) {
            guard let engine else { return }
            let accessed = engine.startAccessingSecurityScopedResource()
            defer {
                if accessed { engine.stopAccessingSecurityScopedResource() }
                if !Task.isCancelled { self.engine = nil }
            }
            do {
                guard let address = try IdentityVault.load(String.self, secret: .subscription, identity: identity.id) else {
                    throw SubscriptionDownloadError.invalidURL
                }
                let resolver = try IdentityVault.load(CustomDNS.self, secret: .dns, identity: identity.id)
                let candidates = VPNCandidates(nodes: servers)
                guard let result = try await candidates.firstSuccess(for: .tcp, selected: selectedServer, perform: { node in
                    try await candidates.withServerRoute(node: node, selected: selectedServer,
                                                         resolver: resolver, engine: engine) { server, route in
                        try await SubscriptionDownload.fetch(address: address, node: server, engine: engine,
                                                             route: route, resolver: resolver)
                    }
                }) else { throw SubscriptionDownloadError.upstreamUnavailable }
                try Task.checkCancellation()
                downloaded = result.value
                downloadedVia = result.node.name
                error = nil
            } catch ServerDNS.Failure.missingBootstrap {
                if !Task.isCancelled { error = "Custom DNS needs a VPN server with a numeric address. Choose one or use Auto." }
            } catch {
                guard !Task.isCancelled else { return }
                self.error = "Subscription download or validation failed. Saved servers were kept."
            }
        }
        .confirmationDialog("Import subscription over your current network?", isPresented: $importing) {
            Button("Import") { initialRequest = UUID() }
        } message: {
            Text("The subscription provider will see the current connection’s IP address. This action does not change system routing.")
        }
        .task(id: initialRequest) {
            guard let token = initialRequest else { return }
            defer { if initialRequest == token { initialRequest = nil } }
            do {
                guard let subscription = try IdentityVault.load(String.self, secret: .subscription, identity: identity.id)
                else { throw SubscriptionDownloadError.invalidURL }
                let result = try await SubscriptionDownload.initialImport(address: subscription)
                try Task.checkCancellation()
                downloaded = result
                downloadedVia = "Current network"
                error = nil
            } catch {
                guard !Task.isCancelled else { return }
                self.error = "Subscription import or validation failed. Saved servers were kept."
            }
        }
        .confirmationDialog("Replace saved servers for this identity?", isPresented: $replacing) {
            Button("Replace servers", role: .destructive) { saveDownloaded(merge: false) }
        }
        .confirmationDialog("Remove this identity’s subscription?", isPresented: $removing) {
            Button("Remove subscription", role: .destructive) {
                do {
                    try IdentityVault.remove(.subscription, identity: identity.id)
                    saved = false
                    error = nil
                } catch {
                    self.error = VaultError.unavailable.errorDescription
                }
            }
        }
    }

    private func save() -> Bool {
        let value = address.trimmingCharacters(in: .whitespacesAndNewlines)
        guard (try? SubscriptionDownload.validatedURL(value)) != nil else {
            error = "Enter a valid HTTPS URL without embedded credentials or a fragment."
            return false
        }
        do {
            try IdentityVault.save(value, secret: .subscription, identity: identity.id)
            saved = true
            address = ""
            editing = false
            error = nil
            return true
        } catch {
            self.error = VaultError.unavailable.errorDescription
            return false
        }
    }

    private func saveDownloaded(merge: Bool) {
        guard let downloaded else { return }
        do {
            let existing = try IdentityVault.load([ImportedNode].self, secret: .nodes,
                                                  identity: identity.id) ?? []
            let combined = try ImportedNode.merging(existing, with: downloaded.nodes, replace: !merge)
            try IdentityVault.save(combined, secret: .nodes, identity: identity.id)
            servers = combined
            self.downloaded = nil
            error = nil
            onServersChanged()
        } catch MihomoImportError.tooLarge {
            error = "An identity can store up to 128 servers."
        } catch {
            self.error = VaultError.unavailable.errorDescription
        }
    }
}
