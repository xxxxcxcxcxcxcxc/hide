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
    @State private var savedAddress: String?
    @State private var deviceBinding = false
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
                Toggle("Happ-compatible device binding", isOn: Binding(get: { deviceBinding }, set: { changeDeviceBinding($0) }))
                    .disabled(busy || downloaded != nil)
                Text("Sends one persistent Hide! installation ID and macOS information to this subscription provider. The provider may count it as a device.")
                    .font(.callout).foregroundStyle(.secondary)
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
                        ImportedServerPreview(nodes: downloaded.nodes)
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
                savedAddress = try IdentityVault.load(String.self, secret: .subscription, identity: identity.id)
                saved = savedAddress != nil
                let binding = try IdentityVault.load(String.self, secret: .subscriptionDeviceBinding, identity: identity.id)
                deviceBinding = savedAddress != nil && savedAddress == binding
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
                let device = try deviceBinding ? SubscriptionDevice.current() : nil
                let candidates = VPNCandidates(nodes: servers)
                guard let result = try await candidates.firstSuccess(for: .tcp, selected: selectedServer, perform: { node in
                    try await candidates.withServerRoute(node: node, selected: selectedServer,
                                                         resolver: resolver, engine: engine) { server, route in
                        try await SubscriptionDownload.fetch(address: address, node: server, engine: engine,
                                                             route: route, resolver: resolver, device: device)
                    }
                }) else { throw SubscriptionDownloadError.upstreamUnavailable }
                try Task.checkCancellation()
                downloaded = result.value
                downloadedVia = result.node.displayName
                error = nil
            } catch ServerDNS.Failure.missingBootstrap {
                if !Task.isCancelled { error = "Custom DNS needs a VPN server with a numeric address. Choose one or use Auto." }
            } catch {
                guard !Task.isCancelled else { return }
                self.error = importError(error)
            }
        }
        .confirmationDialog("Import subscription over your current network?", isPresented: $importing) {
            Button("Import") { initialRequest = UUID() }
        } message: {
            Text(deviceBinding
                 ? "The provider will see the current connection’s IP address and the persistent Hide! device ID. This may register a device on the subscription."
                 : "The subscription provider will see the current connection’s IP address. This action does not change system routing.")
        }
        .task(id: initialRequest) {
            guard let token = initialRequest else { return }
            defer { if initialRequest == token { initialRequest = nil } }
            do {
                guard let subscription = try IdentityVault.load(String.self, secret: .subscription, identity: identity.id)
                else { throw SubscriptionDownloadError.invalidURL }
                let device = try deviceBinding ? SubscriptionDevice.current() : nil
                let result = try await SubscriptionDownload.initialImport(address: subscription, device: device)
                try Task.checkCancellation()
                downloaded = result
                downloadedVia = "Current network"
                error = nil
            } catch {
                guard !Task.isCancelled else { return }
                self.error = importError(error)
            }
        }
        .confirmationDialog("Replace saved servers for this identity?", isPresented: $replacing) {
            Button("Replace servers", role: .destructive) { saveDownloaded(merge: false) }
        }
        .confirmationDialog("Remove this identity’s subscription?", isPresented: $removing) {
            Button("Remove subscription", role: .destructive) {
                do {
                    try IdentityVault.remove(.subscription, identity: identity.id)
                    try IdentityVault.remove(.subscriptionDeviceBinding, identity: identity.id)
                    savedAddress = nil
                    deviceBinding = false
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
            if savedAddress != value { deviceBinding = false }
            savedAddress = value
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

    private func changeDeviceBinding(_ enabled: Bool) {
        guard let savedAddress else { return }
        do {
            if enabled {
                try IdentityVault.save(savedAddress, secret: .subscriptionDeviceBinding, identity: identity.id)
            } else {
                try IdentityVault.remove(.subscriptionDeviceBinding, identity: identity.id)
            }
            deviceBinding = enabled
            error = nil
        } catch {
            self.error = VaultError.unavailable.errorDescription
        }
    }

    private func importError(_ failure: Error) -> String {
        switch failure {
        case XraySubscription.Failure.deviceBindingRequired:
            return "The provider requires a device ID. Enable Happ-compatible device binding and import again."
        case SubscriptionDownloadError.httpStatus(let code):
            return "Subscription server returned HTTP \(code). Check the link or enable Happ-compatible device binding if required. Saved servers were kept."
        case SubscriptionDownloadError.deviceRedirect:
            return "The device-bound subscription redirected to another origin. Use the provider’s subscription URL."
        case SubscriptionDownloadError.tooLarge, MihomoImportError.tooLarge:
            return "Subscription exceeds the supported size or server limit. Saved servers were kept."
        case let error as URLError where [.secureConnectionFailed, .serverCertificateHasBadDate,
                                          .serverCertificateUntrusted, .serverCertificateHasUnknownRoot,
                                          .serverCertificateNotYetValid, .clientCertificateRejected,
                                          .clientCertificateRequired].contains(error.code):
            return "Could not establish a trusted HTTPS connection to the subscription server. Saved servers were kept."
        case let error as URLError where error.code == .timedOut:
            return "The subscription request timed out. Check the current network or refresh through a saved VPN. Saved servers were kept."
        case let error as URLError where [.cannotFindHost, .cannotConnectToHost, .dnsLookupFailed,
                                          .notConnectedToInternet, .networkConnectionLost].contains(error.code):
            return "Cannot reach the subscription server. Check your connection or refresh through a saved VPN. Saved servers were kept."
        case SubscriptionDownloadError.upstreamUnavailable:
            return "The selected VPN could not reach the subscription server. Saved servers were kept."
        default:
            return "Subscription import or validation failed. Saved servers were kept."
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
