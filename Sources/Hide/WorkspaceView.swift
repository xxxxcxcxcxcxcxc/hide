import SwiftUI

struct WorkspaceView: View {
    @Bindable var model: Workspace
    @State private var identityToEdit: Identity?
    @State private var identityToDelete: Identity?
    @State private var identityName = ""
    @State private var identityError: String?

    private static let brandIcon = Bundle.main.url(forResource: "HideAppIcon", withExtension: "icns")
        .flatMap { NSImage(contentsOf: $0) }

    var body: some View {
        if model.keychainAccess == .ready {
            workspace
        } else {
            KeychainExplanation(appearance: model.preferences.appearance, access: model.keychainAccess) {
                Task { await model.unlockKeychain() }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(model.preferences.appearance.surface)
            .tint(model.preferences.appearance.accent)
            .frame(minWidth: 720, minHeight: 535)
        }
    }

    private var workspace: some View {
        HStack(spacing: 0) {
            VStack(spacing: 0) {
                HStack(spacing: 10) {
                    if let image = Self.brandIcon {
                        Image(nsImage: image).resizable().frame(width: 38, height: 38)
                            .accessibilityHidden(true)
                    }
                    Text("Hide!").font(.system(size: 24, weight: .bold)).tracking(-0.7)
                    Spacer()
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 17)
                ScrollView {
                    VStack(spacing: 3) {
                        ForEach(Destination.allCases.filter { $0 != .settings }) { page in
                            sidebarButton(page)
                        }
                    }
                    .padding(.horizontal, 8)
                }
                .frame(maxHeight: .infinity)
                sidebarButton(.settings)
                    .padding(8)
            }
            .frame(width: 180)
            .frame(maxHeight: .infinity)
            .background(model.preferences.appearance.sidebarSurface)
            Rectangle().fill(.primary.opacity(0.12)).frame(width: 1)
            VStack(spacing: 0) {
                if model.connection.phase != .idle {
                    ConnectionStatusPanel(connection: model.connection)
                    Divider()
                }
                ScrollView {
                    VStack(alignment: .leading, spacing: 22) {
                        if model.destination ?? .overview == .overview {
                            Overview(model: model)
                        } else {
                            pageContent(model.destination ?? .overview).disabled(model.connection.busy && model.destination != .inspector)
                        }
                    }
                    .frame(maxWidth: 1050, alignment: .leading)
                    .padding(28)
                    .frame(maxWidth: .infinity)
                }
                .frame(maxHeight: .infinity)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(model.preferences.appearance.surface)
        }
        .tint(model.preferences.appearance.accent)
        .frame(minWidth: 720, maxWidth: .infinity, minHeight: 535, maxHeight: .infinity)
        .disabled(model.removingIdentity)
        .task(id: model.refreshIdentity) {
            if let id = model.refreshIdentity { await model.refreshSubscriptions(identity: id) }
        }
        .sheet(item: $model.sheet) { sheet in
            if sheet == .importProfile {
                ImportProfile(model: model, identity: model.identity)
            } else {
                ProfileEditor(model: model, creatingIdentity: sheet == .identity,
                              identityID: model.identity.id, draft: model.identity.profile)
            }
        }
        .alert("Rename identity", isPresented: Binding(
            get: { identityToEdit != nil },
            set: { if !$0 { identityToEdit = nil } }
        )) {
            TextField("Identity name", text: $identityName)
            Button("Cancel", role: .cancel) { identityToEdit = nil }
            Button("Save") {
                if let identityToEdit, !model.renameIdentity(identityToEdit.id, to: identityName) {
                    identityError = "Choose a unique name between 1 and 64 characters."
                }
                identityToEdit = nil
            }
        }
        .confirmationDialog("Delete identity and its saved servers, bridges and subscriptions?",
                            isPresented: Binding(
                                get: { identityToDelete != nil },
                                set: { if !$0 { identityToDelete = nil } }
                            )) {
            Button("Delete identity", role: .destructive) {
                if let id = identityToDelete?.id {
                    Task {
                        do { try await model.removeIdentity(id) }
                        catch { identityError = "Unable to remove all Keychain items. Some saved items may already have been removed. Retry to finish." }
                    }
                }
                identityToDelete = nil
            }
        }
        .alert("Identity", isPresented: Binding(
            get: { identityError != nil },
            set: { if !$0 { identityError = nil } }
        )) {
            Button("OK") { identityError = nil }
        } message: { Text(identityError ?? "") }
    }

    private func sidebarButton(_ page: Destination) -> some View {
        let selected = (model.destination ?? .overview) == page
        return Button {
            model.destination = page
        } label: {
            HStack(spacing: 12) {
                NavigationIcon(destination: page)
                Text(page.rawValue)
                    .font(.system(size: 14, weight: selected ? .medium : .regular))
                Spacer(minLength: 0)
            }
            .padding(.horizontal, 11)
            .frame(minHeight: 38)
            .background(selected ? model.preferences.appearance.sidebarSelection : .clear,
                        in: RoundedRectangle(cornerRadius: 7))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(selected ? .isSelected : [])
    }

    @ViewBuilder private func pageContent(_ page: Destination) -> some View {
        HStack(spacing: 14) {
            NavigationIcon(destination: page)
                .foregroundStyle(model.preferences.appearance.accent)
                .frame(width: 46, height: 46)
                .background(.primary.opacity(0.06), in: RoundedRectangle(cornerRadius: 12))
                .accessibilityHidden(true)
            Text(page.rawValue).font(.largeTitle.bold())
                .accessibilityAddTraits(.isHeader)
            Spacer()
        }
        switch page {
        case .overview:
            EmptyView()
        case .identities:
            Text("Each identity keeps its own preview profile.").foregroundStyle(.secondary)
            if model.removingIdentity { ProgressView("Removing identity from Keychain…") }
            VStack(spacing: 0) {
                ForEach(model.preferences.identities) { identity in
                    HStack(spacing: 0) {
                    Button {
                        model.selectIdentity(identity.id)
                    } label: {
                        HStack(spacing: 14) {
                            Image(systemName: "person.crop.circle")
                                .font(.title2)
                                .foregroundStyle(.secondary)
                                .accessibilityHidden(true)
                            VStack(alignment: .leading, spacing: 4) {
                                Text(identity.name).font(.headline)
                                Text(identity.profile.policy.title).font(.callout).foregroundStyle(.secondary)
                            }
                            Spacer()
                            if identity.id == model.identity.id {
                                Label("Selected", systemImage: "checkmark.circle.fill")
                                    .foregroundStyle(Color.accentColor)
                            } else {
                                Image(systemName: "chevron.right").foregroundStyle(.secondary)
                            }
                        }
                        .padding(16)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    Menu {
                        Button("Rename…") { identityName = identity.name; identityToEdit = identity }
                        Button("Edit profile…") { model.selectIdentity(identity.id); model.sheet = .profile }
                        Button("Delete…", role: .destructive) { identityToDelete = identity }
                            .disabled(model.preferences.identities.count == 1)
                    } label: { Image(systemName: "ellipsis") }
                        .menuStyle(.borderlessButton)
                        .fixedSize()
                        .accessibilityLabel("Manage \(identity.name)")
                        .padding(.trailing, 16)
                    }
                    if identity.id != model.preferences.identities.last?.id { Divider().padding(.leading, 50) }
                }
            }
            .hidePanel()
            Button("New identity") { model.sheet = .identity }.buttonStyle(.borderedProminent)
            if model.preferences.identities.count == 1 {
                Text("Keep at least one identity.").font(.callout).foregroundStyle(.secondary)
            }
        case .profiles:
            VStack(spacing: 0) {
                ForEach(Preset.allCases, id: \.self) { preset in
                    HStack(spacing: 14) {
                        Image(systemName: preset == .vpn ? "shield" : preset == .hybrid ? "arrow.triangle.branch" : "network")
                            .font(.title2)
                            .foregroundStyle(.secondary)
                            .frame(width: 30)
                            .accessibilityHidden(true)
                        VStack(alignment: .leading, spacing: 4) {
                            Text(preset.rawValue).font(.headline)
                            Text(preset.summary).font(.callout).foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button(model.identity.profile.policy == preset.policy ? "Selected" : "Select") {
                            model.applyPreset(preset)
                        }
                        .disabled(model.identity.profile.policy == preset.policy)
                        .accessibilityLabel("Select \(preset.rawValue)")
                    }
                    .padding(16)
                    if preset != Preset.allCases.last { Divider().padding(.leading, 60) }
                }
            }
            .hidePanel()
            HStack {
                Button("Edit current profile") { model.sheet = .profile }
                Button("Import profile…") { model.sheet = .importProfile }
            }
        case .servers:
            ImportedServers(identity: model.identity,
                prefilledAddress: model.subscriptionDraft?.identity == model.identity.id ? model.subscriptionDraft?.address : nil,
                onPrefillUsed: { model.subscriptionDraft = nil }, failedRefreshes: model.subscriptionRefreshErrors)
                .id("\(model.identity.id)-\(model.serverRevision)")
                .padding(18).hidePanel()
            Button("Import manual server…") { model.sheet = .importProfile }
        case .routing:
            Text("Connection policy").font(.headline)
            HStack(spacing: 12) {
                routeSummary("TCP", model.identity.profile.policy.tcp.rawValue, "arrow.right")
                routeSummary("UDP", model.identity.profile.policy.udp ? "VPN or blocked" : "Blocked", "arrow.up.arrow.down")
            }
            PolicyRows(policy: model.identity.profile.policy).padding(18).hidePanel()
            Button("Edit routes…") { model.sheet = .profile }
            GeoRouteSettings(identity: model.identity).id(model.identity.id).padding(18).hidePanel()
        case .bridges:
            TorBridgeSettings(model: model).id(model.identity.id).padding(18).hidePanel()
            BridgeDiagnosticView(identity: model.identity).id(model.identity.id.uuidString + model.identity.profile.policy.tcp.rawValue).padding(18).hidePanel()
        case .inspector:
            #if HIDE_PACKET_LAB
            PacketLabView().disabled(model.connection.busy)
            Divider()
            #endif
            Label("Protection unverified", systemImage: "shield.slash")
                .font(.title3.bold())
            if model.connection.busy {
                Text("The status panel shows current core observations. Disconnect before running local checks.")
                    .foregroundStyle(.secondary)
            } else {
                Text("Tunnel inactive. Live checks require an active system tunnel.").foregroundStyle(.secondary)
                Text("Local checks").font(.headline)
                TorOfflineCheckView().padding(18).hidePanel()
                VPNReachabilityView(identity: model.identity).id(model.identity.id).padding(18).hidePanel()
                NativeTUNPreflightView(identity: model.identity).id(model.identity.id).padding(18).hidePanel()
            }
            Text("Configured policy").font(.headline)
            PolicyRows(policy: model.identity.profile.policy).padding(18).hidePanel()
            if model.identity.tunnelSettings.auditEnabled {
                Label("Audit compatibility enabled · real DNS · sniffing off", systemImage: "checkmark.shield")
                    .font(.callout).foregroundStyle(.secondary)
            }
            if model.connection.active {
                Text("Observed exit IPs").font(.headline)
                VStack(spacing: 0) {
                    ForEach(Array(EgressTarget.all.enumerated()), id: \.element.id) { index, target in
                        let observation = model.connection.egressObservations.first { $0.target == target }
                        HStack(alignment: .top, spacing: 12) {
                            VStack(alignment: .leading, spacing: 3) {
                                Text(target.domain).font(.subheadline.weight(.medium))
                                Text(target.region).font(.caption).foregroundStyle(.secondary)
                            }
                            Spacer(minLength: 4)
                            VStack(alignment: .trailing, spacing: 3) {
                                if let address = observation?.address {
                                    Text(address).font(.system(.subheadline, design: .monospaced)).textSelection(.enabled)
                                    if let place = model.connection.egressPlaces[address] {
                                        Text([place.city, place.country].filter { !$0.isEmpty }.joined(separator: ", "))
                                            .font(.caption).foregroundStyle(.secondary)
                                    }
                                } else {
                                    Text(model.connection.checkingInternet ? "Checking…" : (observation == nil ? "Not checked" : "Unavailable"))
                                        .foregroundStyle(.secondary)
                                }
                            }.multilineTextAlignment(.trailing)
                        }.padding(14)
                        if index < EgressTarget.all.count - 1 { Divider().padding(.leading, 14) }
                    }
                }.hidePanel()
                Text("Each HTTPS site reports the public address it sees. The exit can vary by destination.")
                    .font(.caption).foregroundStyle(.secondary)
                if !model.connection.egressPlaces.isEmpty {
                    Text(GeoLocation.attribution).font(.caption2).foregroundStyle(.secondary)
                }
            }
            Text("System observations").font(.headline)
            let observation = model.connection.systemObservation
            let rows = systemObservationRows
            VStack(spacing: 0) {
                ForEach(Array(rows.enumerated()), id: \.offset) { index, row in
                    HStack {
                        Text(row.0).foregroundStyle(.secondary)
                        Spacer(minLength: 12)
                        Text(row.1).multilineTextAlignment(.trailing)
                    }.padding(14)
                    if index < rows.count - 1 { Divider().padding(.leading, 14) }
                }
            }
            .hidePanel()
            if let observation {
                Text("Last kernel observation · " + observation.time.formatted(date: .omitted, time: .standard))
                    .font(.caption).foregroundStyle(.secondary)
            }
        case .settings:
            Text("Appearance").font(.headline)
            VStack(alignment: .leading, spacing: 12) {
                Label("App theme", systemImage: "circle.lefthalf.filled").font(.headline)
                Picker("Appearance", selection: $model.preferences.appearance) {
                    ForEach(Appearance.allCases, id: \.self) { choice in
                        Text(choice.title).tag(choice)
                    }
                }
                .pickerStyle(.segmented)
            }
            .padding(18)
            .hidePanel()
            Text("Connection · \(model.identity.name)").font(.headline)
            Text("These settings apply the next time this identity connects.")
                .font(.callout).foregroundStyle(.secondary)
            VStack(alignment: .leading, spacing: 16) {
                Picker("TCP route", selection: Binding(
                    get: { model.identity.profile.policy.tcp },
                    set: { value in
                        var profile = model.identity.profile
                        profile.policy.tcp = value
                        model.apply(profile)
                    }
                )) {
                    ForEach(TCP.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                }
                Picker("UDP route", selection: Binding(
                    get: { model.identity.profile.policy.udp },
                    set: { value in
                        var profile = model.identity.profile
                        profile.policy.udp = value
                        model.apply(profile)
                    }
                )) {
                    Text("Block").tag(false)
                    Text("VPN").tag(true)
                }
                Picker("Tor bridges", selection: Binding(
                    get: { model.identity.profile.bridges },
                    set: { value in
                        var profile = model.identity.profile
                        profile.bridges = value
                        model.apply(profile)
                    }
                )) {
                    ForEach(Bridges.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                }
                .disabled(!model.identity.profile.policy.tcp.usesTor)
            }.padding(18).hidePanel()
            TunnelSettingsPanel(settings: $model.tunnelSettings, tcp: model.identity.profile.policy.tcp)
                .id(model.identity.id).padding(18).hidePanel()
            CustomDNSSettings(identity: model.identity).id(model.identity.id)
        }
    }

    private func routeSummary(_ title: String, _ value: String, _ icon: String) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Label(title, systemImage: icon).font(.callout).foregroundStyle(.secondary)
            Text(value).font(.headline)
        }
        .padding(16).hidePanel()
    }

    private func observedPath(_ value: Bool?) -> String {
        guard let value else {
            if !model.connection.active { return "Not tested" }
            return model.connection.systemObservation == nil ? "Awaiting observation" : "Unavailable"
        }
        return value ? "Matches Hide! tunnel" : "Mismatch observed"
    }

    private var systemObservationRows: [(String, String)] {
        let observation = model.connection.systemObservation
        let check = model.connection.internetCheck
        let filter = check?.filterDelta
        let counters = observation?.counters.map { counters in
            let incoming = ByteCountFormatter.string(fromByteCount: Int64(clamping: counters.received), countStyle: .file)
            let outgoing = ByteCountFormatter.string(fromByteCount: Int64(clamping: counters.sent), countStyle: .file)
            return "In \(incoming) · Out \(outgoing)"
        } ?? "Unavailable"
        let udp = model.connection.traffic.map { "\($0.routes.reduce(0) { $0 + $1.udp }) active flows" } ?? "Unavailable"
        func count(_ value: UInt64?) -> String { value.map { String($0) } ?? "Unavailable" }
        return [
            ("IPv4 sampled routes", observedPath(observation?.ipv4)),
            ("IPv6 sampled routes", observedPath(observation?.ipv6)),
            ("System DNS resolver", observedPath(observation?.resolver)),
            ("Kernel tunnel bytes", counters),
            ("Core UDP activity", udp),
            ("Numeric DNS over HTTPS", internetResult(check?.numericHTTPS)),
            ("Tunnel DNS reply", internetResult(check?.tunnelDNS)),
            ("Local protected DNS reply", internetResult(check?.loopbackDNS)),
            ("macOS hostname lookup", internetResult(check?.systemDNS)),
            ("Ordinary HTTPS 204", internetResult(check?.ordinaryHTTPS)),
            ("PF carrier packets sent", count(filter?.carrierSent)),
            ("PF carrier packets received", count(filter?.carrierReceived)),
            ("PF tunnel packets sent", count(filter?.tunnelSent)),
            ("PF blocked packets", count(filter?.blockedSent)),
            ("Kill switch on tunnel loss", "Not tested"),
            ("Identity transitions", "Not tested")
        ]
    }

    private func internetResult(_ result: SystemInternetCheck.Result?) -> String {
        switch result {
        case .passed: "Passed"
        case .failed: "Failed"
        case .skipped: "Not checked"
        case nil: model.connection.checkingInternet ? "Checking…" : "Not tested"
        }
    }

}

struct TunnelSettingsPanel: View {
    @Binding var settings: TunnelSettings
    let tcp: TCP

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label("Mihomo TUN", systemImage: "point.3.connected.trianglepath.dotted").font(.headline)
                Spacer()
                Button("Reset") { settings = TunnelSettings() }
                    .disabled(settings == TunnelSettings())
                    .accessibilityLabel("Reset tunnel settings")
            }
            Toggle("Security Audit compatibility", isOn: $settings.auditEnabled)
                .toggleStyle(.switch)
            Text("Uses real DNS answers, disables sniffing and enforces the profile’s allowed routes.")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            if settings.auditEnabled {
                let effective = settings.effective(for: tcp)
                HStack { Text("Network stack"); Spacer(); Text(effective.stack.rawValue) }
                HStack { Text("MTU (bytes)"); Spacer(); Text(String(effective.mtu.rawValue)) }
                Text("TCP and VPN-carried UDP follow the configured routes. Raw packets and ICMP require separate support and verification.")
                    .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            } else {
                Grid(alignment: .leading, horizontalSpacing: 20, verticalSpacing: 10) {
                    GridRow {
                        Text("Network stack")
                        Picker("Network stack", selection: $settings.stack) {
                            ForEach(TunnelSettings.Stack.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                        }
                    }
                    GridRow {
                        Text("MTU (bytes)")
                        Picker("MTU in bytes", selection: $settings.mtu) {
                            ForEach(TunnelSettings.MTU.allCases, id: \.self) { Text(String($0.rawValue)).tag($0) }
                        }
                    }
                }.labelsHidden().pickerStyle(.segmented)
            }
            Text("The experimental system session uses gVisor. Inspector can also check System and Mixed configuration syntax.")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        }
    }
}

struct KeychainExplanation: View {
    let appearance: Appearance
    var access: Workspace.KeychainAccess = .warning
    let proceed: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            Image(systemName: "lock.shield").font(.system(size: 38, weight: .medium))
                .foregroundStyle(appearance.accent)
            Text("Your credentials stay private").font(.title.bold())
            Text("Hide! stores VPN credentials, subscription links, and Tor bridges in macOS Keychain.")
                .fixedSize(horizontal: false, vertical: true)
            Text("Each time Hide! starts, it checks access to your active identity’s saved credentials. Enter your login keychain password in the macOS security dialog if requested.")
                .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            Text("New items use names such as Hide! — VPN subscriptions and servers. Older preview entries may have technical names during migration.")
                .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            if access == .checking {
                ProgressView("Waiting for macOS Keychain…")
            } else if access == .denied {
                Label("Keychain access was denied or unavailable. Unlock your login keychain and try again. Your saved credentials were kept.", systemImage: "lock.trianglebadge.exclamationmark")
                    .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                Button(access == .denied ? "Retry Keychain" : "Continue to Hide!", action: proceed)
                    .buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction)
                    .disabled(access == .checking)
                Button("Quit Hide!") { NSApp.terminate(nil) }
            }
        }
        .padding(32).frame(maxWidth: 480, alignment: .leading)
    }
}

private struct ConnectionStatusPanel: View {
    let connection: SystemConnection

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .top, spacing: 12) {
                Text(connection.title).font(.headline)
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: .infinity, alignment: .leading)
                ViewThatFits(in: .horizontal) {
                    HStack { actions }.fixedSize(horizontal: true, vertical: false)
                    VStack(alignment: .trailing, spacing: 4) { actions }
                }
            }
            Text(connection.detail).font(.callout).foregroundStyle(.secondary)
                .lineLimit(2).truncationMode(.middle).help(connection.detail)
            if connection.active {
                if let check = connection.internetCheck {
                    Text("Protection unverified · Numeric HTTPS \(check.numericHTTPS.rawValue) · Tunnel DNS \(check.tunnelDNS.rawValue) · macOS DNS \(check.systemDNS.rawValue) · HTTPS \(check.ordinaryHTTPS.rawValue)")
                        .font(.caption).foregroundStyle(.secondary).lineLimit(2)
                } else if connection.checkingInternet {
                    Text("Checking system DNS and HTTPS · Protection unverified")
                        .font(.caption).foregroundStyle(.secondary)
                }
                if let count = connection.torCircuitCount {
                    Text("Tor · \(count) built general circuits").font(.caption).foregroundStyle(.secondary)
                }
                if !connection.torMessage.isEmpty {
                    Text(connection.torMessage).font(.caption).foregroundStyle(.secondary)
                        .lineLimit(2).help(connection.torMessage)
                }
                if let traffic = connection.traffic {
                    HStack(spacing: 14) {
                        Text("Core")
                        Label(ByteCountFormatter.string(fromByteCount: Int64(clamping: traffic.download), countStyle: .file),
                              systemImage: "arrow.down").monospacedDigit()
                        Label(ByteCountFormatter.string(fromByteCount: Int64(clamping: traffic.upload), countStyle: .file),
                              systemImage: "arrow.up").monospacedDigit()
                    }.font(.caption).foregroundStyle(.secondary)
                    if traffic.routes.isEmpty {
                        Text("No active core flows").font(.caption).foregroundStyle(.secondary)
                    } else {
                        ScrollView {
                            VStack(spacing: 2) {
                                ForEach(traffic.routes, id: \.outbound) { route in
                                    HStack(spacing: 8) {
                                        Text(connection.routeName(route.outbound)).lineLimit(1)
                                            .help(connection.routeName(route.outbound))
                                        Spacer(minLength: 4)
                                        Text("TCP \(route.tcp) · UDP \(route.udp)" + (route.other > 0 ? " · Other \(route.other)" : ""))
                                            .monospacedDigit().fixedSize()
                                    }.font(.caption).frame(minHeight: 17)
                                }
                            }
                        }
                        .frame(height: CGFloat(min(traffic.routes.count, 3)) * 19)
                    }
                } else {
                    Text("Waiting for core telemetry").font(.caption).foregroundStyle(.secondary)
                }
            }
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.primary.opacity(0.035))
        .fixedSize(horizontal: false, vertical: true)
    }

    @ViewBuilder private var actions: some View {
        if connection.active && connection.internetCheck != nil {
            Button("Retry checks") { connection.checkInternet() }.disabled(connection.checkingInternet)
        }
        if connection.canRotateTor {
            Button("New Tor circuit") { connection.newTorCircuit() }
        }
        if connection.phase == .blocked || connection.phase == .failed {
            Button("Unlock Internet") { connection.unlock() }
        }
        if connection.busy {
            Button("Disconnect") { connection.disconnect() }
                .disabled(connection.phase == .stopping)
        }
    }
}

private extension View {
    func hidePanel() -> some View {
        self
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(.primary.opacity(0.035), in: RoundedRectangle(cornerRadius: 12))
            .overlay {
                RoundedRectangle(cornerRadius: 12)
                    .strokeBorder(.primary.opacity(0.08), lineWidth: 1)
            }
    }
}

private struct Overview: View {
    @Bindable var model: Workspace
    @State private var compactRoute = false
    @State private var checkingProfile = false
    private var profile: ConnectionProfile { model.identity.profile }
    private var cities: [String] { model.connection.active ? [] : profile.policy.cities(forUDP: model.forUDP, server: profile.server) }
    private var blocked: Bool { model.forUDP && !profile.policy.udp }
    private var illustrativeRoutes: [ObservedRoute] {
        let pins = [
            "London": GeoPlace(city: "London", country: "UK", latitude: 51.5, longitude: -0.12),
            "Paris": GeoPlace(city: "Paris", country: "France", latitude: 48.86, longitude: 2.35),
            "Frankfurt": GeoPlace(city: "Frankfurt", country: "Germany", latitude: 50.11, longitude: 8.68),
            "Stockholm": GeoPlace(city: "Stockholm", country: "Sweden", latitude: 59.33, longitude: 18.07)
        ]
        return cities.isEmpty ? [] : [.init(title: "Illustrative route", places: cities.map { pins[$0] })]
    }
    private var observedRoutes: [String] {
        (model.connection.traffic?.routes ?? []).filter { model.forUDP ? $0.udp > 0 : $0.tcp > 0 }
            .map { model.connection.routeName($0.outbound) }
    }
    private var geographicRoutes: [ObservedRoute] {
        if !model.forUDP && profile.policy.tcp.usesTor {
            var places = model.connection.torLocations
            if profile.policy.tcp == .chained, let entry = model.connection.torEntryLocation {
                places.insert(entry, at: 0)
            }
            guard !places.isEmpty else { return [] }
            let title = model.connection.torLocations.isEmpty ? "VPN entry · estimated" :
                (model.connection.torActiveCircuitCount > 0 ? "One active Tor circuit · estimated" : "Recently observed Tor circuit · estimated")
            return [.init(title: title, places: places)]
        }
        return (model.connection.traffic?.routes ?? []).filter { model.forUDP ? $0.udp > 0 : $0.tcp > 0 }.compactMap { route in
            guard let location = model.connection.vpnLocations[route.outbound] else { return nil }
            return ObservedRoute(title: model.connection.routeName(route.outbound) + " · endpoint estimate", places: [location], kind: .carrier)
        }
    }

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            VStack(alignment: .leading, spacing: 7) {
                Label(model.connection.title, systemImage: model.connection.active ? "network" : "circle.dotted")
                    .font(.system(size: 27, weight: .bold))
                    .tracking(-0.45)
                    .accessibilityAddTraits(.isHeader)
                identityMenu.disabled((model.connection.busy && !model.connection.active) || model.connection.switchingIdentity)
            }
            Spacer()
            Button { model.sheet = .identity } label: {
                Text("New identity")
                    .font(.system(size: 14, weight: .semibold))
                    .padding(.horizontal, 15)
                    .frame(minHeight: 34)
                    .foregroundStyle(model.preferences.appearance.accentInk)
                    .background(model.preferences.appearance.accent, in: RoundedRectangle(cornerRadius: 8))
            }
            .buttonStyle(.plain)
            .disabled(model.connection.busy)
        }
        Group {
            if compactRoute {
                compactRouteView
            } else if model.connection.active && !geographicRoutes.isEmpty {
                ObservedGlobe(routes: geographicRoutes, accent: model.preferences.appearance.accent)
            } else {
                Globe(routes: illustrativeRoutes, accent: model.preferences.appearance.accent,
                      emptyMessage: blocked ? "Blocked by profile" : "No observed locations")
            }
        }
            .overlay(alignment: .topLeading) {
                HStack(spacing: 2) {
                    transportButton("TCP", udp: false)
                    transportButton("UDP", udp: true)
                }
                .padding(3)
                .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 8))
                .accessibilityElement(children: .contain)
                .accessibilityLabel("Transport")
                .padding(12)
            }
            .overlay(alignment: .bottomTrailing) {
                if compactRoute || !illustrativeRoutes.isEmpty {
                    Text(model.connection.active ? (geographicRoutes.isEmpty ? "Live flows · no city data" : "Observed location estimates") : "Illustrative route")
                        .font(.callout)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 5)
                        .background(.regularMaterial, in: Capsule())
                        .padding(12)
                }
            }
        Button(compactRoute ? "Show globe" : "Show compact route") {
            compactRoute.toggle()
        }
        .buttonStyle(.link)
        .foregroundStyle(model.preferences.appearance.accent)
        VStack(spacing: 0) {
            detail("Profile", profile.policy.title) { model.sheet = .profile }
            Divider()
            if profile.policy.tcp.usesTor {
                detail("Tor bridges", profile.bridges.rawValue) { model.destination = .bridges }
                Divider()
            }
            detail("Kill switch", "Not tested") { model.destination = .inspector }
        }
        .disabled(model.connection.busy)
        HStack {
            Button("Connect \(profile.policy.title)…") {
                checkingProfile = true
            }
            .disabled(model.connection.busy)
            Button("View checks") { model.destination = .inspector }
                .buttonStyle(.link)
                .foregroundStyle(model.preferences.appearance.accent)
        }
        .sheet(isPresented: $checkingProfile) {
            if profile.policy.tcp.usesTor {
                TorProfileCheckView(identity: model.identity, connection: model.connection).id(model.identity.id)
            } else {
                VPNProfileCheckView(identity: model.identity, connection: model.connection).id(model.identity.id)
            }
        }
        .onChange(of: model.identity) { checkingProfile = false }
    }

    private var identityMenu: some View {
        let name = model.identity.name
        let font = NSFont.systemFont(ofSize: 13, weight: .medium)
        let nameWidth = ceil((name as NSString).size(withAttributes: [.font: font]).width)
        return Menu {
            Picker("Active identity", selection: model.identityBinding) {
                ForEach(model.preferences.identities) { identity in
                    Text(identity.name).tag(identity.id)
                }
            }
            .pickerStyle(.inline)
        } label: {
            Text(name)
                .font(.system(size: 13, weight: .medium))
                .lineLimit(1)
                .truncationMode(.tail)
                .frame(width: min(nameWidth + 2, 210), alignment: .leading)
        }
        .fixedSize()
        .accessibilityLabel("Active identity")
        .accessibilityValue(name)
        .help(name)
    }

    private func transportButton(_ title: String, udp: Bool) -> some View {
        let selected = model.forUDP == udp
        let appearance = model.preferences.appearance
        return Button { model.forUDP = udp } label: {
            Text(title)
                .font(.system(size: 12, weight: .semibold))
                .frame(width: 44, height: 25)
                .foregroundStyle(selected ? appearance.accentInk : Color.primary)
                .background(selected ? appearance.accent : .clear, in: RoundedRectangle(cornerRadius: 5))
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(selected ? .isSelected : [])
    }

    private var compactRouteView: some View {
        VStack(spacing: 16) {
            Image(systemName: blocked ? "hand.raised" : "point.3.connected.trianglepath.dotted")
                .font(.largeTitle)
                .foregroundStyle(model.preferences.appearance.accent)
            Text(model.connection.active ? (blocked ? "Blocked by profile" :
                !geographicRoutes.isEmpty ? geographicRoutes.map(\.summary).joined(separator: " · ") :
                observedRoutes.isEmpty ? "No active flows for this transport" : observedRoutes.joined(separator: " · ")) :
                (cities.isEmpty ? "Blocked by profile" : cities.joined(separator: "  →  ")))
                .font(.headline)
                .multilineTextAlignment(.center)
                .textSelection(.enabled)
            if model.connection.active && !geographicRoutes.isEmpty {
                GeolocationAttribution()
            }
        }
        .frame(maxWidth: .infinity)
        .frame(height: 200)
        .background(.primary.opacity(0.035), in: RoundedRectangle(cornerRadius: 12))
        .accessibilityElement(children: .combine)
    }

    private func detail(_ name: String, _ value: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack {
                Text(name)
                Spacer()
                Text(value).foregroundStyle(.secondary)
                Image(systemName: "chevron.right")
                    .font(.caption.bold())
                    .foregroundStyle(.secondary)
                    .accessibilityHidden(true)
            }
            .padding(.vertical, 10)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }
}
