import SwiftUI

struct WorkspaceView: View {
    @Bindable var model: Workspace
    @State private var identityToEdit: Identity?
    @State private var identityToDelete: Identity?
    @State private var identityName = ""
    @State private var identityError: String?

    var body: some View {
        if model.keychainAccess == .ready {
            workspace
        } else {
            KeychainExplanation(appearance: model.appearance, access: model.keychainAccess) {
                Task { await model.unlockKeychain() }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(model.appearance.surface)
            .tint(model.appearance.accent)
            .frame(minWidth: 720, minHeight: 535)
        }
    }

    private var workspace: some View {
        HStack(spacing: 0) {
            VStack(spacing: 0) {
                HStack(spacing: 10) {
                    if let image = (model.preferences.dockIcon ?? .alias).image {
                        Image(nsImage: image).resizable().frame(width: 38, height: 38)
                            .accessibilityHidden(true)
                    }
                    if let wordmark = model.appearance == .light ? AppIcon.lightWordmark : AppIcon.wordmark {
                        Image(nsImage: wordmark).resizable().scaledToFit().frame(width: 86)
                            .accessibilityLabel("Hide!")
                    } else {
                        Text("hide!").font(.system(size: 24, weight: .bold)).tracking(-0.7)
                    }
                    Spacer()
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 14)
                ScrollView {
                    VStack(alignment: .leading, spacing: 2) {
                        ForEach(Destination.sidebar) { page in sidebarButton(page) }
                    }
                    .padding(.horizontal, 8).padding(.bottom, 10)
                }
                .frame(maxHeight: .infinity)
                if model.preferences.seasonalThemes == true && !(model.destination == .settings && model.settingsSection == .general) {
                    SeasonalLandscape(season: model.season)
                        .frame(height: 126)
                }
            }
            .frame(width: 196)
            .frame(maxHeight: .infinity)
            .background(model.appearance.sidebarSurface)
            Rectangle().fill(model.appearance.sidebarSurface).overlay(.primary.opacity(0.08)).frame(width: 1)
            VStack(spacing: 0) {
                if model.connection.phase != .idle {
                    ConnectionStatusPanel(connection: model.connection)
                    Divider()
                }
                if model.destination == .overview {
                    Overview(model: model)
                        .id(model.identity.id)
                        .frame(maxWidth: 1050, maxHeight: .infinity, alignment: .topLeading)
                        .padding(.horizontal, 22).padding(.vertical, 18)
                } else {
                    pageHeader(model.destination)
                        .frame(maxWidth: 1050, alignment: .leading)
                        .padding(.horizontal, 24).padding(.top, 20).padding(.bottom, 12)
                    Divider()
                    ScrollViewReader { reader in
                        ScrollView {
                            VStack(alignment: .leading, spacing: 16) {
                                pageControls(model.destination)
                                    .disabled(model.connection.busy && ![.inspector, .settings, .routing].contains(model.destination))
                            }
                            .frame(maxWidth: 1050, alignment: .leading)
                            .padding(.horizontal, 24).padding(.vertical, 16)
                            .frame(maxWidth: .infinity)
                            .id("page-start")
                        }
                        .onChange(of: model.settingsSection) { reader.scrollTo("page-start", anchor: .top) }
                    }
                    .id(model.destination)
                    .frame(maxHeight: .infinity)
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(model.appearance.surface)
        }
        .tint(model.appearance.accent)
        .frame(minWidth: 720, maxWidth: .infinity, minHeight: 535, maxHeight: .infinity)
        .disabled(model.removingIdentity)
        .task(id: model.preparationKey) {
            if let key = model.preparationKey { await model.prepare(key) }
        }
        .sheet(item: $model.sheet) { sheet in
            if sheet == .importProfile {
                ImportProfile(model: model, identity: model.identity)
            } else {
                ProfileEditor(model: model, creatingIdentity: sheet == .identity,
                              identityID: model.identity.id, draft: model.identity.profile)
            }
        }
        .alert(tr("Rename identity"), isPresented: Binding(
            get: { identityToEdit != nil },
            set: { if !$0 { identityToEdit = nil } }
        )) {
            TextField(tr("Identity name"), text: $identityName)
            Button(tr("Cancel"), role: .cancel) { identityToEdit = nil }
            Button(tr("Save")) {
                if let identityToEdit, !model.renameIdentity(identityToEdit.id, to: identityName) {
                    identityError = tr("Choose a unique name between 1 and 64 characters.")
                }
                identityToEdit = nil
            }
        }
        .confirmationDialog(tr("Delete identity and its saved servers, bridges and subscriptions?"),
                            isPresented: Binding(
                                get: { identityToDelete != nil },
                                set: { if !$0 { identityToDelete = nil } }
                            )) {
            Button(tr("Delete identity"), role: .destructive) {
                if let id = identityToDelete?.id {
                    Task {
                        do { try await model.removeIdentity(id) }
                        catch { identityError = tr("Unable to remove all Keychain items. Some saved items may already have been removed. Retry to finish.") }
                    }
                }
                identityToDelete = nil
            }
        }
        .alert(tr("Identity"), isPresented: Binding(
            get: { identityError != nil },
            set: { if !$0 { identityError = nil } }
        )) {
            Button("OK") { identityError = nil }
        } message: { Text(identityError ?? "") }
    }

    private func sidebarButton(_ page: Destination) -> some View {
        let selected = model.destination.parent == page
        let appearance = model.appearance
        return Button {
            if page == .settings { model.showSettings(.index) } else { model.destination = page }
        } label: {
            HStack(spacing: 9) {
                Image(systemName: page.icon)
                    .font(.system(size: 16, weight: .medium))
                    .foregroundStyle(selected ? appearance.accent : Color.secondary)
                    .frame(width: 20)
                    .accessibilityHidden(true)
                Text(tr(page.rawValue))
                    .font(.system(size: 14, weight: selected ? .semibold : .regular))
                    .lineLimit(1).minimumScaleFactor(0.9)
                Spacer(minLength: 0)
            }
            .padding(.horizontal, 11)
            .frame(minHeight: 36)
            .foregroundStyle(.primary)
            .background(selected ? appearance.sidebarSelection : .clear, in: RoundedRectangle(cornerRadius: 9))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(selected ? .isSelected : [])
    }

    @ViewBuilder private func pageHeader(_ page: Destination) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            if page.parent == .settings && (page != .settings || model.settingsSection != .index) {
                Button { model.showSettings(.index) } label: {
                    Label(tr("Settings"), systemImage: "chevron.left")
                }.buttonStyle(.borderless).keyboardShortcut("[", modifiers: .command)
            }
            HStack(spacing: 14) {
                Image(systemName: page.icon)
                    .font(.title2)
                    .foregroundStyle(model.appearance.accent)
                    .frame(width: 46, height: 46)
                    .background(.primary.opacity(0.06), in: RoundedRectangle(cornerRadius: 12))
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 3) {
                    Text(tr(page == .settings ? model.settingsSection.rawValue : page.rawValue)).font(.title.weight(.semibold))
                        .accessibilityAddTraits(.isHeader)
                    if page != .settings && page != .identities {
                        Text(tr("Identity · %@", model.identity.name)).font(.callout).foregroundStyle(.secondary).lineLimit(1)
                    }
                }
                Spacer(minLength: 4)
                if page == .identities {
                    Button { model.sheet = .identity } label: { Label(tr("New identity"), systemImage: "plus") }
                        .buttonStyle(.borderedProminent).disabled(model.connection.busy)
                } else if page == .routing && !model.connection.busy {
                    Button(tr("Open server lists")) { model.destination = .servers }
                } else if page == .profiles {
                    Button(tr("Edit profile…")) { model.sheet = .profile }.disabled(model.connection.busy)
                }
            }
            if model.connection.busy && page != .inspector && page != .settings {
                Label(tr("Disconnect to make changes."), systemImage: "lock")
                    .font(.callout).foregroundStyle(.secondary)
            }
        }
    }

    @ViewBuilder private func pageControls(_ page: Destination) -> some View {
        switch page {
        case .overview:
            EmptyView()
        case .identities:
            Text(tr("Each identity has its own servers, routing rules and DNS.")).foregroundStyle(.secondary)
            if model.removingIdentity { ProgressView(tr("Removing identity from Keychain…")) }
            VStack(spacing: 0) {
                ForEach(model.preferences.identities) { identity in
                    HStack(spacing: 0) {
                    Button {
                        model.selectIdentity(identity.id)
                    } label: {
                        HStack(spacing: 14) {
                            Image(systemName: "person.crop.circle.fill")
                                .font(.title)
                                .foregroundStyle(identity.id == model.identity.id ? model.appearance.accent : Color.secondary)
                                .accessibilityHidden(true)
                            VStack(alignment: .leading, spacing: 4) {
                                Text(identity.name).font(.headline)
                                Text(identity.profile.policy.summary).font(.callout).foregroundStyle(.secondary)
                            }
                            Spacer()
                            if identity.id == model.identity.id {
                                Label(tr("Selected"), systemImage: "checkmark.circle.fill")
                                    .foregroundStyle(model.appearance.accent)
                            } else {
                                Text(tr("Select")).foregroundStyle(.secondary)
                            }
                        }
                        .padding(16)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    Menu {
                        Button(tr("Rename…")) { identityName = identity.name; identityToEdit = identity }
                        Button(tr("Edit profile…")) { model.selectIdentity(identity.id); model.sheet = .profile }
                        Button(tr("Delete…"), role: .destructive) { identityToDelete = identity }
                            .disabled(model.preferences.identities.count == 1)
                    } label: { Image(systemName: "ellipsis") }
                        .menuStyle(.borderlessButton).menuIndicator(.hidden)
                        .fixedSize()
                        .accessibilityLabel(tr("Manage %@", identity.name))
                        .padding(.trailing, 16)
                    }
                    if identity.id != model.preferences.identities.last?.id { Divider().padding(.leading, 50) }
                }
            }
            .hidePanel()
            if model.preferences.identities.count == 1 {
                Text(tr("Keep at least one identity.")).font(.callout).foregroundStyle(.secondary)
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
                            Text(tr(preset.rawValue)).font(.headline)
                            Text(tr(preset.summary)).font(.callout).foregroundStyle(.secondary)
                        }
                        Spacer()
                        if model.identity.profile.policy == preset.policy {
                            Label(tr("Selected"), systemImage: "checkmark.circle.fill")
                                .foregroundStyle(model.appearance.accent)
                        } else {
                            Button(tr("Select")) { model.applyPreset(preset) }
                                .accessibilityLabel(tr("Select %@", tr(preset.rawValue)))
                        }
                    }
                    .padding(16)
                    if preset != Preset.allCases.last { Divider().padding(.leading, 60) }
                }
            }
            .hidePanel()
            HStack {
                Button(tr("Import profile…")) { model.sheet = .importProfile }
                Spacer()
                Button(tr("Choose servers…")) { model.destination = .overview }
            }
        case .servers:
            VStack(alignment: .leading, spacing: 12) {
                BridgePolicySettings(model: model)
                Divider()
                TorBridgeSettings(model: model).id(model.identity.id)
                DisclosureGroup(tr("Tor route and speed…")) {
                    BridgeDiagnosticView(identity: model.identity).id(model.identity.id).padding(.top, 8)
                }
            }.padding(16).hidePanel()
            Text(tr("Subscriptions")).font(.title3.weight(.semibold)).accessibilityAddTraits(.isHeader)
            #if DEBUG
            if let library = model.previewLibrary, let id = library.subscriptions.first?.id {
                ImportedServers(preview: model.identity, library: library, subscription: id)
            } else { subscriptions }
            #else
            subscriptions
            #endif
        case .routing:
            GeoRouteSettings(identity: model.identity, exitComparisons: model.exitComparisons,
                             details: model.connection.exitDetails, workspace: true, readOnly: model.connection.busy) {
                model.serverRevision += 1
            }.id(model.identity.id)
        case .inspector:
            connectionSummary
            if !model.connection.busy { diagnostics }
            if model.connection.busy || model.connection.systemObservation != nil {
                Text(tr("System observations")).font(.headline)
                systemObservations
            }
        case .settings:
            @Bindable var language = InterfaceLanguage.shared
            switch model.settingsSection {
            case .index:
                settingsIndex
            case .general:
                VStack(alignment: .leading, spacing: 12) {
                    Picker(tr("Language"), selection: $language.choice) {
                        Text(tr("System default")).tag(AppLanguage.system)
                        Text("English").tag(AppLanguage.english)
                        Text("Русский").tag(AppLanguage.russian)
                    }
                    Divider()
                    ThemePicker(preferences: $model.preferences, season: model.season)
                    Divider()
                    AppIconPicker(selection: Binding(
                        get: { model.preferences.dockIcon ?? .alias },
                        set: { model.preferences.dockIcon = $0 }
                    ))
                }
                .padding(18)
                .hidePanel()
            case .network:
                connectionSettings.disabled(model.connection.busy)
            case .servers:
                identitySettingsHeader
                serverScanning.disabled(model.connection.busy)
            }
        }
    }

    private var subscriptions: some View {
        ImportedServers(identity: model.identity,
            prefilledAddress: model.subscriptionDraft?.identity == model.identity.id ? model.subscriptionDraft?.address : nil,
            onPrefillUsed: { model.subscriptionDraft = nil }, failedRefreshes: model.subscriptionRefreshErrors,
            exitComparisons: $model.exitComparisons, connection: model.connection, originalIP: model.connection.originalIP,
            reviewRouting: { model.destination = .routing }, importManual: { model.sheet = .importProfile })
            .id("\(model.identity.id)-\(model.serverRevision)")
    }

    private var settingsIndex: some View {
        VStack(alignment: .leading, spacing: 18) {
            VStack(spacing: 0) {
                settingsRow("General", "paintpalette", tr("Language, theme and Dock icon")) { model.showSettings(.general) }
            }.hidePanel()
            Text(tr("Connection · %@", model.identity.name)).font(.headline)
            VStack(spacing: 0) {
                settingsRow("Identities", Destination.identities.icon, model.identity.name) { model.destination = .identities }
                Divider().padding(.leading, 60)
                settingsRow("Profiles", Destination.profiles.icon, tr(model.identity.profile.policy.title)) { model.destination = .profiles }
                Divider().padding(.leading, 60)
                settingsRow("Routing", Destination.routing.icon, "GeoIP · GeoSite") { model.destination = .routing }
                Divider().padding(.leading, 60)
                settingsRow("Network", "wifi", tr("DNS and tunnel")) { model.showSettings(.network) }
            }.hidePanel()
            Text(tr("Connection checks")).font(.headline)
            VStack(spacing: 0) {
                settingsRow("Server scanning", "waveform.path.ecg", tr(model.scanSettings.mode.rawValue)) { model.showSettings(.servers) }
                Divider().padding(.leading, 60)
                settingsRow("Inspector", Destination.inspector.icon, tr("Routes and diagnostics")) { model.destination = .inspector }
            }.hidePanel()
        }.frame(maxWidth: 650).frame(maxWidth: .infinity)
    }

    private func settingsRow(_ title: String, _ icon: String, _ value: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 12) {
                Image(systemName: icon).font(.title3).foregroundStyle(model.appearance.accent)
                    .frame(width: 32, height: 32)
                    .background(model.appearance.accent.opacity(0.12), in: RoundedRectangle(cornerRadius: 9))
                    .accessibilityHidden(true)
                Text(tr(title)).font(.headline).layoutPriority(1)
                Spacer(minLength: 4)
                Text(value).font(.callout).foregroundStyle(.secondary).lineLimit(2).multilineTextAlignment(.trailing)
                Image(systemName: "chevron.right").foregroundStyle(.secondary).accessibilityHidden(true)
            }.padding(.horizontal, 16).padding(.vertical, 10).contentShape(Rectangle())
        }.buttonStyle(.plain)
    }

    @ViewBuilder private var identitySettingsHeader: some View {
        Text(tr("Identity · %@", model.identity.name)).font(.headline)
        if model.connection.busy {
            Label(tr("Disconnect to make changes."), systemImage: "lock").foregroundStyle(.secondary)
        }
    }

    @ViewBuilder private var diagnostics: some View {
        Text(tr("Local checks · %@", model.identity.name)).font(.headline)
        DisclosureGroup(tr("VPN server and HTTPS")) {
            VPNReachabilityView(identity: model.identity).id(model.identity.id).padding(.top, 10)
        }.padding(16).hidePanel()
        DisclosureGroup(tr("Tor offline check")) {
            TorOfflineCheckView().padding(.top, 10)
        }.padding(16).hidePanel()
        DisclosureGroup(tr("Tunnel configuration")) {
            NativeTUNPreflightView(identity: model.identity).id(model.identity.id).padding(.top, 10)
        }.padding(16).hidePanel()
        DisclosureGroup(tr("Tor route and speed…")) {
            BridgeDiagnosticView(identity: model.identity).id(model.identity.id).padding(.top, 10)
        }.padding(16).hidePanel()
    }

    @ViewBuilder private var connectionSummary: some View {
        #if HIDE_PACKET_LAB
        PacketLabView().disabled(model.connection.busy)
        Divider()
        #endif
        Label(tr("Protection unverified"), systemImage: "shield.slash")
            .font(.title3.bold())
        if model.connection.busy {
            Text(tr("Review the current route above. Disconnect to run local checks."))
                .foregroundStyle(.secondary)
        } else {
            Text(tr("Connect to check DNS, HTTPS and exit IPs.")).foregroundStyle(.secondary)
        }
        Text(tr("Configured policy")).font(.headline)
        PolicyRows(policy: model.identity.profile.policy).padding(18).hidePanel()
        if model.identity.tunnelSettings.auditEnabled {
            Label(tr("Audit compatibility enabled · real DNS · sniffing off"), systemImage: "checkmark.shield")
                .font(.callout).foregroundStyle(.secondary)
        }
        if model.connection.active {
            Text(tr("Observed exit IPs")).font(.headline)
            VStack(spacing: 0) {
                ForEach(Array(EgressTarget.all.enumerated()), id: \.element.id) { index, target in
                    let observation = model.connection.egressObservations.first { $0.target == target }
                    HStack(alignment: .top, spacing: 12) {
                        VStack(alignment: .leading, spacing: 3) {
                            Text(target.domain).font(.subheadline.weight(.medium))
                            Text(tr(target.region)).font(.caption).foregroundStyle(.secondary)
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
                                Text(model.connection.checkingInternet ? tr("Checking…") : (observation == nil ? tr("Not checked") : tr("Unavailable")))
                                    .foregroundStyle(.secondary)
                            }
                        }.multilineTextAlignment(.trailing)
                    }.padding(14)
                    if index < EgressTarget.all.count - 1 { Divider().padding(.leading, 14) }
                }
            }.hidePanel()
            Text(tr("Each HTTPS site reports the public address it sees. The exit can vary by destination."))
                .font(.caption).foregroundStyle(.secondary)
            if !model.connection.egressPlaces.isEmpty {
                Text(GeoLocation.attribution).font(.caption2).foregroundStyle(.secondary)
            }
        }
    }

    @ViewBuilder private var systemObservations: some View {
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
            Text(tr("Last kernel observation · ") + observation.time.formatted(.dateTime.hour().minute().second().locale(InterfaceLanguage.shared.locale)))
                .font(.caption).foregroundStyle(.secondary)
        }
    }

    @ViewBuilder private var connectionSettings: some View {
        Text(tr("Connection · %@", model.identity.name)).font(.headline)
        Text(model.connection.busy ? tr("Disconnect to change connection settings.") : tr("Changes apply the next time this identity connects."))
            .font(.callout).foregroundStyle(.secondary)
        HStack {
            Text(model.identity.profile.policy.summary).font(.callout)
            Spacer()
            Button(tr("Edit profile…")) { model.sheet = .profile }
        }.padding(16).hidePanel()
        CustomDNSSettings(identity: model.identity) {
            model.connection.clearServerEvidence()
            model.serverRevision += 1
        }.id(model.identity.id)
        DisclosureGroup(tr("Advanced tunnel settings")) {
            TunnelSettingsPanel(settings: $model.tunnelSettings, tcp: model.identity.profile.policy.tcp)
                .id(model.identity.id).padding(.top, 12)
        }.padding(18).hidePanel()
    }

    private var serverScanning: some View {
        VStack(alignment: .leading, spacing: 12) {
            Label(tr("Server scanning"), systemImage: "waveform.path.ecg").font(.headline)
            Picker(tr("Scan mode"), selection: $model.scanSettings.mode) {
                ForEach(ServerScanSettings.Mode.allCases, id: \.self) { Text(tr($0.rawValue)).tag($0) }
            }
            .pickerStyle(.segmented)
            if model.scanSettings.mode == .parallel {
                Picker(tr("Time per server"), selection: $model.scanSettings.timeLimit) {
                    ForEach(ServerScanSettings.TimeLimit.allCases, id: \.self) { Text($0.title).tag($0) }
                }
                Text(tr("Checks start together. The time limit applies to each server."))
                    .font(.callout).foregroundStyle(.secondary)
            }
            Text(tr("Matching results are valid for two minutes."))
                .font(.caption).foregroundStyle(.secondary)
        }.padding(18).hidePanel()
    }

    private func observedPath(_ value: Bool?) -> String {
        guard let value else {
            if !model.connection.active { return tr("Not tested") }
            return model.connection.systemObservation == nil ? tr("Awaiting observation") : tr("Unavailable")
        }
        return value ? tr("Matches Hide! tunnel") : tr("Mismatch observed")
    }

    private var systemObservationRows: [(String, String)] {
        let observation = model.connection.systemObservation
        let check = model.connection.internetCheck
        let filter = check?.filterDelta
        let counters = observation?.counters.map { counters in
            let incoming = ByteCountFormatter.string(fromByteCount: Int64(clamping: counters.received), countStyle: .file)
            let outgoing = ByteCountFormatter.string(fromByteCount: Int64(clamping: counters.sent), countStyle: .file)
            return tr("In %@ · Out %@", incoming, outgoing)
        } ?? tr("Unavailable")
        let udp = model.connection.traffic.map { tr("%@ active flows", $0.routes.reduce(0) { $0 + $1.udp }) } ?? tr("Unavailable")
        func count(_ value: UInt64?) -> String { value.map { String($0) } ?? tr("Unavailable") }
        return [
            (tr("IPv4 sampled routes"), observedPath(observation?.ipv4)),
            (tr("IPv6 sampled routes"), observedPath(observation?.ipv6)),
            (tr("System DNS resolver"), observedPath(observation?.resolver)),
            (tr("Kernel tunnel bytes"), counters),
            (tr("Core UDP activity"), udp),
            (tr("Numeric DNS over HTTPS"), internetResult(check?.numericHTTPS)),
            (tr("Tunnel DNS reply"), internetResult(check?.tunnelDNS)),
            (tr("Local protected DNS reply"), internetResult(check?.loopbackDNS)),
            (tr("macOS hostname lookup"), internetResult(check?.systemDNS)),
            (tr("Ordinary HTTPS 204"), internetResult(check?.ordinaryHTTPS)),
            (tr("PF carrier packets sent"), count(filter?.carrierSent)),
            (tr("PF carrier packets received"), count(filter?.carrierReceived)),
            (tr("PF tunnel packets sent"), count(filter?.tunnelSent)),
            (tr("PF blocked packets"), count(filter?.blockedSent)),
            (tr("Kill switch on tunnel loss"), tr("Not tested")),
            (tr("Identity transitions"), tr("Not tested"))
        ]
    }

    private func internetResult(_ result: SystemInternetCheck.Result?) -> String {
        switch result {
        case .passed: tr("Passed")
        case .failed: tr("Failed")
        case .skipped: tr("Not checked")
        case nil: model.connection.checkingInternet ? tr("Checking…") : tr("Not tested")
        }
    }

}

private struct ThemePicker: View {
    @Binding var preferences: Preferences
    let season: Appearance

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text(tr("Theme")).font(.headline)
                Spacer()
                Toggle(tr("Follow the seasons"), isOn: Binding(
                    get: { preferences.seasonalThemes == true },
                    set: { enabled in
                        preferences.seasonalThemes = enabled ? true : nil
                    }
                )).toggleStyle(.switch).controlSize(.small)
            }
            if preferences.seasonalThemes == true {
                SeasonalLandscape(season: season)
                    .frame(height: 100).clipShape(RoundedRectangle(cornerRadius: 10))
                    .overlay(alignment: .topTrailing) {
                        Text(tr(season.title)).font(.caption.weight(.medium))
                            .padding(.horizontal, 8).padding(.vertical, 4)
                            .background(.regularMaterial, in: Capsule()).padding(6)
                    }
            } else {
                HStack { ForEach(Appearance.baseThemes, id: \.self) { swatch($0) } }
            }
        }
    }

    private func swatch(_ theme: Appearance) -> some View {
        let selected = preferences.appearance == theme
        return Button {
            preferences.appearance = theme
        } label: {
            HStack(spacing: 5) {
                Image(systemName: selected ? "checkmark.circle.fill" : "circle.fill")
                    .foregroundStyle(theme.accent)
                Text(tr(theme.title)).font(.callout.weight(.medium))
                    .foregroundStyle(theme == .light ? Color.black : Color.white)
            }
            .frame(maxWidth: .infinity, minHeight: 32)
            .background(theme.sidebarSurface, in: RoundedRectangle(cornerRadius: 8))
            .overlay {
                RoundedRectangle(cornerRadius: 8)
                    .strokeBorder(selected ? theme.accent : Color.primary.opacity(0.13), lineWidth: selected ? 2 : 1)
            }
            .contentShape(Rectangle())
        }.buttonStyle(.plain).accessibilityAddTraits(selected ? .isSelected : [])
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
                Button(tr("Reset")) { settings = TunnelSettings() }
                    .disabled(settings == TunnelSettings())
                    .accessibilityLabel(tr("Reset tunnel settings"))
            }
            Toggle(tr("Security Audit compatibility"), isOn: $settings.auditEnabled)
                .toggleStyle(.switch)
            Text(tr("Uses real DNS answers, disables sniffing and enforces the profile’s allowed routes."))
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            if settings.auditEnabled {
                let effective = settings.effective(for: tcp)
                HStack { Text(tr("Network stack")); Spacer(); Text(effective.stack.rawValue) }
                HStack { Text(tr("MTU (bytes)")); Spacer(); Text(String(effective.mtu.rawValue)) }
                Text(tr("TCP and VPN-carried UDP follow the configured routes. Raw packets and ICMP require separate support and verification."))
                    .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            } else {
                Grid(alignment: .leading, horizontalSpacing: 20, verticalSpacing: 10) {
                    GridRow {
                        Text(tr("Network stack"))
                        Picker(tr("Network stack"), selection: $settings.stack) {
                            ForEach(TunnelSettings.Stack.allCases, id: \.self) { Text(tr($0.rawValue)).tag($0) }
                        }
                    }
                    GridRow {
                        Text(tr("MTU (bytes)"))
                        Picker(tr("MTU in bytes"), selection: $settings.mtu) {
                            ForEach(TunnelSettings.MTU.allCases, id: \.self) { Text(String($0.rawValue)).tag($0) }
                        }
                    }
                }.labelsHidden().pickerStyle(.segmented)
            }
            Text(tr("System connections use gVisor. Diagnostics can validate System and Mixed configurations."))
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
            Text(access == .denied ? tr("Keychain access required") : tr("Preparing Hide!")).font(.title.bold())
            Text(tr("Hide! stores VPN credentials, subscription links, and Tor bridges in macOS Keychain."))
                .fixedSize(horizontal: false, vertical: true)
            Text(tr("Allow access in the macOS dialog to check your saved routes."))
                .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            Text(tr("Approve the network helper once per app launch for connection, diagnostics and recovery. Before connecting, api64.ipify.org sees your current public IP for the map."))
                .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            if access == .checking {
                ProgressView(tr("Waiting for macOS Keychain…"))
            } else if access == .denied {
                Label(tr("Keychain access was denied or unavailable. Unlock your login keychain and try again. Your saved credentials were kept."), systemImage: "lock.trianglebadge.exclamationmark")
                    .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                if access == .denied {
                    Button(tr("Retry Keychain"), action: proceed).buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction)
                }
                Button(tr("Quit Hide!")) { NSApp.terminate(nil) }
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
                Text(tr(connection.title)).font(.title3.weight(.semibold))
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: .infinity, alignment: .leading)
                ViewThatFits(in: .horizontal) {
                    HStack { actions }.fixedSize(horizontal: true, vertical: false)
                    VStack(alignment: .trailing, spacing: 4) { actions }
                }
            }
            if !connection.detail.isEmpty {
                Text(tr(connection.detail)).font(.callout).foregroundStyle(.secondary)
                    .lineLimit(2).truncationMode(.middle).help(tr(connection.detail))
            }
            if connection.active {
                if let count = connection.torCircuitCount, !connection.torPath.isEmpty {
                    let label = connection.torActiveCircuitCount > 0 ? tr("Active") : count > 0 ? tr("Built") : tr("Last observed")
                    Text(label + " · " + connection.torPath).font(.callout).textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                }
                if !connection.torMessage.isEmpty {
                    Text(tr(connection.torMessage)).font(.caption).foregroundStyle(.secondary)
                        .lineLimit(2).help(tr(connection.torMessage))
                }
                DisclosureGroup {
                    connectionDetails
                } label: {
                    Text(tr("Connection details"))
                    if connection.internetCheck != nil || connection.checkingInternet {
                        Text(tr("Protection unverified")).foregroundStyle(.secondary)
                    }
                }.font(.callout)
            }
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.primary.opacity(0.035))
        .fixedSize(horizontal: false, vertical: true)
    }

    private var connectionDetails: some View {
        VStack(alignment: .leading, spacing: 6) {
            if let check = connection.internetCheck {
                Text(tr("Protection unverified · Numeric HTTPS %@ · Tunnel DNS %@ · macOS DNS %@ · HTTPS %@", tr(check.numericHTTPS.rawValue), tr(check.tunnelDNS.rawValue), tr(check.systemDNS.rawValue), tr(check.ordinaryHTTPS.rawValue)))
                    .font(.caption).foregroundStyle(.secondary).lineLimit(2)
            } else if connection.checkingInternet {
                Text(tr("Checking system DNS and HTTPS · Protection unverified"))
                    .font(.caption).foregroundStyle(.secondary)
            }
            if let count = connection.torCircuitCount {
                Text(tr("Tor · %@ built · %@ active", count, connection.torActiveCircuitCount)).font(.caption).foregroundStyle(.secondary)
            }
            if let traffic = connection.traffic {
                HStack(spacing: 14) {
                    Text(tr("Traffic"))
                    Label(ByteCountFormatter.string(fromByteCount: Int64(clamping: traffic.download), countStyle: .file),
                          systemImage: "arrow.down").monospacedDigit()
                    Label(ByteCountFormatter.string(fromByteCount: Int64(clamping: traffic.upload), countStyle: .file),
                          systemImage: "arrow.up").monospacedDigit()
                }.font(.caption).foregroundStyle(.secondary)
                if traffic.routes.isEmpty {
                    Text(tr("No active core flows")).font(.caption).foregroundStyle(.secondary)
                } else {
                    ScrollView {
                        VStack(spacing: 2) {
                            ForEach(traffic.routes, id: \.outbound) { route in
                                HStack(spacing: 8) {
                                    Text(connection.routeName(route.outbound)).lineLimit(1)
                                        .help(connection.routeName(route.outbound))
                                    Spacer(minLength: 4)
                                    Text("TCP \(route.tcp) · UDP \(route.udp)" + (route.other > 0 ? tr(" · Other %@", route.other) : ""))
                                        .monospacedDigit().fixedSize()
                                }.font(.caption).frame(minHeight: 17)
                            }
                        }
                    }
                    .frame(height: CGFloat(min(traffic.routes.count, 3)) * 19)
                }
            } else {
                Text(tr("Waiting for core telemetry")).font(.caption).foregroundStyle(.secondary)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    @ViewBuilder private var actions: some View {
        if connection.active && connection.internetCheck != nil {
            Button(tr("Retry checks")) { connection.checkInternet() }.disabled(connection.checkingInternet)
        }
        if connection.canRotateTor {
            Button(tr("New Tor circuit")) { connection.newTorCircuit() }
        }
        if connection.phase == .blocked || connection.phase == .failed {
            Button(tr("Unlock Internet")) { connection.unlock() }
        }
        if connection.busy {
            Button(tr("Disconnect")) { connection.disconnect() }
                .disabled(connection.phase == .stopping)
        }
    }
}

extension View {
    func hidePanel() -> some View {
        self
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(.primary.opacity(0.047), in: RoundedRectangle(cornerRadius: 12))
            .overlay {
                RoundedRectangle(cornerRadius: 12).strokeBorder(.primary.opacity(0.11), lineWidth: 1)
                    .allowsHitTesting(false)
            }
    }
}

struct CutPanel: Shape {
    var cut: CGFloat = 12

    func path(in rect: CGRect) -> Path {
        let inset = min(cut, rect.width / 2, rect.height / 2)
        var path = Path()
        path.move(to: rect.origin)
        path.addLine(to: CGPoint(x: rect.maxX - inset, y: rect.minY))
        path.addLine(to: CGPoint(x: rect.maxX, y: rect.minY + inset))
        path.addLine(to: CGPoint(x: rect.maxX, y: rect.maxY))
        path.addLine(to: CGPoint(x: rect.minX + inset, y: rect.maxY))
        path.addLine(to: CGPoint(x: rect.minX, y: rect.maxY - inset))
        path.closeSubpath()
        return path
    }
}

private struct Overview: View {
    @Bindable var model: Workspace
    @State private var compactRoute = false
    @State private var queued: Workspace.PreparationKey?
    @State private var showingMap = false
    @State private var savingServer = false
    private var serverOptions: ServerOptions? { model.serverOptions }
    @State private var libraryFailed = false
    private var needsServer: Bool {
        guard let serverOptions else { return profile.policy != Preset.tor.policy }
        return serverOptions.needsChoice(for: profile.policy)
    }
    private var appearance: Appearance { model.appearance }
    private var profile: ConnectionProfile { model.identity.profile }
    private var blocked: Bool { model.forUDP && !profile.policy.udp }
    private var observedRoutes: [String] {
        (model.connection.traffic?.routes ?? []).filter { model.forUDP ? $0.udp > 0 : $0.tcp > 0 }
            .map { model.connection.routeName($0.outbound) }
    }
    private var geographicRoutes: [ObservedRoute] {
        let connection = model.connection
        guard connection.active, !blocked else { return [] }
        var routes: [ObservedRoute] = []
        if !model.forUDP && (profile.policy.tcp.usesTor || connection.torCircuitCount != nil) {
            var places = connection.torLocations
            if let entry = connection.torEntryLocation { places.insert(entry, at: 0) }
            let state = connection.torActiveCircuitCount > 0 ? tr("Active") :
                (connection.torCircuitCount ?? 0) > 0 ? tr("Built · idle") : tr("Last observed")
            if !places.isEmpty {
                let title = connection.torLocations.isEmpty ? tr("VPN entry · awaiting Tor") : state + tr(" Tor circuit · estimated")
                routes.append(.init(title: title, places: places))
            }
            if profile.policy.tcp.usesTor { return routes }
        }
        let flows = (connection.traffic?.routes ?? []).filter { model.forUDP ? $0.udp > 0 : $0.tcp > 0 }
        let carriers = flows.compactMap { route -> ObservedRoute? in
            guard let location = connection.vpnLocations[route.outbound] else { return nil }
            return .init(title: connection.routeName(route.outbound) + tr(" · endpoint estimate"), places: [location], kind: .carrier)
        }
        routes += carriers
        if carriers.isEmpty, let key = model.forUDP ? connection.primaryUDP : connection.primaryTCP,
           let location = connection.vpnLocations[key] {
            routes.append(.init(title: tr("Selected VPN · estimated"), places: [location], kind: .carrier))
        }
        return routes
    }

    private var needsVPN: Bool { profile.policy.tcp != .tor || profile.policy.udp }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            header
            if model.connection.busy {
                ScrollView {
                    VStack(alignment: .leading, spacing: 12) {
                        if model.connection.phase == .starting {
                            path(animating: true).padding(12).hidePanel()
                        }
                        routeMap
                    }
                }
            } else {
                launchPanel
                if !needsVPN || showingMap {
                    ScrollView { routeMap }
                } else if let serverOptions, !serverOptions.entries.isEmpty {
                    ServerSelection(model: model, options: serverOptions, saving: $savingServer)
                        .id(profile.policy.summary)
                } else if libraryFailed {
                    Label(tr("Unable to unlock the saved server library in macOS Keychain."), systemImage: "lock")
                    Button(tr("Retry")) { Task { await loadOptions() } }
                } else if serverOptions == nil {
                    Text(tr("Loading server library…")).foregroundStyle(.secondary)
                } else {
                    emptyLibrary
                }
            }
        }
        .task(id: model.refreshRevision) { await loadOptions() }
        .sheet(item: $model.connectionSheet) { mode in
            if profile.policy.tcp.usesTor {
                TorProfileCheckView(identity: model.identity, connection: model.connection, startImmediately: mode == .connect)
            } else {
                VPNProfileCheckView(identity: model.identity, connection: model.connection, startImmediately: mode == .connect)
            }
        }
        .onChange(of: model.identity) { model.connectionSheet = nil; showingMap = false }
        .onChange(of: model.connection.busy) { if model.connection.busy { model.connectionSheet = nil } }
        .onChange(of: model.preparation) {
            guard let queued, !model.preparation.running else { return }
            self.queued = nil
            guard !savingServer, !needsServer, model.canOpenConnection,
                  model.preparationKey == queued, model.preparation.canStartQueued else { return }
            model.connectionSheet = .connect
        }
        .onChange(of: model.preparationKey) { if queued != model.preparationKey { queued = nil } }
        .onChange(of: savingServer) { if savingServer { queued = nil } }
        .onDisappear { queued = nil }
    }

    private func loadOptions() async {
        #if DEBUG
        if model.previewLibrary != nil { return }
        #endif
        let id = model.identity.id
        do {
            let result = try await IdentityVault.perform { try ServerOptions(ServerLibrary.load(id)) }
            guard !Task.isCancelled, model.identity.id == id, model.destination == .overview else { return }
            model.serverOptions = result
            libraryFailed = false
        } catch {
            guard !Task.isCancelled, model.identity.id == id else { return }
            model.serverOptions = nil
            libraryFailed = true
        }
    }

    private var header: some View {
        HStack(spacing: 10) {
            VStack(alignment: .leading, spacing: 4) {
                Text(model.connection.phase == .idle ? tr("Not connected") : tr("Route overview"))
                    .font(.title.weight(.semibold)).accessibilityAddTraits(.isHeader)
                HStack(spacing: 6) {
                    Text(tr("Original IP")).foregroundStyle(.secondary)
                    Text(model.connection.originalIP ?? (model.connection.checkingOriginalIP ? tr("Checking…") : "—"))
                        .monospacedDigit().textSelection(.enabled).lineLimit(1).truncationMode(.middle)
                        .help(model.connection.originalIP ?? tr("No address recorded"))
                    if model.connection.phase == .idle {
                        Button { Task { await model.connection.checkOriginalIP() } } label: {
                            Image(systemName: "arrow.clockwise").frame(width: 22, height: 20)
                        }.buttonStyle(.borderless).help(tr("Refresh public IP")).accessibilityLabel(tr("Refresh public IP"))
                            .disabled(model.connection.checkingOriginalIP || model.connection.startingAuthorization)
                    }
                }.font(.callout)
            }.layoutPriority(1)
            Spacer(minLength: 2)
            identityMenu.disabled((model.connection.busy && !model.connection.active) || model.connection.switchingIdentity || savingServer)
            Button { model.sheet = .identity } label: { Image(systemName: "person.badge.plus").frame(minWidth: 20, minHeight: 20) }
                .accessibilityLabel(tr("New identity")).disabled(model.connection.busy || savingServer)
                .help(model.connection.busy ? tr("Disconnect to create an identity") : tr("New identity"))
        }
    }

    private func path(animating: Bool) -> some View {
        ConnectionPath(policy: profile.policy,
                       vpnName: serverOptions?.title(for: .tcp),
                       udpName: profile.policy.tcp.usesTor || serverOptions?.split == true
                           ? serverOptions?.title(for: .udp) : nil,
                       animating: animating)
    }

    private var launchPanel: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                Picker(tr("Connection profile"), selection: Binding(
                    get: { profile.policy.title },
                    set: { if let preset = Preset(rawValue: $0) { model.applyPreset(preset) } }
                )) {
                    ForEach([Preset.vpn, .chained, .tor, .hybrid], id: \.self) { preset in
                        Text(tr(preset.rawValue)).tag(preset.rawValue)
                    }
                    if Preset(rawValue: profile.policy.title) == nil { Text(tr("Custom")).tag("Custom") }
                }
                .labelsHidden().pickerStyle(.segmented).controlSize(.large).disabled(savingServer)
                .frame(maxWidth: .infinity, alignment: .leading)
                Button { model.sheet = .profile } label: {
                    Image(systemName: "slider.horizontal.3").frame(minWidth: 22, minHeight: 22)
                }.help(tr("Edit profile and routing")).accessibilityLabel(tr("Edit profile and routing")).disabled(savingServer)
            }
            HStack(spacing: 12) {
                path(animating: queued != nil)
                if !needsVPN || serverOptions?.entries.isEmpty != true { connectButton }
            }.padding(.horizontal, 12).padding(.vertical, 10).hidePanel()
            if model.connection.startingAuthorization {
                Text(tr("Checking administrator access…")).font(.callout)
            } else if let message = model.connection.startupMessage, model.connection.phase == .idle {
                HStack {
                    Label(model.connection.startupFailure == .conflict
                          ? tr("Disconnect the other VPN, then select Retry to connect.") : tr(message),
                          systemImage: "exclamationmark.triangle")
                        .font(.callout).fixedSize(horizontal: false, vertical: true)
                    Spacer()
                    Button(tr("Retry")) { Task { await model.connection.authorizeStartup(retry: true) } }
                }
            }
            HStack(spacing: 8) {
                if model.connection.phase == .idle {
                    preparationStatus
                }
                Spacer(minLength: 2)
                if profile.policy.tcp.usesTor {
                    Button { model.destination = .servers } label: {
                        Label(tr("Bridges") + " · " + tr(profile.bridges.rawValue), systemImage: "point.3.connected.trianglepath.dotted")
                    }.buttonStyle(.borderless).fixedSize()
                }
                if needsVPN {
                    Button { showingMap.toggle() } label: {
                        Label(showingMap ? tr("Servers") : tr("Map"), systemImage: showingMap ? "server.rack" : "globe")
                    }.buttonStyle(.borderless).fixedSize()
                }
            }.font(.callout)
            if case let .checking(done, total) = model.preparation {
                ProgressView(value: Double(done), total: Double(total)).controlSize(.small)
                    .accessibilityLabel(tr("Checking servers"))
            }
            if !model.subscriptionRefreshErrors.isEmpty {
                Button(tr("Subscription update failed · Review servers")) { model.destination = .servers }.buttonStyle(.link)
            }
            let flagged = model.exitComparisons.values.filter(\.warning).count
            if flagged > 0 && needsVPN {
                Button { model.destination = .routing } label: {
                    Label(tr("Review exit IPs") + " · \(flagged)", systemImage: "exclamationmark.triangle")
                        .foregroundStyle(.orange).font(.callout)
                }.buttonStyle(.plain).help(tr("Possible bypass or destination routing · %@ servers", flagged))
            }
        }
    }

    @ViewBuilder private var preparationStatus: some View {
        if queued != nil {
            Text(tr("Connecting after checks…"))
        } else if case .failed = model.preparation {
            Text(model.preparation.label).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        } else if needsServer, let options = serverOptions, !options.entries.isEmpty, !model.preparation.running {
            if profile.policy.udp && (profile.policy.tcp == .tor || !options.needsChoice(for: Preset.chained.policy)) {
                Text(tr("Choose a server with UDP enabled."))
            } else {
                Text(tr("Choose a server or Auto"))
            }
        } else if profile.policy.tcp == .tor && !model.preparation.running && model.preparation.canStartQueued {
            Text(tr("Tor connects over your current network.")).foregroundStyle(.secondary)
        } else if model.preparation != .idle && model.preparation != .empty {
            Text(model.preparation.label).monospacedDigit().foregroundStyle(.secondary)
                .lineLimit(2).help(model.preparation.label)
        }
    }

    private var connectButton: some View {
        HStack(spacing: 6) {
            Button {
                if queued != nil { queued = nil }
                else if model.preparation.running, let key = model.preparationKey { queued = key }
                else { model.connectionSheet = .connect }
            } label: {
                Label(queued != nil ? tr("Cancel") : model.connection.phase == .idle ? tr("Connect") : tr("Reconnect…"),
                      systemImage: queued != nil ? "xmark" : "power")
                    .font(.headline).fixedSize().padding(.horizontal, 12).frame(minHeight: 36)
                    .foregroundStyle(appearance.accentInk)
                    .background(appearance.accent, in: RoundedRectangle(cornerRadius: 9))
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .disabled(savingServer || needsServer || !model.canOpenConnection)
            .help(needsServer ? tr("Choose a server or Auto") : tr("Connect starts a system tunnel and may interrupt existing connections."))
            Button { model.connectionSheet = .options } label: {
                Image(systemName: "ellipsis.circle").font(.title3).frame(width: 24, height: 28)
            }.buttonStyle(.borderless).accessibilityLabel(tr("Advanced connection options"))
                .help(tr("Advanced connection options"))
                .disabled(savingServer || needsServer || queued != nil || model.preparation.running || !model.canOpenConnection)
        }
    }

    private var emptyLibrary: some View {
        VStack(spacing: 12) {
            Image(systemName: "server.rack").font(.largeTitle).foregroundStyle(.secondary)
            Text(tr("No servers yet")).font(.headline)
            HStack {
                Button(tr("Add subscription…")) {
                    model.subscriptionDraft = (model.identity.id, "")
                    model.destination = .servers
                }.buttonStyle(.borderedProminent)
                Button(tr("Import server…")) { model.sheet = .importProfile }
            }
        }.frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    @ViewBuilder private var routeMap: some View {
        Group {
            if compactRoute {
                compactRouteView
            } else {
                ObservedGlobe(routes: mapRoutes, accent: model.appearance.accent,
                              emptyMessage: blocked ? tr("Blocked by profile") : tr("No observed locations"))
            }
        }
            .overlay(alignment: .topLeading) {
                HStack(spacing: 2) {
                    transportButton("TCP", udp: false)
                    transportButton("UDP", udp: true)
                }
                .padding(3)
                .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 4))
                .accessibilityElement(children: .contain)
                .accessibilityLabel(tr("Transport"))
                .padding(12)
            }
        HStack {
            Button { compactRoute.toggle() } label: {
                Label(compactRoute ? tr("Globe") : tr("Compact route"), systemImage: compactRoute ? "globe" : "point.3.connected.trianglepath.dotted")
            }
            Spacer()
            Button(tr("Connection checks")) { model.destination = .inspector }
        }.padding(.top, 8)
    }

    private var identityMenu: some View {
        let name = model.identity.name
        let font = NSFont.systemFont(ofSize: 13, weight: .medium)
        let nameWidth = ceil((name as NSString).size(withAttributes: [.font: font]).width)
        return Menu {
            Picker(tr("Active identity"), selection: model.identityBinding) {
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
                .frame(width: min(nameWidth + 2, 140), alignment: .leading)
        }
        .fixedSize()
        .accessibilityLabel(tr("Active identity"))
        .accessibilityValue(name)
        .help(name)
    }

    private func transportButton(_ title: String, udp: Bool) -> some View {
        let selected = model.forUDP == udp
        let appearance = model.appearance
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

    private var mapRoutes: [ObservedRoute] {
        guard let place = model.connection.originalPlace else { return geographicRoutes }
        return [ObservedRoute(title: tr("Before connection · estimated"), places: [place], kind: .origin)] + geographicRoutes
    }

    private var compactRouteView: some View {
        VStack(spacing: 16) {
            Image(systemName: blocked ? "hand.raised" : "point.3.connected.trianglepath.dotted")
                .font(.largeTitle)
                .foregroundStyle(model.appearance.accent)
            Text(model.connection.active ? (blocked ? tr("Blocked by profile") :
                !geographicRoutes.isEmpty ? geographicRoutes.map { route in [model.connection.originalPlace?.title, route.summary].compactMap { $0 }.joined(separator: " → ") }.joined(separator: "\n") :
                observedRoutes.isEmpty ? tr("No active flows for this transport") : observedRoutes.joined(separator: " · ")) :
                (blocked ? tr("Blocked by profile") : model.connection.originalPlace?.title ?? tr("No observed locations")))
                .font(.headline)
                .multilineTextAlignment(.center)
                .textSelection(.enabled)
            if !mapRoutes.isEmpty {
                GeolocationAttribution()
            }
        }
        .frame(maxWidth: .infinity)
        .frame(height: 200)
        .background(.primary.opacity(0.035), in: RoundedRectangle(cornerRadius: 12))
        .accessibilityElement(children: .combine)
    }
}
