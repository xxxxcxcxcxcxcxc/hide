import SwiftUI

@main
enum HideLauncher {
    @MainActor static func main() {
        // Check the distributed executable without starting the workspace or touching Keychain.
        if CommandLine.arguments.dropFirst() == ["--check-resources"] {
            guard AppIcon.allCases.allSatisfy({ $0.image?.isValid == true }),
                  AppIcon.wordmark?.isValid == true, AppIcon.lightWordmark?.isValid == true,
                  Globe.hasMapData,
                  InterfaceLanguage.russian?.localizedString(forKey: "Settings", value: nil, table: nil) == "Настройки"
            else {
                print("Missing or invalid Hide artwork, map data or localization.")
                exit(EXIT_FAILURE)
            }
            print("Verified bundled icons, wordmarks, maps and Russian localization.")
            return
        }
        HideApp.main()
    }
}

struct HideApp: App {
    @State private var model = Workspace()
    @Environment(\.openWindow) private var openWindow

    var body: some Scene {
        Window("Hide!", id: "main") {
            WorkspaceView(model: model)
                .preferredColorScheme(model.appearance.scheme)
                .environment(\.locale, InterfaceLanguage.shared.locale)
                .onChange(of: model.preferences.dockIcon, initial: true) {
                    NSApp.applicationIconImage = (model.preferences.dockIcon ?? .alias).image
                }
                .onAppear { model.refreshSeason() }
                .onReceive(NotificationCenter.default.publisher(for: .NSCalendarDayChanged)) { _ in
                    model.refreshSeason()
                }
                .onReceive(NotificationCenter.default.publisher(for: .NSSystemTimeZoneDidChange)) { _ in
                    model.refreshSeason()
                }
                .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
                    model.refreshSeason()
                }
                .task { await model.unlockKeychain() }
                .task(id: model.keychainAccess) {
                    if model.keychainAccess == .ready { await model.connection.authorizeStartup() }
                }
        }
        .defaultSize(width: 1050, height: 690)
        .commands {
            CommandGroup(replacing: .appSettings) {
                Button(tr("Settings…")) {
                    model.navigate(to: .settings, using: openWindow)
                }
                .keyboardShortcut(",", modifiers: .command)
                .disabled(!model.navigationEnabled)
            }
            CommandMenu(tr("Go")) {
                NavigationMenu(model: model)
            }
            CommandGroup(after: .newItem) {
                Button(tr("New Identity")) {
                    guard model.canNavigateNow else { return }
                    model.sheet = .identity
                    openWindow(id: "main")
                }
                    .disabled(!model.navigationEnabled || model.connection.busy)
                    .keyboardShortcut("i", modifiers: [.command, .shift])
            }
        }

        MenuBarExtra("Hide!", systemImage: "point.3.connected.trianglepath.dotted") {
            MenuControls(model: model)
        }
    }
}

private extension Workspace {
    // Nested editors can present their own modal sheets outside Workspace.sheet.
    var canNavigateNow: Bool {
        navigationEnabled && !NSApp.windows.contains { $0.attachedSheet != nil }
    }

    func navigate(to target: Destination, using openWindow: OpenWindowAction) {
        guard canNavigateNow else { return }
        if target == .settings { showSettings(.index) } else { destination = target }
        openWindow(id: "main")
        NSApp.activate(ignoringOtherApps: true)
    }
}

private struct NavigationMenu: View {
    let model: Workspace
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        ForEach(Destination.sidebar) { page in
            Button {
                model.navigate(to: page, using: openWindow)
            } label: {
                Label(tr(page.rawValue), systemImage: model.destination.parent == page ? "checkmark" : page.icon)
            }
            .disabled(!model.navigationEnabled)
        }
    }
}

private struct MenuControls: View {
    @Bindable var model: Workspace
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        Text(tr(model.connection.title))
        if model.connection.busy {
            Button(tr("Disconnect")) { model.connection.disconnect() }
                .disabled(model.connection.phase == .stopping)
        }
        if model.connection.phase == .blocked || model.connection.phase == .failed {
            Button(tr("Unlock Internet")) { model.connection.unlock() }
        }
        Divider()
        Picker(tr("Identity · %@", model.identity.name), selection: Binding(
            get: { model.identity.id },
            set: { if model.canNavigateNow { model.selectIdentity($0) } }
        )) {
            ForEach(model.preferences.identities) { identity in
                Text(identity.name).tag(identity.id)
            }
        }
        .disabled(!model.navigationEnabled || (model.connection.busy && !model.connection.active) || model.connection.switchingIdentity)
        Button(tr("Profile") + " · " + tr(model.identity.profile.policy.title)) {
            model.navigate(to: .profiles, using: openWindow)
        }
        .disabled(!model.navigationEnabled)
        Button(tr("New Identity…")) {
            guard model.canNavigateNow else { return }
            model.sheet = .identity
            openMainWindow()
        }
        .disabled(!model.navigationEnabled || model.connection.busy)
        Divider()
        Button(tr("Open Hide!")) { openMainWindow() }
        Divider()
        NavigationMenu(model: model)
    }

    private func openMainWindow() {
        openWindow(id: "main")
        NSApp.activate(ignoringOtherApps: true)
    }
}

extension Appearance {
    var scheme: ColorScheme? { self == .light ? .light : .dark }

    private var palette: (accent: Color, sidebar: Color, surface: Color) {
        func tone(_ rgb: Int) -> Color {
            Color(red: Double(rgb >> 16) / 255, green: Double((rgb >> 8) & 255) / 255,
                  blue: Double(rgb & 255) / 255)
        }
        switch self {
        case .system: return (tone(0xFF6B52), tone(0x141414), tone(0x0B0B0C))
        case .light:  return (tone(0x006657), tone(0xEDF2F1), tone(0xFCFCFC))
        case .dark:   return (tone(0x9CBFFF), tone(0x131A29), tone(0x0B101C))
        case .spring: return (tone(0x9BE5A1), tone(0x15251E), tone(0x0C1612))
        case .summer: return (tone(0xFFDB65), tone(0x123037), tone(0x091C21))
        case .autumn: return (tone(0xFFA665), tone(0x2F1E18), tone(0x1C1210))
        case .winter: return (tone(0x8DE4FF), tone(0x132538), tone(0x0A1525))
        }
    }

    var accent: Color { palette.accent }
    var sidebarSurface: Color { palette.sidebar }
    var surface: Color { palette.surface }
    var accentInk: Color { self == .light ? .white : Color(red: 0.04, green: 0.09, blue: 0.12) }
    var sidebarSelection: Color { accent.opacity(self == .light ? 0.11 : 0.16) }
}
