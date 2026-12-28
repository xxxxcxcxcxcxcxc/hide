import SwiftUI

@main
struct HideApp: App {
    @State private var model = Workspace()
    @Environment(\.openWindow) private var openWindow

    var body: some Scene {
        Window("Hide!", id: "main") {
            WorkspaceView(model: model)
                .preferredColorScheme(model.preferences.appearance.scheme)
                .onChange(of: model.preferences.dockIcon, initial: true) {
                    NSApp.applicationIconImage = (model.preferences.dockIcon ?? .alias).image
                }
                .task { await model.unlockKeychain() }
                .task(id: model.keychainAccess) {
                    if model.keychainAccess == .ready { await model.connection.authorizeStartup() }
                }
        }
        .defaultSize(width: 1050, height: 690)
        .commands {
            CommandGroup(replacing: .appSettings) {
                Button("Settings…") {
                    model.destination = .settings
                    openWindow(id: "main")
                }
                .keyboardShortcut(",", modifiers: .command)
                .disabled(model.keychainAccess != .ready || model.removingIdentity ||
                          model.sheet != nil || model.connectionSheet != nil)
            }
            CommandGroup(after: .newItem) {
                Button("New Identity") { model.sheet = .identity }
                    .disabled(model.keychainAccess != .ready || model.connection.busy || model.removingIdentity)
                    .keyboardShortcut("i", modifiers: [.command, .shift])
            }
        }

        MenuBarExtra("Hide!", systemImage: "point.3.connected.trianglepath.dotted") {
            MenuControls(model: model)
        }
    }
}

private struct MenuControls: View {
    @Bindable var model: Workspace
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        Text(model.connection.title)
        if model.connection.busy {
            Button("Disconnect") { model.connection.disconnect() }
                .disabled(model.connection.phase == .stopping)
        }
        if model.connection.phase == .blocked || model.connection.phase == .failed {
            Button("Unlock Internet") { model.connection.unlock() }
        }
        Picker("Identity", selection: model.identityBinding) {
            ForEach(model.preferences.identities) { identity in
                Text(identity.name).tag(identity.id)
            }
        }
        .disabled(model.keychainAccess != .ready || model.removingIdentity || (model.connection.busy && !model.connection.active) || model.connection.switchingIdentity)
        Button("New Identity…") {
            model.sheet = .identity
            openMainWindow()
        }
        .disabled(model.keychainAccess != .ready || model.connection.busy || model.removingIdentity)
        Divider()
        Button("Open Hide!") { openMainWindow() }
    }

    private func openMainWindow() {
        openWindow(id: "main")
        NSApp.activate(ignoringOtherApps: true)
    }
}

extension Appearance {
    var scheme: ColorScheme? {
        switch self {
        case .system: .dark
        case .light: .light
        case .dark: .dark
        }
    }

    var accent: Color {
        switch self {
        case .system: Color(red: 1.0, green: 0.42, blue: 0.32)
        case .light: Color(red: 0.00, green: 0.40, blue: 0.34)
        case .dark: Color(red: 0.61, green: 0.75, blue: 1.00)
        }
    }

    var accentInk: Color { self == .light ? .white : Color(red: 0.04, green: 0.09, blue: 0.12) }
    var sidebarSelection: Color { accent.opacity(self == .light ? 0.11 : 0.16) }
    var sidebarSurface: Color {
        switch self {
        case .system: Color(red: 0.079, green: 0.077, blue: 0.077)
        case .light: Color(red: 0.93, green: 0.95, blue: 0.945)
        case .dark: Color(red: 0.075, green: 0.10, blue: 0.16)
        }
    }
    var surface: Color {
        switch self {
        case .system: Color(red: 0.043, green: 0.043, blue: 0.047)
        case .light: Color(red: 0.987, green: 0.99, blue: 0.988)
        case .dark: Color(red: 0.045, green: 0.063, blue: 0.108)
        }
    }
}
