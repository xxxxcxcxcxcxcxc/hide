import SwiftUI

struct TorOfflineCheckView: View {
    private enum Status {
        case ready
        case running
        case unavailable
        case passed(Date)
        case failed(Date)

        var title: String {
            switch self {
            case .ready: "Not tested"
            case .running: "Checking"
            case .unavailable: "Tor unavailable"
            case .passed: "Passed"
            case .failed: "Failed"
            }
        }

        var message: String {
            switch self {
            case .ready, .running: "Starts and stops a local Tor instance with networking disabled."
            case .unavailable: "Could not find Tor in a standard Homebrew installation."
            case .passed: "Tor reported that networking was disabled and the process shut down."
            case .failed: "Tor startup or cleanup could not be verified."
            }
        }

        var time: Date? {
            switch self {
            case .passed(let time), .failed(let time): time
            case .ready, .running, .unavailable: nil
            }
        }
    }

    @State private var status: Status = .ready
    @State private var request: UUID?

    var body: some View {
        VStack(alignment: .leading, spacing: 9) {
            LabeledContent("Tor process", value: status.title)
                .font(.headline)
            Text(status.message).font(.callout).foregroundStyle(.secondary)
            HStack {
                Button("Check offline") {
                    status = .running
                    request = UUID()
                }
                .disabled(request != nil)
                if request != nil {
                    ProgressView().controlSize(.small).accessibilityLabel("Checking Tor")
                }
                Spacer()
                if let time = status.time {
                    Text(time, format: .dateTime.hour().minute().second())
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
        }
        .task(id: request) {
            guard request != nil else { return }
            await check()
        }
    }

    private func check() async {
        defer { request = nil }
        guard let binary = homebrewTor() else {
            status = .unavailable
            return
        }
        do {
            try await TorDirectRuntime.runOfflineCheck(binary: binary)
            status = Task.isCancelled ? .ready : .passed(.now)
        } catch {
            status = Task.isCancelled ? .ready : .failed(.now)
        }
    }

    private func homebrewTor() -> URL? {
        for prefix in ["/opt/homebrew", "/usr/local"] {
            let binary = URL(fileURLWithPath: prefix + "/bin/tor").resolvingSymlinksInPath()
            if binary.path.hasPrefix(prefix + "/Cellar/tor/"),
               binary.lastPathComponent == "tor",
               FileManager.default.isExecutableFile(atPath: binary.path) {
                return binary
            }
        }
        return nil
    }
}
