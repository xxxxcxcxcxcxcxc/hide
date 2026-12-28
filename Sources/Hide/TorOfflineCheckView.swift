import SwiftUI

struct TorOfflineCheckView: View {
    private enum Status {
        case ready
        case running
        case unavailable
        case passed(Date)
        case failed(Date)

        @MainActor var title: String {
            switch self {
            case .ready: tr("Not tested")
            case .running: tr("Checking")
            case .unavailable: tr("Tor unavailable")
            case .passed: tr("Passed")
            case .failed: tr("Failed")
            }
        }

        @MainActor var message: String {
            switch self {
            case .ready, .running: tr("Starts and stops a local Tor instance with networking disabled.")
            case .unavailable: tr("Bundled Tor is unavailable. A standard Homebrew installation also works.")
            case .passed: tr("Tor reported that networking was disabled and the process shut down.")
            case .failed: tr("Tor startup or cleanup could not be verified.")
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
            LabeledContent(tr("Tor process"), value: status.title)
                .font(.headline)
            Text(status.message).font(.callout).foregroundStyle(.secondary)
            HStack {
                Button(tr("Check offline")) {
                    status = .running
                    request = UUID()
                }
                .disabled(request != nil)
                if request != nil {
                    ProgressView().controlSize(.small).accessibilityLabel(tr("Checking Tor"))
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
        guard let binary = TorDirectRuntime.preferredTor() else {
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
}
