import SwiftUI
import UniformTypeIdentifiers

struct NativeTUNPreflightView: View {
    private enum Result {
        case idle, running, passed, failed(String)

        var description: String {
            switch self {
            case .idle: "Choose the pinned Mihomo binary to validate the initial blocking configuration."
            case .running: "Checking the binary and configuration…"
            case .passed: "Mihomo accepted the configuration. System routing is still unverified."
            case .failed(let reason): reason
            }
        }
    }

    @State private var choosingBinary = false
    @State private var binary: URL?
    @State private var result: Result = .idle

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Label("Mihomo configuration check", systemImage: "checkmark.shield").font(.headline)
            Text(result.description).font(.callout).foregroundStyle(.secondary)
            if case .running = result {
                Button("Cancel") {
                    binary = nil
                    result = .idle
                }
            } else {
                Button("Choose Mihomo binary…") { choosingBinary = true }
            }
        }
        .fileImporter(isPresented: $choosingBinary, allowedContentTypes: [.item]) { selection in
            if case .success(let url) = selection {
                binary = url
                result = .running
            }
        }
        .task(id: binary) {
            guard let binary else { return }
            let accessed = binary.startAccessingSecurityScopedResource()
            defer {
                if accessed { binary.stopAccessingSecurityScopedResource() }
                if !Task.isCancelled { self.binary = nil }
            }

            do {
                try await MihomoNativeTUNPreflight.validate(binary: binary)
                try Task.checkCancellation()
                result = .passed
            } catch {
                guard !Task.isCancelled else { return }
                result = .failed(message(for: error))
            }
        }
    }

    private func message(for error: Error) -> String {
        switch error {
        case MihomoPreflightError.unverifiedBinary:
            "Select the pinned Mihomo v1.19.35 Apple Silicon binary."
        case MihomoPreflightError.timedOut:
            "Mihomo did not finish the configuration check in time."
        case MihomoPreflightError.configurationRejected:
            "Mihomo rejected the initial blocking configuration."
        default:
            "The binary could not be opened or checked."
        }
    }
}
