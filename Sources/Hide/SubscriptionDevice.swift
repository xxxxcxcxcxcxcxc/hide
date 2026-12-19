import Foundation

/// One installation identifier, independent of subscription profiles and hardware serial numbers.
struct SubscriptionDevice: Sendable {
    let identifier: String
    static let userAgent = "Happ/1.0 Hide/0.4"
    private static let key = "subscriptionDeviceID"

    init(identifier: String) throws {
        guard identifier.utf8.count == 32, identifier.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) else {
            throw SubscriptionDownloadError.failed
        }
        self.identifier = identifier
    }

    @MainActor static func current() throws -> Self {
        guard let defaults = UserDefaults(suiteName: "org.hideclient.preview") else { throw SubscriptionDownloadError.failed }
        if let existing = defaults.string(forKey: key) { return try Self(identifier: existing) }
        let identifier = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
        defaults.set(identifier, forKey: key)
        return try Self(identifier: identifier)
    }

    var headers: [String: String] {
        let version = ProcessInfo.processInfo.operatingSystemVersion
        return ["X-HWID": identifier, "X-Device-OS": "macOS",
                "X-Ver-OS": "\(version.majorVersion).\(version.minorVersion).\(version.patchVersion)", "X-Device-Model": "Mac"]
    }
}
