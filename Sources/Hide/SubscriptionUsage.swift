import Foundation

/// Values reported by the provider in the final Subscription-Userinfo header.
struct SubscriptionUsage: Codable, Equatable, Sendable {
    let upload: Int64?
    let download: Int64?
    let total: Int64?
    let expire: Int64?

    init?(header: String?) {
        guard let header, header.utf8.count <= 1024 else { return nil }
        var fields: [String: Int64] = [:]
        var seen = Set<String>()
        for field in header.split(separator: ";") {
            let pair = field.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            guard pair.count == 2 else { continue }
            let key = pair[0].trimmingCharacters(in: .whitespaces).lowercased()
            guard ["upload", "download", "total", "expire"].contains(key) else { continue }
            // Ambiguous duplicates are not reliable measurements.
            guard seen.insert(key).inserted else { fields[key] = nil; continue }
            let value = pair[1].trimmingCharacters(in: .whitespaces)
            guard !value.isEmpty, value.utf8.allSatisfy({ (48...57).contains($0) }),
                  let number = Int64(value), key != "expire" || number <= 253_402_300_799 else { continue }
            fields[key] = number
        }
        guard !fields.isEmpty else { return nil }
        upload = fields["upload"]
        download = fields["download"]
        total = fields["total"]
        expire = fields["expire"]
    }

    var remaining: Int64? {
        guard let total, total > 0, let upload, let download, upload >= 0, download >= 0 else { return nil }
        return max(0, max(0, total - upload) - download)
    }

    var expiresAt: Date? {
        guard let expire, (1...253_402_300_799).contains(expire) else { return nil }
        return Date(timeIntervalSince1970: TimeInterval(expire))
    }
}
