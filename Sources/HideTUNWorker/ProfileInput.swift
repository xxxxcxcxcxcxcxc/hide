import Darwin
import Foundation
import HideEngine

/// Only the unprivileged syntax checker accepts app-generated profiles.
/// The live worker always constructs its own settings from fixed inputs.
enum ProfileInput {
    private static func validProviders(_ raw: Any?) -> Bool {
        guard let raw else { return true }
        guard let providers = raw as? [String: [String: Any]], (1...2).contains(providers.count) else { return false }
        let supported = ["HideIPs": "ipcidr", "HideSites": "domain"]
        return providers.allSatisfy { key, value in
            guard let behavior = supported[key], Set(value.keys) == ["type", "behavior", "payload"],
                  value["type"] as? String == "inline", value["behavior"] as? String == behavior,
                  let items = value["payload"] as? [String], (1...500_000).contains(items.count) else { return false }
            return items.allSatisfy { !$0.isEmpty && $0.utf8.count <= 255 && !$0.contains(",") }
        }
    }

    static func read() throws -> Data {
        var info = stat()
        let limit = 16 * 1024 * 1024
        guard geteuid() != 0, fstat(STDIN_FILENO, &info) == 0,
              info.st_mode & S_IFMT == S_IFREG, info.st_uid == geteuid(),
              info.st_mode & 0o077 == 0, info.st_nlink == 0,
              info.st_size > 0, info.st_size <= limit,
              let data = try FileHandle.standardInput.read(upToCount: limit + 1),
              data.count == info.st_size,
              let profile = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              Set(profile.keys).isSubset(of: ["mode", "allow-lan", "ipv6", "dns", "tun", "proxies", "rules", "rule-providers"]),
              validProviders(profile["rule-providers"]),
              profile["mode"] as? String == "rule", profile["allow-lan"] as? Bool == false,
              profile["ipv6"] as? Bool == true,
              let tun = profile["tun"] as? [String: Any], tun["enable"] as? Bool == true,
              tun["route-address"] as? [String] == SystemRoutes.prefixes,
              let rules = profile["rules"] as? [String], rules.last == "MATCH,REJECT",
              rules.allSatisfy({ !$0.uppercased().contains("DIRECT") })
        else { throw WorkerFailure.invalidRequest }
        // The helper owns the requested routes. Check exactly what the unprivileged core receives.
        return try NativePacketEngine.configuration(profile: data)
    }
}
