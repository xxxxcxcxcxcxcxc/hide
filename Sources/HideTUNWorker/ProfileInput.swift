import Darwin
import Foundation
import HideEngine

/// Only the unprivileged syntax checker accepts app-generated profiles.
/// The live worker always constructs its own settings from fixed inputs.
enum ProfileInput {
    private static func validProviders(_ raw: Any?) -> Bool {
        guard let raw else { return true }
        guard let providers = raw as? [String: [String: Any]], (1...512).contains(providers.count) else { return false }
        func allowedBehavior(_ key: String) -> String? {
            let suffix = key.hasSuffix("IPs") ? "IPs" : key.hasSuffix("Sites") ? "Sites" : nil
            guard let suffix else { return nil }
            let prefix = key.dropLast(suffix.count)
            if prefix != "Hide" {
                guard prefix.hasPrefix("HideProvider"), let index = Int(prefix.dropFirst("HideProvider".count)),
                      (0..<256).contains(index), prefix == "HideProvider\(index)" else { return nil }
            }
            return suffix == "IPs" ? "ipcidr" : "domain"
        }
        let providerMode = providers.keys.allSatisfy { $0.hasPrefix("HideProvider") }
        guard providerMode || Set(providers.keys).isSubset(of: ["HideIPs", "HideSites"]) else { return false }
        var total = 0
        return providers.allSatisfy { key, value in
            guard let behavior = allowedBehavior(key), Set(value.keys) == ["type", "behavior", "payload"],
                  value["type"] as? String == "inline", value["behavior"] as? String == behavior,
                  let items = value["payload"] as? [String], (1...500_000).contains(items.count) else { return false }
            total += items.count
            return total <= (providerMode ? 3000 : 500_000) &&
                items.allSatisfy { !$0.isEmpty && $0.utf8.count <= 255 && !$0.contains(",") }
        }
    }

    private static func validGroups(_ raw: Any?) -> Bool {
        guard let raw else { return true }
        guard let groups = raw as? [[String: Any]], groups.count == 1, let group = groups.first,
              Set(group.keys) == ["name", "type", "proxies", "url", "interval", "lazy", "expected-status",
                                  "timeout", "empty-fallback", "disable-udp"],
              group["name"] as? String == "Hide-Fallback", group["type"] as? String == "fallback",
              let members = group["proxies"] as? [String], Set(members).count == 2, members.count == 2,
              members.allSatisfy({ $0.hasPrefix("Hide-node-") && UUID(uuidString: String($0.dropFirst(10))) != nil }),
              let url = group["url"] as? String, url.utf8.count <= 2048,
              let parts = URLComponents(string: url), parts.scheme == "https", parts.host?.isEmpty == false,
              parts.user == nil, parts.password == nil, parts.fragment == nil,
              group["empty-fallback"] as? String == "REJECT", group["interval"] as? Int == 30,
              group["timeout"] as? Int == 5000, group["lazy"] as? Bool == false,
              group["expected-status"] as? Int == 204, group["disable-udp"] is Bool else { return false }
        return true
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
              Set(profile.keys).isSubset(of: ["mode", "allow-lan", "ipv6", "dns", "tun", "proxies", "rules", "rule-providers", "proxy-groups", "sniffer"]),
              profile["sniffer"] == nil || (profile["sniffer"] as? [String: Bool]) == ["enable": false],
              validGroups(profile["proxy-groups"]),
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
