import Darwin
import Foundation
import HideEngine

/// Only the unprivileged syntax checker accepts app-generated profiles.
/// The live worker always constructs its own settings from fixed inputs.
enum ProfileInput {
    static func read() throws -> Data {
        var info = stat()
        let limit = 512 * 1024
        guard geteuid() != 0, fstat(STDIN_FILENO, &info) == 0,
              info.st_mode & S_IFMT == S_IFREG, info.st_uid == geteuid(),
              info.st_mode & 0o077 == 0, info.st_nlink == 0,
              info.st_size > 0, info.st_size <= limit,
              let data = try FileHandle.standardInput.read(upToCount: limit + 1),
              data.count == info.st_size,
              let profile = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              Set(profile.keys).isSubset(of: ["mode", "allow-lan", "ipv6", "dns", "tun", "proxies", "rules"]),
              profile["mode"] as? String == "rule", profile["allow-lan"] as? Bool == false,
              profile["ipv6"] as? Bool == true,
              let tun = profile["tun"] as? [String: Any], tun["enable"] as? Bool == true,
              tun["route-address"] as? [String] == ["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"],
              let rules = profile["rules"] as? [String], rules.last == "MATCH,REJECT",
              rules.allSatisfy({ !$0.uppercased().contains("DIRECT") })
        else { throw WorkerFailure.invalidRequest }
        // The helper owns the requested routes. Check exactly what the unprivileged core receives.
        return try NativePacketEngine.configuration(profile: data)
    }
}
