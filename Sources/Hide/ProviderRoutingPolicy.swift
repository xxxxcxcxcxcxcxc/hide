import Foundation
import Yams
import HideEngine

/// A projection of explicit selectors. Targets are labels for user assignment,
/// never provider-supplied engine outbounds or network/file resources.
struct ProviderRoutingPolicy: Codable, Equatable, Sendable {
    struct Rule: Codable, Equatable, Sendable {
        let target: String
        var entries: [String]
    }

    static let maximumRules = 256
    static let maximumEntries = 3000
    private(set) var rules: [Rule] = []
    private(set) var omittedRules = 0
    // Named datasets are display-only. Provider URLs and actions never run.
    private(set) var geoTags: [String]?

    @MainActor var geoSummary: String {
        let entries = rules.flatMap(\.entries)
        let networks = entries.filter { $0.contains("/") }.count
        let labels = geoTags ?? []
        return tr("GeoIP %@ networks · GeoSite %@ domains", networks, entries.count - networks) +
            (labels.isEmpty ? "" : tr(" · %@ named lists", labels.count))
    }

    private mutating func recordGeoTag(_ value: String) {
        let parts = value.split(separator: ":", maxSplits: 1)
        guard parts.count == 2, ["geoip", "geosite"].contains(parts[0].lowercased()),
              parts[1].utf8.count <= 64,
              parts[1].utf8.allSatisfy({ (48...57).contains($0) || (65...90).contains($0) ||
                  (97...122).contains($0) || [45, 46, 64, 95].contains($0) }) else { return }
        let label = parts[0].uppercased() + ":" + String(parts[1])
        guard (geoTags?.count ?? 0) < 64, geoTags?.contains(label) != true else { return }
        if geoTags == nil { geoTags = [] }
        geoTags?.append(label)
    }

    var ruleCount: Int { rules.reduce(0) { $0 + $1.entries.count } }
    var targets: [String] {
        var seen = Set<String>()
        return rules.map(\.target).filter { seen.insert($0).inserted }
    }

    func validate() throws {
        guard rules.count <= Self.maximumRules, ruleCount <= Self.maximumEntries,
              targets.count <= 32, omittedRules >= 0, (geoTags?.count ?? 0) <= 64 else { throw GeoRoutes.Failure.tooLarge }
        for rule in rules {
            guard Self.validTarget(rule.target) else { throw GeoRoutes.Failure.invalidLine(1) }
            _ = try Self.checkedEntries(rule.entries)
        }
    }

    private static func validTarget(_ target: String) -> Bool {
        ImportedNode.normalizedName(target) == target
    }

    /// Use the same literal matcher validator as manually supplied GeoIP/GeoSite lists.
    private static func checkedEntries(_ entries: [String]) throws -> [String] {
        guard !entries.isEmpty, entries.count <= maximumEntries,
              entries.allSatisfy({ !$0.isEmpty && !$0.contains(",") && !$0.contains(where: \.isNewline) }) else {
            throw GeoRoutes.Failure.invalidLine(1)
        }
        let parsed = try GeoRoutes(data: Data(entries.joined(separator: "\n").utf8), serverID: nil)
        guard parsed.networks.count + parsed.domains.count == entries.count else { throw GeoRoutes.Failure.invalidLine(1) }
        return parsed.networks + parsed.domains
    }

    private mutating func add(entries: [String]?, target: String?) {
        guard let entries, let target, Self.validTarget(target),
              let checked = try? Self.checkedEntries(entries),
              ruleCount + checked.count <= Self.maximumEntries,
              targets.contains(target) || targets.count < 32 else { omittedRules += 1; return }
        if rules.last?.target == target {
            rules[rules.count - 1].entries += checked
        } else if rules.count < Self.maximumRules {
            rules.append(.init(target: target, entries: checked))
        } else { omittedRules += 1 }
    }

    static func mihomo(_ document: [String: Node]) -> Self? {
        guard let rawRules = document["rules"] else { return nil }
        var result = Self()
        guard case .sequence(let rules) = rawRules else { result.omittedRules = 1; return result }
        for (index, rule) in rules.enumerated() {
            guard let text = rule.string else { result.omittedRules += 1; continue }
            let fields = text.split(separator: ",", omittingEmptySubsequences: false)
                .map { $0.trimmingCharacters(in: .whitespaces) }
            if fields.first == "MATCH" {
                // The subscription's default and everything after it are outside the split list.
                result.omittedRules += rules.count - index
                break
            }
            guard fields.count >= 3, fields.count <= 4 else { result.omittedRules += 1; continue }
            let selector = fields[0], value = fields[1], target = fields[2]
            if selector == "GEOIP" || selector == "GEOSITE" { result.recordGeoTag(selector + ":" + value) }
            let acceptsOption = ["IP-CIDR", "IP-CIDR6", "RULE-SET"].contains(selector)
            guard fields.count == 3 || (acceptsOption && fields[3] == "no-resolve") else {
                result.omittedRules += 1; continue
            }
            let entries: [String]?
            switch selector {
            case "DOMAIN": entries = value.contains("/") || value.hasPrefix("+.") ? nil : [value]
            case "DOMAIN-SUFFIX": entries = value.contains("/") ? nil : ["+." + value]
            case "IP-CIDR": entries = value.contains(":") || !value.contains("/") ? nil : [value]
            case "IP-CIDR6": entries = !value.contains(":") || !value.contains("/") ? nil : [value]
            case "RULE-SET": entries = inlineProvider(named: value, in: document["rule-providers"])
            default: entries = nil
            }
            result.add(entries: entries, target: target)
        }
        return result
    }

    private static func inlineProvider(named name: String, in providers: Node?) -> [String]? {
        guard case .mapping(let all) = providers else { return nil }
        let matches = all.filter { $0.key.string == name }
        guard matches.count == 1, case .mapping(let fields) = matches[0].value else { return nil }
        var values = [String: Node]()
        for (key, value) in fields {
            guard let key = key.string, values[key] == nil else { return nil }
            values[key] = value
        }
        guard Set(values.keys).isSubset(of: ["type", "behavior", "payload", "format"]),
              values["type"]?.string == "inline", let behavior = values["behavior"]?.string,
              ["domain", "ipcidr"].contains(behavior), case .sequence(let payload) = values["payload"] else { return nil }
        let entries = payload.compactMap(\.string)
        guard entries.count == payload.count, entries.allSatisfy({ $0.contains("/") == (behavior == "ipcidr") }) else { return nil }
        return entries
    }

    /// Happ transports a JSON routing profile as a base64 link in the body
    /// or Routing response header. The supported selectors are reviewed locally.
    static func happ(_ link: String) -> Self? {
        let value = link.trimmingCharacters(in: .whitespacesAndNewlines)
        guard value.utf8.count <= MihomoImport.smallPayloadBytes else { return nil }
        if value == "happ://routing/off" {
            var result = Self()
            result.omittedRules = 1
            return result
        }
        let prefixes = ["happ://routing/add/", "happ://routing/onadd/"]
        guard let prefix = prefixes.first(where: { value.hasPrefix($0) }),
              let raw = String(value.dropFirst(prefix.count)).removingPercentEncoding else { return nil }
        let encoded = raw.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        let padded = encoded + String(repeating: "=", count: (4 - encoded.utf8.count % 4) % 4)
        guard let data = Data(base64Encoded: padded), data.count <= MihomoImport.smallPayloadBytes,
              let profile = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else { return nil }
        let defaultOrder = "block-direct-proxy"
        let order = (profile["RouteOrder"] as? String ?? defaultOrder).lowercased()
            .replacingOccurrences(of: "_", with: "-").split(separator: "-").map(String.init)
        let labels = ["block": "Block", "proxy": "Proxy", "direct": "Direct"]
        var result = Self()
        guard order.count == 3, Set(order) == Set(labels.keys) else {
            result.omittedRules = 1
            return result
        }
        for name in order {
            guard let label = labels[name] else { continue }
            for (field, isIP) in [(label + "Sites", false), (label + "Ip", true)] {
                guard let raw = profile[field] else { continue }
                guard let values = raw as? [String] else { result.omittedRules += 1; continue }
                for value in values {
                    result.recordGeoTag(value)
                    let entry = isIP ? literalIP(value) : literalDomain(value)
                    result.add(entries: entry.map { [$0] }, target: label.uppercased())
                }
            }
        }
        return result
    }

    private static func literalDomain(_ value: String) -> String? {
        if value.hasPrefix("full:") { return String(value.dropFirst(5)) }
        if value.hasPrefix("domain:") { return "+." + value.dropFirst(7) }
        return nil
    }

    private static func literalIP(_ value: String) -> String? {
        if value.contains("/") { return value }
        guard TransportRoute.isNumeric(value) else { return nil }
        return value + (value.contains(":") ? "/128" : "/32")
    }

    /// Different Xray configs have independent rule precedence. Adopt their
    /// shared routing only when all supplied rule arrays are identical.
    static func xray(_ configurations: [[String: Any]]) -> Self? {
        let arrays = configurations.compactMap { ($0["routing"] as? [String: Any])?["rules"] as? [[String: Any]] }
        guard let rules = arrays.first else { return nil }
        var result = Self()
        guard arrays.count == configurations.count,
              arrays.dropFirst().allSatisfy({ NSArray(array: $0).isEqual(to: rules) }) else {
            result.omittedRules = arrays.reduce(0) { $0 + $1.count }
            return result
        }
        for rule in rules {
            guard rule["type"] as? String == "field", let target = rule["outboundTag"] as? String,
                  Set(rule.keys).isSubset(of: ["type", "outboundTag", "domain", "ip"]) else {
                result.omittedRules += 1; continue
            }
            if let domains = rule["domain"] as? [String], rule["ip"] == nil {
                for domain in domains { result.recordGeoTag(domain) }
                let entries = domains.compactMap(literalDomain)
                result.add(entries: entries.count == domains.count ? entries : nil, target: target)
            } else if let addresses = rule["ip"] as? [String], rule["domain"] == nil {
                for address in addresses { result.recordGeoTag(address) }
                let entries = addresses.compactMap(literalIP)
                result.add(entries: entries.count == addresses.count ? entries : nil, target: target)
            } else { result.omittedRules += 1 }
        }
        return result
    }
}
