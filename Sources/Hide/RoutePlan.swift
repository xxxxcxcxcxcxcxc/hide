import Foundation

enum Route: String, Encodable {
    case vpn = "Hide-VPN"
    case tor = "Hide-Tor"
    case torOverVPN = "Hide-Tor-Over-VPN"
    case block = "REJECT"
}

struct RoutePlan {
    let tcp: Route
    let udp: Route

    init(policy: Policy) {
        switch policy.tcp {
        case .vpn: tcp = .vpn
        case .tor: tcp = .tor
        case .chained: tcp = .torOverVPN
        }
        udp = policy.udp ? .vpn : .block
    }

    var rules: [String] {
        ["NETWORK,udp,\(udp.rawValue)", "NETWORK,tcp,\(tcp.rawValue)", "MATCH,REJECT"]
    }

    var requiredOutbounds: Set<Route> { Set([tcp, udp]).subtracting([.block]) }
}
