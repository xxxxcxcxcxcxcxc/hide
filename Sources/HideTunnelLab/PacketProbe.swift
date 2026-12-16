import Foundation
import NetworkExtension

struct PacketProbe {
    static let providerID = "org.hideclient.packetlab.provider"
    static let providerMode = "hide-packet-lab"
    static let ipv4 = "192.0.2.14"
    static let ipv6 = "2001:db8:14::14"
    static let udpPort: UInt16 = 48_406
    static let payload = Data("Hide TCP/IP lab".utf8)
    static let request = Data("hide-packet-lab-counts".utf8)
    private static let v4Address: [UInt8] = [192, 0, 2, 14]
    private static let v6Address: [UInt8] = [0x20, 1, 0x0d, 0xb8, 0, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x14]

    struct Counts: Codable, Equatable {
        var ipv4 = 0
        var ipv6 = 0

        mutating func record(_ packet: Data) {
            switch PacketProbe.family(in: packet) {
            case 4: ipv4 += 1
            case 6: ipv6 += 1
            default: break
            }
        }
    }

    static func networkSettings() -> NEPacketTunnelNetworkSettings {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "198.51.100.14")
        let v4 = NEIPv4Settings(addresses: ["192.0.2.13"], subnetMasks: ["255.255.255.255"])
        v4.includedRoutes = [NEIPv4Route(destinationAddress: ipv4, subnetMask: "255.255.255.255")]
        settings.ipv4Settings = v4
        let v6 = NEIPv6Settings(addresses: ["2001:db8:14::13"], networkPrefixLengths: [128])
        v6.includedRoutes = [NEIPv6Route(destinationAddress: ipv6, networkPrefixLength: 128)]
        settings.ipv6Settings = v6
        settings.mtu = 1380
        return settings
    }

    static func configuration() -> NETunnelProviderProtocol {
        let config = NETunnelProviderProtocol()
        config.providerBundleIdentifier = providerID
        config.providerConfiguration = ["mode": providerMode]
        config.serverAddress = "Hide! Packet Lab"
        config.includeAllNetworks = false
        return config
    }

    private static func family(in packet: Data) -> Int? {
        guard let version = packet.first.map({ $0 >> 4 }) else { return nil }
        return packet.withUnsafeBytes { bytes in
            let udpOffset: Int
            switch version {
            case 4:
                guard bytes.count >= 20, bytes[9] == 17, bytes[16..<20].elementsEqual(v4Address) else { return nil }
                let totalLength = Int(bytes[2]) << 8 | Int(bytes[3])
                guard totalLength == bytes.count else { return nil }
                udpOffset = Int(bytes[0] & 15) * 4
                guard udpOffset >= 20, bytes[6] & 0x3f == 0, bytes[7] == 0 else { return nil }
            case 6:
                guard bytes.count >= 40, bytes[6] == 17, bytes[24..<40].elementsEqual(v6Address) else { return nil }
                let payloadLength = Int(bytes[4]) << 8 | Int(bytes[5])
                guard payloadLength == bytes.count - 40 else { return nil }
                udpOffset = 40
            default:
                return nil
            }
            guard bytes.count == udpOffset + 8 + payload.count else { return nil }
            let dest = UInt16(bytes[udpOffset + 2]) << 8 | UInt16(bytes[udpOffset + 3])
            let length = Int(bytes[udpOffset + 4]) << 8 | Int(bytes[udpOffset + 5])
            guard dest == udpPort, length == 8 + payload.count,
                  bytes[(udpOffset + 8)...].elementsEqual(payload) else { return nil }
            return Int(version)
        }
    }
}
