import Foundation
import Testing
@testable import HideTunnelLab

@Test func packetLabRoutesOnlyTheTwoTestAddresses() {
    let settings = PacketProbe.networkSettings()
    #expect(settings.tunnelRemoteAddress != PacketProbe.ipv4)
    #expect(settings.ipv4Settings?.includedRoutes?.map(\.destinationAddress) == [PacketProbe.ipv4])
    #expect(settings.ipv4Settings?.includedRoutes?.map(\.destinationSubnetMask) == ["255.255.255.255"])
    #expect(settings.ipv6Settings?.includedRoutes?.map(\.destinationAddress) == [PacketProbe.ipv6])
    #expect(settings.ipv6Settings?.includedRoutes?.map(\.destinationNetworkPrefixLength) == [128])
    #expect(settings.dnsSettings == nil)
    #expect(!PacketProbe.configuration().includeAllNetworks)
}

@Test func packetLabCountsOnlyExpectedUDPPayloads() {
    let payload = Array(PacketProbe.payload)
    let length = UInt8(payload.count + 8)
    let udp: [UInt8] = [0x11, 0x22, UInt8(PacketProbe.udpPort >> 8),
                        UInt8(truncatingIfNeeded: PacketProbe.udpPort), 0, length, 0, 0]

    var ipv4 = [UInt8](repeating: 0, count: 20)
    ipv4[0] = 0x45
    ipv4[3] = 20 + length
    ipv4[9] = 17
    ipv4.replaceSubrange(16..<20, with: [192, 0, 2, 14])
    var ipv6 = [UInt8](repeating: 0, count: 40)
    ipv6[0] = 0x60
    ipv6[5] = length
    ipv6[6] = 17
    ipv6.replaceSubrange(24..<40, with: [0x20, 1, 0x0d, 0xb8, 0, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x14])

    var counts = PacketProbe.Counts()
    counts.record(Data(ipv4 + udp + payload))
    counts.record(Data(ipv6 + udp + payload))
    counts.record(Data(ipv6 + udp))
    counts.record(Data(ipv4 + udp + payload.dropLast() + [0]))
    ipv4[7] = 1
    counts.record(Data(ipv4 + udp + payload))
    ipv6[39] = 0x15
    counts.record(Data(ipv6 + udp + payload))
    #expect(counts == PacketProbe.Counts(ipv4: 1, ipv6: 1))
}
