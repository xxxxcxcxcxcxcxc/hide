import Darwin
import Foundation
import HideEngine
import Testing

@Test func interfaceCounterParserReadsTheRequested64BitInterface() {
    var message = if_msghdr2()
    message.ifm_msglen = UInt16(MemoryLayout<if_msghdr2>.size)
    message.ifm_version = UInt8(RTM_VERSION)
    message.ifm_type = UInt8(RTM_IFINFO2)
    message.ifm_index = 17
    message.ifm_data.ifi_ibytes = 4_500_000_000
    message.ifm_data.ifi_obytes = 2_000_000_000
    let data = withUnsafeBytes(of: &message) { Data($0) }
    let counters = SystemPathObservation.parseCounters(data, index: 17)
    #expect(counters?.received == 4_500_000_000)
    #expect(counters?.sent == 2_000_000_000)
    #expect(SystemPathObservation.parseCounters(data, index: 18) == nil)
    #expect(SystemPathObservation.parseCounters(Data(data.dropLast()), index: 17) == nil)
}

@Test func kernelObservationReadsExistingInterfaceWithoutSendingTraffic() async throws {
    let index = if_nametoindex("lo0")
    #expect(index > 0)
    let observation = await SystemPathObservation.read(index: index)
    #expect(observation.counters != nil)
}
