import Foundation
import Testing
@testable import Hide

@Test func xraySubscriptionImportsFlatRealityAndDeduplicates() throws {
    let flat = """
    {"remarks":"Example profile","inbounds":[{"listen":"0.0.0.0","port":1080}],
     "routing":{"rules":[{"outboundTag":"direct"}]},
     "outbounds":[
        {"tag":"Example node","protocol":"vless",
         "settings":{"address":"relay.example","port":443,"id":"8fa00acf-56a2-42d2-8e90-27720be0f052","encryption":"none","flow":"xtls-rprx-vision"},
         "streamSettings":{"network":"tcp","security":"reality","tcpSettings":{},"sockopt":{"mark":123},"realitySettings":{"serverName":"relay.example","publicKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","shortId":"1234abcd","fingerprint":"chrome"}}},
        {"tag":"direct","protocol":"freedom"}]}
    """
    let duplicate = flat.replacingOccurrences(of: "Example node", with: "Other label")
    let result = try #require(try XraySubscription.decodeIfPresent(Data("[\(flat),\(duplicate)]".utf8)))
    #expect(result.nodes.count == 1)
    #expect(result.nodes[0].kind == .vless)
    #expect(result.nodes[0].supportsUDP)
    #expect(result.nodes[0].options["packet-encoding"] == .text("xudp"))
    #expect(result.nodes[0].name == "Example profile")
    #expect(result.nodes[0].sourceTag == "Example node")
    #expect(result.nodes[0].options["flow"] == .text("xtls-rprx-vision"))
    #expect(result.nodes[0].options["reality-opts"] == .group([
        "public-key": .text("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"), "short-id": .text("1234abcd")
    ]))
    #expect(result.nodes[0].options["sockopt"] == nil)
    #expect(result.rejected == 0)
    #expect(result.omittedSections > 0)
}

@Test func xrayProviderTitlesSurviveRefreshWithoutChangingRouteIDs() throws {
    let source = """
    {"remarks":"🇩🇪 Germany · Frankfurt Premium",
     "outbounds":[{"protocol":"vless","tag":"unlim-x-2",
       "settings":{"address":"192.0.2.14","port":443,"id":"8fa00acf-56a2-42d2-8e90-27720be0f052"},
       "streamSettings":{"network":"tcp","security":"tls"}}]}
    """
    let imported = try #require(try XraySubscription.decodeIfPresent(Data(source.utf8))?.nodes.first)
    #expect(imported.name == "🇩🇪 Germany · Frankfurt Premium")
    #expect(imported.sourceTag == "unlim-x-2")
    var old = imported
    old.id = UUID()
    old.name = "unlim-x-2"
    old.sourceTag = nil
    old.options["udp"] = .flag(false)
    let stored = try JSONDecoder().decode(ImportedNode.self, from: JSONEncoder().encode(old))
    for replace in [false, true] {
        let merged = try ImportedNode.merging([stored], with: [imported], replace: replace)
        #expect(merged.count == 1)
        #expect(merged.first?.id == old.id)
        #expect(merged.first?.name == imported.name)
        #expect(merged.first?.sourceTag == "unlim-x-2")
        #expect(merged.first?.supportsUDP == false)
    }
    var config = try #require(JSONSerialization.jsonObject(with: Data(source.utf8)) as? [String: Any])
    let outbounds = try #require(config["outbounds"] as? [[String: Any]])
    var second = try #require(outbounds.first)
    var settings = try #require(second["settings"] as? [String: Any])
    settings["address"] = "192.0.2.15"
    second["settings"] = settings
    second["tag"] = "other"
    config["outbounds"] = outbounds + [second]
    let nodes = try #require(try XraySubscription.decodeIfPresent(JSONSerialization.data(withJSONObject: config))).nodes
    #expect(nodes.map(\.name) == [imported.name + " · 1", imported.name + " · 2"])
}

@Test func xraySubscriptionImportsStandardVnextUsersAndRejectsUnsafeTLS() throws {
    let source = """
    {"outbounds":[
        {"protocol":"vless","tag":"TLS websocket",
         "settings":{"vnext":[{"address":"relay.example","port":443,"users":[{"id":"8fa00acf-56a2-42d2-8e90-27720be0f052","encryption":"none"}]}]},
         "streamSettings":{"network":"ws","security":"tls","tlsSettings":{"serverName":"relay.example","allowInsecure":false},"wsSettings":{"path":"/ws"}}},
        {"protocol":"vless","tag":"Unsafe TLS",
         "settings":{"address":"bad.example","port":443,"id":"8fa00acf-56a2-42d2-8e90-27720be0f052"},
         "streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"allowInsecure":true}}}]}
    """
    let result = try #require(try XraySubscription.decodeIfPresent(Data(source.utf8)))
    #expect(result.nodes.count == 1)
    #expect(result.nodes.first?.options["ws-opts"] == .group(["path": .text("/ws")]))
    #expect(result.rejected == 1)
}

@Test func xraySubscriptionRecognizesDeviceBindingPlaceholders() throws {
    let source = """
    [{"remarks":"Enable device binding","outbounds":[{"protocol":"vless",
      "settings":{"address":"0.0.0.0","port":1,"id":"00000000-0000-0000-0000-000000000000","encryption":"none"},
      "streamSettings":{"network":"tcp","security":"none"}}]}]
    """
    #expect(throws: XraySubscription.Failure.deviceBindingRequired) {
        try XraySubscription.decodeIfPresent(Data(source.utf8))
    }
    #expect(try XraySubscription.decodeIfPresent(Data("proxies: []".utf8)) == nil)
}

@Test func xraySubscriptionImportsALPNHostAndBasicXHTTP() throws {
    let source = """
    {"outbounds":[
        {"protocol":"vless","tag":"XHTTP",
         "settings":{"address":"xhttp.example","port":443,"id":"8fa00acf-56a2-42d2-8e90-27720be0f052"},
         "streamSettings":{"network":"xhttp","security":"tls","tlsSettings":{"alpn":["h2"]},"xhttpSettings":{"host":"xhttp.example","path":"/xhttp","mode":"stream-up"}}},
        {"protocol":"vless","tag":"TCP",
         "settings":{"address":"tcp.example","port":443,"id":"8fa00acf-56a2-42d2-8e90-27720be0f052"},
         "streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"alpn":["http/1.1"]}}},
        {"protocol":"vless","tag":"WebSocket",
         "settings":{"address":"ws.example","port":443,"id":"8fa00acf-56a2-42d2-8e90-27720be0f052"},
         "streamSettings":{"network":"ws","security":"tls","tlsSettings":{"alpn":["http/1.1"]},"wsSettings":{"path":"/ws","headers":{"host":"front.example"}}}},
        {"protocol":"vless","tag":"Unsupported extra",
         "settings":{"address":"xhttp.example","port":443,"id":"8fa00acf-56a2-42d2-8e90-27720be0f052"},
         "streamSettings":{"network":"xhttp","security":"tls","xhttpSettings":{"path":"/xhttp","mode":"packet-up","extra":{"xPaddingBytes":"100-1000"}}}},
        {"protocol":"vless","tag":"Unsupported header",
         "settings":{"address":"ws.example","port":443,"id":"8fa00acf-56a2-42d2-8e90-27720be0f052"},
         "streamSettings":{"network":"ws","security":"tls","wsSettings":{"headers":{"Authorization":"synthetic"}}}}]}
    """
    let result = try #require(try XraySubscription.decodeIfPresent(Data(source.utf8)))
    #expect(result.nodes.count == 3)
    #expect(result.rejected == 2)
    let xhttp = try #require(result.nodes.first(where: { $0.name == "XHTTP" }))
    #expect(xhttp.options["network"] == .text("xhttp"))
    #expect(xhttp.options["alpn"] == .list(["h2"]))
    #expect(xhttp.options["xhttp-opts"] == .group(["host": .text("xhttp.example"), "path": .text("/xhttp"), "mode": .text("stream-up")]))
    let tcp = try #require(result.nodes.first(where: { $0.name == "TCP" }))
    #expect(tcp.options["alpn"] == .list(["http/1.1"]))
    let ws = try #require(result.nodes.first(where: { $0.name == "WebSocket" }))
    #expect(ws.options["alpn"] == .list(["http/1.1"]))
    #expect(ws.options["ws-opts"] == .group(["path": .text("/ws"), "headers": .group(["Host": .text("front.example")])]))
}
