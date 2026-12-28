using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Web;
using Map = System.Collections.Generic.Dictionary<string, object>;

namespace Hide.Core;

public sealed record Carrier(string Name, Server Node, IPAddress Address, int Port);
public sealed class TunnelPlan
{
    public const string Device = "HideTunnel";
    public List<Carrier> Carriers { get; } = [];
    public required string Config { get; init; }
    public required bool UseTor { get; init; }
    public required bool ViaVpn { get; init; }

    public static async Task<TunnelPlan> Create(Identity profile, int torPort, int entryPort, string secret,
        IReadOnlyList<IPAddress> bridges, CancellationToken ct)
    {
        var nodes = new List<Carrier>();
        var proxies = new List<Map>();
        var rules = new List<string>();
        async Task<string> Add(Guid? pin)
        {
            var node = pin == null ? profile.Servers.FirstOrDefault() : profile.Servers.Find(s => s.Id == pin);
            if (node == null) throw new InvalidOperationException("VPN server required");
            var existing = nodes.Find(c => c.Node.Id == node.Id);
            if (existing != null) return existing.Name;
            var link = new Uri(Server.Parse(node.Link).Link);
            var ip = IPAddress.TryParse(link.DnsSafeHost, out var literal) ? literal :
                (await Dns.GetHostAddressesAsync(link.DnsSafeHost, AddressFamily.InterNetwork, ct)).First();
            if (ip.AddressFamily != AddressFamily.InterNetwork || IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any))
                throw new FormatException();
            var name = $"VPN-{nodes.Count + 1}";
            proxies.Add(Proxy(name, link, ip));
            nodes.Add(new(name, node, ip, link.Port));
            return name;
        }

        bool viaVpn = profile.Tcp == TcpRoute.TorOverVpn || profile.Rules.Any(r => r.Action == ActionKind.TorOverVpn);
        bool useTor = profile.Tcp != TcpRoute.Vpn || viaVpn;
        // One Tor process has one entry policy. Never substitute the wrong entry path.
        if (profile.Tcp == TcpRoute.Tor && (viaVpn || bridges.Count == 0)) throw new FormatException();
        var tcp = profile.Tcp == TcpRoute.Tor ? null : await Add(profile.TcpServer);
        var udp = profile.UdpVpn ? await Add(profile.UdpServer) : "REJECT";
        if (useTor)
            proxies.Add(new() { ["type"]="socks5",["name"]="Tor",["server"]="127.0.0.1",["port"]=torPort,["udp"]=false });
        if (!profile.UdpVpn) rules.Add("NETWORK,UDP,REJECT");
        foreach (var rule in profile.Rules.OrderBy(r => r.Action == ActionKind.Block ? 0 : 1))
        {
            string target = rule.Destination;
            if (target.Contains(',') || target.Any(char.IsControl)) throw new FormatException();
            if (IPAddress.TryParse(target, out var ip)) target += ip.AddressFamily == AddressFamily.InterNetwork ? "/32" : "/128";
            bool cidr = IPNetwork.TryParse(target, out var network);
            if (!cidr && Uri.CheckHostName(target) != UriHostNameType.Dns) throw new FormatException();
            string kind = cidr ? (network.BaseAddress.AddressFamily == AddressFamily.InterNetwork ? "IP-CIDR" : "IP-CIDR6") : "DOMAIN-SUFFIX";
            string to = rule.Action switch {
                ActionKind.Block => "REJECT", ActionKind.TorOverVpn => "Tor", ActionKind.Vpn => await Add(profile.TcpServer),
                _ => throw new FormatException() };
            if (to == "Tor" && profile.UdpVpn)
                rules.Add($"AND,((NETWORK,UDP),({kind},{target})),REJECT");
            rules.Add($"{kind},{target},{to}" + (cidr ? ",no-resolve" : ""));
        }
        string route = profile.Tcp == TcpRoute.Vpn ? tcp! : "Tor";
        rules.AddRange([$"NETWORK,UDP,{udp}", $"NETWORK,TCP,{route}", "MATCH,REJECT"]);
        var tun = new Map {
            ["enable"]=true, ["device"]=Device, ["stack"]="gvisor", ["mtu"]=1380,
            ["auto-route"]=true, ["strict-route"]=true, ["auto-detect-interface"]=true,
            ["dns-hijack"]=new[]{"any:53","tcp://any:53"}
        };
        if (bridges.Count != 0) tun["route-exclude-address"] = bridges.Select(a => a + "/32").ToArray();
        var config = new Map {
            ["mode"]="rule", ["log-level"]="silent", ["allow-lan"]=false, ["ipv6"]=false,
            ["tun"]=tun, ["proxies"]=proxies, ["rules"]=rules,
            ["dns"]=new Map { ["enable"]=true, ["ipv6"]=false, ["enhanced-mode"]="fake-ip",
                ["fake-ip-range"]="198.18.0.1/16", ["nameserver"]=new[]{"https://1.1.1.1/dns-query#" + route} }
        };
        if (viaVpn)
            config["listeners"]=new[]{new { name="TorEntry", type="socks", listen="127.0.0.1", port=entryPort,
                udp=false, proxy=tcp, users=new[]{new {username="hide",password=secret}} }};
        var plan = new TunnelPlan { Config=JsonSerializer.Serialize(config), UseTor=useTor, ViaVpn=viaVpn };
        plan.Carriers.AddRange(nodes);
        return plan;
    }

    private static Map Proxy(string name, Uri uri, IPAddress address)
    {
        var q = HttpUtility.ParseQueryString(uri.Query);
        string host = q["sni"] ?? uri.DnsSafeHost;
        if (q["insecure"] == "1" || q["allowInsecure"] == "1") throw new FormatException();
        var node = new Map { ["name"]=name, ["server"]=address.ToString(), ["port"]=uri.Port, ["udp"]=true };
        if (uri.Scheme != "vless")
        {
            node["type"]="hysteria2"; node["password"]=Uri.UnescapeDataString(uri.UserInfo); node["sni"]=host;
            if (q["obfs"] is { } obfs) {
                if (obfs != "salamander") throw new FormatException();
                node["obfs"]=obfs;
                node["obfs-password"]=q["obfs-password"] ?? throw new FormatException();
            }
            return node;
        }
        if (q["security"] is not ("tls" or "reality") || q["encryption"] is not (null or "none")) throw new FormatException();
        node["type"]="vless"; node["tls"]=true; node["servername"]=host; node["uuid"]=uri.UserInfo;
        node["client-fingerprint"]=q["fp"] ?? "chrome";
        if (q["flow"] is {Length:>0} flow) node["flow"]=flow;
        if (q["alpn"] is { } alpn) node["alpn"]=alpn.Split(',');
        if (q["security"]=="reality")
            node["reality-opts"]=new Map { ["public-key"]=q["pbk"] ?? throw new FormatException(), ["short-id"]=q["sid"] ?? "" };
        switch (q["type"]) {
            case "ws":
                node["network"]="ws";
                node["ws-opts"]=new { path=q["path"] ?? "/",headers=new {Host=q["host"] ?? host} }; break;
            case "grpc":
                node["network"]="grpc";
                node["grpc-opts"]=new Map { ["grpc-service-name"]=q["serviceName"] ?? "" }; break;
            case null or "tcp" or "raw": break;
            default: throw new FormatException();
        }
        return node;
    }
}
