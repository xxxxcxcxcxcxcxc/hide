using System.Net;
using System.Text;
using System.Text.Json.Serialization;

namespace Hide.Core;

public enum TcpRoute { Vpn, Tor, TorOverVpn }
public enum BridgeMode { Off, Automatic, Manual }
public enum ActionKind { Block, Vpn, TorOverVpn }
public enum Theme { Alias, Pearl, Midnight }
public enum Language { System, English, Russian }

public sealed class Workspace
{
    public List<Identity> Identities { get; init; } = [new() { Name = "Personal" }];
    public int Selected { get; set; }
    [JsonIgnore] public Identity Current => Identities[Selected];
    public Language Language { get; set; }
    public Theme Theme { get; set; }
    public bool Seasons { get; set; }
    public int Icon { get; set; }
    public bool Compact { get; set; }

    public void AddIdentity(string name)
    {
        name = name.Trim();
        if (name.Length is 0 or > 64 || name.Any(char.IsControl) ||
            Identities.Any(x => x.Name.Equals(name, StringComparison.OrdinalIgnoreCase)))
            throw new FormatException();
        Identities.Add(new() { Name = name });
        Selected = Identities.Count - 1;
    }
}

public sealed record Rule(string Destination, ActionKind Action);
public sealed class Identity
{
    public required string Name { get; set; }
    public TcpRoute Tcp { get; set; }
    public bool UdpVpn { get; set; } = true;
    public Guid? TcpServer { get; set; }
    public Guid? UdpServer { get; set; }
    public BridgeMode Bridges { get; set; } = BridgeMode.Automatic;
    public List<string> BridgeLines { get; set; } = [];
    public List<Server> Servers { get; init; } = [];
    public List<Rule> Rules { get; init; } = [];

    public void SetRule(string destination, ActionKind action)
    {
        string key = destination.Trim().ToLowerInvariant();
        if (IPAddress.TryParse(key, out var ip)) key = ip.ToString();
        else if (IPNetwork.TryParse(key, out var network)) key = network.ToString();
        else if (key.Length > 253 || !key.Contains('.') || Uri.CheckHostName(key) != UriHostNameType.Dns)
            throw new FormatException();
        Rules.RemoveAll(rule => rule.Destination == key);
        Rules.Add(new(key, action));
    }

    public void Remove(Server server)
    {
        if (TcpServer == server.Id) TcpServer = null;
        if (UdpServer == server.Id) UdpServer = null;
        Servers.Remove(server);
    }

    public int Import(string text)
    {
        if (Encoding.UTF8.GetByteCount(text) > MaxBytes) throw new FormatException();
        text = text.Trim();
        if (text.Length == 0) throw new FormatException();
        if (text[0] is not ('[' or '{') && !text.Contains("://", StringComparison.Ordinal))
        {
            var bytes = Convert.FromBase64String(text.Replace('-', '+').Replace('_', '/'));
            text = new UTF8Encoding(false, true).GetString(bytes);
        }
        text = text.Trim();
        if (text.StartsWith('[') || text.StartsWith('{')) text = Xray.Links(text);
        var seen = Servers.Select(s => s.Link).ToHashSet(StringComparer.Ordinal);
        var additions = new List<Server>();
        using var reader = new StringReader(text);
        int count = 0;
        while (reader.ReadLine() is { } line)
        {
            line = line.Trim();
            if (line.Length == 0) continue;
            if (++count > 512) throw new FormatException();
            if (seen.Add(line)) additions.Add(Server.Parse(line));
        }
        if (count == 0 || Servers.Count + additions.Count > 1024) throw new FormatException();
        Servers.AddRange(additions);
        return additions.Count;
    }
    public const int MaxBytes = 32 * 1024 * 1024;
}

public sealed class Server
{
    public Guid Id { get; init; } = Guid.NewGuid();
    public required string Link { get; init; }
    public required string Endpoint { get; init; }

    public static Server Parse(string link)
    {
        if (link.Length > 16384 || link.Any(char.IsWhiteSpace) || link.Any(char.IsControl)
            || !Uri.TryCreate(link, UriKind.Absolute, out var uri)
            || uri.Scheme is not ("vless" or "hy2" or "hysteria2")
            || uri.HostNameType is not (UriHostNameType.Dns or UriHostNameType.IPv4 or UriHostNameType.IPv6)
            || uri.Port < 1 || uri.UserInfo.Length == 0 || uri.AbsolutePath != "/"
            || (uri.Scheme == "vless" && !Guid.TryParseExact(uri.UserInfo, "D", out _)))
            throw new FormatException();
        return new() { Link = link, Endpoint = $"{uri.Scheme.ToUpperInvariant()}  ·  {uri.Host}:{uri.Port}" };
    }
}
