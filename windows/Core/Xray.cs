using System.Text.Json;

namespace Hide.Core;

// Project only the supported outbound fields. Never import listeners, DNS or routing.
internal static class Xray
{
    public static string Links(string json)
    {
        try
        {
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            var links = new HashSet<string>();
            if (root.ValueKind == JsonValueKind.Array)
            {
                if (root.GetArrayLength() > 512) throw new FormatException();
                foreach (var config in root.EnumerateArray()) Read(config, links);
            }
            else Read(root, links);
            return string.Join('\n', links);
        }
        catch (Exception e) when (e is JsonException or InvalidOperationException or KeyNotFoundException)
        {
            throw new FormatException();
        }
    }

    private static string? Field(JsonElement node, string name) =>
        node.TryGetProperty(name, out var field) ? field.GetString() : null;

    private static void Read(JsonElement config, HashSet<string> links)
    {
        foreach (var outbound in config.GetProperty("outbounds").EnumerateArray())
        {
            if (Field(outbound, "protocol") != "vless") continue;
            var stream = outbound.GetProperty("streamSettings");
            string? security = Field(stream, "security");
            if (Field(stream, "network") is not (null or "tcp" or "raw") || security is not ("tls" or "reality"))
                throw new FormatException();
            var fields = new Dictionary<string,string?> { ["security"] = security, ["type"] = "tcp" };
            if (stream.TryGetProperty(security + "Settings", out var tls))
            {
                if (tls.TryGetProperty("allowInsecure", out var insecure) && insecure.GetBoolean()) throw new FormatException();
                fields["sni"] = Field(tls, "serverName");
                fields["fp"] = Field(tls, "fingerprint");
                fields["pbk"] = Field(tls, "publicKey");
                fields["sid"] = Field(tls, "shortId");
                if (tls.TryGetProperty("alpn", out var alpn))
                    fields["alpn"] = string.Join(',', alpn.EnumerateArray().Select(a => a.GetString()));
            }
            if (security == "reality" && string.IsNullOrEmpty(fields.GetValueOrDefault("pbk"))) throw new FormatException();
            var settings = outbound.GetProperty("settings");
            if (settings.TryGetProperty("vnext", out var servers))
            {
                foreach (var server in servers.EnumerateArray())
                foreach (var user in server.GetProperty("users").EnumerateArray()) Add(server, user);
            }
            else Add(settings, settings);

            void Add(JsonElement server, JsonElement user)
            {
                var host = Field(server, "address");
                if (Uri.CheckHostName(host) is UriHostNameType.Unknown or UriHostNameType.Basic ||
                    !Guid.TryParseExact(Field(user, "id"), "D", out var id) || id == Guid.Empty)
                    throw new FormatException();
                if (Uri.CheckHostName(host) == UriHostNameType.IPv6) host = "[" + host!.Trim('[', ']') + "]";
                if (Field(user, "encryption") is not (null or "none")) throw new FormatException();
                int port = server.GetProperty("port").GetInt32();
                fields["flow"] = Field(user, "flow");
                string query = string.Join('&', fields.Where(p => p.Value != null).Select(p => p.Key + "=" + Uri.EscapeDataString(p.Value!)));
                var link = $"vless://{id}@{host}:{port}?{query}";
                if (link.Length > 16384) throw new FormatException();
                links.Add(link);
                if (links.Count > 512) throw new FormatException();
            }
        }
    }
}
