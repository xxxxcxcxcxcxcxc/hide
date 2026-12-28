using System.Text;
using System.Text.Json;
using Hide.Core;

int passed = 0;
void Check(bool value)
{
    if (!value) throw new Exception($"Check {passed + 1} failed.");
    passed++;
}
void Reject(Action action)
{
    try { action(); }
    catch (FormatException) { passed++; return; }
    throw new Exception($"Expected rejection in check {passed + 1}.");
}
var state = new Workspace();
var profile = state.Current;
const string first = "vless://00000000-0000-4000-8000-000000000001@192.0.2.1:443?security=tls#Alpha";
const string second = "hy2://example@[2001:db8::1]:443#Bravo";
Check(profile.Import(first) == 1);
Check(profile.Import(Convert.ToBase64String(Encoding.UTF8.GetBytes($"{first}\r\n{second}"))) == 1);
Check(!profile.Servers[1].Endpoint.Contains("example"));
Reject(() => profile.Import("hy2://example@example.org:443\nhttp://example.org/"));
Check(profile.Servers.Count == 2);
Reject(() => profile.Import("vless://invalid@192.0.2.1:443"));
Reject(() => profile.Import("hy2://example@192.0.2.1:0"));
Reject(() => profile.Import(new string('A', Identity.MaxBytes + 1)));
string Batch(int start, int count) => string.Join('\n', Enumerable.Range(start, count).Select(n => $"hy2://sample@192.0.2.1:{n}"));
Reject(() => profile.Import(Batch(100, 513)));
Check(profile.Import(Batch(100, 512)) == 512);
Check(profile.Import(Batch(612, 510)) == 510);
Reject(() => profile.Import(Batch(1122, 1)));
profile.SetRule("Example.org", ActionKind.Vpn);
profile.SetRule("example.org", ActionKind.Block);
Check(profile.Rules.Single().Action == ActionKind.Block);
profile.SetRule("2001:db8::/32", ActionKind.TorOverVpn);
Reject(() => profile.SetRule("https://example.org", ActionKind.Vpn));
profile.TcpServer = profile.UdpServer = profile.Servers[0].Id;
profile.Remove(profile.Servers[0]);
Check(profile.TcpServer == null && profile.UdpServer == null);
state.AddIdentity("Work");
Reject(() => state.AddIdentity("work"));
Check(state.Current.Servers.Count == 0 && state.Current.Rules.Count == 0);
var restored = JsonSerializer.Deserialize<Workspace>(JsonSerializer.Serialize(state))!;
Check(restored.Current.Name == "Work" && restored.Identities[0].Servers.Count == 1023);
const string flat = """
{"dns":{"servers":["ignore.example"]},"outbounds":[{"protocol":"freedom"},{"protocol":"vless",
"settings":{"address":"example.org","port":443,"id":"00000000-0000-4000-8000-000000000001"},
"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"example.org"}}}]}
""";
var imported = new Identity { Name = "Import" };
Check(imported.Import($"[{flat},{flat}]") == 1);
Check(!imported.Servers[0].Link.Contains("ignore.example"));
Reject(() => imported.Import(flat.Replace("tcp", "ws")));
Reject(() => imported.Import(flat.Replace("example.org", "example.org@elsewhere.test")));
Reject(() => imported.Import("{ invalid }"));
Check(imported.Import("""
{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"2001:db8::1","port":443,
"users":[{"id":"00000000-0000-4000-8000-000000000002"}]}]},"streamSettings":{"security":"reality",
"realitySettings":{"publicKey":"sample","shortId":"00"}}}]}
""") == 1);
Check(imported.Servers[1].Link.Contains("pbk=sample"));
var vpn = new Identity { Name = "Test" };
vpn.Import(first + "\nhy2://sample@192.0.2.2:443");
Task<TunnelPlan> Plan() => TunnelPlan.Create(vpn, 12345, 12346, "sample", [], CancellationToken.None);
var single = await Plan();
Check(single.Carriers.Count == 1 && !single.Config.Contains("DIRECT"));
vpn.UdpServer = vpn.Servers[1].Id;
var split = await Plan();
Check(split.Carriers.Count == 2 && split.Config.Contains("NETWORK,UDP,VPN-2"));
vpn.Tcp = TcpRoute.TorOverVpn;
vpn.UdpVpn = false;
vpn.SetRule("example.org",ActionKind.Block);
var tor = await Plan();
Check(tor.UseTor && tor.ViaVpn && tor.Config.Contains("NETWORK,UDP,REJECT") && tor.Config.Contains("NETWORK,TCP,Tor"));
Check(tor.Config.Contains("DOMAIN-SUFFIX,example.org,REJECT") && tor.Config.Contains("MATCH,REJECT"));
Check(!tor.Config.Contains("DIRECT") && !tor.Config.Contains("external-controller"));
vpn.Tcp = TcpRoute.Tor;
try { await Plan(); throw new Exception("Direct Tor must require a pinned bridge."); } catch (FormatException) { passed++; }
vpn.Tcp = TcpRoute.Vpn;
vpn.TcpServer = Guid.NewGuid();
try { await Plan(); throw new Exception("A missing pin must not select another server."); } catch (InvalidOperationException) { passed++; }
if (args is ["--configs", var folder])
{
    Directory.CreateDirectory(folder);
    File.WriteAllText(Path.Combine(folder, "vpn.json"), single.Config);
    File.WriteAllText(Path.Combine(folder, "split.json"), split.Config);
    File.WriteAllText(Path.Combine(folder, "tor.json"), tor.Config);
}
Console.WriteLine($"{passed} offline checks passed.");
