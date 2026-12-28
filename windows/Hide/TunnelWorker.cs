using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using Hide.Core;

namespace Hide.Desktop;

internal static class TunnelWorker
{
    private static readonly string Transports = Path.Combine(AppContext.BaseDirectory,"tor","pluggable_transports");
    private static string Lyrebird => Path.Combine(Transports,"lyrebird.exe");
    private static readonly string Catalog = Path.Combine(Transports,"pt_config.json");
    private sealed record Bridge(string Line, IPEndPoint Address, bool Obfs);
    private static List<Bridge> Bridges(Identity profile)
    {
        if (profile.Bridges == BridgeMode.Off) return [];
        IEnumerable<string> lines = profile.BridgeLines;
        if (profile.Bridges == BridgeMode.Automatic && profile.BridgeLines.Count == 0)
        {
            Engine.Check(Catalog, "3f11d303c30191b3b1d382b9badd882d87fd87550d061f7d25a1b31226fc9b75");
            using var json = JsonDocument.Parse(File.ReadAllText(Catalog));
            lines = json.RootElement.GetProperty("bridges").GetProperty("obfs4").EnumerateArray()
                .Select(e => e.GetString()!).ToArray();
        }
        var result = new List<Bridge>();
        foreach (var raw in lines)
        {
            string line = raw.StartsWith("Bridge ",StringComparison.OrdinalIgnoreCase) ? raw[7..] : raw;
            if (line.Length > 2048 || line.Any(c => c < ' ' || c > '~' || c is '\\' or '"' or '#')) throw new FormatException();
            bool obfs = line.StartsWith("obfs4 ",StringComparison.Ordinal);
            var address = IPEndPoint.Parse((obfs ? line[6..] : line).Split(' ')[0]);
            if (address.AddressFamily != AddressFamily.InterNetwork || address.Port == 0 || IPAddress.IsLoopback(address.Address))
                throw new FormatException();
            result.Add(new(line,address,obfs));
        }
        if (result.Count is 0 or > 32) throw new FormatException();
        return result;
    }

    private static int Port()
    {
        using var socket = new TcpListener(IPAddress.Loopback,0);
        socket.Start();
        return ((IPEndPoint)socket.LocalEndpoint).Port;
    }

    private static string TorConfig(string directory, int port, int entry, string password, bool viaVpn, List<Bridge> bridges)
    {
        Engine.Check(Engine.Tor, "67a4e82af0ff88e04d0cda06d185ce9f140001f182d485295f6e0442925abf43");
        List<string> lines = [$"DataDirectory \"{directory.Replace('\\','/')}\"", $"SocksPort 127.0.0.1:{port}",
            "ClientOnly 1", "AvoidDiskWrites 1", "SafeLogging 1", "Log err stdout"];
        if (viaVpn) lines.AddRange([$"Socks5Proxy 127.0.0.1:{entry}", "Socks5ProxyUsername hide", $"Socks5ProxyPassword {password}"]);
        if (bridges.Count > 0)
        {
            lines.Add("UseBridges 1");
            if (bridges.Any(b => b.Obfs))
            {
                Engine.Check(Lyrebird, "a4db7e0d98079297231b804dee9f530face815bc1127b19636a158eef77a417c");
                lines.Add($"ClientTransportPlugin obfs4 exec \"{Lyrebird.Replace('\\','/')}\"");
            }
            lines.AddRange(bridges.Select(b => "Bridge " + b.Line));
        }
        return string.Join('\n',lines) + "\n";
    }

    internal static async Task Validate(Engine process, Process check, CancellationToken ct)
    {
        await check.WaitForExitAsync(ct);
        if (check.ExitCode != 0) throw new InvalidDataException();
    }

    internal static async Task<int> Run(string token, Storage storage)
    {
        if (!Guid.TryParseExact(token, "N", out _) || !new WindowsPrincipal(WindowsIdentity.GetCurrent())
            .IsInRole(WindowsBuiltInRole.Administrator)) return 1;
        using var pipe = new NamedPipeClientStream(".", "Hide-" + token, PipeDirection.InOut,
            PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly, TokenImpersonationLevel.Identification);
        await pipe.ConnectAsync(10000);
        using var output = new StreamWriter(pipe) { AutoFlush = true };
        using var input = new StreamReader(pipe);
        using var gate = new Semaphore(1, 1, @"Global\HideTunnelController");
        if (!gate.WaitOne(0)) return 2;
        bool blocked = false;
        string? dir = null;
        try
        {
            var command = await input.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(10));
            if (command == "unlock") { TrafficGuard.Unlock(); output.WriteLine("stopped"); return 0; }
            if (command != "start" || Engine.Adapter(TunnelPlan.Device) != null) return 3;
            var profile = storage.Load().Current;
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(40));
            int tor = Port(), entry = Port();
            while (entry == tor) entry = Port();
            string secret = Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
            bool needsTor = profile.Tcp != TcpRoute.Vpn || profile.Rules.Any(r => r.Action == ActionKind.TorOverVpn);
            var bridges = needsTor ? Bridges(profile) : [];
            var direct = profile.Tcp == TcpRoute.Tor ? bridges : [];
            var plan = await TunnelPlan.Create(profile,tor,entry,secret,direct.Select(b=>b.Address.Address).ToArray(),timeout.Token);
            dir = Directory.CreateTempSubdirectory("HideTunnel").FullName;
            string? torConfig = needsTor ? TorConfig(Path.Combine(dir,"tor"),tor,entry,secret,plan.ViaVpn,bridges) : null;
            using (var verifier = new Engine())
            {
                await Validate(verifier,verifier.StartTun(dir,plan.Config,true),timeout.Token);
                if (torConfig != null) await Validate(verifier,verifier.Start(Engine.Tor,dir,torConfig,"--verify-config","-f","-"),timeout.Token);
            }
            var stop = input.ReadLineAsync();
            if (stop.IsCompleted) { output.WriteLine("stopped"); return 0; }
            output.WriteLine("locking");
            blocked = true;
            using (var guard = TrafficGuard.Lock())
            using (var engine = new Engine())
            {
                foreach (var c in plan.Carriers) guard.AllowTransport(Engine.Mihomo,c.Address,c.Port);
                foreach (var b in direct) guard.AllowTransport(b.Obfs ? Lyrebird : Engine.Tor,b.Address.Address,b.Address.Port);
                engine.StartTun(dir,plan.Config);
                var adapter = await engine.WaitForAdapter(TunnelPlan.Device,timeout.Token);
                guard.AllowAdapter(adapter.GetIPProperties().GetIPv4Properties().Index);
                if (torConfig != null) engine.Start(Engine.Tor,dir,torConfig,"-f","-");
                output.WriteLine("running");
                while (!stop.IsCompleted)
                {
                    if (engine.Failed || Engine.Adapter(TunnelPlan.Device)?.Id != adapter.Id)
                        throw new InvalidOperationException();
                    await Task.WhenAny(stop,Task.Delay(500));
                }
                if (await stop != "stop") return 5;
            }
            TrafficGuard.Unlock();
            blocked = false;
            output.WriteLine("stopped");
            return 0;
        }
        catch (Exception)
        {
            if (pipe.IsConnected) output.WriteLine(blocked ? "locked" : "invalid");
            return 6;
        }
        finally
        {
            gate.Release();
            if (dir != null) { try { Directory.Delete(dir,true); } catch(IOException) {} }
        }
    }

    internal static async Task TestTor()
    {
        var dir = Directory.CreateTempSubdirectory("HideTor");
        try
        {
            using var test = new Engine();
            var profile = new Identity {Name = "Test"};
            var config = TorConfig(dir.FullName,Port(),Port(),"sample",true,Bridges(profile));
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            await Validate(test,test.Start(Engine.Tor,dir.FullName,config,"--verify-config","-f","-"),timeout.Token);
        }
        finally { dir.Delete(true); }
    }
}
