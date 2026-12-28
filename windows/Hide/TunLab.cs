using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;

namespace Hide.Desktop;

// Explicit CLI lab. No default route, no DNS, no connections to external hosts.
internal static class TunLab
{
    const string Name = "HideIsolated";
    const string Destination = "198.18.98.67";

    internal static async Task<int> Run()
    {
        string stage = "preflight";
        var dir = Directory.CreateTempSubdirectory("HideLab");
        try
        {
            if (Engine.Adapter(Name) != null) return 7;
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(35));
            var ct = timeout.Token;
            using var relay = new TcpListener(IPAddress.Loopback, 0);
            relay.Start();
            var config = JsonSerializer.Serialize(new Dictionary<string,object>{
                ["log-level"]="silent", ["ipv6"]=false,
                ["tun"]=new Dictionary<string,object>{["enable"]=true,["device"]=Name,["stack"]="gvisor",
                    ["auto-route"]=false,["auto-detect-interface"]=false,["dns-hijack"]=Array.Empty<string>()},
                ["dns"]=new { enable=false },
                ["proxies"]=new[]{new { name="LocalRelay",type="socks5",udp=true,server="127.0.0.1",port=((IPEndPoint)relay.LocalEndpoint).Port }},
                ["rules"]=new[]{"IP-CIDR,"+Destination+"/32,LocalRelay,no-resolve","MATCH,REJECT"}
            });
            stage = "engine";
            using (var engine = new Engine())
            {
                engine.StartTun(dir.FullName, config);
                stage = "adapter";
                var adapter = await engine.WaitForAdapter(Name, ct);
                int index = adapter.GetIPProperties().GetIPv4Properties().Index;
                stage = "route";
                await Route(index, true);
                try
                {
                    stage = "WFP";
                    using var rules = TrafficGuard.Lab(index);
                    stage = "TCP relay";
                    using var client = new TcpClient();
                    await client.ConnectAsync(IPAddress.Parse(Destination), 443, ct);
                    using var peer = await relay.AcceptTcpClientAsync(ct);
                    var stream = peer.GetStream();
                    var greeting = new byte[2];
                    await stream.ReadExactlyAsync(greeting, ct);
                    await stream.ReadExactlyAsync(new byte[greeting[1]], ct);
                    await stream.WriteAsync(new byte[]{5,0}, ct);
                    var request = new byte[10];
                    await stream.ReadExactlyAsync(request, ct);
                    if (!request.SequenceEqual(new byte[]{5,1,0,1,198,18,98,67,1,187})) throw new InvalidDataException();
                    await stream.WriteAsync(new byte[]{5,0,0,1,127,0,0,1,1,1,72,105},ct);
                    await client.GetStream().ReadExactlyAsync(greeting,ct);
                    if (!greeting.SequenceEqual("Hi"u8.ToArray())) return 9;

                    stage = "UDP relay";
                    using var udp = new UdpClient(AddressFamily.InterNetwork);
                    using var echo = new UdpClient(new IPEndPoint(IPAddress.Loopback,0));
                    int port = ((IPEndPoint)echo.Client.LocalEndPoint!).Port;
                    udp.Connect(new IPEndPoint(IPAddress.Parse(Destination),443));
                    await udp.SendAsync("Hide"u8.ToArray(),ct);
                    using var control = await relay.AcceptTcpClientAsync(ct);
                    var associate = control.GetStream();
                    await associate.ReadExactlyAsync(greeting,ct);
                    await associate.ReadExactlyAsync(new byte[greeting[1]],ct);
                    await associate.WriteAsync(new byte[]{5,0},ct);
                    await associate.ReadExactlyAsync(request,ct);
                    if (request[1] != 3) throw new InvalidDataException();
                    await associate.WriteAsync(new byte[]{5,0,0,1,127,0,0,1,(byte)(port>>8),(byte)port},ct);
                    var packet = await echo.ReceiveAsync(ct);
                    if (!packet.Buffer.SequenceEqual(new byte[]{0,0,0,1,198,18,98,67,1,187,72,105,100,101}))
                        throw new InvalidDataException();
                    await echo.SendAsync(packet.Buffer,packet.RemoteEndPoint,ct);
                    if (!(await udp.ReceiveAsync(ct)).Buffer.SequenceEqual("Hide"u8.ToArray())) return 11;

                    stage = "WFP deny";
                    rules.Dispose();
                    using var deny = TrafficGuard.Lab(0);
                    using var denied = new TcpClient();
                    try { await denied.ConnectAsync(IPAddress.Parse(Destination),443,ct); throw new InvalidDataException(); }
                    catch (SocketException e) when (e.SocketErrorCode == SocketError.AccessDenied) { }
                }
                finally { await Route(index,false); }
            }
            stage = "cleanup";
            for (int i=0; i<30 && Engine.Adapter(Name)!=null; i++) await Task.Delay(100);
            if (Engine.Adapter(Name)!=null) return 10;
            File.WriteAllText("Hide-lab.txt", "PASS Wintun / gVisor / TCP + UDP / local SOCKS relay / scoped WFP deny / teardown");
            return 0;
        }
        catch(Exception e) { File.WriteAllText("Hide-lab.txt", stage + " " + e.GetType().Name + " " + e.HResult); return 8; }
        finally { dir.Delete(true); }
    }

    private static async Task Route(int index, bool add)
    {
        string action = add ? "New-NetRoute" : "Remove-NetRoute";
        var start = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,"WindowsPowerShell","v1.0","powershell.exe")) {
            UseShellExecute = false, CreateNoWindow = true };
        start.ArgumentList.Add("-NoProfile");
        start.ArgumentList.Add("-Command");
        start.ArgumentList.Add($"$ErrorActionPreference='Stop'; {action} -InterfaceIndex {index} -DestinationPrefix {Destination}/32 -NextHop 0.0.0.0 -PolicyStore ActiveStore -Confirm:$false | Out-Null");
        using var process = Process.Start(start)!;
        await process.WaitForExitAsync();
        if (process.ExitCode != 0) throw new InvalidOperationException();
    }
}
