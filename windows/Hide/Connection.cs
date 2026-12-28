using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Net;
using System.Net.Http;
using System.Windows;
using Hide.Core;

namespace Hide.Desktop;

internal sealed partial class Shell
{
    private string phase = "idle";
    private bool Busy => phase is "starting" or "locking" or "stopping" or "running";
    private StreamWriter? worker;
    private CancellationTokenSource? checks;
    private string? before, after;
    private bool verified;
    private int addressRequest;
    private string Status => phase switch {
        "starting" or "locking" => L("Starting system tunnel", "Запуск туннеля"),
        "stopping" => L("Disconnecting", "Отключение"),
        "running" => verified ? L("Tunnel running · HTTPS verified", "Туннель работает · HTTPS проверен")
                              : L("Tunnel running · Protection unverified", "Туннель работает · Защита не проверена"),
        "locked" => L("Check network lock", "Проверьте блокировку сети"),
        _ => L("Tunnel inactive", "Нет подключения")
    };

    private async void Connect(bool unlock = false)
    {
        if (Busy) return;
        if (!unlock && Profile.Servers.Count == 0 && (Profile.Tcp != TcpRoute.Tor || Profile.UdpVpn))
        { Go(3); return; }
        var warning = unlock
            ? L("Remove the Hide! firewall block and restore direct access?", "Снять блокировку Hide! и вернуть прямой доступ?")
            : L("Hide! will change system routes and block other connections, including remote access. On failure choose Unlock Internet or restart Windows. Check HTTPS using gstatic.com and the exit address using api.ipify.org?",
                "Hide! изменит системные маршруты и заблокирует другие соединения, включая удалённый доступ. При сбое выберите «Разблокировать интернет» или перезагрузите Windows. Проверить HTTPS через gstatic.com и выходной IP через api.ipify.org?");
        if (MessageBox.Show(this,warning,"Hide!",MessageBoxButton.OKCancel,MessageBoxImage.Warning,MessageBoxResult.Cancel) != MessageBoxResult.OK) return;
        addressRequest++;
        phase = "starting"; verified = false; after = null; Draw();
        var token = Guid.NewGuid().ToString("N");
        try
        {
            using var channel = new NamedPipeServerStream("Hide-" + token,PipeDirection.InOut,1,
                PipeTransmissionMode.Byte,PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
            using var child = Process.Start(new ProcessStartInfo(Environment.ProcessPath!) {
                UseShellExecute = true, Verb = "runas", Arguments = "--worker " + token,
                WorkingDirectory = AppContext.BaseDirectory })!;
            using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            await channel.WaitForConnectionAsync(limit.Token);
            using var source = new StreamReader(channel);
            using var sink = new StreamWriter(channel) { AutoFlush=true };
            worker = sink;
            await sink.WriteLineAsync(unlock ? "unlock" : "start");
            while (await source.ReadLineAsync() is { } value)
            {
                phase = value;
                if (phase == "running") CheckInternet();
                else Draw();
                if (phase is "locked" or "invalid" or "stopped") break;
            }
            if (phase == "invalid") Alert(L("Check the server, TLS settings and Tor bridges. Use an IPv4 entry. Direct Tor requires a numeric bridge.",
                "Проверьте сервер, параметры TLS и мосты Tor. Нужен вход по IPv4. Для прямого Tor требуется мост с числовым адресом."));
            if (Busy) phase = "locked";
        }
        catch { phase = phase == "starting" && !unlock ? "idle" : "locked"; }
        finally { checks?.Cancel(); worker = null; if (phase != "locked") phase="idle"; after=null; Draw(); }
    }

    private void Disconnect()
    {
        if (worker == null || phase != "running") return;
        checks?.Cancel();
        phase = "stopping";
        Draw();
        try { worker.WriteLine("stop"); }
        catch (IOException) { phase = "locked"; Draw(); }
    }

    private async void CheckInternet()
    {
        checks?.Cancel();
        verified = false;
        after = null;
        Draw();
        var request = checks = new CancellationTokenSource(TimeSpan.FromSeconds(90));
        var ct = request.Token;
        using var http = new HttpClient(new HttpClientHandler { UseProxy=false, AllowAutoRedirect=false }) { Timeout=TimeSpan.FromSeconds(10) };
        for (int attempt=0; attempt<12 && !ct.IsCancellationRequested; attempt++)
        {
            try
            {
                using var response = await http.GetAsync("https://www.gstatic.com/generate_204",ct);
                if (response.StatusCode == HttpStatusCode.NoContent && !ct.IsCancellationRequested)
                {
                    verified = true; Draw();
                    string ip = await http.GetStringAsync("https://api.ipify.org",ct);
                    if (IPAddress.TryParse(ip.Trim(),out var address) && !ct.IsCancellationRequested)
                    { after = address.ToString(); Draw(); return; }
                }
            }
            catch (HttpRequestException) {} catch (TaskCanceledException) {}
            try { await Task.Delay(3000,ct); } catch (OperationCanceledException) { return; }
        }
    }

    private async void OriginalAddress()
    {
        if (Busy || MessageBox.Show(this,L("Contact api.ipify.org over your current network?", "Запросить IP через текущую сеть на api.ipify.org?"),
            "Hide!",MessageBoxButton.OKCancel) != MessageBoxResult.OK) return;
        int request = ++addressRequest;
        before = null;
        Draw();
        try
        {
            using var http = new HttpClient(new HttpClientHandler { UseProxy=false, AllowAutoRedirect=false }) { Timeout=TimeSpan.FromSeconds(8) };
            string ip = await http.GetStringAsync("https://api.ipify.org");
            if (!Busy && request == addressRequest && IPAddress.TryParse(ip.Trim(),out var address)) { before = address.ToString(); Draw(); }
        }
        catch (Exception) { if (request == addressRequest) Alert(L("Address unavailable.", "Не удалось получить адрес.")); }
    }
}
