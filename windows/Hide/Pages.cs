using System.IO;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using Hide.Core;
using Microsoft.Win32;

namespace Hide.Desktop;

internal sealed partial class Shell
{
    private string[] Paths => ["VPN", "Tor", L("Tor over VPN", "Tor через VPN")];
    private string Block => L("Block", "Блокировать");
    private string Summary() => $"TCP  ·  {Paths[(int)Profile.Tcp]}     UDP  ·  {(Profile.UdpVpn ? "VPN" : Block)}";
    private string Route(bool datagram)
    {
        if (datagram && !Profile.UdpVpn) return Block;
        var pin = datagram ? Profile.UdpServer : Profile.TcpServer;
        var vpn = Profile.Servers.FirstOrDefault(s => s.Id == pin)?.Endpoint ??
            (Profile.Servers.Count > 0 ? L("VPN (automatic)", "VPN (автоматически)") : L("VPN (no servers)", "VPN (нет серверов)"));
        var path = datagram ? vpn : Profile.Tcp switch {
            TcpRoute.Tor => "Tor", TcpRoute.TorOverVpn => vpn + "  →  Tor", _ => vpn };
        return "PC  →  " + path + "  →  " + L("Destination", "Адресат");
    }

    private void Overview()
    {
        var globe = new Globe();
        AutomationProperties.SetName(globe, L("Globe. Rotate with arrow keys.", "Глобус. Вращайте стрелками."));
        Card(L("Tunnel unavailable", "Туннель недоступен"),
            Text(L("This preview saves profiles locally. Traffic still uses your current network.",
                "Эта версия сохраняет профили локально. Трафик идёт через текущую сеть."), 14, muted),
            Row(Button(L("Choose profile", "Выбрать профиль"), () => Go(2), true),
                Button(L("Switch identity", "Сменить личность"), () => Go(1))));
        Card(L("Configured route", "Заданный маршрут"),
            Options(["TCP", "UDP"], udp ? 1 : 0, i => { udp = i == 1; Draw(); }),
            Text(Route(udp), 16), globe);
    }

    private void Identities()
    {
        var list = Card(L("Choose an identity", "Выберите личность"));
        for (int i = 0; i < state.Identities.Count; i++)
        {
            int index = i;
            var identity = state.Identities[index];
            var select = Button(identity.Name, () => Edit(() => state.Selected = index), index == state.Selected);
            var row = Row(select, Text($"{identity.Servers.Count}  ·  {Paths[(int)identity.Tcp]}", 14, muted));
            if (state.Identities.Count > 1)
                row.Children.Add(Button(L("Remove", "Удалить"), () => {
                    if (MessageBox.Show(this, L("Remove this identity and its saved servers?", "Удалить личность и её серверы?"),
                        identity.Name, MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) != MessageBoxResult.Yes) return;
                    Edit(() => {
                        var current = Profile;
                        state.Identities.RemoveAt(index);
                        state.Selected = Math.Max(0, state.Identities.IndexOf(current));
                    });
                }));
            list.Children.Add(row);
        }
        var name = Input(L("Identity name", "Имя личности"));
        name.MaxLength = 64;
        Card(L("New identity", "Новая личность"), name,
            Button(L("Create and select", "Создать и выбрать"), () => Edit(() => state.AddIdentity(name.Text)), true));
    }

    private void Profiles()
    {
        (TcpRoute Tcp, bool Udp)[] presets = [(TcpRoute.Vpn,true), (TcpRoute.Tor,false), (TcpRoute.TorOverVpn,false), (TcpRoute.Tor,true)];
        Card(L("Profile", "Профиль"), Options(["VPN", L("Tor only", "Только Tor"), Paths[2], L("Hybrid", "Гибридный")],
            Array.IndexOf(presets, (Profile.Tcp, Profile.UdpVpn)), i => Edit(() => (Profile.Tcp, Profile.UdpVpn) = presets[i])));
        Card("TCP", Options(Paths, (int)Profile.Tcp, i => Edit(() => Profile.Tcp = (TcpRoute)i)),
            Text(Route(false), 14, muted));
        Card("UDP", Options([Block, "VPN"], Profile.UdpVpn ? 1 : 0, i => Edit(() => Profile.UdpVpn = i == 1)),
            Text(Route(true), 14, muted));
        Card(L("VPN servers", "Серверы VPN"), Button(L("Choose servers", "Выбрать серверы"), () => Go(3)));
    }

    private void Servers()
    {
        Card(L("Local import", "Локальный импорт"),
            Text(L("VLESS or Hysteria2 links (text or Base64), or Xray JSON with VLESS TCP over TLS or Reality. Up to 512 servers.",
                "Ссылки VLESS и Hysteria2 (текст или Base64) или Xray JSON с VLESS TCP через TLS или Reality. До 512 серверов."), 14, muted),
            Button(L("Import file…", "Импорт файла…"), Import, true));
        var servers = Profile.Servers;
        if (servers.Count == 0) return;
        var list = new ListBox { ItemsSource = servers, DisplayMemberPath = nameof(Server.Endpoint), Height = Math.Clamp(servers.Count * 30 + 20, 68, 200),
            Background = surface, Foreground = Foreground, BorderThickness = new Thickness(0), Padding = new Thickness(8) };
        AutomationProperties.SetName(list, L("Saved servers", "Сохранённые серверы"));
        void Select(Action<Server> action)
        {
            if (list.SelectedItem is Server s) Edit(() => action(s));
            else Alert(L("Select a server first.", "Сначала выберите сервер."));
        }
        Card(L("Saved servers", "Сохранённые серверы") + $"  ·  {servers.Count}", list, Row(
            Button(L("Use for TCP", "Для TCP"), () => Select(s => Profile.TcpServer = s.Id)),
            Button(L("Use for UDP", "Для UDP"), () => Select(s => Profile.UdpServer = s.Id)),
            Button(L("Remove", "Удалить"), () => Select(Profile.Remove))));
        Card(L("Configured routes", "Заданные маршруты"), Text("TCP    " + Route(false)), Text("UDP    " + Route(true)),
            Button(L("Reset both to automatic", "Вернуть автовыбор"), () => Edit(() => Profile.TcpServer = Profile.UdpServer = null)));
    }

    private void Import()
    {
        var picker = new OpenFileDialog { Filter = "Text / JSON|*.txt;*.conf;*.list;*.json|All|*.*" };
        if (picker.ShowDialog(this) != true) return;
        try
        {
            using var file = File.OpenRead(picker.FileName);
            if (file.Length > Identity.MaxBytes) throw new IOException();
            using var reader = new StreamReader(file);
            var text = reader.ReadToEnd();
            int count = -1;
            Edit(() => count = Profile.Import(text));
            if (count >= 0) MessageBox.Show(this, L($"Added {count} servers.", $"Добавлено серверов — {count}."), "Hide!");
        }
        catch (Exception) { Alert(L("Choose a readable file up to 32 MiB.", "Выберите доступный файл до 32 МиБ.")); }
    }

    private void Routing()
    {
        string[] labels = [Block, "VPN", Paths[2]];
        var target = Input(L("Destination", "Адрес назначения"));
        Card(L("Domain, IP address or CIDR", "Домен, IP-адрес или CIDR"), target,
            Text(L("Save a rule for this identity. Rules are inactive in this preview.",
                "Сохраните правило для этой личности. В этой версии правила не применяются."), 14, muted),
            Options(labels, -1, i => Edit(() => Profile.SetRule(target.Text, (ActionKind)i))));
        var rules = Card(L("Saved rules", "Сохранённые правила") + $"  ·  {Profile.Rules.Count}");
        foreach (var rule in Profile.Rules) rules.Children.Add(Row(
            Text(rule.Destination + "  →  " + labels[(int)rule.Action]),
            Button(L("Remove", "Удалить"), () => Edit(() => Profile.Rules.Remove(rule)))));
    }

    private string[] BridgeModes => [L("Off","Выкл."), L("Automatic","Автоматически"), L("Manual","Вручную")];
    private void Bridges()
    {
        Card(L("Bridge policy", "Режим мостов"), Options(BridgeModes, (int)Profile.Bridges,
            i => Edit(() => Profile.Bridges = (BridgeMode)i)),
            Text(L("This preview stores bridge lines locally. Tor is not running.",
                "Эта версия хранит мосты локально. Tor не запущен."), 14, muted));
        if (Profile.Bridges != BridgeMode.Manual) return;
        var input = Input(L("One bridge per line", "По одному мосту на строку"));
        input.MaxLength = 32768;
        input.AcceptsReturn = true;
        input.Height = 160;
        input.VerticalScrollBarVisibility = ScrollBarVisibility.Auto;
        input.Text = string.Join(Environment.NewLine, Profile.BridgeLines);
        Card(L("One bridge per line", "По одному мосту на строку"), input, Button(L("Save bridges", "Сохранить мосты"),
            () => Edit(() => Profile.BridgeLines = input.Text.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList()), true));
    }

    private void Inspector()
    {
        Card(L("Configured routes", "Заданные маршруты"), Text("TCP    " + Route(false)), Text("UDP    " + Route(true)),
            Text(L("Bridge policy", "Режим мостов") + "  ·  " + BridgeModes[(int)Profile.Bridges]));
        Card(L("Local checks", "Локальные проверки"),
            Text(L("Saved servers", "Сохранённые серверы") + $"  ·  {Profile.Servers.Count}"),
            Text(L("Saved rules", "Сохранённые правила") + $"  ·  {Profile.Rules.Count}"),
            Text(L("Saved bridges", "Сохранённые мосты") + $"  ·  {Profile.BridgeLines.Count}"));
        Card(L("Network protection unavailable", "Защита сети недоступна"),
            Text(L("No tunnel, traffic blocking or DNS checks are active in this build.",
                "В этой сборке туннель, блокировка трафика и проверки DNS не работают."), 15, muted));
    }

    private void Settings()
    {
        Card(L("Language","Язык"), Options([L("System","Системный"), "English","Русский"],
            (int)state.Language, i => Edit(() => state.Language = (Language)i)));
        Card(L("Appearance","Оформление"), Options(["Alias","Pearl","Midnight"], state.Seasons ? -1 : (int)state.Theme,
            i => Edit(() => { state.Theme = (Theme)i; state.Seasons = false; })),
            Text(L("Seasonal accent", "Сезонный цвет"), 15, muted),
            Options([L("Off","Выкл."), L("Follow the seasons","По времени года")], state.Seasons ? 1 : 0,
                i => Edit(() => state.Seasons = i == 1)));
        Card(L("Storage","Хранение данных"), Text(L("Windows protects saved profiles with your user account (DPAPI).",
            "Windows шифрует профили для вашей учётной записи (DPAPI)."), 14, muted));
    }
}
