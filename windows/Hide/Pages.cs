using System.IO;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Animation;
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
            (Profile.Servers.Count > 0 ? L("VPN (first saved)", "VPN (первый в списке)") : L("VPN (no servers)", "VPN (нет серверов)"));
        var path = datagram ? vpn : Profile.Tcp switch {
            TcpRoute.Tor => "Tor", TcpRoute.TorOverVpn => vpn + "  →  Tor", _ => vpn };
        return "PC  →  " + path + "  →  " + L("Destination", "Адресат");
    }

    private string[] Names => ["VPN", L("Tor only","Только Tor"), Paths[2], L("Hybrid","Гибридный")];
    private static readonly (TcpRoute Tcp,bool Udp)[] Presets = [(TcpRoute.Vpn,true),(TcpRoute.Tor,false),(TcpRoute.TorOverVpn,false),(TcpRoute.Tor,true)];
    private int Selected => Array.IndexOf(Presets,(Profile.Tcp,Profile.UdpVpn));
    private void Choose(int i) => Edit(()=> (Profile.Tcp,Profile.UdpVpn)=Presets[i]);

    private FrameworkElement RouteIcon()
    {
        if (phase is not ("starting" or "locking")) return Glyph(Busy ? "\uE774" : "\uE7E8",25,muted);
        var ring=new Canvas { Width=26, Height=26, RenderTransformOrigin=new Point(0.5,0.5), VerticalAlignment=VerticalAlignment.Center };
        for(int i=0;i<18;i++)
        {
            var dot=new System.Windows.Shapes.Ellipse { Width=3, Height=3, Fill=accent, Opacity=0.18+0.82*i/17 };
            Canvas.SetLeft(dot,11.5+11*Math.Cos(i*Math.PI/9));
            Canvas.SetTop(dot,11.5+11*Math.Sin(i*Math.PI/9));
            ring.Children.Add(dot);
        }
        if (SystemParameters.ClientAreaAnimation) {
            var rotation=new RotateTransform();
            ring.RenderTransform=rotation;
            rotation.BeginAnimation(RotateTransform.AngleProperty,new DoubleAnimation(0,360,TimeSpan.FromSeconds(1.1)) {
                RepeatBehavior=RepeatBehavior.Forever });
        }
        return ring;
    }

    private void Overview()
    {
        var title = Busy ? L("Route overview","Обзор маршрута") : Status;
        page.Children.Add(Pair(Row(RouteIcon(), Text(title,26,bold:true)),
            Button(L("＋  New identity","＋  Новая личность"),NewIdentity)));
        page.Children.Add(Row(Text(L("Identity","Личность"),14,muted),MenuButton(Profile.Name,
            state.Identities.Select(i=>i.Name).ToArray(),i=>Edit(()=>state.Selected=i))));
        if (!Busy && phase!="locked")
        {
            var connect = Button(L("⏻   Connect","⏻   Подключить"),()=>Connect(),true);
            connect.Padding=new Thickness(17,10,17,10);
            var pick = MenuButton(Selected<0 ? L("Custom","Свой") : Names[Selected],Names,Choose);
            var card = Card("", Pair(Row(Text(L("Profile","Профиль"),14,muted),pick,
                Button("☷",()=>{tab=2;editProfile=true;Draw();})),connect), Text("→   "+Summary(),14,muted), Line());
            card.Children.Add(Text(Profile.Servers.Count==0 && Profile.Tcp!=TcpRoute.Tor ?
                L("Add a VPN server in Servers.","Добавьте сервер в разделе «Серверы».") :
                L("Mihomo  ·  gVisor  ·  MTU 1380","Mihomo  ·  gVisor  ·  MTU 1380"),14));
            card.Children.Add(Text(L("Starting the system tunnel may interrupt existing connections.",
                "При запуске системного туннеля текущие соединения могут прерваться."),13,muted));
        }
        var switches = Options(["TCP","UDP"],udp?1:0,i=>{udp=i==1;Draw();});
        switches.VerticalAlignment=VerticalAlignment.Top;
        switches.Margin=new Thickness(14,10,0,0);
        var map = new Grid { Margin=new Thickness(0,16,0,0),Background=panel };
        if (!state.Compact)
        {
            var server=Profile.Servers.FirstOrDefault(s=>s.Id==(udp?Profile.UdpServer:Profile.TcpServer)) ?? Profile.Servers.FirstOrDefault();
            var host = server == null || (udp ? !Profile.UdpVpn : Profile.Tcp==TcpRoute.Tor) ? null : new Uri(server.Link).DnsSafeHost;
            var globe = new Globe(before,host,udp ? null : after);
            AutomationProperties.SetName(globe,L("Globe. Rotate with arrow keys.","Глобус. Вращайте стрелками."));
            map.Children.Add(globe);
        }
        else map.Height=54;
        map.Children.Add(switches);
        page.Children.Add(map);
        var info=Card("",Text(Route(udp),14,muted),Text("IP Geolocation by DB-IP  ·  2026-12",11,muted));
        ((Border)info.Parent).Margin=new Thickness(0);
        var ip = new StackPanel();
        ip.Children.Add(Text(L("Public IP before connection","Внешний IP до подключения"),12,muted));
        ip.Children.Add(Text(before ?? "—",14,bold:true));
        var lookup = Button("↻",OriginalAddress);
        AutomationProperties.SetName(lookup,L("Check public IP","Проверить внешний IP"));
        lookup.IsEnabled=!Busy;
        Card("",Pair(Row(Glyph("\uE774",17,muted),ip,lookup),Button(state.Compact ? L("Show globe","Показать глобус") :
            L("Compact route","Компактный маршрут"),()=>{state.Compact=!state.Compact;Draw();})));
        page.Children.Add(Pair(Text(L("Tor bridges","Мосты Tor")),Button(BridgeModes[(int)Profile.Bridges]+"   ›",()=>Go(5))));
        page.Children.Add(Pair(Text(L("Connection checks","Проверка соединения")),Button(titles[6]+"   ›",()=>Go(6))));
    }

    private void Choice(StackPanel list, string title, string subtitle, string symbol, bool selected, Action choose, Button? remove=null)
    {
        if (list.Children.Count!=0) list.Children.Add(Line());
        var name=new StackPanel();
        name.Children.Add(Text(title,15,bold:true));
        name.Children.Add(Text(subtitle,14,muted));
        var actions=Row();
        if (selected) actions.Children.Add(Text("●   "+L("Selected","Выбрано"),14,Light?Foreground:accent,true));
        else actions.Children.Add(Button(L("Select","Выбрать"),choose));
        if (remove!=null) actions.Children.Add(remove);
        list.Children.Add(Pair(Row(Glyph(symbol,19,selected ? accent:muted),name),actions));
    }

    private void Identities()
    {
        page.Children.Add(Text(L("Each identity has its own servers, routing rules and DNS.","У каждой личности свои серверы, правила маршрутизации и DNS."),14,muted));
        var list=Card("");
        for(int i=0;i<state.Identities.Count;i++)
        {
            int index=i;
            var item=state.Identities[i];
            var remove=Button("⋯",()=>{
                if(MessageBox.Show(this,L("Remove this identity and its servers?","Удалить личность и её серверы?"),
                    item.Name,MessageBoxButton.YesNo,MessageBoxImage.Warning,MessageBoxResult.No)!=MessageBoxResult.Yes) return;
                Edit(()=>{var current=Profile;state.Identities.RemoveAt(index);state.Selected=Math.Max(0,state.Identities.IndexOf(current));});
            });
            AutomationProperties.SetName(remove,L("Remove identity","Удалить личность"));
            Choice(list,item.Name,$"TCP · {Paths[(int)item.Tcp]}     UDP · {(item.UdpVpn?"VPN":Block)}","\uE77B",i==state.Selected,
                ()=>Edit(()=>state.Selected=index),state.Identities.Count>1 ? remove:null);
        }
        if(!addIdentity) return;
        var name=Input(L("Identity name","Имя личности"));name.MaxLength=64;
        Card(L("New identity","Новая личность"),name,Button(L("Create and select","Создать и выбрать"),()=>
            Edit(()=>{state.AddIdentity(name.Text);addIdentity=false;}),true));
    }

    private void Profiles()
    {
        string[] descriptions = Ru ? ["TCP и UDP через VPN","TCP через Tor · UDP заблокирован","TCP через Tor поверх VPN · UDP заблокирован","TCP через Tor · UDP через VPN"] :
            ["TCP and UDP through VPN","TCP through Tor · UDP blocked","TCP through Tor via VPN · UDP blocked","TCP through Tor · UDP through VPN"];
        string[] symbols=["\uEA18","\uE774","\uE774","\uE8AB"];
        var choices=Card("");
        for(int i=0;i<4;i++) { int index=i; Choice(choices,Names[i],descriptions[i],symbols[i],Selected==i,()=>Choose(index)); }
        var footer=Pair(Button(L("Import profile…","Импорт профиля…"),Import),Button(L("Choose servers…","Выбрать серверы…"),()=>Go(3)));
        footer.Margin=new Thickness(0,14,0,0); page.Children.Add(footer);
        if (!editProfile) return;
        Card("TCP",Options(Paths,(int)Profile.Tcp,i=>Edit(()=>Profile.Tcp=(TcpRoute)i)),Text(Route(false),14,muted));
        Card("UDP",Options([Block,"VPN"],Profile.UdpVpn?1:0,i=>Edit(()=>Profile.UdpVpn=i==1)),Text(Route(true),14,muted));
        Card(titles[4],Button(L("Edit destination rules…","Правила адресов…"),()=>Go(4)));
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
            Text(L("Save a rule for this identity. Rules apply on the next connection.",
                "Сохраните правило для этой личности. Правила применятся при подключении."), 14, muted),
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
            Text(L("Automatic uses saved bridges first, then bundled obfs4 bridges. Direct Tor requires a numeric bridge.",
                "Автовыбор использует сохранённые мосты или встроенные obfs4. Для прямого Tor нужен мост с IP."), 14, muted));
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
        page.Children.Add(Text(L("Protection unverified","Защита не проверена"),18,bold:true));
        page.Children.Add(Text(Busy ? Status : L("Connect from Overview to check HTTPS and the exit IP.",
            "Подключитесь на главной для проверки HTTPS и выходного IP."),14,muted));
        Card(L("Configured policy","Заданные маршруты"),Pair(Text("TCP",14,muted),Text(Route(false))),Line(),
            Pair(Text("UDP",14,muted),Text(Route(true))),Line(),Pair(Text(L("On route failure","При сбое маршрута"),14,muted),
            Text(L("Block affected traffic","Блокировать трафик"))));
        Card(L("Local checks","Локальные проверки"),
            Pair(Text(L("VPN servers","Серверы VPN")),Button(Profile.Servers.Count+"   ›",()=>Go(3))),Line(),
            Pair(Text(L("Tor bridges","Мосты Tor")),Button(BridgeModes[(int)Profile.Bridges]+"   ›",()=>Go(5))),Line(),
            Pair(Text(L("Tunnel configuration","Настройка туннеля")),Text("Mihomo · Wintun · gVisor",14,muted)));
        if (!Busy) Card(L("Recovery","Восстановление"),Button(L("Unlock Internet","Разблокировать интернет"),()=>Connect(true)));
    }

    private void Settings()
    {
        var segments=Options([L("General","Основные"),titles[3],L("Network","Сеть"),"Tor"],settings,
            i=>{settings=i;Draw();});
        for(int i=0;i<segments.Children.Count;i++) {
            var button=(Button)segments.Children[i];
            button.Background=i==settings?(Light?Brushes.White:Ink("#414143")):Brushes.Transparent;
            button.Foreground=Foreground;
            button.Margin=new Thickness(1);
        }
        page.Children.Add(new Border { Child=segments, CornerRadius=new CornerRadius(14), Background=surface,
            HorizontalAlignment=HorizontalAlignment.Left, Margin=new Thickness(0,8,0,0) });
        if(state.Seasons && settings==0) page.Children.Add(new SeasonalLandscape());
        if(settings==1) { Card(titles[3],Text(Route(false)),Text(Route(true)),Button(L("Choose servers…","Выбрать серверы…"),()=>Go(3)));return; }
        if(settings==2) { Card("Wintun · gVisor",Text("MTU 1380  ·  DNS over HTTPS  ·  IPv4"),
            Button(L("Destination rules","Правила адресов"),()=>Go(4)),Button(L("Unlock Internet","Разблокировать интернет"),()=>Connect(true)));return; }
        if(settings==3) { Bridges();return; }
        var langs=new[]{L("System","Системный"),"English","Русский"};
        var box=Card("",Row(Text(L("Language","Язык")),MenuButton(langs[(int)state.Language],langs,i=>Edit(()=>state.Language=(Core.Language)i))),
            Line(),Pair(Text(L("Theme","Тема"),15,bold:true),Button(L("Follow the seasons","По времени года")+(state.Seasons?"   ✓":"   ○"),
            ()=>Edit(()=>state.Seasons=!state.Seasons),state.Seasons)));
        var themes=new System.Windows.Controls.Primitives.UniformGrid { Columns=3,Margin=new Thickness(0,5,0,2) };
        for(int i=0;i<3;i++) {
            int index=i;
            bool selected=!state.Seasons&&(int)state.Theme==i;
            var button=Button((selected?"✓    ":"●    ")+((Theme)i).ToString(),()=>Edit(()=>{state.Theme=(Theme)index;state.Seasons=false;}));
            button.Background=Ink(new[]{"#161617","#EAF1EF","#10192D"}[i]);
            button.Foreground=selected && i!=1 ? accent:Ink(i==1?"#133532":"#E3E5E8");
            button.HorizontalAlignment=HorizontalAlignment.Stretch;
            button.Margin=new Thickness(3);
            themes.Children.Add(new Border { Child=button,BorderThickness=new Thickness(1.5),CornerRadius=new CornerRadius(7),
                BorderBrush=selected?accent:edge,Margin=new Thickness(3) });
        }
        box.Children.Add(themes);box.Children.Add(Line());box.Children.Add(Text(L("App icon","Иконка приложения"),15,bold:true));
        var icons=new System.Windows.Controls.Primitives.UniformGrid { Columns=5 };
        for(int i=0;i<Icons.Length;i++) {
            int index=i; var button=Button(Icons[i],()=>Edit(()=>state.Icon=index));
            var label=new StackPanel();
            label.Children.Add(Brand.Image(Icons[i],55));
            var text=Text(Icons[i],13,i==state.Icon?accent:Foreground,true);text.TextAlignment=TextAlignment.Center;label.Children.Add(text);
            button.Content=label;button.HorizontalAlignment=HorizontalAlignment.Stretch;button.Margin=new Thickness(4);
            button.Background=i==state.Icon?surface:System.Windows.Media.Brushes.Transparent;icons.Children.Add(button);
        }
        box.Children.Add(icons);
        box.Children.Add(Text(L("Used in the sidebar. The installer keeps the Alias icon.","Используется в боковой панели. В установщике остаётся Alias."),13,muted));
    }
}
