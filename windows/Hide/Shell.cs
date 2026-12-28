using System.Globalization;
using System.IO;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using Hide.Core;

namespace Hide.Desktop;

internal sealed partial class Shell : Window
{
    private readonly Storage storage;
    private Workspace state;
    private Identity Profile => state.Current;
    private int tab;
    private bool udp;
    private bool editProfile, addIdentity;
    private int settings;
    private static readonly string[] Icons = ["Alias","Ink","Ember","Frost","Mono"];
    private Brush edge = null!;
    private bool Light => !state.Seasons && state.Theme == Theme.Pearl;
    private string[] titles => Ru ? ["Главная","Личности","Профили","Серверы","Маршруты","Мосты Tor","Инспектор","Настройки"]
                                 : ["Overview","Identities","Profiles","Servers","Routing","Tor Bridges","Inspector","Settings"];
    private readonly string[] glyphs = ["\uE80F","\uE77B","\uE8FD","\uE968","\uE8AB","\uE774","\uE721","\uE713"];

    private bool Ru => state.Language == Core.Language.Russian ||
        state.Language == Core.Language.System && CultureInfo.CurrentUICulture.TwoLetterISOLanguageName == "ru";
    private string L(string en, string ru) => Ru ? ru : en;
    private readonly ControlTemplate template = (ControlTemplate)Application.LoadComponent(new Uri("Button.xaml", UriKind.Relative));
    private StackPanel page = null!;
    private Brush panel = null!, surface = null!, muted = null!, accent = null!;
    private static SolidColorBrush Ink(string hex) => new((Color)ColorConverter.ConvertFromString(hex));

    public Shell(Storage store)
    {
        storage = store;
        state = storage.Load();
        Width = 1080; Height = 780; MinWidth = 850; MinHeight = 610;
        WindowStartupLocation = WindowStartupLocation.CenterScreen;
        FontFamily = new FontFamily("Segoe UI Variable Text, Segoe UI");
        FontSize = 14;
        Closing += (_, e) => { if (Busy) { e.Cancel = true; Go(0); Alert(L("Disconnect before closing Hide!","Перед выходом отключите туннель.")); } };
        if (!SystemParameters.HighContrast)
            Application.Current.Resources[typeof(System.Windows.Controls.Primitives.ScrollBar)] =
                (Style)Application.LoadComponent(new Uri("ScrollBar.xaml", UriKind.Relative));
        UseLayoutRounding = true;
        Draw();
    }

    private void Draw()
    {
        Title = "Hide!  ·  Windows Beta";
        Background = Ink(Light ? "#F7F6F2" : state.Theme == Theme.Midnight && !state.Seasons ? "#0B111C" : "#0B0B0D");
        Foreground = Ink(Light ? "#202027" : "#DEDEDF");
        panel = Ink(Light ? "#FFFFFF" : "#151517");
        surface = Ink(Light ? "#EBE9E4" : "#262628");
        edge = Ink(Light ? "#D9D9DB" : "#303033");
        muted = Ink(Light ? "#65656B" : "#A1A1A5");
        accent = Ink(state.Seasons ? DateTime.Now.Month switch {
            3 or 4 or 5 => "#7FE3CD", 6 or 7 or 8 => "#CCEA86",
            9 or 10 or 11 => "#FFAB64", _ => "#9CD6FF" } : "#FF684A");
        var layout = new DockPanel { Background = Background };
        var side = new StackPanel { Width = 164, Margin = new Thickness(8, 16, 8, 12) };
        var sidebar = new DockPanel();
        if (state.Seasons && (tab != 7 || settings != 0))
        {
            var landscape = new SeasonalLandscape();
            DockPanel.SetDock(landscape,Dock.Bottom);
            sidebar.Children.Add(landscape);
        }
        sidebar.Children.Add(new ScrollViewer { Content = side, VerticalScrollBarVisibility = ScrollBarVisibility.Auto });
        var rail = new Border { Background = panel, BorderBrush = edge, BorderThickness = new Thickness(0,0,1,0), Child=sidebar };
        DockPanel.SetDock(rail, Dock.Left);
        layout.Children.Add(rail);
        var logo = Row(Brand.Image(Icons[state.Icon],31), Brand.Image(Light ? "LightWordmark" : "Wordmark",86));
        logo.Margin = new Thickness(11, 0, 0, 16);
        side.Children.Add(logo);
        for (int i = 0; i < titles.Length; i++)
        {
            var index = i;
            var b = Button(titles[i], () => Go(index));
            b.HorizontalAlignment = HorizontalAlignment.Stretch;
            b.HorizontalContentAlignment = HorizontalAlignment.Left;
            b.Background = tab == i ? new SolidColorBrush(((SolidColorBrush)accent).Color) {Opacity=0.16} : Brushes.Transparent;
            b.Padding = new Thickness(11, 4, 7, 4);
            var icon = Glyph(glyphs[i],18,tab==i ? accent : muted);
            icon.FontFamily = new FontFamily("Segoe Fluent Icons, Segoe MDL2 Assets");
            b.Content = Row(icon, Text(titles[i], 14, bold: tab == i));
            side.Children.Add(b);
        }
        page = new StackPanel { Margin = new Thickness(24, 16, 24, 30) };
        var main = new DockPanel();
        if (Busy || phase == "locked")
        {
            var actions = Row();
            if (phase=="running") {
                actions.Children.Add(Button(L("Retry checks","Повторить"), CheckInternet));
                actions.Children.Add(Button(L("Disconnect","Отключить"), Disconnect));
            }
            if (phase=="locked") actions.Children.Add(Button(L("Unlock Internet","Разблокировать интернет"),()=>Connect(true)));
            var bar = new StackPanel();
            bar.Children.Add(Pair(Text(Status,16,bold:true),actions));
            bar.Children.Add(Text(Profile.Name + "   ·   " + Summary(),14,muted));
            bar.Children.Add(Text(Route(false) + (after == null ? "" : "   ·   " + after),13,muted));
            var top = new Border { Background=panel, Child=bar, Padding=new Thickness(16,8,14,12),BorderBrush=edge,BorderThickness=new Thickness(0,0,0,1) };
            DockPanel.SetDock(top,Dock.Top);
            main.Children.Add(top);
        }
        main.Children.Add(new ScrollViewer { Content = page, VerticalScrollBarVisibility = ScrollBarVisibility.Auto });
        layout.Children.Add(main);
        Content = layout;
        if (tab != 0)
        {
            var headline = new StackPanel();
            headline.Children.Add(Text(titles[tab],23,bold:true));
            if (tab is not (7 or 1)) headline.Children.Add(Text(L("Identity","Личность")+" · "+Profile.Name,14,muted));
            var mark = new Border { Background=panel, CornerRadius=new CornerRadius(13),Width=46,Height=46,
                Child=Glyph(glyphs[tab],21,accent), VerticalAlignment=VerticalAlignment.Center };
            FrameworkElement? action = tab switch {
                1 => Button(L("＋  New identity","＋  Новая личность"),NewIdentity),
                2 => Button(editProfile ? L("Done","Готово") : L("Edit profile…","Изменить профиль…"),()=>{editProfile=!editProfile; Draw();}),
                3 or 5 => Button(L("⚙  Settings…","⚙  Настройки…"),()=>{settings=tab==3 ? 1 : 3;Go(7);}),
                4 => Button(L("Open server lists","Открыть серверы"),()=>Go(3)),
                _ => null };
            page.Children.Add(Pair(Row(mark,headline),action));
            page.Children.Add(Line());
        }
        Action[] views = [Overview, Identities, Profiles, Servers, Routing, Bridges, Inspector, Settings];
        views[tab]();
    }

    private void Go(int index) { tab = index; editProfile = addIdentity = false; Draw(); }
    private void NewIdentity() { tab=1; addIdentity=true; Draw(); }

    private TextBlock Glyph(string glyph, int size, Brush color)
    {
        var icon = Text(glyph,size,color);
        icon.FontFamily = new FontFamily("Segoe Fluent Icons, Segoe MDL2 Assets");
        icon.HorizontalAlignment = HorizontalAlignment.Center;
        return icon;
    }

    private Border Line() => new() { Background=edge,Height=1, Margin=new Thickness(0,12,0,4) };
    private DockPanel Pair(FrameworkElement label, FrameworkElement? control)
    {
        var row = new DockPanel { VerticalAlignment=VerticalAlignment.Center };
        if (control != null) {
            control.VerticalAlignment = VerticalAlignment.Center;
            DockPanel.SetDock(control, Dock.Right); row.Children.Add(control);
        }
        label.VerticalAlignment = VerticalAlignment.Center;
        row.Children.Add(label);
        return row;
    }
    private Button MenuButton(string label, string[] names, Action<int> select)
    {
        var button = Button(label+"     ⌄",()=>{});
        var menu = new ContextMenu { Background=panel,Foreground=Foreground };
        for(int i=0;i<names.Length;i++) {
            int index=i;
            var item = new MenuItem { Header=names[i] };
            item.Click += (_,_)=>select(index);
            menu.Items.Add(item);
        }
        button.Click += (_,_)=> { menu.PlacementTarget=button;menu.Placement=System.Windows.Controls.Primitives.PlacementMode.Bottom;menu.IsOpen=true; };
        return button;
    }
    private void Edit(Action change)
    {
        if (Busy && (tab != 7 || settings != 0)) { Alert(L("Disconnect before editing a route.","Перед изменением маршрута отключите туннель.")); Draw(); return; }
        var previous = Profile;
        try { change(); storage.Save(state); }
        catch (FormatException) { Alert(L("Check the format, length and duplicates.", "Проверьте формат, длину и повторы.")); return; }
        catch (Exception)
        {
            Alert(L("Could not save changes. Hide! will close.", "Не удалось сохранить изменения. Hide! закроется."));
            Close(); return;
        }
        if (previous != Profile) { addressRequest++; before = null; }
        Draw();
    }

    private void Alert(string message) => MessageBox.Show(this, message, "Hide!", MessageBoxButton.OK, MessageBoxImage.Warning);

    private TextBlock Text(string text, double size = 15, Brush? color = null, bool bold = false) =>
        new() { Text = text, TextWrapping = TextWrapping.Wrap, Foreground = color ?? Foreground,
            FontSize = size, FontWeight = bold ? FontWeights.SemiBold : FontWeights.Normal,
            Margin = new Thickness(0, 3, 0, 4), VerticalAlignment = VerticalAlignment.Center };

    private Button Button(string text, Action action, bool primary = false)
    {
        var button = new Button { Content = text, Template = template, Cursor = System.Windows.Input.Cursors.Hand,
            Background = primary ? accent : surface, Foreground = primary ? Brushes.Black : Foreground,
            HorizontalAlignment = HorizontalAlignment.Left, Padding = new Thickness(13, 5, 13, 5),
            Margin = new Thickness(0, 3, 0, 3), FontWeight = FontWeights.SemiBold };
        AutomationProperties.SetName(button, text);
        button.Click += (_, _) => action();
        return button;
    }

    private static WrapPanel Row(params FrameworkElement[] items)
    {
        var row = new WrapPanel();
        foreach (var item in items) {
            var m = item.Margin;
            item.Margin = new Thickness(m.Left, m.Top, m.Right + 12, m.Bottom);
            row.Children.Add(item);
        }
        return row;
    }

    private StackPanel Card(string title, params UIElement[] items)
    {
        var stack = new StackPanel();
        if (title.Length>0) stack.Children.Add(Text(title, 16, bold: true));
        foreach (var item in items) stack.Children.Add(item);
        page.Children.Add(new Border { Background = panel, BorderBrush=edge,BorderThickness=new Thickness(1), CornerRadius = new CornerRadius(14),
            Padding = new Thickness(20, 14, 20, 16), Margin = new Thickness(0, 16, 0, 0), Child = stack });
        return stack;
    }

    private WrapPanel Options(string[] labels, int selected, Action<int> choose) =>
        Row(labels.Select((label, i) => Button(label, () => choose(i), selected == i)).ToArray());

    private TextBox Input(string label)
    {
        var box = new TextBox { MaxLength = 253, Padding = new Thickness(9), Margin = new Thickness(0, 6, 0, 6),
            Foreground = Foreground, Background = surface, CaretBrush = Foreground, BorderThickness = new Thickness(0) };
        AutomationProperties.SetName(box, label);
        return box;
    }

    internal void SmokeTest()
    {
        foreach (var language in new[] { Core.Language.English, Core.Language.Russian })
        foreach (var theme in Enum.GetValues<Theme>())
        for (int i = 0; i < 8; i++)
        {
            state.Language = language;
            state.Theme = theme;
            Go(i);
            UpdateLayout();
            if (page.ActualWidth <= 0 || page.Children.Count < 3) throw new InvalidOperationException();
            if (page.Parent is ScrollViewer viewer && viewer.ScrollableHeight > 0)
            {
                viewer.ScrollToBottom();
                UpdateLayout();
                if (viewer.VerticalOffset <= 0) throw new InvalidOperationException("Page did not scroll");
                viewer.ScrollToTop();
                UpdateLayout();
            }
            if (theme != Theme.Alias || language != Core.Language.English) continue;
            var bitmap = new RenderTargetBitmap((int)Width, (int)Height, 96, 96, PixelFormats.Pbgra32);
            bitmap.Render((Visual)Content);
            var png = new PngBitmapEncoder();
            png.Frames.Add(BitmapFrame.Create(bitmap));
            using var file = File.Create($"Hide-{i}.png");
            png.Save(file);
        }
        state.Seasons=true;
        state.Icon=1;
        Go(0);
        UpdateLayout();
        var seasonal=new RenderTargetBitmap((int)Width,(int)Height,96,96,PixelFormats.Pbgra32);
        seasonal.Render((Visual)Content);
        var capture=new PngBitmapEncoder();
        capture.Frames.Add(BitmapFrame.Create(seasonal));
        using var stream=File.Create("Hide-season.png");
        capture.Save(stream);
    }
}
