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
        FontSize = 15;
        UseLayoutRounding = true;
        Draw();
    }

    private void Draw()
    {
        Title = L("Hide!  ·  Windows preview", "Hide!  ·  Предварительная версия для Windows");
        bool light = !state.Seasons && state.Theme == Theme.Pearl;
        Background = Ink(light ? "#F7F6F2" : state.Theme == Theme.Midnight && !state.Seasons ? "#0B111C" : "#0D0D0E");
        Foreground = Ink(light ? "#202027" : "#F2EEE4");
        panel = Ink(light ? "#FFFFFF" : "#19191C");
        surface = Ink(light ? "#EBE9E4" : "#2A2A2D");
        muted = Ink(light ? "#595963" : "#B8B7BC");
        accent = Ink(state.Seasons ? DateTime.Now.Month switch {
            3 or 4 or 5 => "#7FE3CD", 6 or 7 or 8 => "#CCEA86",
            9 or 10 or 11 => "#FFAB64", _ => "#9CD6FF" } : "#FF7358");

        var layout = new DockPanel { Background = Background };
        var side = new StackPanel { Width = 200, Margin = new Thickness(14, 24, 14, 12) };
        var rail = new Border { Background = panel, Child = new ScrollViewer {
            Content = side, VerticalScrollBarVisibility = ScrollBarVisibility.Auto } };
        DockPanel.SetDock(rail, Dock.Left);
        layout.Children.Add(rail);
        var iconImage = BitmapDecoder.Create(new Uri("pack://application:,,,/Hide.ico"), BitmapCreateOptions.None,
            BitmapCacheOption.OnLoad).Frames.OrderByDescending(frame => frame.PixelWidth).First();
        var image = new Image { Source = iconImage, Width = 46, Height = 46 };
        RenderOptions.SetBitmapScalingMode(image, BitmapScalingMode.HighQuality);
        var logo = Row(image,
                       Text("hide!", 32, bold: true));
        logo.Margin = new Thickness(8, 0, 0, 26);
        side.Children.Add(logo);
        string[] titles = Ru ? ["Обзор","Личности","Профили","Серверы","Маршруты","Мосты Tor","Инспектор","Настройки"]
                             : ["Overview","Identities","Profiles","Servers","Routing","Tor Bridges","Inspector","Settings"];
        string[] glyphs = ["\uE80F","\uE77B","\uE8FD","\uE968","\uE8AB","\uE774","\uE721","\uE713"];
        for (int i = 0; i < titles.Length; i++)
        {
            var index = i;
            var b = Button(titles[i], () => Go(index));
            b.HorizontalAlignment = HorizontalAlignment.Stretch;
            b.HorizontalContentAlignment = HorizontalAlignment.Left;
            b.Background = tab == i ? surface : Brushes.Transparent;
            b.Padding = new Thickness(14, 12, 12, 12);
            var icon = Text(glyphs[i], 17, tab == i ? accent : muted);
            icon.FontFamily = new FontFamily("Segoe Fluent Icons, Segoe MDL2 Assets");
            b.Content = Row(icon, Text(titles[i], 15, bold: tab == i));
            side.Children.Add(b);
        }
        var note = Text(L("Windows preview\nTunnel unavailable", "Версия для Windows\nТуннель недоступен"), 13, muted);
        note.Margin = new Thickness(14, 30, 0, 0);
        side.Children.Add(note);
        page = new StackPanel { Margin = new Thickness(30, 25, 30, 30) };
        layout.Children.Add(new ScrollViewer { Content = page, VerticalScrollBarVisibility = ScrollBarVisibility.Auto });
        Content = layout;
        page.Children.Add(Text(titles[tab], 30, bold: true));
        page.Children.Add(Text(Profile.Name + "   /   " + Summary(), 14, muted));
        Action[] views = [Overview, Identities, Profiles, Servers, Routing, Bridges, Inspector, Settings];
        views[tab]();
    }

    private void Go(int index) { tab = index; Draw(); }
    private void Edit(Action change)
    {
        try { change(); storage.Save(state); }
        catch (FormatException) { Alert(L("Check the format, length and duplicates.", "Проверьте формат, длину и повторы.")); return; }
        catch (Exception)
        {
            Alert(L("Could not save changes. Hide! will close.", "Не удалось сохранить изменения. Hide! закроется."));
            Close(); return;
        }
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
            HorizontalAlignment = HorizontalAlignment.Left, Padding = new Thickness(14, 9, 14, 9),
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
        stack.Children.Add(Text(title, 18, bold: true));
        foreach (var item in items) stack.Children.Add(item);
        page.Children.Add(new Border { Background = panel, CornerRadius = new CornerRadius(15),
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
            if (theme != Theme.Alias || language != Core.Language.English) continue;
            var bitmap = new RenderTargetBitmap((int)Width, (int)Height, 96, 96, PixelFormats.Pbgra32);
            bitmap.Render((Visual)Content);
            var png = new PngBitmapEncoder();
            png.Frames.Add(BitmapFrame.Create(bitmap));
            using var file = File.Create($"Hide-{i}.png");
            png.Save(file);
        }
    }
}
