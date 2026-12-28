using System.IO;
using System.Security.Cryptography;
using System.Text.Json;
using System.Windows;
using Hide.Core;

namespace Hide.Desktop;

internal sealed class Storage(string directory)
{
    private readonly string file = Path.Combine(directory, "workspace.dat");
    public Workspace Load()
    {
        if (!File.Exists(file)) return new();
        var data = ProtectedData.Unprotect(File.ReadAllBytes(file), null, DataProtectionScope.CurrentUser);
        return JsonSerializer.Deserialize<Workspace>(data) ?? throw new InvalidDataException();
    }

    public void Save(Workspace state)
    {
        var data = ProtectedData.Protect(JsonSerializer.SerializeToUtf8Bytes(state), null, DataProtectionScope.CurrentUser);
        Directory.CreateDirectory(directory);
        File.WriteAllBytes(file + ".new", data);
        File.Move(file + ".new", file, true);
    }
}

internal static class Program
{
    [STAThread]
    public static int Main(string[] args)
    {
        if (args is ["--tun-lab"]) return TunLab.Run().GetAwaiter().GetResult();
        if (args is ["--check-tor"])
        {
            try { TunnelWorker.TestTor().GetAwaiter().GetResult(); return 0; }
            catch { return 12; }
        }
        string home = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Hide", "Preview");
        if (args is ["--worker",var token])
        {
            try { return TunnelWorker.Run(token,new Storage(home)).GetAwaiter().GetResult(); }
            catch { return 13; }
        }
        var app = new Application();
        bool test = args is ["--smoke-test"];
        using var gate = new Mutex(true, @"Local\HidePreview-" + (test ? Guid.NewGuid().ToString() : Environment.UserName), out bool first);
        if (!first) return 1;
        string folder = test ? Directory.CreateTempSubdirectory("HideSmoke").FullName : home;
        try
        {
            var storage = new Storage(folder);
            if (test)
            {
                var state = new Workspace();
                state.Current.Import("hy2://sample@192.0.2.1:443");
                state.Current.SetRule("example.org", ActionKind.Block);
                storage.Save(state);
                if (storage.Load().Current.Servers.Count != 1) return 2;
            }
            var window = new Shell(storage);
            if (test)
            {
                window.ShowInTaskbar = false;
                window.ShowActivated = false;
                window.WindowStartupLocation = WindowStartupLocation.Manual;
                window.Left = -20000;
                window.Loaded += (_, _) => {
                    try { window.SmokeTest(); app.Shutdown(0); }
                    catch (Exception e) { RecordFailure(e); app.Shutdown(3); }
                };
            }
            return app.Run(window);
        }
        catch (Exception error)
        {
            if (test) RecordFailure(error);
            else MessageBox.Show("Could not open the Hide! workspace. Check your Windows account and storage.", "Hide!");
            return 4;
        }
        finally { if (test) Directory.Delete(folder, true); }
    }

    static void RecordFailure(Exception error) =>
        File.WriteAllText("Hide-smoke-error.txt", error.GetType().Name + Environment.NewLine + error.StackTrace);
}
