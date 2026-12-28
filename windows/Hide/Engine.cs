using System.Diagnostics;
using System.IO;
using System.Net.NetworkInformation;
using System.Security.Cryptography;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.System.JobObjects;

namespace Hide.Desktop;

// A job owns the engine and its children even when the controller is terminated.
internal sealed class Engine : IDisposable
{
    private readonly HANDLE job;
    private readonly List<Process> processes = [];
    public bool Failed => processes.Any(p => p.HasExited);
    internal static string Mihomo => Path.Combine(AppContext.BaseDirectory, "mihomo.exe");
    internal static string Tor => Path.Combine(AppContext.BaseDirectory, "tor", "tor.exe");

    public static void Check(string path, string sha)
    {
        using var file = File.OpenRead(path);
        if (!Convert.ToHexStringLower(SHA256.HashData(file)).Equals(sha, StringComparison.Ordinal)) throw new InvalidDataException();
    }

    public unsafe Engine()
    {
        Check(Mihomo, "91252a65f22b21fe9185872f38b58e793c994bd2a3749df2327612c827eef292");
        job = PInvoke.CreateJobObject(null, (string?)null);
        var info = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if (job.IsNull || !PInvoke.SetInformationJobObject(job, JOBOBJECTINFOCLASS.JobObjectExtendedLimitInformation,
            &info, (uint)sizeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION))) throw new InvalidOperationException();
    }

    internal Process Start(string binary, string directory, string input, params string[] arguments)
    {
        var start = new ProcessStartInfo(binary) {
            WorkingDirectory = directory, UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var key in start.Environment.Keys.ToArray())
            if (key.StartsWith("CLASH_", StringComparison.OrdinalIgnoreCase) || key.EndsWith("_PROXY", StringComparison.OrdinalIgnoreCase))
                start.Environment.Remove(key);
        foreach (var arg in arguments) start.ArgumentList.Add(arg);
        var process = Process.Start(start) ?? throw new InvalidOperationException();
        processes.Add(process);
        if (!PInvoke.AssignProcessToJobObject(job, new HANDLE(process.Handle)))
        {
            process.Kill(true);
            throw new InvalidOperationException();
        }
        // Even startup errors can contain credentials. Never send child output to logs.
        process.BeginOutputReadLine();
        process.BeginErrorReadLine();
        process.StandardInput.Write(input);
        process.StandardInput.Close();
        return process;
    }

    public Process StartTun(string directory, string config, bool check = false) =>
        Start(Mihomo, directory, config, check ? ["-t","-d",directory,"-f","-"] : ["-d",directory,"-f","-"]);

    public static NetworkInterface? Adapter(string name) => NetworkInterface.GetAllNetworkInterfaces()
        .SingleOrDefault(i => i.Name == name && i.OperationalStatus == OperationalStatus.Up);

    public async Task<NetworkInterface> WaitForAdapter(string name, CancellationToken ct)
    {
        for (int attempt = 0; attempt < 100 && !Failed; attempt++)
        {
            if (Adapter(name) is { } adapter) return adapter;
            await Task.Delay(150, ct);
        }
        throw new InvalidOperationException("Adapter unavailable");
    }

    public void Dispose()
    {
        PInvoke.CloseHandle(job);
        foreach (var child in processes) { child.WaitForExit(3000); child.Dispose(); }
    }
}
