using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace PiLan;

internal static class IpTool
{
    public static string Run(params string[] args)
    {
        string exe = new[] { "/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip" }
            .FirstOrDefault(File.Exists) ?? throw new InvalidOperationException("ไม่พบคำสั่ง ip (iproute2)");
        var info = new ProcessStartInfo(exe) { RedirectStandardOutput = true, RedirectStandardError = true,
            UseShellExecute = false, StandardOutputEncoding = Encoding.UTF8 };
        foreach (string arg in args) info.ArgumentList.Add(arg);
        info.Environment["LC_ALL"] = "C";
        using var proc = Process.Start(info) ?? throw new IOException("Cannot run ip");
        var output = proc.StandardOutput.ReadToEndAsync();
        var error = proc.StandardError.ReadToEndAsync();
        if (!proc.WaitForExit(4000)) { proc.Kill(); throw new TimeoutException("ip timed out"); }
        if (proc.ExitCode != 0) throw new IOException($"ip: {error.Result.Trim()}");
        return output.Result;
    }
}

internal partial record Port
{
    public static Port[] Scan() => LinuxPorts.Parse(
        IpTool.Run("-j", "address", "show"), IpTool.Run("-j", "-4", "route", "show", "default"),
        name =>
        {
            string dir = "/sys/class/net/" + name;
            return Directory.Exists(dir + "/device") && !Directory.Exists(dir + "/wireless") &&
                !Directory.Exists(dir + "/phy80211") && !Directory.Exists(dir + "/master") &&
                !Directory.Exists(dir + "/bridge") && !File.Exists(dir + "/bonding_slave/state");
        });
}

internal sealed class TemporaryAddress : IDisposable
{
    private readonly Plan plan;
    private readonly string cidr;
    public TemporaryAddress(Plan plan)
    {
        this.plan = plan;
        if (!plan.Temporary || plan.Scope == null) throw new InvalidOperationException();
        cidr = V4.Text(plan.Scope.Server) + "/24";
        IpTool.Run("-4", "address", "add", cidr, "dev", plan.Port.Name);
    }

    public void Dispose()
    {
        var link = Port.Scan().FirstOrDefault(p => p.Id == plan.Port.Id && p.Index == plan.Port.Index);
        if (link != null && link.Addresses.Any(a => a.Ip == plan.Scope!.Server && a.Prefix == 24 && !a.Dynamic))
            IpTool.Run("-4", "address", "del", cidr, "dev", link.Name);
    }
}
