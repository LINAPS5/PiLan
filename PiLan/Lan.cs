using Microsoft.Win32;
using System.ComponentModel;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace PiLan;

internal partial record Port
{
    // NCF_PHYSICAL avoids presenting WSL, virtual switches, tunnels or Wi-Fi as a Pi port.
    private static HashSet<Guid> Hardware()
    {
        using var key = Registry.LocalMachine.OpenSubKey(
            @"SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}");
        HashSet<Guid> result = [];
        if (key == null) return result;
        foreach (var name in key.GetSubKeyNames().Where(n => int.TryParse(n, out _)))
        {
            try
            {
                using var card = key.OpenSubKey(name);
                if (card?.GetValue("Characteristics") is int flags && (flags & 4) != 0 &&
                    Guid.TryParse(card.GetValue("NetCfgInstanceId") as string, out var id)) result.Add(id);
            }
            catch (UnauthorizedAccessException) { }
        }
        return result;
    }

    public static Port[] Scan()
    {
        var physical = Hardware();
        List<Port> result = [];
        foreach (var n in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (!n.Supports(NetworkInterfaceComponent.IPv4)) continue;
            var props = n.GetIPProperties();
            var ipv4 = props.GetIPv4Properties();
            if (ipv4 == null) continue;
            Guid.TryParse(n.Id, out var id);
            bool wired = physical.Contains(id) && n.NetworkInterfaceType is
                NetworkInterfaceType.Ethernet or NetworkInterfaceType.GigabitEthernet or
                NetworkInterfaceType.FastEthernetFx or NetworkInterfaceType.FastEthernetT;
            var addresses = props.UnicastAddresses.Where(a => a.Address.AddressFamily == AddressFamily.InterNetwork)
                .Select(a => new LinkIp(V4.Number(a.Address), a.PrefixLength, a.PrefixOrigin == PrefixOrigin.Dhcp,
                    a.DuplicateAddressDetectionState == DuplicateAddressDetectionState.Preferred,
                    a.DuplicateAddressDetectionState == DuplicateAddressDetectionState.Duplicate))
                .Where(a => a.Ip != 0 && !V4.IsLinkLocal(a.Ip)).ToArray();
            result.Add(new Port(id, n.Name, n.Description, ipv4.Index, wired,
                n.OperationalStatus == OperationalStatus.Up,
                props.GatewayAddresses.Any(g => g.Address.AddressFamily == AddressFamily.InterNetwork &&
                    V4.Number(g.Address) != 0), addresses));
        }
        return result.ToArray();
    }
}

internal sealed class TemporaryAddress : IDisposable
{
    [DllImport("iphlpapi.dll")]
    private static extern uint AddIPAddress(uint address, uint mask, uint index, out uint context, out uint instance);
    [DllImport("iphlpapi.dll")]
    private static extern uint DeleteIPAddress(uint context);
    private readonly uint context;
    public TemporaryAddress(Plan plan)
    {
        if (!plan.Temporary || plan.Scope == null) throw new InvalidOperationException();
        uint error = AddIPAddress(System.Buffers.Binary.BinaryPrimitives.ReverseEndianness(plan.Scope.Server),
            0x00ffffff, (uint)plan.Port.Index, out context, out _);
        if (error != 0) throw new Win32Exception((int)error, $"เพิ่ม IP ชั่วคราวไม่ได้ (Windows {error})");
    }

    public void Dispose()
    {
        uint error = DeleteIPAddress(context);
        if (error != 0 && error != 1168)
            throw new Win32Exception((int)error, $"ลบ IP ชั่วคราวไม่ได้ (Windows {error}) กรุณาตรวจสอบการ์ด LAN");
    }
}

internal sealed class FirewallRule : IDisposable
{
    private readonly dynamic rules;
    private readonly string name = "Pi LAN DHCP " + Guid.NewGuid().ToString("N");
    public FirewallRule(Port port)
    {
        string exe = Environment.ProcessPath ?? throw new InvalidOperationException("ไม่พบตำแหน่ง PiLan.exe");
        if (!string.Equals(System.IO.Path.GetFileName(exe), "PiLan.exe", StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("กรุณาเปิดไฟล์ PiLan.exe โดยตรง");

        dynamic policy = Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2", true)!)!;
        dynamic rule = Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwRule", true)!)!;
        rules = policy.Rules;
        rule.Name = name;
        rule.Description = "Pi LAN • Direct Ethernet DHCP. Removed when the server stops.";
        rule.ApplicationName = exe;
        rule.Protocol = 17;
        rule.LocalPorts = "67";
        rule.RemotePorts = "68";
        rule.Direction = 1;
        rule.Interfaces = new object[] { port.Name };
        rule.Profiles = 7;
        rule.Action = 1;
        rule.Enabled = true;
        rules.Add(rule);
    }

    public void Dispose()
    {
        try { rules.Remove(name); }
        catch (Exception e) { throw new InvalidOperationException($"ลบกฎ Firewall ไม่สำเร็จ กรุณาตรวจสอบกฎ {name}", e); }
    }
}
