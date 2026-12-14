using System.Text.Json;
using System.Text.RegularExpressions;

namespace PiLan;

internal static class LinuxPorts
{
    private static bool Flag(JsonElement item, string key) =>
        item.TryGetProperty(key, out var value) && value.ValueKind == JsonValueKind.True;

    public static Port[] Parse(string links, string routes, Func<string, bool> physical)
    {
        using var devices = JsonDocument.Parse(links);
        using var defaults = JsonDocument.Parse(routes);
        var gateways = defaults.RootElement.EnumerateArray().Where(r => r.TryGetProperty("dev", out _))
            .Select(r => r.GetProperty("dev").GetString()).ToHashSet();
        List<Port> ports = [];
        foreach (var link in devices.RootElement.EnumerateArray())
        {
            var name = link.GetProperty("ifname").GetString()!;
            int index = link.GetProperty("ifindex").GetInt32();
            var mac = link.TryGetProperty("address", out var hw) ? hw.GetString()! : "";
            bool ethernet = link.TryGetProperty("link_type", out var type) && type.GetString() == "ether";
            bool wired = ethernet && Regex.IsMatch(name, @"\A[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}\z")
                && Regex.IsMatch(mac, @"\A[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}\z") && physical(name);
            var flags = link.GetProperty("flags").EnumerateArray().Select(s => s.GetString()).ToHashSet();
            bool up = flags.Contains("UP") && flags.Contains("LOWER_UP") && !flags.Contains("NO-CARRIER");
            List<LinkIp> addresses = [];
            if (link.TryGetProperty("addr_info", out var all))
                foreach (var a in all.EnumerateArray())
                {
                    if (a.GetProperty("family").GetString() != "inet") continue;
                    uint address = V4.Parse(a.GetProperty("local").GetString()!);
                    if (address == 0 || V4.IsLinkLocal(address)) continue;
                    addresses.Add(new(address, a.GetProperty("prefixlen").GetInt32(),
                        Flag(a, "dynamic") || (a.TryGetProperty("protocol", out var protocol) && protocol.ToString() == "dhcp"),
                        !Flag(a, "tentative") && !Flag(a, "deprecated"), Flag(a, "dadfailed")));
                }
            Guid id = wired ? Guid.ParseExact(mac.Replace(":", "").PadLeft(32, '0'), "N") : Guid.Empty;
            ports.Add(new Port(id, name, mac.ToUpperInvariant(), index, wired, up, gateways.Contains(name), [.. addresses]));
        }
        return ports.ToArray();
    }
}
