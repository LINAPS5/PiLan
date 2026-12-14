namespace PiLan;

internal record LinkIp(uint Ip, int Prefix, bool Dynamic, bool Preferred, bool Duplicate = false);
internal partial record Port(Guid Id, string Name, string Description, int Index, bool Wired, bool Up,
    bool Gateway, LinkIp[] Addresses)
{
    public string Label => $"{Name}   •   {Description}";

}

internal record Plan(Port Port, Scope? Scope, bool Temporary, string? Problem)
{
    internal static bool Overlap(uint network, LinkIp other)
    {
        int bits = Math.Min(24, other.Prefix);
        uint mask = bits == 0 ? 0 : uint.MaxValue << (32 - bits);
        return (network & mask) == (other.Ip & mask);
    }

    public static Plan Inspect(Port port, Port[] ports)
    {
        var others = ports.Where(x => x.Index != port.Index && x.Up).SelectMany(x => x.Addresses).ToArray();
        var own = port.Addresses;
        bool temporary = own.Length == 0;
        uint server = temporary
            ? new[] { "192.168.77.1", "192.168.88.1", "172.27.71.1", "10.73.82.1" }
                .Select(V4.Parse).FirstOrDefault(ip => !others.Any(o => Overlap(ip, o)))
            : own[0].Ip;

        Scope? scope = V4.IsPrivate(server) && (server & 255) is not (0 or 255) &&
            (temporary || own[0].Prefix == 24) ? new Scope(server) : null;
        string? problem = true switch
        {
            _ when !port.Wired => "กรุณาเลือกพอร์ต Ethernet จริง",
            _ when !port.Up => "รอสาย LAN • ต่อ PC กับ Pi โดยตรง แล้วเปิดเครื่อง Pi",
            _ when port.Gateway => "พบ Gateway บนพอร์ตนี้ กรุณาใช้พอร์ตที่ต่อกับ Pi โดยตรงเท่านั้น",
            _ when own.Any(a => a.Dynamic) => "พอร์ตนี้ได้รับ IP จาก DHCP อยู่แล้ว จึงไม่เปิดเซิร์ฟเวอร์ซ้อน",
            _ when own.Length > 1 => "พอร์ตนี้มีหลาย IPv4 กรุณาใช้พอร์ตที่มี IP เดียว",
            _ when own.Any(a => a.Duplicate) => "ตรวจพบ IP ของ PC ซ้ำกับเครื่องอื่น",
            _ when own.Any(a => !a.Preferred) => "กำลังรอระบบตรวจสอบ IP ของพอร์ต LAN",
            _ when scope == null => "ต้องใช้ IPv4 ส่วนตัวแบบ /24 ที่ไม่ซ้ำกับเครือข่ายอื่น",
            _ when others.Any(a => Overlap(server, a)) => "วง IP ซ้ำกับการ์ดอื่น กรุณาใช้วง /24 ที่แยกจาก Wi-Fi และ VPN",
            _ => null
        };
        return new(port, scope, temporary, problem);
    }

    public Plan Check(bool requireAddress)
    {
        var ports = PiLan.Port.Scan();
        var current = ports.SingleOrDefault(p => p.Id == Port.Id && p.Index == Port.Index && p.Name == Port.Name)
            ?? throw new InvalidOperationException("ไม่พบพอร์ต LAN เดิม");
        var status = Inspect(current, ports);
        if (status.Problem != null) throw new InvalidOperationException(status.Problem);
        if (status.Scope != Scope || status.Temporary != (Temporary && !requireAddress))
            throw new InvalidOperationException("ค่า IP ของพอร์ตเปลี่ยน กรุณาตรวจสอบอีกครั้ง");
        return status;
    }
}
