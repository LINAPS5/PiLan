using System.Runtime.InteropServices;
using System.Text;

namespace PiLan;

internal static class Program
{
    [DllImport("libc")] private static extern uint geteuid();
    [DllImport("libc")] private static extern uint umask(uint mask);

    private static void Log(string tag, string message) =>
        Console.WriteLine($"{DateTime.Now:HH:mm:ss}  {tag,-9} {message}");

    private static void Table(Lease[] leases)
    {
        Console.WriteLine();
        Console.WriteLine("  IP ADDRESS       MAC ADDRESS         ACK        EXPIRES    HOSTNAME");
        foreach (var l in leases)
            Console.WriteLine($"  {l.Address,-16} {l.Mac,-19} {l.GrantedTime}   {l.EndTime}   {l.DisplayName}");
        if (leases.Length == 0) Console.WriteLine("  ยังไม่มี IP ที่ยืนยันแล้ว");
        Console.WriteLine();
    }

    private static void Show(Plan plan)
    {
        Console.WriteLine($"  {plan.Port.Name}   {plan.Port.Description}   {(plan.Port.Up ? "UP" : "DOWN")}");
        if (plan.Scope is { } s)
            Console.WriteLine($"  PC  {V4.Text(s.Server)}/24{(plan.Temporary ? " (ชั่วคราว)" : "")}    IP  {V4.Text(s.First)} – {V4.Text(s.Last)}    1 ชั่วโมง");
        if (plan.Problem != null) Console.WriteLine("  " + plan.Problem);
    }

    public static int Main(string[] args)
    {
        Console.OutputEncoding = Encoding.UTF8;
        Console.WriteLine("Pi LAN   /   DHCP Server   •   Linux");
        try
        {
            if (args is ["--help"] or ["-h"])
            {
                Console.WriteLine("""
                    ./PiLan --list         แสดงพอร์ต Ethernet
                    ./PiLan --self-test    ทดสอบ DHCP ในหน่วยความจำ
                    sudo ./PiLan           เลือกพอร์ตและยืนยันใน Terminal
                    sudo ./PiLan --interface enp3s0 --direct [--mac DC:A6:32:01:02:03]
                    --direct ยืนยันว่าต่อสายตรงกับ Pi หรือวงแยกที่ไม่มี DHCP อื่น
                    """);
                return 0;
            }
            if (args is ["--self-test"])
            {
                Smoke.Test();
                Console.WriteLine("PASS  DISCOVER > OFFER > REQUEST > ACK > RELEASE (in memory)");
                return 0;
            }
            string? name = null, filter = null;
            bool confirmed = false;
            bool list = args is ["--list"];
            for (int i = 0; !list && i < args.Length; i++)
                switch (args[i])
                {
                    case "--interface" when i + 1 < args.Length: name = args[++i]; break;
                    case "--mac" when i + 1 < args.Length: filter = Smoke.MacFilter(args[++i]); break;
                    case "--direct": confirmed = true; break;
                    default: throw new ArgumentException("คำสั่งไม่ถูกต้อง ใช้ ./PiLan --help");
                }

            var ports = Port.Scan();
            var wired = ports.Where(x => x.Wired).OrderByDescending(x => x.Up).ToArray();
            if (wired.Length == 0) throw new Exception("ไม่พบพอร์ต Ethernet จริง กรุณาตรวจสอบอะแดปเตอร์ LAN");
            if (list || name == null)
            {
                for (int i = 0; i < wired.Length; i++)
                {
                    Console.Write($"[{i + 1}]");
                    Show(Plan.Inspect(wired[i], ports));
                }
                if (list) return 0;
            }
            if (geteuid() != 0) throw new Exception("ใช้ sudo ./PiLan เพื่อเริ่มแจก IP");
            if (confirmed && name == null) throw new ArgumentException("ระบุ --interface คู่กับ --direct");
            if (name == null && wired.Length > 1)
            {
                Console.Write("เลือกหมายเลขพอร์ตที่ต่อกับ Pi > ");
                if (!int.TryParse(Console.ReadLine(), out int n) || n < 1 || n > wired.Length) return 1;
                name = wired[n - 1].Name;
            }
            var selected = name == null ? wired[0] : wired.FirstOrDefault(x => x.Name == name)
                ?? throw new Exception("ไม่พบพอร์ตที่ระบุ กรุณาใช้ ./PiLan --list");
            var plan = Plan.Inspect(selected, ports);
            if (name != null) Show(plan);
            if (plan.Problem != null) throw new InvalidOperationException(plan.Problem);
            if (filter != null) Console.WriteLine($"  MAC  {filter}");
            if (!confirmed)
            {
                Console.WriteLine("ใช้เฉพาะสายตรงถึง Pi หรือวงแยกที่ไม่มี DHCP อื่น ห้ามต่อกับเราเตอร์");
                Console.Write("พิมพ์ YES เพื่อเริ่มแจก IP > ");
                if (!string.Equals(Console.ReadLine()?.Trim(), "YES", StringComparison.OrdinalIgnoreCase)) return 0;
            }
            umask(0x3f); // 0077: private lease records
            using var stop = new CancellationTokenSource();
            void Cancel(PosixSignalContext context) { context.Cancel = true; stop.Cancel(); }
            using var interrupt = PosixSignalRegistration.Create(PosixSignal.SIGINT, Cancel);
            using var terminate = PosixSignalRegistration.Create(PosixSignal.SIGTERM, Cancel);
            using var hangup = PosixSignalRegistration.Create(PosixSignal.SIGHUP, Cancel);
            var server = new Server(plan, filter, Log, Table, () => Console.WriteLine("  Ctrl+C เพื่อหยุดแจก IP"));
            try { server.Run(stop.Token); }
            catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
            Log("STOP", "หยุดแจก IP แล้ว");
            return 0;
        }
        catch (Exception e) { Console.Error.WriteLine("ERROR  " + e.Message); return 1; }
    }
}
