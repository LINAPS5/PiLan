using System.Net.Sockets;
using System.Security.Principal;

namespace PiLan;

internal sealed class Server(Plan plan, string? filter, Action<string, string> log, Action<Lease[]> update, Action ready)
{
#if WINDOWS
    public static bool IsAdmin => new WindowsPrincipal(WindowsIdentity.GetCurrent())
        .IsInRole(WindowsBuiltInRole.Administrator);
#endif

    public void Run(CancellationToken stop)
    {
#if WINDOWS
        if (!IsAdmin) throw new InvalidOperationException("กรุณาเปิด PiLan.exe ด้วยสิทธิ์ Administrator");
#endif
        plan.Check(false);
        var scope = plan.Scope!;
        LeaseFile file = LeaseFile.For(plan.Port.Id, scope);
        Lease[] saved = file.Load();
        stop.ThrowIfCancellationRequested();
        using var address = plan.Temporary ? new TemporaryAddress(plan) : null;
        if (address != null)
        {
            log("SETUP", $"เตรียม IP ชั่วคราว {V4.Text(scope.Server)}");
            for (int attempt = 0; attempt < 32; attempt++)
            {
                if (stop.WaitHandle.WaitOne(250)) stop.ThrowIfCancellationRequested();
                var port = Port.Scan().FirstOrDefault(x => x.Id == plan.Port.Id);
                if (port == null || !port.Up || port.Addresses.Any(x => x.Preferred || x.Duplicate)) break;
            }
        }
        plan.Check(true);
        stop.ThrowIfCancellationRequested();
#if WINDOWS
        using var firewall = new FirewallRule(plan.Port);
#endif
        using var udp = OpenSocket(scope);
        var engine = new LeaseEngine(scope, filter, saved, DateTimeOffset.UtcNow, udp.Send, file.Save, log);
        var buffer = new byte[4096];
        var last = engine.Snapshot();
        update(last);
        if (last.Length > 0) log("LEASE", $"โหลดประวัติที่ยังไม่หมดอายุ {last.Length} รายการ");
        log("START", $"{plan.Port.Name}  •  {V4.Text(scope.Server)}  •  UDP 67  •  รอ DHCP จาก Pi");
        ready();

        long nextCheck = 0;
        int handled = 0;
        while (!stop.IsCancellationRequested)
        {
            long clock = Environment.TickCount64;
            if (clock >= nextCheck)
            {
                plan.Check(true);
                if (engine.Tick(DateTimeOffset.UtcNow)) update(last = engine.Snapshot());
                nextCheck = clock + 1000;
                handled = 0;
            }
            int count = udp.Read(buffer, out uint peer);
            if (stop.IsCancellationRequested || count == 0 || handled >= 25) continue;
            Request? request = Request.Read(buffer.AsSpan(0, count));
            if (request == null || (peer != 0 && peer != request.ClientIp)) continue;
            handled++;
            plan.Check(true);
            stop.ThrowIfCancellationRequested();
            engine.Process(request, DateTimeOffset.UtcNow);
            var current = engine.Snapshot();
            if (!last.SequenceEqual(current)) update(last = current);
        }
    }

    private Transport OpenSocket(Scope scope)
    {
#if WINDOWS
        try { return new Transport(plan.Port.Index, scope.Server); }
#else
        try { return new Transport(plan.Port.Index, plan.Port.Name); }
#endif
        catch (SocketException e) when (e.SocketErrorCode is SocketError.AddressAlreadyInUse or SocketError.AccessDenied)
        {
            throw new InvalidOperationException("เปิด UDP 67 ไม่ได้ ตรวจสอบสิทธิ์, Internet Sharing, Hotspot หรือ DHCP อื่น", e);
        }
    }
}
