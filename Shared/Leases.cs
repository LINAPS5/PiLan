using System.IO;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace PiLan;

internal sealed record Lease(string Mac, string Host, uint Ip, DateTimeOffset Granted, DateTimeOffset Expires)
{
    public string Address => V4.Text(Ip);
    public string DisplayName => Host.Length == 0 ? "ไม่ระบุชื่อ" : Host;
    public string GrantedTime => Granted.LocalDateTime.ToString("HH:mm:ss");
    public string EndTime => Expires.LocalDateTime.ToString("HH:mm:ss");
}

internal sealed record Pending(uint Ip, uint Xid, string Host, DateTimeOffset Until);

[JsonSerializable(typeof(Lease[]))]
internal partial class LeaseJson : JsonSerializerContext { }

internal sealed class LeaseFile(string path)
{
    public static LeaseFile For(Guid id, Scope scope) => new(Path.Combine(
        OperatingSystem.IsLinux() ? "/var/lib" : Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "PiLan",
        $"{id:N}-{V4.Text(scope.Network)}.json"));

    public Lease[] Load()
    {
        if (!File.Exists(path)) return [];
        return JsonSerializer.Deserialize(File.ReadAllBytes(path), LeaseJson.Default.LeaseArray)
            ?? throw new InvalidDataException("อ่านประวัติการแจก IP ไม่ได้");
    }

    public void Save(Lease[] leases)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        string tmp = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            File.WriteAllBytes(tmp, JsonSerializer.SerializeToUtf8Bytes(leases, LeaseJson.Default.LeaseArray));
            File.Move(tmp, path, true);
        }
        finally { if (File.Exists(tmp)) File.Delete(tmp); }
    }
}

// This engine has a single owner (the UDP worker). UI readers only receive snapshots.
internal sealed class LeaseEngine
{
    private readonly Scope scope;
    private readonly string? allowedMac;
    private readonly Dictionary<string, Lease> active = [];
    private readonly Dictionary<string, Pending> pending = [];
    private readonly Dictionary<uint, DateTimeOffset> declined = [];
    private readonly Action<Lease[]> persist;
    private readonly Action<string, string> log;
    private readonly Action<byte[], uint> send;
    public Lease[] Snapshot() => active.Values.OrderBy(x => x.Ip).ToArray();

    public LeaseEngine(Scope scope, string? allowedMac, IEnumerable<Lease> saved, DateTimeOffset now,
        Action<byte[], uint> send, Action<Lease[]> persist, Action<string, string> log)
    {
        this.scope = scope;
        this.allowedMac = allowedMac;
        this.send = send;
        this.persist = persist;
        this.log = log;
        foreach (var item in saved.Where(x => x.Expires > now && scope.Contains(x.Ip)))
        {
            if (!Regex.IsMatch(item.Mac, @"\A([0-9A-F]{2}:){5}[0-9A-F]{2}\z") ||
                !Regex.IsMatch(item.Host, @"\A[0-9A-Za-z._-]{0,63}\z") || active.Values.Any(x => x.Ip == item.Ip)
                || !active.TryAdd(item.Mac, item)) throw new InvalidDataException("ประวัติ IP ไม่ถูกต้องหรือมี IP ซ้ำ");
        }
    }

    public bool Tick(DateTimeOffset now)
    {
        foreach (var p in pending.Where(x => x.Value.Until <= now).ToArray()) pending.Remove(p.Key);
        foreach (var d in declined.Where(x => x.Value <= now).ToArray()) declined.Remove(d.Key);
        var expired = active.Values.Where(l => l.Expires <= now).ToArray();
        foreach (var l in expired)
        {
            active.Remove(l.Mac);
            log("EXPIRE", $"{l.Address}  •  {l.Mac}  หมดอายุ");
        }
        if (expired.Length == 0) return false;
        persist(Snapshot());
        return true;
    }

    public void Process(Request r, DateTimeOffset now)
    {
        Tick(now);
        if (allowedMac != null && r.Mac != allowedMac)
        {
            log("SKIP", $"ข้าม {r.Mac} เพราะไม่ตรงกับ MAC ที่กำหนด");
            return;
        }
        if (r.Server is uint selected && selected != scope.Server)
        {
            if (r.Type == Kind.Request) pending.Remove(r.Mac);
            return;
        }
        active.TryGetValue(r.Mac, out var lease);
        pending.TryGetValue(r.Mac, out var offer);
        switch (r.Type)
        {
            case Kind.Discover when r.ClientIp == 0 && r.Server == null:
                log("DISCOVER", $"{r.Mac}  {r.Host}");
                uint candidate = lease?.Ip ?? offer?.Ip ?? scope.First;
                while (candidate <= scope.Last && (declined.ContainsKey(candidate) ||
                    active.Values.Any(x => x.Ip == candidate && x.Mac != r.Mac) ||
                    pending.Any(x => x.Value.Ip == candidate && x.Key != r.Mac))) candidate++;
                if (candidate > scope.Last) { log("FULL", "ไม่มี IP ว่างในช่วงที่กำหนด"); return; }
                send(r.Reply(Kind.Offer, scope, candidate), uint.MaxValue);
                pending[r.Mac] = new(candidate, r.Xid, r.Host, now.AddSeconds(60));
                log("OFFER", $"{V4.Text(candidate)}  →  {r.Mac}  รอการตอบรับ");
                return;
            case Kind.Request:
                if (r.ClientIp != 0 && (r.Server != null || r.Requested != null)) return;
                if (r.ClientIp == 0 && r.Requested == null) return;
                uint request = r.Requested ?? r.ClientIp;
                log("REQUEST", $"{r.Mac}  ขอ {V4.Text(request)}");
                bool selecting = r.Server != null;
                if (!selecting && lease == null) return; // Unknown INIT-REBOOT or RENEW
                bool offered = selecting && offer?.Xid == r.Xid && offer.Ip == request;
                if (!scope.Contains(request) || (!offered && lease?.Ip != request))
                {
                    send(r.Reply(Kind.Nak, scope, 0), uint.MaxValue);
                    log("NAK", $"ปฏิเสธ {V4.Text(request)}  •  {r.Mac}");
                    return;
                }
                var host = r.Host.Length > 0 ? r.Host :
                    !string.IsNullOrEmpty(offer?.Host) ? offer.Host : lease?.Host ?? "";
                var next = new Lease(r.Mac, host, request, now, now.AddSeconds(Scope.Duration));
                // Reserve durably before sending. Roll back a failed send, and never show it as ACK.
                persist(active.Values.Where(x => x.Mac != r.Mac).Append(next).ToArray());
                try { send(r.Reply(Kind.Ack, scope, request), r.ClientIp == 0 ? uint.MaxValue : r.ClientIp); }
                catch { persist(Snapshot()); throw; }
                active[r.Mac] = next;
                pending.Remove(r.Mac);
                log("ACK", $"{next.Address}  →  {r.Mac}  {host}  •  ถึง {next.EndTime}");
                return;
            case Kind.Release when r.Server == scope.Server && lease != null && lease.Ip == r.ClientIp:
                active.Remove(r.Mac);
                pending.Remove(r.Mac);
                persist(Snapshot());
                log("RELEASE", $"{r.Mac}  คืน {lease.Address}");
                return;
            case Kind.Decline when r.Server == scope.Server && r.Requested is uint bad &&
                (lease?.Ip == bad || offer?.Ip == bad):
                pending.Remove(r.Mac);
                if (active.Remove(r.Mac)) persist(Snapshot());
                declined[bad] = now.AddMinutes(10);
                log("DECLINE", $"อุปกรณ์แจ้งว่า {V4.Text(bad)} ซ้ำ จึงพัก IP นี้ 10 นาที");
                return;
        }
    }
}
