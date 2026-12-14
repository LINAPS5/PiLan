using System.Buffers.Binary;
using System.Text.RegularExpressions;

namespace PiLan;

internal static class Smoke
{
    public static string? MacFilter(string input)
    {
        string mac = input.Trim().ToUpperInvariant().Replace('-', ':');
        if (mac == "") return null;
        if (!Regex.IsMatch(mac, @"\A[0-9A-F][02468ACE](:[0-9A-F]{2}){5}\z") || mac == "00:00:00:00:00:00")
            throw new ArgumentException("รูปแบบ MAC ไม่ถูกต้อง เช่น DC:A6:32:01:02:03");
        return mac;
    }

    public static byte[] Packet(Kind kind, byte mac = 1, uint? requested = null, uint? server = null,
        uint clientIp = 0, uint id = 12345)
    {
        var bytes = new byte[300];
        bytes[0] = 1; bytes[1] = 1; bytes[2] = 6;
        BinaryPrimitives.WriteUInt32BigEndian(bytes.AsSpan(4), id);
        bytes[10] = 128;
        BinaryPrimitives.WriteUInt32BigEndian(bytes.AsSpan(12), clientIp);
        new byte[] { 2, 11, 22, 33, 44, mac }.CopyTo(bytes, 28);
        new byte[] { 99, 130, 83, 99, 53, 1, (byte)kind, 12, 2, 112, 105, 61, 7, 1 }.CopyTo(bytes, 236);
        bytes.AsSpan(28, 6).CopyTo(bytes.AsSpan(250));
        int p = 256;
        void Option(byte key, uint value)
        {
            bytes[p++] = key; bytes[p++] = 4;
            BinaryPrimitives.WriteUInt32BigEndian(bytes.AsSpan(p), value); p += 4;
        }
        if (requested.HasValue) Option(50, requested.Value);
        if (server.HasValue) Option(54, server.Value);
        bytes[p] = 255;
        return bytes;
    }

    public static void Test()
    {
        var scope = new Scope(V4.Parse("192.168.77.1"));
        var now = DateTimeOffset.UtcNow;
        List<byte[]> replies = [];
        Lease[] state = [];
        var engine = new LeaseEngine(scope, null, [], now, (b, _) => replies.Add(b), x => state = x, (_, _) => { });
        engine.Process(Request.Read(Packet(Kind.Discover))!, now);
        if (replies.Single()[242] != 2 || engine.Snapshot().Length != 0) throw new Exception("OFFER failed");
        uint ip = BinaryPrimitives.ReadUInt32BigEndian(replies[0].AsSpan(16));
        engine.Process(Request.Read(Packet(Kind.Request, 1, ip, scope.Server))!, now);
        if (replies.Count != 2 || replies[1][242] != 5 || ip != scope.First || state.Single().Ip != ip)
            throw new Exception("ACK failed");
        engine.Process(Request.Read(Packet(Kind.Release, 1, null, scope.Server, ip))!, now);
        if (state.Length != 0) throw new Exception("RELEASE failed");
    }
}
