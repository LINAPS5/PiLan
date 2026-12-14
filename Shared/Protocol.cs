using System.Buffers.Binary;
using System.Net;
using System.Text;

namespace PiLan;

// IPv4 numbers are kept in host order, with the first octet in the high byte.
internal static class V4
{
    public static uint Number(IPAddress value) => BinaryPrimitives.ReadUInt32BigEndian(value.GetAddressBytes());
    public static uint Parse(string ip) => Number(IPAddress.Parse(ip));
    public static IPAddress Address(uint number) => new(BitConverter.GetBytes(IPAddress.HostToNetworkOrder((int)number)));
    public static string Text(uint value) => Address(value).ToString();
    public static bool IsPrivate(uint ip) =>
        ip >> 24 == 10 || ip >> 20 == 0xac1 || ip >> 16 == 0xc0a8;
    public static bool IsLinkLocal(uint ip) => (ip >> 16) == 0xa9fe;
}

internal sealed record Scope
{
    public const int Duration = 3600;
    public const uint Mask = 0xffffff00;
    public uint Server { get; }
    public uint Network => Server & Mask;
    public uint First => Network + ((Server & 255) is >= 100 and <= 119 ? 120u : 100u);
    public uint Last => First + 19;
    public bool Contains(uint ip) => ip >= First && ip <= Last;
    public Scope(uint server)
    {
        if (!V4.IsPrivate(server) || (server & 255) is 0 or 255)
            throw new ArgumentException("ต้องใช้ IPv4 ส่วนตัวที่เป็น IP ของเครื่องในวง /24");
        Server = server;
    }
}

internal enum Kind : byte { Discover = 1, Offer, Request, Decline, Ack, Nak, Release }

internal sealed record Request(Kind Type, uint Xid, ushort Flags, uint ClientIp, string Mac,
    string Host, uint? Requested, uint? Server, byte[]? ClientId)
{
    public static string FormatMac(byte[] bytes) => BitConverter.ToString(bytes).Replace('-', ':');

    public static Request? Read(ReadOnlySpan<byte> data)
    {
        // Direct-link Ethernet clients only. No relays, BOOTP or server responses.
        if (data.Length < 244 || data[0] != 1 || data[1] != 1 || data[2] != 6 || data[3] != 0 ||
            BinaryPrimitives.ReadUInt32BigEndian(data[24..]) != 0 ||
            BinaryPrimitives.ReadUInt32BigEndian(data[236..]) != 0x63825363 ||
            (data[28] & 1) != 0 || data.Slice(28, 6).IndexOfAnyExcept((byte)0) < 0) return null;

        Kind type = 0;
        uint? requested = null, server = null;
        string host = "";
        byte[]? clientId = null;
        int pos = 240;
        while (pos < data.Length)
        {
            byte tag = data[pos++];
            if (tag == 0) continue;
            if (tag == 255)
            {
                if (type is not (Kind.Discover or Kind.Request or Kind.Decline or Kind.Release)) return null;
                return new(type, BinaryPrimitives.ReadUInt32BigEndian(data[4..]),
                    (ushort)(BinaryPrimitives.ReadUInt16BigEndian(data[10..]) & 0x8000),
                    BinaryPrimitives.ReadUInt32BigEndian(data[12..]), FormatMac(data.Slice(28, 6).ToArray()),
                    host, requested, server, clientId);
            }
            if (pos >= data.Length) return null;
            int size = data[pos++];
            if (size > data.Length - pos) return null;
            var field = data.Slice(pos, size);
            pos += size;
            switch (tag)
            {
                case 53:
                    if (size != 1 || type != 0 || field[0] == 0) return null;
                    type = (Kind)field[0];
                    break;
                case 50:
                    if (size != 4 || requested.HasValue) return null;
                    requested = BinaryPrimitives.ReadUInt32BigEndian(field);
                    break;
                case 54:
                    if (size != 4 || server.HasValue) return null;
                    server = BinaryPrimitives.ReadUInt32BigEndian(field);
                    break;
                case 12:
                    host = new string(Encoding.ASCII.GetString(field).Where(c =>
                        char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_').Take(63).ToArray());
                    break;
                case 61:
                    if (size < 2 || clientId != null) return null;
                    clientId = field.ToArray();
                    break;
                case 82: return null; // Relay agent information
            }
        }
        return null; // An END option is required.
    }

    // RFC 2131, 2132 and 6842. No router or DNS is advertised on the isolated cable.
    public byte[] Reply(Kind kind, Scope scope, uint ip)
    {
        var data = new byte[548];
        data[0] = 2;
        data[1] = 1;
        data[2] = 6;
        void Write(int offset, uint value) => BinaryPrimitives.WriteUInt32BigEndian(data.AsSpan(offset), value);
        Write(4, Xid);
        BinaryPrimitives.WriteUInt16BigEndian(data.AsSpan(10), Flags);
        if (kind == Kind.Ack) Write(12, ClientIp);
        if (kind != Kind.Nak) Write(16, ip);
        Convert.FromHexString(Mac.Replace(":", "")).CopyTo(data, 28);
        Write(236, 0x63825363);
        int p = 240;
        void Word(byte code, uint value)
        {
            data[p++] = code;
            data[p++] = 4;
            Write(p, value);
            p += 4;
        }
        data[p++] = 53; data[p++] = 1; data[p++] = (byte)kind;
        Word(54, scope.Server);
        if (ClientId != null)
        {
            data[p++] = 61; data[p++] = (byte)ClientId.Length;
            ClientId.CopyTo(data, p); p += ClientId.Length;
        }
        if (kind != Kind.Nak)
        {
            Word(51, Scope.Duration);
            Word(1, Scope.Mask);
            Word(28, scope.Network | 255);
            Word(58, Scope.Duration / 2);
            Word(59, Scope.Duration * 7 / 8);
        }
        data[p++] = 255;
        return data[..Math.Max(p, 300)];
    }
}
