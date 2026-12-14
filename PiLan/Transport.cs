using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace PiLan;

// A wildcard receive binding is necessary for 0.0.0.0 -> 255.255.255.255.
// Winsock restricts input to one NIC. Packet metadata is checked a second time.
// WSASendMsg pins BOTH the source address and interface for every outgoing packet.
internal sealed class Transport : IDisposable
{
    private readonly Socket socket = new(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
    private readonly int index;
    private readonly uint source;
    private readonly int clientPort;
    public int Port => ((IPEndPoint)socket.LocalEndPoint!).Port;

    public Transport(int index, uint source, int localPort = 67, int clientPort = 68)
    {
        this.index = index;
        this.source = source;
        this.clientPort = clientPort;
        try
        {
            socket.ExclusiveAddressUse = true;
            socket.EnableBroadcast = true;
            socket.ReceiveTimeout = 1000;
            socket.SendTimeout = 2000;
            socket.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.PacketInformation, true);
            socket.SetSocketOption(SocketOptionLevel.IP, (SocketOptionName)28, 1);     // IP_IFLIST
            socket.SetSocketOption(SocketOptionLevel.IP, (SocketOptionName)29, index); // IP_ADD_IFLIST
            socket.Bind(new IPEndPoint(IPAddress.Any, localPort));
        }
        catch { socket.Dispose(); throw; }
    }

    public int Read(byte[] buffer, out uint peer)
    {
        peer = 0;
        if (!socket.Poll(250000, SelectMode.SelectRead)) return 0;
        EndPoint origin = new IPEndPoint(IPAddress.Any, 0);
        var flags = SocketFlags.None;
        try
        {
            int count = socket.ReceiveMessageFrom(buffer, 0, buffer.Length, ref flags, ref origin, out var info);
            if (info.Interface != index || origin is not IPEndPoint endpoint || endpoint.Port != clientPort ||
                (flags & (SocketFlags.Truncated | SocketFlags.ControlDataTruncated)) != 0) return 0;
            peer = V4.Number(endpoint.Address);
            return count;
        }
        catch (SocketException e) when (e.SocketErrorCode is SocketError.MessageSize or
            SocketError.TimedOut or SocketError.ConnectionReset) { return 0; }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Buffer { public uint Length; public nint Pointer; }

    [StructLayout(LayoutKind.Sequential)]
    private struct Message
    {
        public nint Destination;
        public int NameLength;
        public nint Buffers;
        public uint Count;
        public Buffer Control;
        public uint Flags;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PacketInfo
    {
        public nuint Length;
        public int Level;
        public int Type;
        public uint Source;
        public int Index;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Address
    {
        public ushort Family;
        public ushort Port;
        public uint Ip;
        public ulong Padding;
    }

    [DllImport("Ws2_32.dll", SetLastError = true)]
    private static extern int WSASendMsg(SafeSocketHandle s, ref Message msg, uint flags,
        out uint sent, nint overlapped, nint completionRoutine);

    public unsafe void Send(byte[] data, uint destination)
    {
        var target = new Address { Family = 2, Port = BinaryPrimitives.ReverseEndianness((ushort)clientPort),
            Ip = BinaryPrimitives.ReverseEndianness(destination) };
        var info = new PacketInfo { Length = (nuint)sizeof(PacketInfo), Level = 0, Type = 19, // IP_PKTINFO
            Source = BinaryPrimitives.ReverseEndianness(source), Index = index };
        fixed (byte* ptr = data)
        {
            var payload = new Buffer { Pointer = (nint)ptr, Length = (uint)data.Length };
            var message = new Message { Destination = (nint)(&target), NameLength = sizeof(Address),
                Buffers = (nint)(&payload), Count = 1,
                Control = new Buffer { Length = (uint)sizeof(PacketInfo), Pointer = (nint)(&info) } };
            if (WSASendMsg(socket.SafeHandle, ref message, 0, out var sent, 0, 0) != 0)
                throw new SocketException(Marshal.GetLastWin32Error());
            if (sent != data.Length) throw new SocketException((int)SocketError.MessageSize);
        }
    }
    public void Dispose() => socket.Dispose();
}
