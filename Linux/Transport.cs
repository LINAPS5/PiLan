using System.Net;
using System.Net.Sockets;
using System.Text;

namespace PiLan;

internal sealed class Transport : IDisposable
{
    private readonly Socket socket = new(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
    private readonly int index;
    private readonly int clientPort;
    public int Port => ((IPEndPoint)socket.LocalEndPoint!).Port;

    public Transport(int index, string name, int localPort = 67, int clientPort = 68)
    {
        this.index = index;
        this.clientPort = clientPort;
        try
        {
            // Linux SOL_SOCKET / SO_BINDTODEVICE. No wildcard fallback on failure.
            socket.SetRawSocketOption(1, 25, Encoding.ASCII.GetBytes(name + "\0"));
            socket.EnableBroadcast = true;
            socket.ReceiveTimeout = 1000;
            socket.SendTimeout = 2000;
            socket.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.PacketInformation, true);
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
            SocketError.TimedOut or SocketError.ConnectionReset or SocketError.Interrupted) { return 0; }
    }

    public void Send(byte[] data, uint destination)
    {
        var target = new IPEndPoint(V4.Address(destination), clientPort);
        if (socket.SendTo(data, target) != data.Length) throw new SocketException((int)SocketError.MessageSize);
    }
    public void Dispose() => socket.Dispose();
}
