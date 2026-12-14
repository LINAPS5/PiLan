using PiLan;
using System.Buffers.Binary;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;

internal static class Program
{
    static int passed;
    static readonly DateTimeOffset Time = DateTimeOffset.UtcNow;
    static readonly Scope Scope = new(V4.Parse("192.168.1.200"));

    static void Check(bool condition, string name)
    {
        if (!condition) throw new Exception("FAILED " + name);
        Console.WriteLine("PASS  " + name);
        passed++;
    }
    static Request Read(Kind k, byte n = 1, uint? ip = null, uint? server = null, uint clientIp = 0) =>
        Request.Read(Smoke.Packet(k, n, ip, server, clientIp))!;
    static uint Word(byte[] buf, int offset) => BinaryPrimitives.ReadUInt32BigEndian(buf.AsSpan(offset));
    static Dictionary<int, byte[]> Options(byte[] bytes)
    {
        Dictionary<int, byte[]> opts = [];
        int p = 240;
        while (bytes[p] != 255)
        {
            int tag = bytes[p++], size = bytes[p++];
            opts.Add(tag, bytes[p..(p+size)]);
            p += size;
        }
        return opts;
    }

    static void Protocol()
    {
        Smoke.Test();
        Check(true, "DISCOVER, OFFER, REQUEST, ACK and RELEASE");
        Check(V4.Text(Scope.First) == "192.168.1.100" && V4.Text(Scope.Last) == "192.168.1.119", "actual PC subnet");
        Check(new Scope(Scope.First).First == Scope.Last + 1, "pool avoids PC");
        Check(Smoke.MacFilter("dc-a6-32-01-02-03") == "DC:A6:32:01:02:03", "MAC filter normalization");
        bool invalid = false;
        try { Smoke.MacFilter("ff:ff:ff:ff:ff:ff"); } catch (ArgumentException) { invalid = true; }
        Check(invalid, "invalid filter blocked");

        var discover = Read(Kind.Discover);
        var reply = discover.Reply(Kind.Offer, Scope, Scope.First);
        var options = Options(reply);
        Check(reply.Length == 300 && reply[0] == 2 && Word(reply,4) == 12345 &&
            Word(reply,16) == Scope.First && Word(reply,236) == 0x63825363 &&
            reply.AsSpan(28,6).SequenceEqual(Smoke.Packet(Kind.Discover).AsSpan(28,6)), "wire header, xid and MAC");
        Check(options[53][0] == 2 && Word(options[54],0) == Scope.Server && Word(options[1],0) == 0xffffff00 &&
            Word(options[51],0) == 3600 && Word(options[58],0) == 1800 && Word(options[59],0) == 3150 &&
            Word(options[28],0) == Scope.Network + 255, "options, lease, T1/T2");
        Check(!options.ContainsKey(3) && !options.ContainsKey(6), "no router or DNS");
        Check(options[61].SequenceEqual(discover.ClientId!), "RFC 6842 client identifier echoed");
        var large = discover with { ClientId = new byte[255] };
        Check(Options(large.Reply(Kind.Offer, Scope, Scope.First))[61].Length == 255, "maximum client id");
        var malformed = Smoke.Packet(Kind.Discover);
        Check(Enumerable.Range(0,257).All(n => Request.Read(malformed.AsSpan(0,n)) == null), "all truncated inputs");
        malformed[24] = 1;
        Check(Request.Read(malformed) == null, "relay rejected");
        malformed[24] = 0; malformed[236] = 0;
        Check(Request.Read(malformed) == null, "wrong cookie rejected");
        malformed = Smoke.Packet(Kind.Discover);
        malformed[256] = 53; malformed[257] = 1; malformed[258] = 1; malformed[259] = 255;
        Check(Request.Read(malformed) == null, "duplicate type rejected");
        var random = new Random(8);
        for (int i = 0; i < 5000; i++)
        {
            var b = Smoke.Packet(Kind.Discover);
            random.NextBytes(b.AsSpan(random.Next(240,300)));
            Request.Read(b);
        }
        Check(true, "5000 randomized option tails");
    }

    static void Engine()
    {
        List<(byte[] Bytes, uint To)> sent = [];
        Lease[] stored = [];
        void Send(byte[] b,uint ip) => sent.Add((b, ip));
        LeaseEngine Make(string? filter = null) => new(Scope, filter, stored, Time, Send, x => stored=x, (_,_) => {});
        var engine = Make();
        var a = Read(Kind.Discover);
        var b = Read(Kind.Discover, 2);
        engine.Process(a, Time);
        engine.Process(b, Time);
        Check(stored.Length == 0 && engine.Snapshot().Length == 0, "OFFER does not appear as ACK");
        Check(Word(sent[0].Bytes,16) == Scope.First && Word(sent[1].Bytes,16) == Scope.First + 1, "simultaneous offers unique");
        var choose = Read(Kind.Request, 1, Scope.First, Scope.Server) with { Host = "" };
        engine.Process(choose with {Server=Scope.Server+1}, Time);
        Check(sent.Count == 2 && stored.Length == 0, "foreign server ignored");
        engine.Process(a, Time);
        engine.Process(choose with { Xid = 123 }, Time);
        Check(sent[^1].Bytes[242] == 6 && Word(sent[^1].Bytes,16) == 0 && stored.Length == 0, "NAK incorrect transaction");
        engine.Process(choose, Time);
        Check(sent[^1].To == uint.MaxValue && sent[^1].Bytes[242] == 5 &&
            stored.Single().Host == "pi", "initial ACK broadcast and host fallback");
        engine.Process(choose, Time);
        Check(stored.Length == 1, "duplicate request idempotent");
        engine.Process(Read(Kind.Request, 2, Scope.First, Scope.Server), Time);
        Check(sent[^1].Bytes[242] == 6 && stored.Single().Mac == a.Mac, "cannot take another lease");
        engine.Process(Read(Kind.Request, 2, Scope.Server, Scope.Server), Time);
        Check(sent[^1].Bytes[242] == 6, "server address never assigned");
        engine = Make();
        engine.Process(choose with {Server=null}, Time.AddMinutes(1));
        Check(stored[0].Expires == Time.AddMinutes(61), "known INIT-REBOOT after restart");
        int before = sent.Count;
        engine.Process(Read(Kind.Request, 4, Scope.Last), Time.AddMinutes(2));
        Check(sent.Count == before, "unknown INIT-REBOOT silent");
        engine.Process(Read(Kind.Request, 1, null, null, Scope.First), Time.AddMinutes(30));
        Check(sent[^1].To == Scope.First && stored[0].Expires == Time.AddMinutes(90), "renewal unicast and expiry");
        engine.Process(Read(Kind.Release, 3, null, Scope.Server, Scope.First), Time.AddMinutes(31));
        Check(stored.Length == 1, "foreign release ignored");
        engine.Process(Read(Kind.Decline, 1, Scope.First, Scope.Server), Time.AddMinutes(31));
        engine.Process(b, Time.AddMinutes(31));
        Check(stored.Length == 0 && Word(sent[^1].Bytes,16) == Scope.First + 1, "declined address held back");
        engine.Process(b, Time.AddMinutes(42));
        Check(Word(sent[^1].Bytes,16) == Scope.First, "quarantine ends");
        engine = Make(a.Mac);
        before = sent.Count;
        engine.Process(b, Time);
        Check(sent.Count == before, "MAC allow list enforced");
        engine.Process(a, Time);
        engine.Process(choose, Time);
        Check(engine.Tick(Time.AddHours(1)) && stored.Length == 0, "expired leases removed");
        engine = Make();
        before = sent.Count;
        for (byte i = 1; i <= 21; i++) engine.Process(Read(Kind.Discover, i), Time);
        Check(sent.Count - before == 20 && sent.Skip(before).Select(p => Word(p.Bytes,16)).Distinct().Count() == 20, "20-slot pool exhaustion");
        engine.Process(Read(Kind.Discover, 22),Time.AddSeconds(65));
        Check(Word(sent[^1].Bytes,16) == Scope.First, "pending offers expire");
        engine = new(Scope,null,[],Time,(bytes,_) => { if (bytes[242] == 5) throw new IOException(); },
            s => stored=s,(_,_)=>{});
        engine.Process(a,Time);
        bool failed = false;
        try { engine.Process(choose,Time); } catch (IOException) { failed = true; }
        Check(failed && stored.Length == 0 && engine.Snapshot().Length == 0, "failed ACK is rolled back");
        string path = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".json");
        try
        {
            var file = new LeaseFile(path);
            file.Save([new Lease(a.Mac, a.Host, Scope.First, Time, Time.AddHours(1))]);
            Check(file.Load().Single().Ip == Scope.First, "lease file round trip");
            file.Save([]);
            Check(file.Load().Length == 0, "atomic lease file replacement");
        }
        finally { if (File.Exists(path)) File.Delete(path); }
    }

    static void NetworkPlans()
    {
        var p = new Port(Guid.NewGuid(),"Ethernet","test",6,true,true,false,[new(Scope.Server,24,false,true)]);
        Check(Plan.Inspect(p,[p]) is {Temporary:false, Problem:null},"static PC IP retained");
        Check(Plan.Inspect(p with {Gateway = true},[p]).Problem != null,"gateway blocked");
        Check(Plan.Inspect(p with {Wired = false},[p]).Problem != null,"wireless port blocked");
        Check(Plan.Inspect(p with {Up = false},[p]).Problem != null,"no carrier blocked");
        Check(Plan.Inspect(p with {Addresses = [new(Scope.Server,24,true,true)]},[p]).Problem != null,"DHCP client address blocked");
        var other = p with { Index = 23, Addresses = [new(V4.Parse("192.168.0.2"),16,false,true)] };
        Check(Plan.Inspect(p,[p, other]).Problem != null,"overlapping route blocked");
        var empty = p with { Addresses = [] };
        Check(Plan.Inspect(empty, [empty,other]) is { Problem: null, Temporary: true } temp &&
            temp.Scope!.Server == V4.Parse("172.27.71.1"), "alternative temporary subnet");
        const string links = """
            [{"ifindex":2,"ifname":"enp3s0","flags":["UP","LOWER_UP"],"link_type":"ether","address":"02:11:22:33:44:55","addr_info":[]},
             {"ifindex":3,"ifname":"wlan0","flags":["UP","LOWER_UP"],"link_type":"ether","address":"02:01:02:03:04:05","addr_info":[{"family":"inet","local":"10.0.1.4","prefixlen":24,"dynamic":true}]}]
            """;
        var linux = LinuxPorts.Parse(links,"[{\"dst\":\"default\",\"dev\":\"wlan0\"}]", name => name=="enp3s0");
        Check(linux[0].Wired && linux[0].Up && !linux[1].Wired && linux[1].Gateway && linux[1].Addresses[0].Dynamic,
            "Linux iproute2 JSON, Wi-Fi exclusions");
        var real = Port.Scan();
        foreach (var item in real.Where(x => x.Wired)) Console.WriteLine($"PORT  {item.Label}   {Plan.Inspect(item,real).Problem}");
    }

    static void Loopback()
    {
        using var client = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var local = (IPEndPoint)client.Client.LocalEndPoint!;
        client.Client.ReceiveTimeout = 1800;
        int index = NetworkInterface.LoopbackInterfaceIndex;
        using var udp = new Transport(index,V4.Parse("127.0.0.1"),0,local.Port);
        var data = Smoke.Packet(Kind.Discover);
        client.Send(data, new IPEndPoint(IPAddress.Loopback, udp.Port));
        byte[] buffer = new byte[4096];
        int n = udp.Read(buffer, out uint peer);
        Check(n == data.Length && peer == V4.Parse("127.0.0.1"),"UDP receive interface and source port filtering");
        var answer = Request.Read(buffer.AsSpan(0,n))!.Reply(Kind.Offer,Scope,Scope.First);
        udp.Send(answer,peer);
        IPEndPoint? sender = null;
        var actual = client.Receive(ref sender);
        Check(sender.Port == udp.Port && sender.Address.Equals(IPAddress.Loopback) && actual.SequenceEqual(answer),
            "WSASendMsg packet info on loopback, non-DHCP ports");
    }

    [STAThread]
    static int Main(string[] args)
    {
        Console.OutputEncoding = Encoding.UTF8;
        int errors = 0;
        void Run(Action test)
        {
            try { test(); } catch (Exception ex) { errors++; Console.Error.WriteLine(ex); }
        }
        Run(Protocol); Run(Engine); Run(NetworkPlans); Run(Loopback);
        if (args.Length > 0) Run(() => Render(args[0]));
        Console.WriteLine($"{passed} passed, {errors} failed groups.");
        return errors == 0 ? 0 : 1;
    }

    static void Render(string folder)
    {
        Directory.CreateDirectory(folder);
        var app = new App();
        var w = new MainWindow();
        w.Refresh();
        w.Log("INFO","พร้อมตรวจสอบพอร์ต LAN  •  แจก IP ในวงแยกเท่านั้น  •  ไม่แชร์อินเทอร์เน็ต");
        void Save(string name)
        {
            var root = (FrameworkElement)w.Content;
            root.Measure(new Size(960,708));
            root.Arrange(new Rect(0,0,960,708));
            root.UpdateLayout();
            var image = new RenderTargetBitmap(960,708,96,96,PixelFormats.Pbgra32);
            image.Render(root);
            var png = new PngBitmapEncoder();
            png.Frames.Add(BitmapFrame.Create(image));
            using var output = File.Create(Path.Combine(folder,name+".png"));
            png.Save(output);
        }
        Save("idle");
        w.ShowLeases([new Lease("02:0B:16:21:2C:01","raspberrypi",Scope.First,Time,Time.AddHours(1))]);
        w.Log("ACK","192.168.1.100  →  02:0B:16:21:2C:01  raspberrypi  •  TEST");
        Save("lease");
        Check(w.Devices.Items.Count == 1 && w.Count.Text == "1", "WPF dashboard renders sample lease");
        w.Close();
    }
}
