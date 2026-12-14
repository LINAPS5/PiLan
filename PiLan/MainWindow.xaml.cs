using System.ComponentModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;

namespace PiLan;

public partial class MainWindow : Window
{
    private readonly DispatcherTimer refresh = new() { Interval = TimeSpan.FromSeconds(2) };
    private Plan? plan;
    private Port[] ports = [];
    private CancellationTokenSource? session;
    private bool closing, scanning;
    private Lease[] leases = [];
    private readonly Queue<string> history = new();

    public MainWindow()
    {
        InitializeComponent();
        MaxHeight = Math.Max(540, SystemParameters.WorkArea.Height);
        Height = Math.Min(Height, MaxHeight);
        Width = Math.Min(Width, SystemParameters.WorkArea.Width);
        SizeChanged += (_, _) => LayoutRoot.Height = Math.Max(626, ActualHeight - 79);
        refresh.Tick += (_, _) => Refresh();
    }

    private void OnLoaded(object sender, RoutedEventArgs e)
    {
        Refresh();
        Log("INFO", "พร้อมตรวจสอบพอร์ต LAN  •  แจก IP ในวงแยกเท่านั้น  •  ไม่แชร์อินเทอร์เน็ต");
        refresh.Start();
    }

    internal void Refresh()
    {
        if (session != null || scanning) return;
        scanning = true;
        try
        {
            var old = (Adapter.SelectedItem as Port)?.Id;
            ports = Port.Scan();
            var wired = ports.Where(p => p.Wired).OrderBy(p => p.Name).ToArray();
            if (!Adapter.Items.Cast<Port>().Select(p => (p.Id, p.Label))
                    .SequenceEqual(wired.Select(p => (p.Id, p.Label))))
            {
                Adapter.ItemsSource = wired;
                Adapter.SelectedItem = wired.FirstOrDefault(p => p.Id == old) ??
                    wired.FirstOrDefault(p => p.Up && !p.Gateway) ?? wired.FirstOrDefault();
                Consent.IsChecked = false;
            }
            ShowPlan();
        }
        catch (Exception ex)
        {
            plan = null;
            Hint.Text = "ตรวจสอบ LAN ไม่สำเร็จ • " + ex.Message;
            Toggle.IsEnabled = false;
        }
        finally { scanning = false; }
    }

    private void AdapterChanged(object sender, SelectionChangedEventArgs e)
    {
        if (scanning || !IsInitialized || session != null) return;
        Consent.IsChecked = false;
        ShowPlan();
    }

    private void ShowPlan()
    {
        var port = ports.FirstOrDefault(p => p.Wired && p.Id == (Adapter.SelectedItem as Port)?.Id);
        var current = port == null ? null : Plan.Inspect(port, ports);
        if (current?.Port.Id != plan?.Port.Id || current?.Scope != plan?.Scope)
        {
            Consent.IsChecked = false;
            ShowLeases([]);
        }
        if (current?.Problem != null) Consent.IsChecked = false;
        plan = current;
        var scope = current?.Scope;
        PcTitle.Text = current?.Temporary == true ? "IP ของ PC (ชั่วคราว)" : "IP ของ PC";
        ServerIp.Text = scope == null ? "—" : V4.Text(scope.Server);
        Range.Text = scope == null ? "—" : $"{V4.Text(scope.First)} – {V4.Text(scope.Last)}";
        bool valid = current is { Problem: null, Scope: not null };
        Hint.Text = port == null ? "ไม่พบพอร์ต Ethernet จริงที่เปิดใช้ IPv4" :
            current?.Problem ?? "เชื่อมต่อสายแล้ว • เมื่อเริ่ม โปรแกรมจะเปิดกฎ Firewall เฉพาะพอร์ตนี้และลบเมื่อหยุด";
        Hint.Foreground = Brush(valid ? "#00675C" : "#875814");
        Consent.IsEnabled = valid;
        EnableStart();
        var visible = leases.Where(l => l.Expires > DateTimeOffset.Now).ToArray();
        if (visible.Length != leases.Length) ShowLeases(visible);
    }

    private void ConsentChanged(object sender, RoutedEventArgs e) => EnableStart();
    private void EnableStart()
    {
        if (session == null) Toggle.IsEnabled = plan is { Problem: null, Scope: not null } && Consent.IsChecked == true;
    }

    private static Brush Brush(string color) => (Brush)new BrushConverter().ConvertFromString(color)!;

    private void Badge(string text, string fill, string dot)
    {
        Status.Text = text;
        StatusBadge.Background = Brush(fill);
        StatusDot.Fill = Brush(dot);
    }

    private void StopServer()
    {
        if (session == null) return;
        Toggle.IsEnabled = false;
        Badge("กำลังหยุด", "#FBEDDC", "#B16B00");
        session.Cancel();
    }

    private async void ToggleServer(object sender, RoutedEventArgs e)
    {
        if (session != null) { StopServer(); return; }
        Refresh();
        if (plan is not { Problem: null, Scope: not null } selected || Consent.IsChecked != true) return;
        string? mac;
        try { mac = Smoke.MacFilter(Filter.Text); }
        catch (ArgumentException ex) { Log("ERROR", ex.Message); Filter.Focus(); return; }

        using var cancellation = new CancellationTokenSource();
        session = cancellation;
        Adapter.IsEnabled = Filter.IsEnabled = Consent.IsEnabled = false;
        Toggle.Content = "หยุดแจก IP";
        Toggle.Background = Brush("#AE3A43");
        Badge("กำลังเริ่ม", "#E3EBFA", "#3F65AB");
        Hint.Text = "กำลังเตรียมพอร์ต LAN และตรวจสอบ UDP 67";
        ShowLeases([]);
        var server = new Server(selected, mac,
            (tag, text) => Dispatcher.InvokeAsync(() => Log(tag, text)),
            rows => Dispatcher.InvokeAsync(() => ShowLeases(rows)),
            () => Dispatcher.InvokeAsync(() =>
            {
                if (session != cancellation || cancellation.IsCancellationRequested) return;
                Badge("กำลังแจก IP", "#D7F5EB", "#038669");
                Hint.Text = mac == null ? "กำลังรอ DHCP บนสาย LAN • ตั้งค่า Ethernet ของ Pi ให้รับ IP อัตโนมัติ"
                    : $"รับคำขอจาก MAC {mac} เท่านั้น";
            }));
        try { await Task.Run(() => server.Run(cancellation.Token)); }
        catch (OperationCanceledException) when (cancellation.IsCancellationRequested) { }
        catch (Exception ex) { Log("ERROR", ex.Message); }
        finally
        {
            session = null;
            Log("STOP", "หยุดแจก IP แล้ว");
            Badge("หยุดอยู่", "#E0E7EF", "#708297");
            Toggle.Content = "เริ่มแจก IP";
            Toggle.Background = Brush("#00796B");
            Adapter.IsEnabled = Filter.IsEnabled = true;
            Consent.IsChecked = false;
            Refresh();
            if (closing) Close();
        }
    }

    internal void ShowLeases(Lease[] rows)
    {
        leases = rows;
        Devices.ItemsSource = rows;
        Empty.Visibility = rows.Length == 0 ? Visibility.Visible : Visibility.Collapsed;
        Count.Text = rows.Length.ToString();
    }

    internal void Log(string tag, string message)
    {
        history.Enqueue($"{DateTime.Now:HH:mm:ss}   {tag,-9} {message}");
        while (history.Count > 150) history.Dequeue();
        Events.Text = string.Join(Environment.NewLine, history);
        Events.ScrollToEnd();
    }

    private void ClearLog(object sender, RoutedEventArgs e) { history.Clear(); Events.Clear(); }
    private void CopyIp(object sender, RoutedEventArgs e)
    {
        var address = ((Button)sender).Content.ToString()!;
        try { Clipboard.SetText(address); Log("COPY", "คัดลอก IP แล้ว  " + address); }
        catch (Exception ex) { Log("ERROR", ex.Message); }
    }

    private void OnClosing(object? sender, CancelEventArgs e)
    {
        refresh.Stop();
        if (session == null) return;
        e.Cancel = true;
        closing = true;
        StopServer();
    }
}
