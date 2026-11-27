using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Security.Principal;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;
using Microsoft.Win32;

namespace SimpleFirewall;

public sealed record NicItem(int? Index, string Title);

public partial class MainWindow : Window
{
    private const int WebPort = 8080;

    private readonly FirewallEngine _engine;
    private readonly ObservableCollection<PacketRow> _rows = new();
    private readonly ObservableCollection<string> _log = new();
    private readonly ObservableCollection<RuleItem> _rules = new();
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromMilliseconds(250) };
    private readonly string _rulesPath = Path.Combine(AppContext.BaseDirectory, "rules.json");
    private readonly bool _isAdmin;
    private WebServer? _web;
    private IPacketSource? _source;
    private DateTime _rulesStamp;
    private int _tick;

    public MainWindow()
    {
        InitializeComponent();

        _engine = new FirewallEngine(Path.Combine(AppContext.BaseDirectory, "firewall.log"));
        TrafficGrid.ItemsSource = _rows;
        LogList.ItemsSource = _log;
        RulesGrid.ItemsSource = _rules;

        FillInterfaces();

        try { LoadConfig(File.Exists(_rulesPath) ? FirewallConfig.Load(_rulesPath) : FirewallConfig.Defaults()); }
        catch { LoadConfig(FirewallConfig.Defaults()); }
        TryApply(quiet: true);

        _isAdmin = IsAdministrator();
        if (!_isAdmin)
        {
            DemoBox.IsChecked = true;
            DemoBox.IsEnabled = false;
            AdminWarn.Visibility = Visibility.Visible;
        }

        StartWeb();

        _timer.Tick += (_, _) => Refresh();
        _timer.Start();
    }

    private static bool IsAdministrator()
    {
        using var id = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
    }

    private void FillInterfaces()
    {
        var list = new List<NicItem> { new(null, "Все интерфейсы") };
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            try
            {
                int idx = nic.GetIPProperties().GetIPv4Properties().Index;
                list.Add(new NicItem(idx, $"{nic.Name} (индекс {idx})"));
            }
            catch (NetworkInformationException) { }
        }
        IfaceBox.ItemsSource = list;
        IfaceBox.SelectedIndex = 0;
    }

    // ---------- запуск / остановка ----------

    private void Start_Click(object sender, RoutedEventArgs e)
    {
        if (!TryApply()) return;
        bool demo = DemoBox.IsChecked == true;
        if (!demo && !_isAdmin)
        {
            MessageBox.Show("Для реального перехвата нужны права администратора. Запустите Visual Studio от имени администратора или включите демо-режим.",
                            "Нужны права администратора", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        string filter = IfaceBox.SelectedItem is NicItem { Index: int idx } ? $"ifIdx == {idx}" : "true";
        IPacketSource src = demo ? new DemoSource(_engine) : new WinDivertSource(_engine, filter);
        string? err = src.Start();
        if (err != null)
        {
            MessageBox.Show(err, "Не удалось запустить", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }
        _source = src;
        SetRunning(true, demo);
    }

    private void Stop_Click(object sender, RoutedEventArgs e)
    {
        _source?.Stop();
        _source = null;
        SetRunning(false, false);
    }

    private void SetRunning(bool running, bool demo)
    {
        StartBtn.IsEnabled = !running;
        StopBtn.IsEnabled = running;
        IfaceBox.IsEnabled = !running;
        DemoBox.IsEnabled = !running && _isAdmin;
        StateDot.Fill = running ? Brushes.LimeGreen : Brushes.Gray;
        StateText.Text = running ? (demo ? "Работает (демо-режим)" : "Работает") : "Остановлен";
    }

    // ---------- правила и настройки защиты ----------

    private void LoadConfig(FirewallConfig cfg)
    {
        DefaultBox.SelectedIndex = string.Equals(cfg.DefaultPolicy, "deny", StringComparison.OrdinalIgnoreCase) ? 1 : 0;
        _rules.Clear();
        foreach (var r in cfg.Rules) _rules.Add(r);

        var p = cfg.Protection ?? new ProtectionSettings();
        StatefulBox.IsChecked = p.Stateful;
        RateBox.Text = p.RateLimitPps.ToString();
        SynBox.Text = p.SynFloodPps.ToString();
        PingBox.Text = p.PingFloodPps.ToString();
        BanBox.Text = p.BanSeconds.ToString();
    }

    private static int ParseCount(string text, string name) =>
        int.TryParse(text.Trim(), out int v) && v >= 0 ? v : throw new FormatException($"{name}: введите целое число не меньше 0");

    private FirewallConfig BuildConfig() => new()
    {
        DefaultPolicy = DefaultBox.SelectedIndex == 1 ? "deny" : "allow",
        Rules = _rules.ToList(),
        Protection = new ProtectionSettings
        {
            Stateful = StatefulBox.IsChecked == true,
            RateLimitPps = ParseCount(RateBox.Text, "Ограничение скорости"),
            SynFloodPps = ParseCount(SynBox.Text, "Порог SYN-flood"),
            PingFloodPps = ParseCount(PingBox.Text, "Порог ping-flood"),
            BanSeconds = Math.Max(1, ParseCount(BanBox.Text, "Время блокировки")),
        }
    };

    private void ShowMsg(string text, Brush color)
    {
        MsgText.Text = text; MsgText.Foreground = color;
        ProtMsg.Text = text; ProtMsg.Foreground = color;
    }

    /// <summary>Проверяет правила, применяет их «на лету» и сохраняет в rules.json.</summary>
    private bool TryApply(bool quiet = false)
    {
        RulesGrid.CommitEdit(DataGridEditingUnit.Row, true);
        try
        {
            var cfg = BuildConfig();
            var set = RuleSet.Compile(cfg);
            _engine.SetRules(set, cfg.Protection);
            cfg.Save(_rulesPath);
            _rulesStamp = File.GetLastWriteTimeUtc(_rulesPath);
            ShowMsg($"✔ Применено правил: {set.Rules.Count} ({DateTime.Now:HH:mm:ss}). Если перехват запущен, они уже действуют.", Brushes.DarkGreen);
            return true;
        }
        catch (Exception ex)
        {
            ShowMsg("✖ " + ex.Message, Brushes.Firebrick);
            if (!quiet) MessageBox.Show(ex.Message, "Ошибка в правилах или настройках", MessageBoxButton.OK, MessageBoxImage.Warning);
            return false;
        }
    }

    /// <summary>Горячая перезагрузка: если rules.json изменён вне программы, он перечитывается сам.</summary>
    private void ReloadIfChanged()
    {
        try
        {
            if (!File.Exists(_rulesPath)) return;
            var stamp = File.GetLastWriteTimeUtc(_rulesPath);
            if (stamp == _rulesStamp) return;
            _rulesStamp = stamp;
            LoadConfig(FirewallConfig.Load(_rulesPath));
            if (TryApply(quiet: true)) ShowMsg($"✔ Файл rules.json изменён, правила перезагружены ({DateTime.Now:HH:mm:ss}).", Brushes.DarkGreen);
        }
        catch (Exception ex)
        {
            ShowMsg("✖ Не удалось перечитать rules.json, действуют прежние правила: " + ex.Message, Brushes.Firebrick);
        }
    }

    private void Apply_Click(object sender, RoutedEventArgs e) => TryApply();

    private void AddRule_Click(object sender, RoutedEventArgs e)
    {
        var r = new RuleItem();
        _rules.Add(r);
        RulesGrid.SelectedItem = r;
        RulesGrid.ScrollIntoView(r);
    }

    private void DeleteRule_Click(object sender, RoutedEventArgs e)
    {
        foreach (var r in RulesGrid.SelectedItems.Cast<RuleItem>().ToList()) _rules.Remove(r);
    }

    private void Load_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog { Filter = "Файлы правил (*.json)|*.json|Все файлы|*.*" };
        if (dlg.ShowDialog() != true) return;
        try
        {
            LoadConfig(FirewallConfig.Load(dlg.FileName));
            TryApply();
        }
        catch (Exception ex)
        {
            MessageBox.Show("Не удалось прочитать файл правил: " + ex.Message, "Ошибка", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void Save_Click(object sender, RoutedEventArgs e)
    {
        RulesGrid.CommitEdit(DataGridEditingUnit.Row, true);
        var dlg = new SaveFileDialog { Filter = "Файлы правил (*.json)|*.json", FileName = "rules.json" };
        if (dlg.ShowDialog() != true) return;
        try { BuildConfig().Save(dlg.FileName); }
        catch (Exception ex) { MessageBox.Show(ex.Message, "Ошибка", MessageBoxButton.OK, MessageBoxImage.Error); }
    }

    private void ClearBans_Click(object sender, RoutedEventArgs e)
    {
        _engine.ClearBans();
        BansList.ItemsSource = null;
    }

    // ---------- веб-интерфейс ----------

    private void StartWeb()
    {
        _web = new WebServer(WebPort, BuildWebState, BlockIpFromWeb, () => _engine.ClearBans());
        string? err = _web.Start();
        if (err == null) WebText.Text = _web.Url;
        else
        {
            WebText.Text = "не удалось запустить: " + err;
            WebBtn.IsEnabled = false;
        }
    }

    private object BuildWebState() => Dispatcher.Invoke<object>(() => new
    {
        running = _source != null,
        stats = _engine.Stats(),
        bans = _engine.Bans(),
        recent = _engine.Recent(),
        defaultPolicy = DefaultBox.SelectedIndex == 1 ? "deny" : "allow",
        rules = _rules.Select(r => new
        {
            r.Enabled, r.Priority, r.Action, r.Protocol, r.SrcIp, r.SrcPort,
            r.DstIp, r.DstPort, r.SrcMac, r.DstMac, r.Comment
        }).ToList()
    });

    private string? BlockIpFromWeb(string ip) => Dispatcher.Invoke<string?>(() =>
    {
        ip = ip.Trim();
        if (!IPAddress.TryParse(ip, out _)) return "Неверный IP-адрес";
        _rules.Insert(0, new RuleItem { Priority = 1, Action = "deny", SrcIp = ip, Comment = "Блок из веб-интерфейса" });
        return TryApply(quiet: true) ? null : "Не удалось применить правила";
    });

    private void OpenWeb_Click(object sender, RoutedEventArgs e)
    {
        if (_web != null) Process.Start(new ProcessStartInfo(_web.Url) { UseShellExecute = true });
    }

    // ---------- журнал и трафик ----------

    private void LogAllowed_Click(object sender, RoutedEventArgs e) => _engine.LogAllowed = LogAllowedBox.IsChecked == true;
    private void ClearTraffic_Click(object sender, RoutedEventArgs e) => _rows.Clear();
    private void ClearLog_Click(object sender, RoutedEventArgs e) => _log.Clear();

    private void OpenLog_Click(object sender, RoutedEventArgs e)
    {
        if (!File.Exists(_engine.LogPath))
        {
            MessageBox.Show("Файл журнала ещё не создан.", "Журнал", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        Process.Start(new ProcessStartInfo(_engine.LogPath) { UseShellExecute = true });
    }

    /// <summary>Раз в 250 мс переносит накопленные данные из потока перехвата в окно.</summary>
    private void Refresh()
    {
        int n = 0;
        while (n++ < 300 && _engine.Rows.TryDequeue(out var row)) _rows.Insert(0, row);
        while (_rows.Count > 500) _rows.RemoveAt(_rows.Count - 1);

        bool added = false;
        n = 0;
        while (n++ < 300 && _engine.LogLines.TryDequeue(out var line)) { _log.Add(line); added = true; }
        while (_log.Count > 1000) _log.RemoveAt(0);
        if (added && _log.Count > 0) LogList.ScrollIntoView(_log[^1]);

        var s = _engine.Stats();
        StatsText.Text = $"Всего: {s.Total}    Разрешено: {s.Allowed}    Заблокировано: {s.Denied}    │    " +
                         $"TCP: {s.Tcp}    UDP: {s.Udp}    ICMP: {s.Icmp}    │    Соединений: {s.Flows}    Банов: {s.Bans}";

        if (++_tick % 4 != 0) return;      // остальное раз в секунду
        _engine.Sweep();
        ReloadIfChanged();
        DrawChart();
        UpdateStatsTab(s);
        BansList.ItemsSource = _engine.Bans().Select(b => $"{b.Ip}  —  {b.Reason}, осталось {b.SecondsLeft} с").ToList();
    }

    private void UpdateStatsTab(EngineStats s)
    {
        double max = Math.Max(1, s.Total);
        PbTcp.Maximum = PbUdp.Maximum = PbIcmp.Maximum = PbOther.Maximum = max;
        PbTcp.Value = s.Tcp; PbUdp.Value = s.Udp; PbIcmp.Value = s.Icmp; PbOther.Value = s.Other;
        TxTcp.Text = s.Tcp.ToString(); TxUdp.Text = s.Udp.ToString();
        TxIcmp.Text = s.Icmp.ToString(); TxOther.Text = s.Other.ToString();
        TopList.ItemsSource = _engine.TopDenied(5).Select(x => $"{x.Ip}   —   {x.Count} пакетов").ToList();
    }

    // ---------- график ----------

    private void Chart_SizeChanged(object sender, SizeChangedEventArgs e) => DrawChart();

    private void DrawChart()
    {
        double w = ChartCanvas.ActualWidth, h = ChartCanvas.ActualHeight;
        if (w < 80 || h < 80) return;

        var (allowed, denied) = _engine.History();
        long max = Math.Max(5, Math.Max(allowed.Max(), denied.Max()));
        double left = 44, right = 10, top = 10, bottom = 22;
        double pw = w - left - right, ph = h - top - bottom;

        ChartCanvas.Children.Clear();
        for (int g = 0; g <= 4; g++)          // сетка и подписи оси Y
        {
            double y = top + ph * g / 4;
            ChartCanvas.Children.Add(new System.Windows.Shapes.Line
            {
                X1 = left, X2 = left + pw, Y1 = y, Y2 = y,
                Stroke = Brushes.LightGray, StrokeThickness = 1
            });
            var label = new TextBlock { Text = (max * (4 - g) / 4).ToString(), Foreground = Brushes.Gray, FontSize = 11 };
            Canvas.SetLeft(label, 4);
            Canvas.SetTop(label, y - 8);
            ChartCanvas.Children.Add(label);
        }
        AddTimeLabel("−60 с", left, h - bottom + 4);
        AddTimeLabel("сейчас", left + pw - 36, h - bottom + 4);

        ChartCanvas.Children.Add(Series(allowed, max, left, top, pw, ph, Brushes.SeaGreen));
        ChartCanvas.Children.Add(Series(denied, max, left, top, pw, ph, Brushes.Firebrick));
    }

    private void AddTimeLabel(string text, double x, double y)
    {
        var t = new TextBlock { Text = text, Foreground = Brushes.Gray, FontSize = 11 };
        Canvas.SetLeft(t, x);
        Canvas.SetTop(t, y);
        ChartCanvas.Children.Add(t);
    }

    private static System.Windows.Shapes.Polyline Series(long[] v, long max, double left, double top,
                                                         double pw, double ph, Brush color)
    {
        var line = new System.Windows.Shapes.Polyline { Stroke = color, StrokeThickness = 2 };
        for (int i = 0; i < v.Length; i++)
            line.Points.Add(new Point(left + pw * i / (v.Length - 1), top + ph - ph * v[i] / max));
        return line;
    }

    private void Window_Closing(object? sender, System.ComponentModel.CancelEventArgs e)
    {
        _timer.Stop();
        _web?.Dispose();
        _source?.Stop();       // при остановке драйвер отпускает трафик, сеть работает как обычно
        _engine.Dispose();
    }
}
