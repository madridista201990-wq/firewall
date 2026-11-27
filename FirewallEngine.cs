using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;

namespace SimpleFirewall;

public sealed record PacketRow(string Time, string Action, string Dir, string Proto, string Source,
                               string Destination, string Flags, string Rule);
public sealed record BanInfo(string Ip, int SecondsLeft, string Reason);
public sealed record SourceCount(string Ip, long Count);
public sealed record EngineStats(long Total, long Allowed, long Denied, long Tcp, long Udp, long Icmp, long Other,
                                 int Flows, int Bans, long StateHits, long RateDenied, long BansTotal);

/// <summary>
/// Сердце файрвола: защита от флуда, лимит скорости, отслеживание соединений, правила ACL,
/// журнал и статистика. Вызывается из потока перехвата.
/// </summary>
public sealed class FirewallEngine : IDisposable
{
    // ---------- состояние ----------
    private volatile RuleSet _rules = new();
    private volatile ProtectionSettings _settings = new();
    private readonly MacResolver _mac = new();

    private readonly ConcurrentDictionary<FlowKey, Flow> _flows = new();
    private readonly ConcurrentDictionary<IPAddress, Ban> _bans = new();
    private readonly ConcurrentDictionary<IPAddress, Counter> _rate = new(), _syn = new(), _ping = new();
    private readonly ConcurrentDictionary<string, long> _deniedBySrc = new();

    private readonly StreamWriter _writer;
    private readonly object _lock = new();
    private long _total, _allowed, _denied, _tcp, _udp, _icmp, _stateHits, _rateDenied, _bansTotal;

    // история «пакетов в секунду» за последнюю минуту (для графика)
    private readonly long[] _hSec = new long[60], _hAllow = new long[60], _hDeny = new long[60];
    private readonly object _hLock = new();

    // последние пакеты (для веб-интерфейса)
    private readonly List<PacketRow> _recent = new();
    private readonly object _recentLock = new();

    public ConcurrentQueue<PacketRow> Rows { get; } = new();     // для вкладки «Трафик»
    public ConcurrentQueue<string> LogLines { get; } = new();    // для вкладки «Журнал»
    public volatile bool LogAllowed;
    public string LogPath { get; }

    private sealed record Ban(DateTime Until, string Reason);
    private sealed class Counter { public long Sec; public int Count; }
    private sealed class Flow { public long Last; public int TimeoutSec; }
    private readonly record struct FlowKey(IPAddress A, int PA, IPAddress B, int PB, string Proto);

    public FirewallEngine(string logPath)
    {
        LogPath = logPath;
        _writer = new StreamWriter(new FileStream(logPath, FileMode.Append, FileAccess.Write, FileShare.ReadWrite),
                                   new UTF8Encoding(false)) { AutoFlush = true };
    }

    /// <summary>Горячая замена правил и настроек: перехват не останавливается.</summary>
    public void SetRules(RuleSet rules, ProtectionSettings settings) { _rules = rules; _settings = settings; }

    // ---------- обработка пакета ----------

    /// <summary>true — пакет пропустить, false — отбросить.</summary>
    public bool Process(Pkt p)
    {
        var rules = _rules;
        if (rules.UsesMac)   // MAC берём из таблицы ARP (для узлов локальной сети)
            p = p with { SrcMac = _mac.Lookup(p.Src), DstMac = _mac.Lookup(p.Dst) };

        long nowSec = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var (allow, rule) = Decide(p, rules, _settings, nowSec);

        Interlocked.Increment(ref _total);
        if (allow) Interlocked.Increment(ref _allowed); else Interlocked.Increment(ref _denied);
        switch (p.Proto)
        {
            case "tcp": Interlocked.Increment(ref _tcp); break;
            case "udp": Interlocked.Increment(ref _udp); break;
            case "icmp": Interlocked.Increment(ref _icmp); break;
        }
        Record(allow, nowSec);
        if (!allow && (_deniedBySrc.Count < 10000 || _deniedBySrc.ContainsKey(p.Src.ToString())))
            _deniedBySrc.AddOrUpdate(p.Src.ToString(), 1, (_, v) => v + 1);

        string now = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
        string act = allow ? "ALLOW" : "DENY";
        string dir = p.Outbound ? "→ исх." : "← вх.";
        string src = HostPort(p.Src, p.SPort), dst = HostPort(p.Dst, p.DPort);
        var row = new PacketRow(now.Substring(11), act, dir, p.Proto.ToUpperInvariant(), src, dst, p.Flags, rule);

        if (Rows.Count < 5000) Rows.Enqueue(row);
        lock (_recentLock) { _recent.Add(row); if (_recent.Count > 100) _recent.RemoveAt(0); }

        if (!allow || LogAllowed)
            WriteLog($"{now} {act} {p.Proto} {src} -> {dst} rule={rule}" + (p.Flags.Length > 0 ? $" flags={p.Flags}" : ""));
        return allow;
    }

    private (bool Allow, string Rule) Decide(Pkt p, RuleSet rules, ProtectionSettings st, long nowSec)
    {
        if (!p.Outbound)
        {
            // 1. временный бан нарушителя
            if (_bans.TryGetValue(p.Src, out var ban))
            {
                if (ban.Until > DateTime.UtcNow) return (false, "бан");
                _bans.TryRemove(p.Src, out _);
            }
            // 2. защита от SYN-flood: слишком много новых TCP-соединений с одного IP
            if (st.SynFloodPps > 0 && p.Proto == "tcp" && p.Flags.Contains('S') && !p.Flags.Contains('A')
                && Hit(_syn, p.Src, nowSec) > st.SynFloodPps)
                return (false, MakeBan(p.Src, "SYN-flood", st));
            // 3. защита от ping-flood
            if (st.PingFloodPps > 0 && p.Proto == "icmp" && p.Flags == "ECHO"
                && Hit(_ping, p.Src, nowSec) > st.PingFloodPps)
                return (false, MakeBan(p.Src, "ping-flood", st));
            // 4. общее ограничение скорости с одного IP
            if (st.RateLimitPps > 0 && Hit(_rate, p.Src, nowSec) > st.RateLimitPps)
            {
                Interlocked.Increment(ref _rateDenied);
                return (false, "лимит скорости");
            }
        }

        // 5. отслеживание соединений: пакеты уже разрешённого соединения пропускаем
        FlowKey? key = null;
        if (st.Stateful)
        {
            var k = KeyOf(p);
            if (_flows.TryGetValue(k, out var flow))
            {
                if ((Environment.TickCount64 - flow.Last) / 1000 <= flow.TimeoutSec)
                {
                    flow.Last = Environment.TickCount64;
                    if (p.Flags.Contains('R')) _flows.TryRemove(k, out _);          // RST: соединение сброшено
                    else if (p.Flags.Contains('F')) flow.TimeoutSec = 15;           // FIN: скоро закроется
                    Interlocked.Increment(ref _stateHits);
                    return (true, "состояние");
                }
                _flows.TryRemove(k, out _);                                          // соединение устарело
            }
            key = k;
        }

        // 6. правила ACL (по приоритету), затем политика по умолчанию
        var (allow, rule) = rules.Decide(p);
        if (allow && key != null)
            _flows[key.Value] = new Flow { Last = Environment.TickCount64, TimeoutSec = FlowTimeout(p.Proto) };
        return (allow, rule);
    }

    private static int Hit(ConcurrentDictionary<IPAddress, Counter> d, IPAddress ip, long sec)
    {
        var c = d.GetOrAdd(ip, _ => new Counter());
        lock (c)
        {
            if (c.Sec != sec) { c.Sec = sec; c.Count = 0; }
            return ++c.Count;
        }
    }

    private string MakeBan(IPAddress ip, string reason, ProtectionSettings st)
    {
        var until = DateTime.UtcNow.AddSeconds(Math.Max(1, st.BanSeconds));
        if (_bans.TryAdd(ip, new Ban(until, reason)))
        {
            Interlocked.Increment(ref _bansTotal);
            WriteLog($"{DateTime.Now:yyyy-MM-dd HH:mm:ss} BAN {ip} причина: {reason}, блокировка на {st.BanSeconds} с");
        }
        return "защита: " + reason;
    }

    private static int FlowTimeout(string proto) => proto switch { "tcp" => 300, "icmp" => 10, _ => 30 };

    /// <summary>Ключ соединения не зависит от направления: прямые и ответные пакеты дают один ключ.</summary>
    private static FlowKey KeyOf(Pkt p)
    {
        int sp = p.SPort ?? 0, dp = p.DPort ?? 0;
        return Compare(p.Src, sp, p.Dst, dp) <= 0
            ? new FlowKey(p.Src, sp, p.Dst, dp, p.Proto)
            : new FlowKey(p.Dst, dp, p.Src, sp, p.Proto);
    }

    private static int Compare(IPAddress a, int pa, IPAddress b, int pb)
    {
        var x = a.GetAddressBytes();
        var y = b.GetAddressBytes();
        int c = x.Length != y.Length ? x.Length.CompareTo(y.Length) : x.AsSpan().SequenceCompareTo(y);
        return c != 0 ? c : pa.CompareTo(pb);
    }

    // ---------- журнал, история, статистика ----------

    private void WriteLog(string line)
    {
        lock (_lock) _writer.WriteLine(line);
        if (LogLines.Count < 5000) LogLines.Enqueue(line);
    }

    private static string HostPort(IPAddress ip, int? port)
    {
        string host = ip.AddressFamily == AddressFamily.InterNetworkV6 ? $"[{ip}]" : ip.ToString();
        return $"{host}:{(port?.ToString() ?? "-")}";
    }

    private void Record(bool allow, long nowSec)
    {
        int i = (int)(nowSec % 60);
        lock (_hLock)
        {
            if (_hSec[i] != nowSec) { _hSec[i] = nowSec; _hAllow[i] = 0; _hDeny[i] = 0; }
            if (allow) _hAllow[i]++; else _hDeny[i]++;
        }
    }

    /// <summary>Пакеты в секунду за последние 60 секунд (старые значения слева).</summary>
    public (long[] Allowed, long[] Denied) History()
    {
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var a = new long[60];
        var d = new long[60];
        lock (_hLock)
        {
            for (int k = 0; k < 60; k++)
            {
                long s = now - 59 + k;
                int i = (int)(s % 60);
                if (_hSec[i] == s) { a[k] = _hAllow[i]; d[k] = _hDeny[i]; }
            }
        }
        return (a, d);
    }

    public EngineStats Stats()
    {
        long t = Interlocked.Read(ref _total), tcp = Interlocked.Read(ref _tcp),
             udp = Interlocked.Read(ref _udp), icmp = Interlocked.Read(ref _icmp);
        return new EngineStats(t, Interlocked.Read(ref _allowed), Interlocked.Read(ref _denied), tcp, udp, icmp,
                               Math.Max(0, t - tcp - udp - icmp), _flows.Count, _bans.Count,
                               Interlocked.Read(ref _stateHits), Interlocked.Read(ref _rateDenied),
                               Interlocked.Read(ref _bansTotal));
    }

    public List<SourceCount> TopDenied(int n) =>
        _deniedBySrc.OrderByDescending(kv => kv.Value).Take(n).Select(kv => new SourceCount(kv.Key, kv.Value)).ToList();

    public List<BanInfo> Bans()
    {
        var now = DateTime.UtcNow;
        return _bans.Where(kv => kv.Value.Until > now)
                    .Select(kv => new BanInfo(kv.Key.ToString(), (int)(kv.Value.Until - now).TotalSeconds, kv.Value.Reason))
                    .ToList();
    }

    public void ClearBans() => _bans.Clear();

    public PacketRow[] Recent()
    {
        PacketRow[] arr;
        lock (_recentLock) arr = _recent.ToArray();
        Array.Reverse(arr);
        return arr;
    }

    /// <summary>Уборка устаревших соединений, банов и счётчиков (вызывается раз в секунду).</summary>
    public void Sweep()
    {
        long tick = Environment.TickCount64;
        foreach (var kv in _flows)
            if ((tick - kv.Value.Last) / 1000 > kv.Value.TimeoutSec) _flows.TryRemove(kv.Key, out _);

        var utc = DateTime.UtcNow;
        foreach (var kv in _bans)
            if (kv.Value.Until <= utc) _bans.TryRemove(kv.Key, out _);

        long sec = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        foreach (var d in new[] { _rate, _syn, _ping })
            foreach (var kv in d)
                if (kv.Value.Sec < sec - 10) d.TryRemove(kv.Key, out _);
    }

    public void Dispose() { lock (_lock) _writer.Dispose(); }
}

/// <summary>
/// MAC-адреса узлов локальной сети из таблицы ARP Windows (IPv4).
/// Драйвер перехватывает пакеты на сетевом уровне и Ethernet-заголовка не видит,
/// поэтому MAC определяется по IP-адресу устройства в локальной сети.
/// </summary>
internal sealed class MacResolver
{
    [DllImport("iphlpapi.dll")]
    private static extern int GetIpNetTable(IntPtr table, ref int size, bool order);

    private volatile Dictionary<IPAddress, string> _table = new();
    private long _last;

    public string? Lookup(IPAddress ip)
    {
        long now = Environment.TickCount64;
        if (now - Interlocked.Read(ref _last) > 2000)
        {
            Interlocked.Exchange(ref _last, now);
            try { Refresh(); } catch { /* таблица ARP недоступна, оставляем прежнюю */ }
        }
        return _table.TryGetValue(ip, out var mac) ? mac : null;
    }

    private void Refresh()
    {
        int size = 0;
        GetIpNetTable(IntPtr.Zero, ref size, false);
        if (size <= 0) return;
        IntPtr buf = Marshal.AllocHGlobal(size);
        try
        {
            if (GetIpNetTable(buf, ref size, false) != 0) return;
            int n = Marshal.ReadInt32(buf);
            var d = new Dictionary<IPAddress, string>();
            for (int i = 0; i < n; i++)
            {
                IntPtr row = buf + 4 + i * 24;               // MIB_IPNETROW: index, len, mac[8], addr, type
                int len = Marshal.ReadInt32(row, 4);
                int type = Marshal.ReadInt32(row, 20);
                if (type == 2 || len != 6) continue;         // 2 = недействительная запись
                var mac = new byte[6];
                var ip = new byte[4];
                Marshal.Copy(row + 8, mac, 0, 6);
                Marshal.Copy(row + 16, ip, 0, 4);
                d[new IPAddress(ip)] = Convert.ToHexString(mac);
            }
            _table = d;
        }
        finally { Marshal.FreeHGlobal(buf); }
    }
}
