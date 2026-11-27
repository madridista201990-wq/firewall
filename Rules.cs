using System.Net;
using System.Net.Sockets;
using System.Text.Encodings.Web;
using System.Text.Json;

namespace SimpleFirewall;

/// <summary>Строка таблицы правил (то, что видит и редактирует пользователь).</summary>
public sealed class RuleItem
{
    public bool Enabled { get; set; } = true;
    public int Priority { get; set; } = 100;        // меньше число = проверяется раньше
    public string Action { get; set; } = "deny";     // allow / deny
    public string Protocol { get; set; } = "any";    // any / tcp / udp / icmp
    public string SrcIp { get; set; } = "";          // пусто = любой; адрес, сеть 10.0.0.0/8 или список через запятую
    public string SrcPort { get; set; } = "";        // пусто = любой; 80, 8000-8100, 23, 445
    public string DstIp { get; set; } = "";
    public string DstPort { get; set; } = "";
    public string SrcMac { get; set; } = "";         // MAC устройства в локальной сети (AA:BB:CC:DD:EE:FF)
    public string DstMac { get; set; } = "";
    public string Comment { get; set; } = "";
}

/// <summary>Настройки защиты и отслеживания соединений (0 = выключено).</summary>
public sealed class ProtectionSettings
{
    public bool Stateful { get; set; } = true;       // отслеживание соединений
    public int RateLimitPps { get; set; } = 0;       // макс. пакетов в секунду с одного входящего IP
    public int SynFloodPps { get; set; } = 100;      // макс. SYN в секунду с одного IP
    public int PingFloodPps { get; set; } = 20;      // макс. ping-запросов в секунду с одного IP
    public int BanSeconds { get; set; } = 30;        // на сколько блокировать нарушителя
}

/// <summary>Содержимое файла правил (JSON).</summary>
public sealed class FirewallConfig
{
    public string DefaultPolicy { get; set; } = "allow";   // allow / deny
    public List<RuleItem> Rules { get; set; } = new();
    public ProtectionSettings Protection { get; set; } = new();

    private static readonly JsonSerializerOptions Json = new()
    {
        WriteIndented = true,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    };

    public static FirewallConfig Load(string path) =>
        JsonSerializer.Deserialize<FirewallConfig>(File.ReadAllText(path)) ?? new FirewallConfig();

    public void Save(string path) => File.WriteAllText(path, JsonSerializer.Serialize(this, Json));

    public static FirewallConfig Defaults() => new()
    {
        DefaultPolicy = "allow",
        Rules =
        {
            new RuleItem { Priority = 5,  Action = "allow", Protocol = "tcp",  SrcIp = "203.0.113.5", DstPort = "443", Comment = "Доверенный узел: HTTPS разрешён" },
            new RuleItem { Priority = 10, Action = "deny",  Protocol = "tcp",  DstPort = "23, 135-139, 445", Comment = "Telnet и SMB" },
            new RuleItem { Priority = 20, Action = "deny",  SrcIp = "203.0.113.0/24", Comment = "Блок подсети" },
            new RuleItem { Priority = 30, Action = "deny",  Protocol = "icmp", DstIp = "8.8.8.8", Comment = "Запрет ping на 8.8.8.8" },
        }
    };
}

/// <summary>Правило, разобранное для быстрой проверки пакетов.</summary>
public sealed class CompiledRule
{
    public int Number { get; init; }
    public int Priority { get; init; }
    public bool Allow { get; init; }
    public string Proto { get; init; } = "any";
    public List<IPNetwork>? Src { get; init; }
    public List<IPNetwork>? Dst { get; init; }
    public List<(int Lo, int Hi)>? SPorts { get; init; }
    public List<(int Lo, int Hi)>? DPorts { get; init; }
    public HashSet<string>? SrcMacs { get; init; }
    public HashSet<string>? DstMacs { get; init; }

    public bool Match(Pkt p)
    {
        if (Proto != "any" && Proto != p.Proto) return false;
        if (Src != null && !Src.Any(n => n.Contains(p.Src))) return false;
        if (Dst != null && !Dst.Any(n => n.Contains(p.Dst))) return false;
        if (SrcMacs != null && (p.SrcMac == null || !SrcMacs.Contains(p.SrcMac))) return false;
        if (DstMacs != null && (p.DstMac == null || !DstMacs.Contains(p.DstMac))) return false;
        if (!InPorts(SPorts, p.SPort)) return false;
        if (!InPorts(DPorts, p.DPort)) return false;
        return true;
    }

    private static bool InPorts(List<(int Lo, int Hi)>? list, int? port) =>
        list == null || (port is int v && list.Any(r => v >= r.Lo && v <= r.Hi));

    public static CompiledRule From(RuleItem r, int number)
    {
        string action = (r.Action ?? "").Trim().ToLowerInvariant();
        string proto = string.IsNullOrWhiteSpace(r.Protocol) ? "any" : r.Protocol.Trim().ToLowerInvariant();
        if (action != "allow" && action != "deny") throw new FormatException("действие должно быть allow или deny");
        if (proto is not ("any" or "tcp" or "udp" or "icmp")) throw new FormatException("протокол: any, tcp, udp или icmp");
        return new CompiledRule
        {
            Number = number,
            Priority = r.Priority,
            Allow = action == "allow",
            Proto = proto,
            Src = Nets(r.SrcIp),
            Dst = Nets(r.DstIp),
            SPorts = Ports(r.SrcPort),
            DPorts = Ports(r.DstPort),
            SrcMacs = Macs(r.SrcMac),
            DstMacs = Macs(r.DstMac),
        };
    }

    private static readonly char[] Separators = { ',', ';', ' ' };

    private static List<IPNetwork>? Nets(string? s)
    {
        if (string.IsNullOrWhiteSpace(s)) return null;
        return s.Split(Separators, StringSplitOptions.RemoveEmptyEntries).Select(ParseNet).ToList();
    }

    /// <summary>"AA:BB:CC:DD:EE:FF", "aa-bb-cc-dd-ee-ff" или список -> множество в виде AABBCCDDEEFF.</summary>
    private static HashSet<string>? Macs(string? s)
    {
        if (string.IsNullOrWhiteSpace(s)) return null;
        var set = new HashSet<string>();
        foreach (var part in s.Split(Separators, StringSplitOptions.RemoveEmptyEntries))
        {
            string hex = new string(part.Where(Uri.IsHexDigit).ToArray()).ToUpperInvariant();
            if (hex.Length != 12) throw new FormatException($"неверный MAC-адрес «{part}»");
            set.Add(hex);
        }
        return set;
    }

    /// <summary>"1.2.3.4", "10.0.0.0/8", "fe80::/10" -> сеть (биты хоста обнуляются).</summary>
    private static IPNetwork ParseNet(string s)
    {
        var parts = s.Split('/');
        if (!IPAddress.TryParse(parts[0], out var ip)) throw new FormatException($"неверный IP-адрес «{s}»");
        int max = ip.AddressFamily == AddressFamily.InterNetworkV6 ? 128 : 32;
        int prefix = max;
        if (parts.Length > 1 && (!int.TryParse(parts[1], out prefix) || prefix < 0 || prefix > max))
            throw new FormatException($"неверная маска в «{s}»");

        var bytes = ip.GetAddressBytes();
        for (int i = 0; i < bytes.Length; i++)
        {
            int keep = Math.Clamp(prefix - i * 8, 0, 8);
            bytes[i] = (byte)(bytes[i] & (0xFF << (8 - keep)));
        }
        return new IPNetwork(new IPAddress(bytes), prefix);
    }

    private static List<(int Lo, int Hi)>? Ports(string? s)
    {
        if (string.IsNullOrWhiteSpace(s)) return null;
        var res = new List<(int Lo, int Hi)>();
        foreach (var part in s.Split(Separators, StringSplitOptions.RemoveEmptyEntries))
        {
            var p = part.Split('-');
            int lo = 0, hi = 0;
            if (p.Length > 2 || !int.TryParse(p[0], out lo)) throw new FormatException($"неверный порт «{part}»");
            hi = lo;
            if (p.Length == 2 && !int.TryParse(p[1], out hi)) throw new FormatException($"неверный порт «{part}»");
            if (lo < 0 || hi > 65535 || lo > hi) throw new FormatException($"порт вне диапазона 0-65535: «{part}»");
            res.Add((lo, hi));
        }
        return res;
    }
}

/// <summary>Набор правил: первое подошедшее по приоритету решает, иначе политика по умолчанию.</summary>
public sealed class RuleSet
{
    public bool DefaultAllow { get; init; } = true;
    public bool UsesMac { get; init; }                  // есть ли правила с MAC (тогда нужна таблица ARP)
    public List<CompiledRule> Rules { get; init; } = new();

    public static RuleSet Compile(FirewallConfig cfg)
    {
        var list = new List<CompiledRule>();
        int n = 0;
        foreach (var r in cfg.Rules)
        {
            n++;
            if (!r.Enabled) continue;
            try { list.Add(CompiledRule.From(r, n)); }
            catch (FormatException ex) { throw new FormatException($"Правило №{n}: {ex.Message}"); }
        }
        return new RuleSet
        {
            DefaultAllow = !string.Equals(cfg.DefaultPolicy, "deny", StringComparison.OrdinalIgnoreCase),
            UsesMac = list.Any(r => r.SrcMacs != null || r.DstMacs != null),
            Rules = list.OrderBy(r => r.Priority).ToList()      // OrderBy устойчивая
        };
    }

    public (bool Allow, string Rule) Decide(Pkt p)
    {
        foreach (var r in Rules)
            if (r.Match(p)) return (r.Allow, $"№{r.Number}");
        return (DefaultAllow, "по умолчанию");
    }
}
