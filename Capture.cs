using System.Net;
using System.Runtime.InteropServices;

namespace SimpleFirewall;

/// <summary>Источник пакетов: настоящий перехват или демонстрационный.</summary>
public interface IPacketSource
{
    /// <summary>Возвращает null при успехе или понятный текст ошибки.</summary>
    string? Start();
    void Stop();
}

/// <summary>Реальный перехват через драйвер WinDivert: пропущенные пакеты отправляются дальше, остальные отбрасываются.</summary>
internal sealed class WinDivertSource : IPacketSource
{
    private readonly FirewallEngine _fw;
    private readonly string _filter;
    private IntPtr _h;
    private Thread? _thread;
    private volatile bool _stopping;

    public WinDivertSource(FirewallEngine fw, string filter) { _fw = fw; _filter = filter; }

    public string? Start()
    {
        try { _h = WinDivert.Open(_filter, WinDivert.LayerNetwork, 0, 0); }
        catch (DllNotFoundException)
        {
            return "Не найден WinDivert.dll.\n\nПоложите WinDivert.dll и WinDivert64.sys (из архива WinDivert 2.2, папка x64) " +
                   "в папку проекта рядом с SimpleFirewall.csproj и пересоберите проект (Ctrl+Shift+B).\n\n" +
                   "Либо включите демо-режим.";
        }
        if (_h == new IntPtr(-1)) return Explain(Marshal.GetLastWin32Error());

        _stopping = false;
        _thread = new Thread(Loop) { IsBackground = true, Name = "capture" };
        _thread.Start();
        return null;
    }

    private void Loop()
    {
        var buf = new byte[65535];
        var addr = new WinDivertAddress();
        while (!_stopping)
        {
            if (!WinDivert.Recv(_h, buf, (uint)buf.Length, out uint len, ref addr))
            {
                if (_stopping) break;
                continue;
            }
            // пакеты, которые не удалось разобрать, пропускаем, чтобы не ломать сеть
            bool pass = true;
            if (PacketParser.TryParse(buf.AsSpan(0, (int)len), out var pkt))
            {
                bool outbound = (addr.Flags & (1u << 17)) != 0;      // бит Outbound из WINDIVERT_ADDRESS
                pass = _fw.Process(pkt with { Outbound = outbound });
            }
            if (pass) WinDivert.Send(_h, buf, len, out _, ref addr);
        }
    }

    public void Stop()
    {
        _stopping = true;
        if (_h != IntPtr.Zero && _h != new IntPtr(-1))
        {
            WinDivert.Shutdown(_h, WinDivert.ShutdownBoth);   // прерывает ожидание пакета
            _thread?.Join(2000);
            WinDivert.Close(_h);
            _h = IntPtr.Zero;
        }
    }

    private static string Explain(int err) => err switch
    {
        5 => "Отказано в доступе. Запустите Visual Studio от имени администратора или включите демо-режим.",
        2 => "Не найден WinDivert64.sys. Положите его рядом с WinDivert.dll (в папку проекта) и пересоберите проект.",
        87 => "Неверный фильтр перехвата.",
        577 => "Windows отклонила подпись драйвера. Нужна 64-разрядная Windows и WinDivert версии 2.2 или новее.",
        1275 => "Драйвер заблокирован системой или антивирусом. Добавьте папку проекта в исключения.",
        _ => $"Не удалось запустить перехват (код ошибки {err})."
    };
}

/// <summary>Демо-режим: случайные «пакеты» проходят через те же правила и защиту. Драйвер и права администратора не нужны.</summary>
internal sealed class DemoSource : IPacketSource
{
    private const string Me = "192.168.1.10";
    private readonly FirewallEngine _fw;
    private Thread? _thread;
    private volatile bool _stop;

    public DemoSource(FirewallEngine fw) => _fw = fw;

    private static Pkt P(string proto, string src, string dst, int? sp, int? dp, string flags = "") =>
        new(proto, IPAddress.Parse(src), IPAddress.Parse(dst), sp, dp, flags, src == Me);

    public string? Start()
    {
        _stop = false;
        _thread = new Thread(Loop) { IsBackground = true, Name = "demo" };
        _thread.Start();
        return null;
    }

    private void Loop()
    {
        var rnd = new Random();
        int Eph() => rnd.Next(49152, 65535);
        var gen = new Func<Pkt>[]
        {
            () => P("tcp",  Me, "93.184.216.34", Eph(), 443, "S"),
            () => P("tcp",  Me, "142.250.74.14", Eph(), 80,  "S"),
            () => P("tcp",  Me, "10.0.0.5",      Eph(), 23,  "S"),
            () => P("tcp",  "198.51.100.9", Me,  Eph(), 445, "S"),
            () => P("udp",  Me, "8.8.8.8",       Eph(), 53),
            () => P("udp",  Me, "192.168.1.1",   Eph(), 5353),
            () => P("icmp", Me, "8.8.8.8",       null,  null, "ECHO"),
            () => P("tcp",  "203.0.113.7", Me,   Eph(), 80,  "S"),
            () => P("tcp",  "203.0.113.5", Me,   Eph(), 443, "S"),
            () => P("tcp",  "2001:db8::1", "2001:db8::2", Eph(), 135, "S"),
        };
        while (!_stop)
        {
            var pkt = gen[rnd.Next(gen.Length)]();
            _fw.Process(pkt);

            // ответ сервера на исходящее соединение (показывает работу stateful-режима)
            if (pkt.Outbound && pkt.Proto != "icmp" && rnd.Next(2) == 0)
            {
                Thread.Sleep(30);
                _fw.Process(new Pkt(pkt.Proto, pkt.Dst, pkt.Src, pkt.DPort, pkt.SPort,
                                    pkt.Proto == "tcp" ? "SA" : "", false));
            }
            // редкие «атаки»: всплеск SYN-пакетов и ping-запросов с одного адреса
            if (rnd.Next(60) == 0)
                for (int i = 0; i < 150; i++) _fw.Process(P("tcp", "198.51.100.66", Me, Eph(), 80, "S"));
            if (rnd.Next(80) == 0)
                for (int i = 0; i < 40; i++) _fw.Process(P("icmp", "198.51.100.77", Me, null, null, "ECHO"));

            Thread.Sleep(rnd.Next(120, 450));
        }
    }

    public void Stop() { _stop = true; _thread?.Join(1000); }
}
