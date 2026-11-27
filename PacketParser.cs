using System.Buffers.Binary;
using System.Net;

namespace SimpleFirewall;

/// <summary>Разобранные заголовки пакета.</summary>
public readonly record struct Pkt(string Proto, IPAddress Src, IPAddress Dst, int? SPort, int? DPort, string Flags,
                                  bool Outbound = false, string? SrcMac = null, string? DstMac = null);

/// <summary>Разбор заголовков IPv4 / IPv6 / TCP / UDP / ICMP из «сырого» пакета.</summary>
public static class PacketParser
{
    public static bool TryParse(ReadOnlySpan<byte> b, out Pkt pkt)
    {
        pkt = default;
        if (b.Length < 20) return false;

        int version = b[0] >> 4;
        int next, off;
        IPAddress src, dst;
        bool firstFragment = true;

        if (version == 4)
        {
            off = (b[0] & 0x0F) * 4;
            if (off < 20 || b.Length < off) return false;
            next = b[9];
            src = new IPAddress(b.Slice(12, 4));
            dst = new IPAddress(b.Slice(16, 4));
            firstFragment = (BinaryPrimitives.ReadUInt16BigEndian(b.Slice(6, 2)) & 0x1FFF) == 0;
        }
        else if (version == 6)
        {
            if (b.Length < 40) return false;
            next = b[6];
            off = 40;
            src = new IPAddress(b.Slice(8, 16));
            dst = new IPAddress(b.Slice(24, 16));
            // пропуск заголовков расширения: hop-by-hop, routing, destination options, fragment
            while (next is 0 or 43 or 60 or 44)
            {
                if (b.Length < off + 8) return false;
                int hdrNext = b[off];
                off += next == 44 ? 8 : (b[off + 1] + 1) * 8;
                next = hdrNext;
            }
        }
        else return false;

        string proto = next switch { 6 => "tcp", 17 => "udp", 1 or 58 => "icmp", _ => "other" };
        int? sport = null, dport = null;
        string flags = "";

        if (firstFragment && proto is "tcp" or "udp")
        {
            // TCP: порты + байт флагов (смещение 13); UDP: порты
            if (proto == "tcp" && b.Length >= off + 14)
            {
                sport = BinaryPrimitives.ReadUInt16BigEndian(b.Slice(off, 2));
                dport = BinaryPrimitives.ReadUInt16BigEndian(b.Slice(off + 2, 2));
                byte f = b[off + 13];
                if ((f & 0x02) != 0) flags += "S";
                if ((f & 0x10) != 0) flags += "A";
                if ((f & 0x01) != 0) flags += "F";
                if ((f & 0x04) != 0) flags += "R";
            }
            else if (proto == "udp" && b.Length >= off + 4)
            {
                sport = BinaryPrimitives.ReadUInt16BigEndian(b.Slice(off, 2));
                dport = BinaryPrimitives.ReadUInt16BigEndian(b.Slice(off + 2, 2));
            }
        }

        if (firstFragment && proto == "icmp" && b.Length > off)
        {
            // тип ICMP: эхо-запрос (ping), ответ или другой
            int type = b[off];
            bool v6 = next == 58;
            flags = (v6 ? type == 128 : type == 8) ? "ECHO" : (v6 ? type == 129 : type == 0) ? "REPLY" : $"t{type}";
        }

        pkt = new Pkt(proto, src, dst, sport, dport, flags);
        return true;
    }
}
