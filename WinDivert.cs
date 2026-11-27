using System.Runtime.InteropServices;

namespace SimpleFirewall;

/// <summary>Структура WINDIVERT_ADDRESS (WinDivert 2.x, 80 байт). Нужны только IfIdx/SubIfIdx.</summary>
[StructLayout(LayoutKind.Explicit, Size = 80)]
internal struct WinDivertAddress
{
    [FieldOffset(0)] public long Timestamp;
    [FieldOffset(8)] public uint Flags;
    [FieldOffset(12)] public uint Reserved2;
    [FieldOffset(16)] public uint IfIdx;
    [FieldOffset(20)] public uint SubIfIdx;
}

/// <summary>P/Invoke-обёртка над WinDivert.dll (драйвер перехвата пакетов).</summary>
internal static class WinDivert
{
    private const string Dll = "WinDivert.dll";
    public const int LayerNetwork = 0;
    public const int ShutdownBoth = 3;

    [DllImport(Dll, EntryPoint = "WinDivertOpen", CharSet = CharSet.Ansi, SetLastError = true)]
    public static extern IntPtr Open(string filter, int layer, short priority, ulong flags);

    [DllImport(Dll, EntryPoint = "WinDivertRecv", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool Recv(IntPtr handle, byte[] packet, uint packetLen, out uint recvLen, ref WinDivertAddress addr);

    [DllImport(Dll, EntryPoint = "WinDivertSend", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool Send(IntPtr handle, byte[] packet, uint packetLen, out uint sendLen, ref WinDivertAddress addr);

    [DllImport(Dll, EntryPoint = "WinDivertShutdown", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool Shutdown(IntPtr handle, int how);

    [DllImport(Dll, EntryPoint = "WinDivertClose", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool Close(IntPtr handle);
}
