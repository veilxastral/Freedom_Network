using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace FreedomNetwork.Services;

/// <summary>
/// Windows kill switch on the Windows Filtering Platform. While it is on, new outgoing
/// connections are blocked unless they come from Freedom Network itself or its xray.exe, go into
/// our TUN adapter, stay on this computer (loopback) or the local network (printers, the router,
/// DHCP), or ask the network's own DNS servers (Windows looks names up for us). So if the tunnel
/// drops, other apps can't fall back to the open network.
///
/// The filters live in a dynamic WFP session: Windows removes them by itself when this app closes
/// or crashes, so nobody can be locked out of the internet by a left-over rule. Needs the app to
/// run as administrator (as TUN mode does).
/// </summary>
internal static class KillSwitch
{
    private static readonly object Gate = new();
    private static IntPtr _engine = IntPtr.Zero;
    private static readonly List<IntPtr> Allocs = new();

    public static bool Active { get { lock (Gate) return _engine != IntPtr.Zero; } }
    public static string LastError { get; private set; } = "";
    public static int FilterCount { get; private set; }

    private static readonly Guid SubLayerKey = new("6f6d3b5e-0c3a-4f4e-9a51-46726565646d");

    private static readonly Guid LayerConnectV4 = new("c38d57d1-05a7-4c33-904f-7fbceee60e82");
    private static readonly Guid LayerConnectV6 = new("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");
    private static readonly Guid CondAppId = new("d78e1e87-8644-4ea5-9437-d809ecefc971");
    private static readonly Guid CondFlags = new("632ce23b-5167-435c-86d7-e903684aa80c");
    private static readonly Guid CondRemoteAddr = new("b235ae9a-1d64-49b8-a44c-5ff3d9095045");
    private static readonly Guid CondRemotePort = new("c35a604d-d22b-4e1a-91b4-68f674ee674b");
    private static readonly Guid CondLocalInterface = new("4cd62a49-59c3-4969-b7f3-bda5d32890a4");

    private const uint FWP_UINT8 = 1, FWP_UINT16 = 2, FWP_UINT32 = 3, FWP_UINT64 = 4, FWP_BYTE_BLOB_TYPE = 12;
    private const uint FWP_BYTE_ARRAY16_TYPE = 11, FWP_V4_ADDR_MASK = 0x100, FWP_V6_ADDR_MASK = 0x101;
    private const uint FWP_MATCH_EQUAL = 0, FWP_MATCH_FLAGS_ANY_SET = 7;
    private const uint FWP_ACTION_BLOCK = 0x1001, FWP_ACTION_PERMIT = 0x1002;
    private const uint FWP_CONDITION_FLAG_IS_LOOPBACK = 0x1;
    private const uint FWPM_SESSION_FLAG_DYNAMIC = 0x1;
    private const uint RPC_C_AUTHN_WINNT = 10;

    /// <summary>
    /// Turns the kill switch on (or refreshes it for a new TUN adapter). <paramref name="tunAlias"/>
    /// is the TUN adapter's name in TUN mode, or null in proxy mode. False with <see cref="LastError"/>
    /// when Windows refused.
    /// </summary>
    public static bool Engage(string? tunAlias)
    {
        lock (Gate)
        {
            ReleaseLocked();
            var count = 0;
            try
            {
                var session = new FWPM_SESSION0
                {
                    sessionKey = Guid.NewGuid(),
                    displayData = Display("Freedom Network kill switch"),
                    flags = FWPM_SESSION_FLAG_DYNAMIC,
                    txnWaitTimeoutInMSec = 5000,
                };
                Check(FwpmEngineOpen0(IntPtr.Zero, RPC_C_AUTHN_WINNT, IntPtr.Zero, ref session, out _engine), "open");
                Check(FwpmTransactionBegin0(_engine, 0), "transaction");
                var sub = new FWPM_SUBLAYER0
                {
                    subLayerKey = SubLayerKey,
                    displayData = Display("Freedom Network kill switch"),
                    weight = 0xFFFF,
                };
                Check(FwpmSubLayerAdd0(_engine, ref sub, IntPtr.Zero), "sublayer");

                var apps = new List<IntPtr>();
                foreach (var path in new[] { Environment.ProcessPath, XrayCore.ExePath })
                {
                    if (string.IsNullOrEmpty(path) || !File.Exists(path)) continue;
                    if (FwpmGetAppIdFromFileName0(path, out var blob) == 0)
                    {
                        apps.Add(blob);
                        FreeLater(blob, fwpm: true);
                    }
                }
                ulong? tunLuid = null;
                if (!string.IsNullOrEmpty(tunAlias) && ConvertInterfaceAliasToLuid(tunAlias, out var luid) == 0) tunLuid = luid;
                var (dns4, dns6) = NetworkDns();

                foreach (var v6 in new[] { false, true })
                {
                    var layer = v6 ? LayerConnectV6 : LayerConnectV4;
                    // Block everything at the lowest weight; the permits below win inside this sublayer.
                    count += Add(layer, FWP_ACTION_BLOCK, 0, "block all");
                    count += Add(layer, FWP_ACTION_PERMIT, 15, "loopback",
                        Cond(CondFlags, FWP_MATCH_FLAGS_ANY_SET, FWP_UINT32, FWP_CONDITION_FLAG_IS_LOOPBACK));
                    foreach (var blob in apps)
                        count += Add(layer, FWP_ACTION_PERMIT, 15, "freedom app", Cond(CondAppId, FWP_MATCH_EQUAL, FWP_BYTE_BLOB_TYPE, (ulong)blob));
                    if (tunLuid is { } l)
                        count += Add(layer, FWP_ACTION_PERMIT, 15, "tunnel", Cond(CondLocalInterface, FWP_MATCH_EQUAL, FWP_UINT64, (ulong)Pin(l)));
                    var lan = v6
                        ? new[] { Mask6("fe80::", 10), Mask6("fc00::", 7), Mask6("ff00::", 8) }
                        : new[] { Mask4("10.0.0.0", 8), Mask4("172.16.0.0", 12), Mask4("192.168.0.0", 16), Mask4("169.254.0.0", 16), Mask4("224.0.0.0", 4), Mask4("255.255.255.255", 32) };
                    count += Add(layer, FWP_ACTION_PERMIT, 10, "local network", lan);
                    var dns = (v6 ? dns6 : dns4)
                        .Select(a => v6
                            ? Cond(CondRemoteAddr, FWP_MATCH_EQUAL, FWP_BYTE_ARRAY16_TYPE, (ulong)PinBytes(a.GetAddressBytes()))
                            : Cond(CondRemoteAddr, FWP_MATCH_EQUAL, FWP_UINT32, V4(a)))
                        .ToList();
                    if (dns.Count > 0)
                    {
                        dns.Add(Cond(CondRemotePort, FWP_MATCH_EQUAL, FWP_UINT16, 53));
                        count += Add(layer, FWP_ACTION_PERMIT, 10, "network dns", dns.ToArray());
                    }
                }
                Check(FwpmTransactionCommit0(_engine), "commit");
                FilterCount = count;
                LastError = "";
                Log.Write($"kill switch: on ({count} filters{(tunLuid is null ? "" : ", tunnel adapter")}, dns {dns4.Count + dns6.Count})");
                return true;
            }
            catch (Exception e)
            {
                LastError = e.Message;
                Log.Write("kill switch: could not turn on: " + e.Message);
                if (_engine != IntPtr.Zero) FwpmTransactionAbort0(_engine);
                ReleaseLocked();
                return false;
            }
        }
    }

    /// <summary>Turns the kill switch off; the open network is reachable again.</summary>
    public static void Release()
    {
        lock (Gate)
        {
            var was = _engine != IntPtr.Zero;
            ReleaseLocked();
            if (was) Log.Write("kill switch: off");
        }
    }

    private static void ReleaseLocked()
    {
        // Closing a dynamic session deletes its sublayer and every filter in it.
        if (_engine != IntPtr.Zero) FwpmEngineClose0(_engine);
        _engine = IntPtr.Zero;
        FilterCount = 0;
        foreach (var p in Allocs)
        {
            if (p.ToInt64() < 0) { var q = new IntPtr(-p.ToInt64()); FwpmFreeMemory0(ref q); }
            else Marshal.FreeHGlobal(p);
        }
        Allocs.Clear();
    }

    /// <summary>For CI: turns it on, checks Windows took the filters, and turns it off again.</summary>
    public static string SelfTest()
    {
        if (!IsElevated()) return "killswitch skipped (not administrator)";
        var ok = Engage(null);
        var n = FilterCount;
        Release();
        return ok && n >= 8 && !Active ? $"killswitch ok ({n} filters)" : $"killswitch FAIL: {LastError} ({n} filters)";
    }

    // ------------------------------------------------------------------ helpers

    public static bool IsElevated()
    {
        try
        {
            using var id = System.Security.Principal.WindowsIdentity.GetCurrent();
            return new System.Security.Principal.WindowsPrincipal(id).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    }

    private static (List<IPAddress> V4, List<IPAddress> V6) NetworkDns()
    {
        var v4 = new List<IPAddress>();
        var v6 = new List<IPAddress>();
        try
        {
            foreach (var n in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (n.OperationalStatus != OperationalStatus.Up) continue;
                if (n.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                if (n.Description.Contains("Wintun", StringComparison.OrdinalIgnoreCase) || n.Name.Contains("Freedom", StringComparison.OrdinalIgnoreCase)) continue;
                foreach (var d in n.GetIPProperties().DnsAddresses)
                {
                    var list = d.AddressFamily == AddressFamily.InterNetworkV6 ? v6 : v4;
                    if (!list.Contains(d) && list.Count < 6) list.Add(d);
                }
            }
        }
        catch { }
        return (v4, v6);
    }

    private static int Add(Guid layer, uint action, byte weight, string name, params FWPM_FILTER_CONDITION0[] conds)
    {
        var condPtr = IntPtr.Zero;
        if (conds.Length > 0)
        {
            var size = Marshal.SizeOf<FWPM_FILTER_CONDITION0>();
            condPtr = Alloc(size * conds.Length);
            for (var i = 0; i < conds.Length; i++) Marshal.StructureToPtr(conds[i], condPtr + i * size, false);
        }
        var f = new FWPM_FILTER0
        {
            filterKey = Guid.NewGuid(),
            displayData = Display("Freedom Network kill switch: " + name),
            layerKey = layer,
            subLayerKey = SubLayerKey,
            weight = new FWP_VALUE0 { type = FWP_UINT8, value = weight },
            numFilterConditions = (uint)conds.Length,
            filterCondition = condPtr,
            action = new FWPM_ACTION0 { type = action },
        };
        Check(FwpmFilterAdd0(_engine, ref f, IntPtr.Zero, out _), "filter " + name);
        return 1;
    }

    private static FWPM_FILTER_CONDITION0 Cond(Guid field, uint match, uint type, ulong value) => new()
    {
        fieldKey = field,
        matchType = match,
        conditionValue = new FWP_VALUE0 { type = type, value = value },
    };

    private static FWPM_FILTER_CONDITION0 Mask4(string addr, byte prefix)
    {
        var p = Alloc(8);
        Marshal.WriteInt32(p, 0, unchecked((int)V4(IPAddress.Parse(addr))));
        Marshal.WriteInt32(p, 4, unchecked((int)(prefix == 0 ? 0u : uint.MaxValue << (32 - prefix))));
        return Cond(CondRemoteAddr, FWP_MATCH_EQUAL, FWP_V4_ADDR_MASK, (ulong)p);
    }

    private static FWPM_FILTER_CONDITION0 Mask6(string addr, byte prefix)
    {
        var p = Alloc(17);
        Marshal.Copy(IPAddress.Parse(addr).GetAddressBytes(), 0, p, 16);
        Marshal.WriteByte(p, 16, prefix);
        return Cond(CondRemoteAddr, FWP_MATCH_EQUAL, FWP_V6_ADDR_MASK, (ulong)p);
    }

    /// <summary>IPv4 address in host byte order, as WFP wants it.</summary>
    private static uint V4(IPAddress a)
    {
        var b = a.GetAddressBytes();
        return (uint)(b[0] << 24 | b[1] << 16 | b[2] << 8 | b[3]);
    }

    private static IntPtr Pin(ulong v)
    {
        var p = Alloc(8);
        Marshal.WriteInt64(p, unchecked((long)v));
        return p;
    }

    private static IntPtr PinBytes(byte[] b)
    {
        var p = Alloc(b.Length);
        Marshal.Copy(b, 0, p, b.Length);
        return p;
    }

    private static FWPM_DISPLAY_DATA0 Display(string name) => new() { name = Alloc(name), description = IntPtr.Zero };

    private static IntPtr Alloc(int size)
    {
        var p = Marshal.AllocHGlobal(size);
        Allocs.Add(p);
        return p;
    }

    private static IntPtr Alloc(string s)
    {
        var p = Marshal.StringToHGlobalUni(s);
        Allocs.Add(p);
        return p;
    }

    /// <summary>Memory WFP gave us is freed with FwpmFreeMemory0; it is marked by a negative entry.</summary>
    private static void FreeLater(IntPtr p, bool fwpm) => Allocs.Add(fwpm ? new IntPtr(-p.ToInt64()) : p);

    private static void Check(uint rc, string what)
    {
        if (rc != 0) throw new InvalidOperationException($"{what}: 0x{rc:x8}");
    }

    // ------------------------------------------------------------------ WFP interop (x64 layouts)

    [StructLayout(LayoutKind.Sequential)]
    private struct FWPM_DISPLAY_DATA0
    {
        public IntPtr name;
        public IntPtr description;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FWP_BYTE_BLOB
    {
        public uint size;
        public IntPtr data;
    }

    /// <summary>FWP_VALUE0 and FWP_CONDITION_VALUE0: a type and an 8-byte union (number or pointer).</summary>
    [StructLayout(LayoutKind.Sequential)]
    private struct FWP_VALUE0
    {
        public uint type;
        public ulong value;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FWPM_FILTER_CONDITION0
    {
        public Guid fieldKey;
        public uint matchType;
        public FWP_VALUE0 conditionValue;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FWPM_ACTION0
    {
        public uint type;
        public Guid filterType;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FWPM_FILTER0
    {
        public Guid filterKey;
        public FWPM_DISPLAY_DATA0 displayData;
        public uint flags;
        public IntPtr providerKey;
        public FWP_BYTE_BLOB providerData;
        public Guid layerKey;
        public Guid subLayerKey;
        public FWP_VALUE0 weight;
        public uint numFilterConditions;
        public IntPtr filterCondition;
        public FWPM_ACTION0 action;
        public ulong providerContextKey0; // union { UINT64 rawContext; GUID providerContextKey; }
        public ulong providerContextKey1;
        public IntPtr reserved;
        public ulong filterId;
        public FWP_VALUE0 effectiveWeight;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FWPM_SUBLAYER0
    {
        public Guid subLayerKey;
        public FWPM_DISPLAY_DATA0 displayData;
        public uint flags;
        public IntPtr providerKey;
        public FWP_BYTE_BLOB providerData;
        public ushort weight;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FWPM_SESSION0
    {
        public Guid sessionKey;
        public FWPM_DISPLAY_DATA0 displayData;
        public uint flags;
        public uint txnWaitTimeoutInMSec;
        public uint processId;
        public IntPtr sid;
        public IntPtr username;
        public int kernelMode;
    }

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmEngineOpen0(IntPtr serverName, uint authnService, IntPtr authIdentity, ref FWPM_SESSION0 session, out IntPtr engineHandle);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmEngineClose0(IntPtr engineHandle);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmTransactionBegin0(IntPtr engineHandle, uint flags);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmTransactionCommit0(IntPtr engineHandle);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmTransactionAbort0(IntPtr engineHandle);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmSubLayerAdd0(IntPtr engineHandle, ref FWPM_SUBLAYER0 subLayer, IntPtr sd);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmFilterAdd0(IntPtr engineHandle, ref FWPM_FILTER0 filter, IntPtr sd, out ulong id);

    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode)]
    private static extern uint FwpmGetAppIdFromFileName0(string fileName, out IntPtr appId);

    [DllImport("fwpuclnt.dll")]
    private static extern void FwpmFreeMemory0(ref IntPtr p);

    [DllImport("iphlpapi.dll", CharSet = CharSet.Unicode)]
    private static extern uint ConvertInterfaceAliasToLuid(string alias, out ulong luid);
}
