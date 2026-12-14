using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;

namespace FreedomNetwork.Services;

/// <summary>One reading of the connection engine.</summary>
public sealed record EngineSnapshot(
    string State,
    string Transport,
    bool IsAdmin,
    string Route,
    ulong ElapsedSecs,
    ulong Connections,
    uint PingMs,
    bool FailClosed,
    bool SystemProxyLocked,
    string LastError)
{
    public static readonly EngineSnapshot Idle =
        new("disconnected", "none", false, "", 0, 0, 0, false, false, "");

    public bool IsConnected => State is "connected";
    public bool IsBusy => State is "connecting";
    public bool IsRunning => State is "connected" or "connecting" or "fail_closed";
}

/// <summary>
/// P/Invoke into freedom_win.dll (Native/WinBridge), the Rust connection engine.
/// Every call here can block for a few seconds, so callers run it off the UI thread.
/// </summary>
internal static class Engine
{
    private const string Dll = "freedom_win.dll";
    private const uint ExpectedBridgeVersion = 2;

    [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)]
    private static extern uint fn_bridge_version();

    [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)]
    private static extern int fn_start(byte[] config, nuint len);

    [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)]
    private static extern void fn_stop();

    [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)]
    private static extern nuint fn_snapshot(byte[]? buf, nuint cap);

    [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)]
    private static extern int fn_is_admin();

    [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)]
    private static extern void fn_restore_proxy();

    [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)]
    private static extern int fn_proxy_on(ushort port);

    [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)]
    private static extern void fn_proxy_off();

    [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)]
    private static extern long fn_load_threats(byte[] path, nuint len);

    private static bool? _available;

    /// <summary>True when the DLL is next to the app and speaks the expected version.</summary>
    public static bool Available
    {
        get
        {
            if (_available is bool known) return known;
            try
            {
                _available = fn_bridge_version() == ExpectedBridgeVersion;
            }
            catch (Exception e) when (e is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
            {
                Log.Write("engine dll not usable: " + e.Message);
                _available = false;
            }
            return _available.Value;
        }
    }

    /// <summary>0 = started, 1 = refused (see LastError), 2 = bad config, 3 = no answer, -1 = no engine.</summary>
    public static int Start(object config)
    {
        if (!Available) return -1;
        var json = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(config));
        return fn_start(json, (nuint)json.Length);
    }

    public static void Stop()
    {
        if (Available) fn_stop();
    }

    /// <summary>Puts Windows' proxy setting back after a run that ended without closing cleanly.</summary>
    public static void RestoreProxy()
    {
        try
        {
            if (Available) fn_restore_proxy();
        }
        catch (EntryPointNotFoundException e)
        {
            Log.Write("restore proxy: " + e.Message);
        }
    }

    /// <summary>
    /// Points Windows' proxy setting at 127.0.0.1:port for the Xray engine (crash-safe: the old setting
    /// is kept in the engine's lock file). 0 = set, 1 = Windows refused (policy), 2 = bad port, -1 = no engine.
    /// </summary>
    public static int ProxyOn(int port)
    {
        if (!Available) return -1;
        return fn_proxy_on((ushort)port);
    }

    /// <summary>Puts back the proxy setting ProxyOn replaced.</summary>
    public static void ProxyOff()
    {
        try
        {
            if (Available) fn_proxy_off();
        }
        catch (Exception e)
        {
            Log.Write("proxy off: " + e.Message);
        }
    }

    /// <summary>Loads the threat protection list file into the DNS filter. Returns the host count, or -1.</summary>
    public static long LoadThreats(string path)
    {
        try
        {
            if (!Available) return -1;
            var bytes = Encoding.UTF8.GetBytes(path);
            return fn_load_threats(bytes, (nuint)bytes.Length);
        }
        catch (EntryPointNotFoundException e)
        {
            Log.Write("load threats: " + e.Message);
            return -1;
        }
    }

    public static bool IsAdmin()
    {
        try { return Available && fn_is_admin() == 1; }
        catch { return false; }
    }

    public static EngineSnapshot Snapshot()
    {
        if (!Available) return EngineSnapshot.Idle;
        var buf = new byte[4096];
        var len = (int)fn_snapshot(buf, (nuint)buf.Length);
        if (len > buf.Length)
        {
            buf = new byte[len];
            len = (int)fn_snapshot(buf, (nuint)buf.Length);
            if (len > buf.Length) return EngineSnapshot.Idle;
        }
        return Parse(buf.AsSpan(0, len));
    }

    private static EngineSnapshot Parse(ReadOnlySpan<byte> json)
    {
        try
        {
            using var doc = JsonDocument.Parse(json.ToArray());
            var r = doc.RootElement;
            string S(string k) => r.TryGetProperty(k, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : "";
            bool B(string k) => r.TryGetProperty(k, out var v) && v.ValueKind == JsonValueKind.True;
            ulong U(string k) => r.TryGetProperty(k, out var v) && v.ValueKind == JsonValueKind.Number && v.TryGetUInt64(out var n) ? n : 0;
            return new EngineSnapshot(
                S("state"), S("transport"), B("is_admin"), S("route"),
                U("elapsed_secs"), U("connections"), (uint)Math.Min(U("ping_ms"), uint.MaxValue),
                B("fail_closed"), B("system_proxy_locked"), S("last_error"));
        }
        catch (Exception e)
        {
            Log.Write("snapshot parse failed: " + e.Message);
            return EngineSnapshot.Idle;
        }
    }
}
