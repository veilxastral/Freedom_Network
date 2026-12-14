using System.Globalization;

namespace FreedomNetwork.Services;

/// <summary>Why a connect attempt didn't start, in words the page can show.</summary>
public enum StartProblem
{
    None,
    NoEngine,
    NeedsSignIn,
    NeedsProAccount,
    NoTicket,
    Refused,
    NoAnswer,
}

/// <summary>
/// Holds the connection for the whole app (pages come and go, the connection stays),
/// reads the engine once a second while something runs, and raises Changed on a worker thread.
/// </summary>
internal static class ConnectionService
{
    private static readonly SemaphoreSlim Gate = new(1, 1);
    private static Timer? _poll;
    private static int _polling;

    public static EngineSnapshot Current { get; private set; } = EngineSnapshot.Idle;

    /// <summary>True from the click until the engine answers, so the button can't be pressed twice.</summary>
    public static bool Working { get; private set; }

    public static event Action? Changed;

    public static async Task<StartProblem> ConnectAsync()
    {
        if (!Engine.Available) return StartProblem.NoEngine;

        var s = AppSettings.Current;
        var pro = s.Mode == ConnectionMode.FullVpn;
        // The Pro tunnel needs the ticket that comes with a signed-in Pro account.
        if (pro && Account.Current is null) return StartProblem.NeedsSignIn;
        if (pro && Account.Current is { HasPro: false }) return StartProblem.NeedsProAccount;

        await Gate.WaitAsync();
        try
        {
            Working = true;
            Current = Current with { State = "connecting", LastError = "" };
            Raise();

            string relay = "", failover = "";
            if (pro)
            {
                var ticket = await Account.ProvisionAsync();
                if (ticket is null)
                {
                    Current = Current with { State = "disconnected", LastError = Account.LastError };
                    return Account.Current is null ? StartProblem.NeedsSignIn
                        : Account.Current.HasPro ? StartProblem.NoTicket : StartProblem.NeedsProAccount;
                }

                // Xray first: every route it has runs on 443 (plus Hysteria2 over QUIC), which is what
                // strict networks such as school networks let through.
                if (ticket.XrayUris.Count > 0 && XrayCore.Bundled)
                {
                    var tun = XrayCore.TunReady && Engine.IsAdmin();
                    var clock = System.Diagnostics.Stopwatch.StartNew();
                    var up = await Task.Run(() => XrayCore.Start(ticket.XrayUris, tun));
                    if (up)
                    {
                        _proxyLocked = false;
                        if (!XrayCore.TunMode && Engine.ProxyOn(XrayCore.HttpPort) != 0)
                        {
                            _proxyLocked = true;
                            Log.Write("xray: Windows refused the proxy setting");
                        }
                        _xray = true;
                        _held = false;
                        Current = XraySnapshot();
                        ApplyKillSwitch();
                        StartPolling();
                        NetReport.Send(true, (XrayCore.TunMode ? "Xray TUN: " : "Xray: ") + XrayCore.FirstRoute,
                            "", (int)clock.ElapsedMilliseconds);
                        if (XrayCore.LastProbe is { } won) RouteMemory.Record(won.NetKey, XrayCore.FirstRoute, Array.Empty<string>());
                        return StartProblem.None;
                    }
                    NetReport.Send(false, "", XrayCore.LastError, (int)clock.ElapsedMilliseconds);
                    if (XrayCore.LastProbe is { } lost)
                        RouteMemory.Record(lost.NetKey, null, lost.Plan.Where(p => p.Kept).Select(p => p.Link.Name));
                    Log.Write("xray failed, trying the old route: " + XrayCore.LastError);
                }
                else if (ticket.XrayUris.Count == 0)
                {
                    Log.Write("provision gave no xray links; old route only");
                }

                if (ticket.Primary.Length == 0)
                {
                    Current = Current with { State = "error", LastError = XrayCore.LastError };
                    return StartProblem.Refused;
                }
                relay = ticket.Primary;
                failover = ticket.Failover;
            }

            // A school or office proxy that the network sends everything through. The engine reaches
            // sites through it (it would otherwise dial out directly and get nowhere).
            var netProxy = XrayCore.SchoolProxy();
            if (netProxy is not null) Log.Write("network proxy in use: " + XrayCore.HostPort(netProxy.Value));
            var config = new
            {
                mode = pro ? "cloud" : "bypass",
                // The local proxy only helps apps that follow Windows' proxy setting, so point it there
                // while connected. The engine puts the old setting back on disconnect and after a crash.
                system_proxy = true,
                secure_dns = s.SecureDns,
                webrtc_guard = s.WebRtcGuard,
                relay_uri = relay,
                failover_uri = failover,
                tier = pro ? Account.Current?.Tier ?? "pro" : "free",
                upstream_proxy = netProxy is null ? "" : XrayCore.HostPort(netProxy.Value),
            };
            var rc = await Task.Run(() => Engine.Start(config));
            Current = await Task.Run(Engine.Snapshot);
            if (pro && rc == 0)
            {
                // The old route reports "connected" after two seconds even when it never reached
                // the server. Only keep it when its link is really up.
                var until = DateTime.UtcNow.AddSeconds(6);
                while (DateTime.UtcNow < until && Current.Connections == 0 && Current.IsRunning)
                {
                    await Task.Delay(400);
                    Current = await Task.Run(Engine.Snapshot);
                }
                if (Current.Connections == 0)
                {
                    Log.Write("old route did not reach the server either");
                    await Task.Run(Engine.Stop);
                    var why = XrayCore.LastError.Length > 0 ? XrayCore.LastError
                        : CultureInfo.CurrentUICulture.TwoLetterISOLanguageName == "tr"
                            ? "Bu ağ sunucuya giden yolu kapatıyor" : "This network blocks the way to the server";
                    Current = EngineSnapshot.Idle with { State = "error", LastError = why };
                    return StartProblem.Refused;
                }
                Log.Write("pro on the old route; xray said: " + XrayCore.LastError);
            }
            if (rc == 0) ApplyKillSwitch();
            else KillSwitch.Release();
            StartPolling();
            return rc switch
            {
                0 => StartProblem.None,
                1 => StartProblem.Refused,
                2 => StartProblem.Refused,
                -1 => StartProblem.NoEngine,
                _ => StartProblem.NoAnswer,
            };
        }
        catch (Exception e)
        {
            Log.Write("connect failed: " + e);
            return StartProblem.NoAnswer;
        }
        finally
        {
            Working = false;
            Raise();
            Gate.Release();
        }
    }

    public static async Task DisconnectAsync()
    {
        await Gate.WaitAsync();
        try
        {
            Working = true;
            Raise();
            KillSwitch.Release();
            if (_held)
            {
                _held = false;
                Current = EngineSnapshot.Idle;
            }
            else if (_xray)
            {
                await Task.Run(StopXray);
                Current = EngineSnapshot.Idle;
            }
            else
            {
                await Task.Run(Engine.Stop);
                Current = await Task.Run(Engine.Snapshot);
            }
        }
        catch (Exception e)
        {
            Log.Write("disconnect failed: " + e);
        }
        finally
        {
            StopPolling();
            Working = false;
            Raise();
            Gate.Release();
        }
    }

    /// <summary>Used when the window closes: stop right away so Windows' proxy setting is put back.</summary>
    public static void StopNow()
    {
        try
        {
            StopPolling();
            KillSwitch.Release();
            if (_xray) StopXray();
            else if (Current.IsRunning) Engine.Stop();
        }
        catch (Exception e)
        {
            Log.Write("stop on close failed: " + e.Message);
        }
    }

    private static void StartPolling()
    {
        _poll ??= new Timer(_ => Poll(), null, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(1));
    }

    private static void StopPolling()
    {
        _poll?.Dispose();
        _poll = null;
    }

    private static void Poll()
    {
        if (Interlocked.Exchange(ref _polling, 1) == 1) return;
        try
        {
            if (Working || _held) return;
            if (_xray)
            {
                if (XrayCore.Died)
                {
                    Log.Write("xray stopped on its own");
                    StopXray();
                    var tr = CultureInfo.CurrentUICulture.TwoLetterISOLanguageName == "tr";
                    if (KillSwitch.Active)
                    {
                        // The kill switch keeps other apps off the open network until the person
                        // disconnects (the power button reads as connected-and-blocked meanwhile).
                        _held = true;
                        Current = EngineSnapshot.Idle with
                        {
                            State = "fail_closed",
                            FailClosed = true,
                            LastError = tr ? "Bağlantı koptu; kill switch interneti kapalı tutuyor. Kesip yeniden bağlanın"
                                : "The connection dropped; the kill switch keeps the internet closed. Disconnect and connect again",
                        };
                        Raise();
                        return;
                    }
                    Current = EngineSnapshot.Idle with
                    {
                        State = "error",
                        LastError = tr ? "Xray motoru durdu, tekrar bağlanın" : "The Xray engine stopped, connect again",
                    };
                }
                else
                {
                    Current = XraySnapshot();
                }
                Raise();
                if (!Current.IsRunning) StopPolling();
                return;
            }
            Current = Engine.Snapshot();
            Raise();
            if (!Current.IsRunning) StopPolling();
        }
        catch (Exception e)
        {
            Log.Write("poll failed: " + e.Message);
        }
        finally
        {
            Interlocked.Exchange(ref _polling, 0);
        }
    }

    private static bool _xray;
    private static bool _proxyLocked;
    private static bool _held;

    /// <summary>Puts the kill switch in step with the setting after a connect, or when the setting changes.</summary>
    public static void ApplyKillSwitch()
    {
        if (!AppSettings.Current.KillSwitch || !(Current.IsRunning || _held))
        {
            KillSwitch.Release();
            return;
        }
        if (!KillSwitch.IsElevated())
        {
            Log.Write("kill switch: needs the app to run as administrator");
            return;
        }
        KillSwitch.Engage(_xray && XrayCore.TunMode ? XrayCore.TunName : null);
    }

    private static void StopXray()
    {
        Engine.ProxyOff();
        XrayCore.Stop();
        _xray = false;
    }

    private static EngineSnapshot XraySnapshot() => new(
        State: XrayCore.IsRunning ? "connected" : "disconnected",
        Transport: "xray",
        IsAdmin: XrayCore.TunMode,
        Route: (XrayCore.TunMode ? "Xray TUN" : "Xray") + (XrayCore.Intercepted ? (CultureInfo.CurrentUICulture.TwoLetterISOLanguageName == "tr" ? " · Kalkan" : " · Shield") : ""),
        ElapsedSecs: (ulong)Math.Max(0, (DateTime.UtcNow - XrayCore.StartedAt).TotalSeconds),
        Connections: 0,
        PingMs: XrayCore.ProbeMs,
        FailClosed: false,
        SystemProxyLocked: _proxyLocked,
        LastError: "");

    private static void Raise()
    {
        try { Changed?.Invoke(); }
        catch (Exception e) { Log.Write("listener failed: " + e.Message); }
    }
}
