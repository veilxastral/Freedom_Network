using System.Globalization;
using System.Net.NetworkInformation;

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
    /// <summary>The person turned it off before it finished; nothing to show.</summary>
    Cancelled,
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

    /// <summary>A connect is under way; pressing the button again calls it off at once.</summary>
    public static bool Connecting { get; private set; }

    // The connect in progress, so a disconnect can call it off instead of waiting for it.
    private static CancellationTokenSource? _connect;

    // What the last good start used, for restarting it after a drop without the person.
    private static IReadOnlyList<string>? _uris;
    private static bool _wantTun;
    private static object? _engineConfig;
    private static int _recovering;
    private static int _healthFails;
    private static DateTime _nextHealth;
    private static int _checking;

    static ConnectionService()
    {
        // A new network (Wi-Fi change, cable, sleep) can leave the tunnel on a dead path:
        // check it right away instead of waiting for the next regular check.
        try { NetworkChange.NetworkAddressChanged += (_, _) => _nextHealth = DateTime.UtcNow.AddSeconds(2); }
        catch (Exception e) { Log.Write("network watch not set: " + e.Message); }
    }

    /// <summary>Waits for work, or throws as soon as the connect is called off.</summary>
    private static async Task<T> Until<T>(Task<T> work, CancellationToken ct)
    {
        var off = new TaskCompletionSource();
        using (ct.Register(() => off.TrySetResult()))
        {
            if (await Task.WhenAny(work, off.Task) != work) throw new OperationCanceledException(ct);
        }
        return await work;
    }

    public static event Action? Changed;

    public static async Task<StartProblem> ConnectAsync()
    {
        if (!Engine.Available) return StartProblem.NoEngine;

        var s = AppSettings.Current;
        var pro = s.Mode == ConnectionMode.FullVpn;
        // The Pro tunnel needs the ticket that comes with a signed-in Pro account.
        if (pro && Account.Current is null) return StartProblem.NeedsSignIn;
        if (pro && Account.Current is { HasPro: false }) return StartProblem.NeedsProAccount;

        var cts = new CancellationTokenSource();
        var ct = cts.Token;
        await Gate.WaitAsync();
        var clockAll = System.Diagnostics.Stopwatch.StartNew();
        try
        {
            _connect = cts;
            Working = true;
            Connecting = true;
            Current = Current with { State = "connecting", LastError = "" };
            Raise();
            Log.Write($"connect: {(pro ? "vpn" : "dpi")} mode, admin {Engine.IsAdmin()}");

            string relay = "", failover = "";
            if (pro)
            {
                var ticket = await Until(Account.ProvisionAsync(), ct);
                Log.Write($"connect: ticket after {clockAll.ElapsedMilliseconds} ms");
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
                    var up = await Until(Task.Run(() => XrayCore.Start(ticket.XrayUris, tun)), ct);
                    ct.ThrowIfCancellationRequested();
                    if (up)
                    {
                        _uris = ticket.XrayUris;
                        _wantTun = tun;
                        _healthFails = 0;
                        _nextHealth = DateTime.UtcNow.AddSeconds(20);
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
            ct.ThrowIfCancellationRequested();
            var rc = await Task.Run(() => Engine.Start(config));
            if (ct.IsCancellationRequested)
            {
                await Task.Run(Engine.Stop);
                throw new OperationCanceledException(ct);
            }
            _engineConfig = rc == 0 && !pro ? config : null;
            Log.Write($"connect: engine answered {rc} after {clockAll.ElapsedMilliseconds} ms");
            Current = await Task.Run(Engine.Snapshot);
            if (pro && rc == 0)
            {
                // The old route reports "connected" after two seconds even when it never reached
                // the server. Only keep it when its link is really up.
                var until = DateTime.UtcNow.AddSeconds(6);
                while (DateTime.UtcNow < until && Current.Connections == 0 && Current.IsRunning)
                {
                    await Task.Delay(400, ct);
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
        catch (OperationCanceledException)
        {
            Log.Write($"connect: called off after {clockAll.ElapsedMilliseconds} ms");
            if (_xray) StopXray();
            Current = EngineSnapshot.Idle;
            return StartProblem.Cancelled;
        }
        catch (Exception e)
        {
            Log.Write("connect failed: " + e);
            return StartProblem.NoAnswer;
        }
        finally
        {
            Log.Write($"connect: done after {clockAll.ElapsedMilliseconds} ms, state {Current.State}");
            _connect = null;
            Connecting = false;
            Working = false;
            Raise();
            Gate.Release();
        }
    }

    public static async Task DisconnectAsync()
    {
        // A connect in progress is called off first, so turning it off never waits for it.
        var clock = System.Diagnostics.Stopwatch.StartNew();
        var pending = _connect;
        // Clearing these also stops a restart that runs by itself after a drop.
        _uris = null;
        _engineConfig = null;
        if (pending is not null || Volatile.Read(ref _recovering) == 1)
        {
            try { pending?.Cancel(); } catch (ObjectDisposedException) { }
            await Task.Run(XrayCore.Stop);
        }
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
            Log.Write($"disconnect: done in {clock.ElapsedMilliseconds} ms");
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
            try { _connect?.Cancel(); } catch (ObjectDisposedException) { }
            _uris = null;
            _engineConfig = null;
            if (_xray) StopXray();
            else
            {
                XrayCore.Stop();
                if (Current.IsRunning) Engine.Stop();
            }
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
            if (Working || _held || Volatile.Read(ref _recovering) == 1) return;
            if (_xray)
            {
                if (XrayCore.Died)
                {
                    Log.Write("xray stopped on its own" + XrayCore.LastWords());
                    XrayCore.Stop();
                    if (_uris is not null)
                    {
                        // Start it again by itself; the kill switch keeps the internet closed meanwhile.
                        _ = Task.Run(() => RecoverXray("xray stopped", fresh: false));
                        return;
                    }
                    GiveUpXray();
                    return;
                }
                Current = XraySnapshot();
                Raise();
                if (DateTime.UtcNow >= _nextHealth) _ = Task.Run(HealthCheck);
                return;
            }
            Current = Engine.Snapshot();
            if (_engineConfig is not null && Current.State is "error" or "disconnected")
            {
                _ = Task.Run(RecoverEngine);
                return;
            }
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

    /// <summary>
    /// A request through the tunnel every 20 seconds, and soon after the network changes. Two
    /// misses in a row mean the path died (a new network, a route the school just closed): Xray
    /// is started again with a fresh network check.
    /// </summary>
    private static void HealthCheck()
    {
        if (Interlocked.Exchange(ref _checking, 1) == 1) return;
        try
        {
            _nextHealth = DateTime.UtcNow.AddSeconds(20);
            if (!_xray || Working || _uris is null) return;
            var t = System.Diagnostics.Stopwatch.StartNew();
            if (XrayCore.Healthy())
            {
                if (_healthFails > 0) Log.Write($"health: answer again after {_healthFails} miss(es), {t.ElapsedMilliseconds} ms");
                _healthFails = 0;
                return;
            }
            _healthFails++;
            Log.Write($"health: no answer through the tunnel ({_healthFails}), {t.ElapsedMilliseconds} ms");
            if (_healthFails < 2)
            {
                _nextHealth = DateTime.UtcNow.AddSeconds(3);
                return;
            }
            _healthFails = 0;
            RecoverXray("no answer through the tunnel", fresh: true);
        }
        catch (Exception e)
        {
            Log.Write("health check failed: " + e.Message);
        }
        finally
        {
            Interlocked.Exchange(ref _checking, 0);
        }
    }

    /// <summary>Starts Xray again with the same links: up to three tries, 1, 3 and 6 seconds apart.</summary>
    private static void RecoverXray(string why, bool fresh)
    {
        if (Interlocked.Exchange(ref _recovering, 1) == 1) return;
        if (!Gate.Wait(0))
        {
            Interlocked.Exchange(ref _recovering, 0);
            return;
        }
        var tr = CultureInfo.CurrentUICulture.TwoLetterISOLanguageName == "tr";
        try
        {
            var uris = _uris;
            if (uris is null) return;
            Log.Write($"recover: {why}; starting again");
            Current = Current with
            {
                State = "connecting",
                LastError = tr ? "Bağlantı yeniden kuruluyor" : "Reconnecting",
            };
            Raise();
            var clock = System.Diagnostics.Stopwatch.StartNew();
            int[] waits = { 1000, 3000, 6000 };
            for (var i = 0; i < waits.Length && _uris is not null; i++)
            {
                Nap(waits[i], () => _uris is not null);
                if (_uris is null) return;
                // The first try after a failed health check tests the network again; later ones too.
                if (XrayCore.Start(uris, _wantTun, freshCheck: fresh || i > 0) && _uris is not null)
                {
                    _proxyLocked = false;
                    if (!XrayCore.TunMode && Engine.ProxyOn(XrayCore.HttpPort) != 0) _proxyLocked = true;
                    _healthFails = 0;
                    _nextHealth = DateTime.UtcNow.AddSeconds(20);
                    Current = XraySnapshot();
                    ApplyKillSwitch();
                    Log.Write($"recover: back after {clock.ElapsedMilliseconds} ms, try {i + 1} ({XrayCore.Steps})");
                    Raise();
                    return;
                }
                Log.Write($"recover: try {i + 1} failed: {XrayCore.LastError}");
            }
            if (_uris is null) return;
            GiveUpXray();
        }
        catch (Exception e)
        {
            Log.Write("recover failed: " + e);
        }
        finally
        {
            Gate.Release();
            Interlocked.Exchange(ref _recovering, 0);
        }
    }

    /// <summary>A pause that ends early once the person turns the connection off.</summary>
    private static void Nap(int ms, Func<bool> keep)
    {
        var until = DateTime.UtcNow.AddMilliseconds(ms);
        while (DateTime.UtcNow < until && keep()) Thread.Sleep(100);
    }

    private static void GiveUpXray()
    {
        StopXray();
        _uris = null;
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
                LastError = tr ? "Bağlantı koptu ve yeniden kurulamadı; kill switch interneti kapalı tutuyor. Kesip yeniden bağlanın"
                    : "The connection dropped and could not come back; the kill switch keeps the internet closed. Disconnect and connect again",
            };
            Raise();
            return;
        }
        Current = EngineSnapshot.Idle with
        {
            State = "error",
            LastError = tr ? "Bağlantı koptu ve yeniden kurulamadı, tekrar bağlanın" : "The connection dropped and could not come back, connect again",
        };
        Raise();
        StopPolling();
    }

    /// <summary>The DPI mode engine stopped by itself: start it again with the same settings.</summary>
    private static void RecoverEngine()
    {
        if (Interlocked.Exchange(ref _recovering, 1) == 1) return;
        if (!Gate.Wait(0))
        {
            Interlocked.Exchange(ref _recovering, 0);
            return;
        }
        try
        {
            var config = _engineConfig;
            if (config is null) return;
            Log.Write("recover: dpi engine stopped (" + Current.LastError + "); starting again");
            int[] waits = { 500, 2000, 5000 };
            for (var i = 0; i < waits.Length && _engineConfig is not null; i++)
            {
                Nap(waits[i], () => _engineConfig is not null);
                if (_engineConfig is null) return;
                Engine.Stop();
                if (Engine.Start(config) == 0)
                {
                    Current = Engine.Snapshot();
                    ApplyKillSwitch();
                    Log.Write($"recover: dpi engine back, try {i + 1}");
                    Raise();
                    return;
                }
            }
            _engineConfig = null;
            Current = Engine.Snapshot();
            Raise();
        }
        catch (Exception e)
        {
            Log.Write("recover dpi failed: " + e);
        }
        finally
        {
            Gate.Release();
            Interlocked.Exchange(ref _recovering, 0);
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
