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
                (relay, failover) = ticket.Value;
            }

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
            };
            var rc = await Task.Run(() => Engine.Start(config));
            Current = await Task.Run(Engine.Snapshot);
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
            await Task.Run(Engine.Stop);
            Current = await Task.Run(Engine.Snapshot);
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
            if (Current.IsRunning) Engine.Stop();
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
            if (Working) return;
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

    private static void Raise()
    {
        try { Changed?.Invoke(); }
        catch (Exception e) { Log.Write("listener failed: " + e.Message); }
    }
}
