using System.Text.Json.Nodes;

namespace FreedomNetwork.Services;

/// <summary>
/// Sends the network report of the last connection attempt to the Freedom server, so the
/// admin panel shows why a network fails. Network facts only (see <see cref="NetProbe.ToReport"/>);
/// turned off with the "Network reports" switch. A report that can't be sent waits in memory
/// and goes with the next working connection.
/// </summary>
internal static class NetReport
{
    private static JsonObject? _pending;
    private static readonly object Gate = new();

    public static void Send(bool connected, string route, string error, int connectMs)
    {
        if (!AppSettings.Current.NetReport) return;
        var probe = XrayCore.LastProbe;
        if (probe is null) return;
        var report = NetProbe.ToReport(probe, connected, route, error, connectMs);
        _ = Task.Run(async () =>
        {
            JsonObject? earlier;
            lock (Gate)
            {
                earlier = _pending;
                _pending = null;
            }
            if (earlier is not null && !await Post(earlier)) Keep(earlier);
            if (!await Post(report)) Keep(report);
        });
    }

    private static void Keep(JsonObject r)
    {
        lock (Gate) _pending ??= r;
    }

    private static async Task<bool> Post(JsonObject report)
    {
        try
        {
            var r = await Account.PostAsync("/v1/diag", report);
            if (r is null) return true; // signed out: nothing to send it with, drop it
            if (r.Ok || (int)r.Status is 400 or 429) return true;
            Log.Write("network report not sent: " + r.Error);
            return false;
        }
        catch (Exception e)
        {
            Log.Write("network report not sent: " + e.Message);
            return false;
        }
    }
}
