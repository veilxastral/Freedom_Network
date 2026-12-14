using System.Net.NetworkInformation;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace FreedomNetwork.Services;

/// <summary>
/// What worked on each network, kept on this computer only. A network is known by a hash of its
/// gateway and DNS servers (no name, no address leaves the computer). Each route has a count of
/// connections that worked and failed there; the planner turns that into a cost change, so a
/// route that kept working moves up and one that kept failing moves down but is still tried now
/// and then (the network may have changed). Nothing here is sent to the server.
/// </summary>
internal static class RouteMemory
{
    private static readonly object Gate = new();
    private static readonly string FilePath = Path.Combine(Log.Folder, "route-memory.json");
    private const int MaxNetworks = 40;

    private sealed class Stat
    {
        public int Ok { get; set; }
        public int Fail { get; set; }
        public long Last { get; set; }
    }

    private sealed class Net
    {
        public Dictionary<string, Stat> Routes { get; set; } = new();
        public string LastGood { get; set; } = "";
        public long Seen { get; set; }
    }

    private static Dictionary<string, Net>? _db;

    /// <summary>A short local hash for the network we are on now; empty when offline.</summary>
    public static string NetworkKey()
    {
        try
        {
            var parts = new List<string>();
            foreach (var n in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (n.OperationalStatus != OperationalStatus.Up) continue;
                var ip = n.GetIPProperties();
                if (ip.GatewayAddresses.Count == 0) continue;
                if (n.Description.Contains("Wintun", StringComparison.OrdinalIgnoreCase)
                    || n.Description.Contains("Freedom", StringComparison.OrdinalIgnoreCase)) continue;
                parts.Add(n.NetworkInterfaceType.ToString());
                parts.AddRange(ip.GatewayAddresses.Select(g => g.Address.ToString()));
                parts.AddRange(ip.DnsAddresses.Select(d => d.ToString()));
                parts.Add(ip.DnsSuffix ?? "");
            }
            if (parts.Count == 0) return "";
            parts.Sort(StringComparer.Ordinal);
            var hash = SHA256.HashData(Encoding.UTF8.GetBytes(string.Join("|", parts)));
            return Convert.ToHexString(hash, 0, 8).ToLowerInvariant();
        }
        catch
        {
            return "";
        }
    }

    /// <summary>
    /// Cost changes by route name for this network: about -8 for a route that keeps working,
    /// up to +24 for one that keeps failing, and -10 more for the route that worked last time.
    /// </summary>
    public static Dictionary<string, int> Hints(string key)
    {
        var hints = new Dictionary<string, int>();
        if (key.Length == 0) return hints;
        lock (Gate)
        {
            if (!Db().TryGetValue(key, out var net)) return hints;
            foreach (var (name, s) in net.Routes)
            {
                // Laplace-smoothed success rate: 0.5 for an unknown route, so new routes get tried.
                var rate = (s.Ok + 1.0) / (s.Ok + s.Fail + 2.0);
                var delta = (int)Math.Round(8 - 16 * rate);
                if (s.Ok == 0 && s.Fail >= 3) delta += 16;
                hints[name] = delta;
            }
            if (net.LastGood.Length > 0)
                hints[net.LastGood] = hints.GetValueOrDefault(net.LastGood) - 10;
        }
        return hints;
    }

    /// <summary>Records one connection attempt on <paramref name="key"/>.</summary>
    public static void Record(string key, string? worked, IEnumerable<string> failed)
    {
        if (key.Length == 0) return;
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        lock (Gate)
        {
            var db = Db();
            if (!db.TryGetValue(key, out var net)) db[key] = net = new Net();
            net.Seen = now;
            void Bump(string name, bool ok)
            {
                if (!net.Routes.TryGetValue(name, out var s)) net.Routes[name] = s = new Stat();
                if (ok) s.Ok++; else s.Fail++;
                s.Last = now;
                // Old results fade, so a network that changed is learned again.
                if (s.Ok + s.Fail > 20) { s.Ok /= 2; s.Fail /= 2; }
            }
            if (!string.IsNullOrEmpty(worked))
            {
                Bump(worked, true);
                net.LastGood = worked;
            }
            else
            {
                foreach (var f in failed.Take(6)) Bump(f, false);
                net.LastGood = "";
            }
            while (db.Count > MaxNetworks)
                db.Remove(db.MinBy(kv => kv.Value.Seen).Key);
            Save(db);
        }
    }

    /// <summary>Forgets everything (Settings).</summary>
    public static void Clear()
    {
        lock (Gate)
        {
            _db = new Dictionary<string, Net>();
            try { File.Delete(FilePath); } catch { }
        }
    }

    private static Dictionary<string, Net> Db()
    {
        if (_db is not null) return _db;
        try
        {
            if (File.Exists(FilePath))
                _db = JsonSerializer.Deserialize<Dictionary<string, Net>>(File.ReadAllText(FilePath));
        }
        catch { }
        return _db ??= new Dictionary<string, Net>();
    }

    private static void Save(Dictionary<string, Net> db)
    {
        try
        {
            Directory.CreateDirectory(Log.Folder);
            var tmp = FilePath + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(db));
            File.Move(tmp, FilePath, true);
        }
        catch { }
    }
}
