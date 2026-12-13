using System.IO.Compression;
using System.Net;
using System.Net.Http;

namespace FreedomNetwork.Services;

/// <summary>
/// Threat protection list: malware, botnet and phishing hosts that the server merges from public
/// lists once a day. A copy is kept next to the settings, loaded into the engine's DNS filter at
/// start-up, and checked for a newer version at most once a day (with the ETag, so an unchanged
/// list costs a few bytes). It works while the ad blocker switch is on.
/// </summary>
internal static class ThreatList
{
    private const string Path_ = "/v1/threats/domains";
    private const long MaxTextBytes = 64L * 1024 * 1024;
    private static readonly TimeSpan CheckEvery = TimeSpan.FromHours(24);
    private static readonly TimeSpan RetryAfter = TimeSpan.FromHours(1);
    private static readonly string FilePath = Path.Combine(Log.Folder, "threats.txt");
    private static readonly string EtagPath = Path.Combine(Log.Folder, "threats.etag");
    private static readonly string CheckedPath = Path.Combine(Log.Folder, "threats.checked");
    private static int _running;
    private static System.Threading.Timer? _timer;

    /// <summary>Hosts in the loaded list (0 until one is loaded).</summary>
    public static long HostCount { get; private set; }

    /// <summary>Loads the saved copy, then checks for a newer one in the background when due.</summary>
    public static void Start()
    {
        // A long-running app checks again every six hours; the check itself is a no-op until due.
        _timer ??= new System.Threading.Timer(_ => _ = Task.Run(RefreshIfDueAsync), null, TimeSpan.FromHours(6), TimeSpan.FromHours(6));
        _ = Task.Run(async () =>
        {
            try
            {
                if (File.Exists(FilePath)) Load();
                await RefreshIfDueAsync();
            }
            catch (Exception e)
            {
                Log.Write("threat list: " + e.Message);
            }
        });
    }

    private static void Load()
    {
        var n = Engine.LoadThreats(FilePath);
        if (n >= 0)
        {
            HostCount = n;
            Log.Write($"threat list loaded: {n} hosts");
        }
    }

    private static async Task RefreshIfDueAsync()
    {
        if (Interlocked.Exchange(ref _running, 1) == 1) return;
        try
        {
            Directory.CreateDirectory(Log.Folder);
            var now = DateTimeOffset.UtcNow;
            if (File.Exists(CheckedPath)
                && long.TryParse(File.ReadAllText(CheckedPath).Trim(), out var last)
                && now - DateTimeOffset.FromUnixTimeSeconds(last) < CheckEvery
                && DateTimeOffset.FromUnixTimeSeconds(last) <= now)
                return;
            bool ok;
            try { ok = await DownloadAsync(); }
            catch (Exception e) { Log.Write("threat list download: " + e.Message); ok = false; }
            var next = ok ? now : now - CheckEvery + RetryAfter;
            File.WriteAllText(CheckedPath, next.ToUnixTimeSeconds().ToString());
        }
        finally
        {
            Interlocked.Exchange(ref _running, 0);
        }
    }

    private static async Task<bool> DownloadAsync()
    {
        using var http = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false })
        {
            Timeout = TimeSpan.FromSeconds(90),
        };
        using var req = new HttpRequestMessage(HttpMethod.Get, CloudApi.BaseUrl + Path_);
        if (File.Exists(FilePath) && File.Exists(EtagPath))
        {
            var tag = File.ReadAllText(EtagPath).Trim();
            if (tag.Length > 0) req.Headers.TryAddWithoutValidation("If-None-Match", tag);
        }
        using var resp = await http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead);
        if (resp.StatusCode == HttpStatusCode.NotModified) return true;
        if (resp.StatusCode != HttpStatusCode.OK) return false;

        var part = FilePath + ".part";
        await using (var body = await resp.Content.ReadAsStreamAsync())
        await using (var gz = new GZipStream(body, CompressionMode.Decompress))
        await using (var outFile = File.Create(part))
        {
            var buf = new byte[64 * 1024];
            long written = 0;
            int r;
            while ((r = await gz.ReadAsync(buf)) > 0)
            {
                written += r;
                if (written > MaxTextBytes) break;
                await outFile.WriteAsync(buf.AsMemory(0, r));
            }
            if (written > MaxTextBytes)
            {
                outFile.Close();
                File.Delete(part);
                return false;
            }
        }
        File.Move(part, FilePath, overwrite: true);
        if (resp.Headers.ETag is { } etag) File.WriteAllText(EtagPath, etag.ToString());
        Load();
        return true;
    }
}
