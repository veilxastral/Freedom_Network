using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Security.Principal;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace FreedomNetwork.Services;

/// <summary>
/// CI only ("FreedomNetwork.exe --route-test links.txt report.txt"): a real connection test.
/// Each Xray route from the server is started on its own and used to open a few sites, then the
/// app's own way in (network check, planner, balancer) is tried in proxy mode and in TUN mode.
/// The report holds route names, ports, ok/fail and times only, never a link, key or id, because
/// the repository's Actions logs are public.
/// </summary>
internal static partial class XrayCore
{
    private static readonly (string Name, string Url)[] Sites =
    {
        ("google", "https://www.gstatic.com/generate_204"),
        ("wikipedia", "https://www.wikipedia.org/"),
        ("github", "https://github.com/"),
        ("youtube", "https://www.youtube.com/"),
    };

    private const string TraceUrl = "https://www.cloudflare.com/cdn-cgi/trace";
    private const string SpeedUrl = "https://speed.cloudflare.com/__down?bytes=10000000";

    public static void RouteTest(string linksFile, string outFile)
    {
        var lines = new List<string>();
        void Add(string s) => lines.Add(Clean(s));
        try
        {
            var uris = File.ReadAllLines(linksFile).Select(l => l.Trim()).Where(l => l.Length > 0).ToList();
            try { File.Delete(linksFile); } catch { }
            Add($"links from the server: {uris.Count}");
            if (uris.Count == 0)
            {
                Add("RESULT no links");
                return;
            }

            var directIp = TraceIp(null);
            Add($"runner reaches the internet directly: {(directIp.Length > 0 ? "yes" : "no")}");

            XrayLogLevel = "info";
            var links = NetProbe.ParseLinks(uris);

            // A new device reaches the server's Xray only after the server has added it, so wait
            // (up to about 3 minutes) until the first route answers before judging the routes.
            var first = links.Select(l => ParseShareUri(l.Uri, "p0")).FirstOrDefault(o => o is not null);
            if (first is not null)
            {
                var wait = Stopwatch.StartNew();
                var ready = false;
                for (var i = 0; i < 6 && !ready; i++)
                {
                    var hp = FreePort();
                    ready = TryStart(BuildConfig(new List<JsonObject> { first }, hp, FreePort(), false, null), hp, false);
                    if (!ready) { Add($"waiting for the server to accept this device ({i + 1}/6): {LastError}"); Thread.Sleep(20000); }
                    Stop();
                }
                Add($"server accepts this device: {(ready ? "yes" : "no")} after {wait.ElapsedMilliseconds / 1000} s");
            }

            var net = NetProbe.Run(links, null, "none");
            Add("network check: dns " + (net.DnsPoisoned ? "altered" : net.DnsSystemOk ? "ok" : "failed")
                + ", udp " + (net.UdpOk switch { true => "open", false => "blocked", _ => "unknown" })
                + ", reality " + (net.RealityOk switch { true => "ok", false => "blocked", _ => "n/a" })
                + ", https inspected " + (net.Intercepted ? "yes" : "no")
                + ", hello blocked " + (net.HelloBlocked ? "yes" : "no"));
            Add("ports: " + string.Join(" ", net.Ports.Select(p => $"{p.Port}:{(p.Ok ? p.Ms + "ms" : "closed")}")));
            foreach (var step in net.Plan)
                Add($"plan: {step.Link.Name} -> {(step.Kept ? "kept" : "left out")} (cost {step.Cost})");

            // 1) every route on its own
            var ok = 0;
            foreach (var link in links)
            {
                var label = $"{link.Name} [{link.Scheme}/{link.Type}/{(link.Security.Length > 0 ? link.Security : "none")}"
                            + $"{(link.Shielded ? "+shield" : "")} port {link.Port.ToString(CultureInfo.InvariantCulture)}]";
                var o = ParseShareUri(link.Uri, "p0");
                if (o is null)
                {
                    Add($"ROUTE FAIL {label}: the app could not read this link");
                    continue;
                }
                var http = FreePort();
                var socks = FreePort();
                var watch = Stopwatch.StartNew();
                var up = TryStart(BuildConfig(new List<JsonObject> { o }, http, socks, false, null), http, false);
                if (!up)
                {
                    Add($"ROUTE FAIL {label}: {LastError} ({watch.ElapsedMilliseconds} ms)");
                    foreach (var l in XrayTail(8)) Add("    xray: " + l);
                    continue;
                }
                var (sites, exitOk, mbps) = UseRoute(http, directIp);
                Stop();
                var good = sites.Count(s => s.Ok);
                if (good == Sites.Length && exitOk) ok++;
                Add($"ROUTE {(good == Sites.Length && exitOk ? "OK  " : "PART")} {label}: up in {ProbeMs} ms, sites {good}/{Sites.Length} "
                    + $"({string.Join(", ", sites.Select(s => $"{s.Name} {(s.Ok ? s.Ms + "ms" : "fail")}"))}), "
                    + $"exit through server {(exitOk ? "yes" : "no")}, download {(mbps > 0 ? mbps.ToString("0.0", CultureInfo.InvariantCulture) + " Mbit/s" : "fail")}");
            }
            Add($"routes working on their own: {ok}/{links.Count}");

            // 2) the app's own way in, proxy mode (what "Bağlan" does without VPN mode)
            AppMode(uris, false, directIp, Add);

            // 3) VPN (TUN) mode: needs administrator, which the runner has
            var admin = new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);
            if (!TunReady) Add("APP tun: skipped (wintun.dll missing)");
            else if (!admin) Add("APP tun: skipped (not administrator)");
            else AppMode(uris, true, directIp, Add);

            // 4) the diagnostics report: it must finish, and nothing secret may be left in it
            var dwatch = Stopwatch.StartNew();
            var report = Task.Run(() => Diagnostics.RunAsync()).GetAwaiter().GetResult();
            var leaks = new List<string>();
            foreach (var l in links)
            {
                if (report.Contains(l.Host, StringComparison.OrdinalIgnoreCase)) leaks.Add("server name");
                try
                {
                    var secret = Uri.UnescapeDataString(new Uri(l.Uri).UserInfo);
                    if (secret.Length > 0 && report.Contains(secret)) leaks.Add("link secret");
                }
                catch { }
            }
            foreach (var bad in new[] { "vless://", "trojan://", "hysteria2://", "pbk=", "sid=" })
                if (report.Contains(bad, StringComparison.OrdinalIgnoreCase)) leaks.Add(bad);
            var rlines = report.Split('\n');
            Add($"DIAG {(leaks.Count == 0 ? "OK  " : "LEAK")}: {rlines.Length} lines in {dwatch.ElapsedMilliseconds} ms"
                + (leaks.Count > 0 ? ", found: " + string.Join(", ", leaks.Distinct()) : ", nothing secret left"));
            // The parts about public sites only, so the report's shape can be checked here.
            var inSites = false;
            foreach (var rl in rlines)
            {
                var t = rl.TrimEnd('\r');
                if (t.StartsWith("== ", StringComparison.Ordinal)) inSites = t.StartsWith("== sites", StringComparison.Ordinal) || t.StartsWith("== ports", StringComparison.Ordinal) || t.StartsWith("== UDP", StringComparison.Ordinal);
                if (inSites && leaks.Count == 0) Add("    " + t);
            }
        }
        catch (Exception e)
        {
            Add("RESULT error: " + e.GetType().Name + ": " + e.Message);
        }
        finally
        {
            Stop();
            File.WriteAllLines(outFile, lines);
        }
    }

    private static void AppMode(List<string> uris, bool tun, string directIp, Action<string> add)
    {
        var mode = tun ? "tun" : "proxy";
        var watch = Stopwatch.StartNew();
        if (!Start(uris, tun))
        {
            add($"APP {mode} FAIL: {LastError} ({watch.ElapsedMilliseconds} ms)");
            foreach (var l in XrayTail(8)) add("    xray: " + l);
            Stop();
            return;
        }
        var upMs = watch.ElapsedMilliseconds;
        var actual = TunMode ? "tun" : "proxy";
        // In TUN mode the whole machine goes through the tunnel, so no proxy is set on the client.
        var (sites, exitOk, mbps) = UseRoute(TunMode ? (int?)null : HttpPort, directIp);
        var good = sites.Count(s => s.Ok);
        add($"APP {mode} {(good == Sites.Length && exitOk ? "OK  " : "PART")}: ran as {actual}, first route {FirstRoute}, up in {upMs} ms, "
            + $"sites {good}/{Sites.Length} ({string.Join(", ", sites.Select(s => $"{s.Name} {(s.Ok ? s.Ms + "ms" : "fail")}"))}), "
            + $"exit through server {(exitOk ? "yes" : "no")}, download {(mbps > 0 ? mbps.ToString("0.0", CultureInfo.InvariantCulture) + " Mbit/s" : "fail")}");
        add($"    steps: {Steps}");
        Stop();
        Thread.Sleep(1500);

        // Turning it off and on again on the same network: the saved network check makes this quick.
        var again = Stopwatch.StartNew();
        var back = Start(uris, tun);
        add($"APP {mode} reconnect {(back ? "OK  " : "FAIL")}: up in {again.ElapsedMilliseconds} ms ({Steps})");
        Stop();

        // Quick toggling: start, call it off almost at once, five times, then a normal start.
        var toggle = Stopwatch.StartNew();
        for (var i = 0; i < 5; i++)
        {
            var t = new Thread(() => Start(uris, tun)) { IsBackground = true };
            t.Start();
            Thread.Sleep(150 + i * 120);
            var off = Stopwatch.StartNew();
            Stop();
            var joined = t.Join(15000);
            add($"    toggle {i + 1}: stop took {off.ElapsedMilliseconds} ms, start ended {(joined ? "yes" : "NO")}, running after {(IsRunning ? "YES" : "no")}");
        }
        var last = Start(uris, tun);
        add($"APP {mode} toggle {(last && IsRunning ? "OK  " : "FAIL")}: 5 quick on-off, then up in {toggle.ElapsedMilliseconds} ms total ({Steps})");
        Stop();
        Thread.Sleep(1500);
    }

    private static (List<(string Name, bool Ok, long Ms)> Sites, bool ExitOk, double Mbps) UseRoute(int? httpPort, string directIp)
    {
        var results = new List<(string, bool, long)>();
        using var client = Client(httpPort, 20);
        foreach (var (name, url) in Sites)
        {
            var t = Stopwatch.StartNew();
            try
            {
                using var resp = client.GetAsync(url, HttpCompletionOption.ResponseHeadersRead).GetAwaiter().GetResult();
                var code = (int)resp.StatusCode;
                results.Add((name, code is >= 200 and < 400, t.ElapsedMilliseconds));
            }
            catch
            {
                results.Add((name, false, t.ElapsedMilliseconds));
            }
        }
        var exit = TraceIp(httpPort);
        var exitOk = exit.Length > 0 && exit != directIp;

        double mbps = 0;
        try
        {
            using var slow = Client(httpPort, 40);
            var t = Stopwatch.StartNew();
            var bytes = slow.GetByteArrayAsync(SpeedUrl).GetAwaiter().GetResult();
            mbps = bytes.Length * 8.0 / 1_000_000 / Math.Max(0.001, t.Elapsed.TotalSeconds);
        }
        catch
        {
            // download failed: reported as "fail"
        }
        return (results, exitOk, mbps);
    }

    private static string TraceIp(int? httpPort)
    {
        try
        {
            using var client = Client(httpPort, 15);
            var body = client.GetStringAsync(TraceUrl).GetAwaiter().GetResult();
            var m = Regex.Match(body, @"^ip=(\S+)", RegexOptions.Multiline);
            return m.Success ? m.Groups[1].Value : "";
        }
        catch
        {
            return "";
        }
    }

    private static HttpClient Client(int? httpPort, int seconds)
    {
        var handler = new HttpClientHandler { AllowAutoRedirect = true };
        if (httpPort is int p)
        {
            handler.Proxy = new WebProxy($"http://127.0.0.1:{p}");
            handler.UseProxy = true;
        }
        else
        {
            handler.UseProxy = false;
        }
        var c = new HttpClient(handler, true) { Timeout = TimeSpan.FromSeconds(seconds) };
        c.DefaultRequestHeaders.UserAgent.ParseAdd("Mozilla/5.0 (Windows NT 10.0; Win64; x64) FreedomNetworkRouteTest");
        return c;
    }

    /// <summary>Strips anything that looks like an id, key or address from a report line.</summary>
    /// <summary>The last lines Xray wrote before it was stopped (kept by TryStart).</summary>
    private static List<string> XrayTail(int n)
    {
        string text;
        lock (Gate) text = Tail.ToString();
        return text.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Where(l => !l.Contains("started", StringComparison.Ordinal)).TakeLast(n).ToList();
    }

    private static string Clean(string s)
    {
        s = Regex.Replace(s, @"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", "<id>");
        s = Regex.Replace(s, @"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", "<ip>");
        s = Regex.Replace(s, @"[A-Za-z0-9+/_=-]{28,}", "<key>");
        s = Regex.Replace(s, @"\w+://\S+", "<link>");
        return s;
    }
}
