using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.Win32;

namespace FreedomNetwork.Services;

/// <summary>
/// The network diagnostics report: what this device's own connections meet on the network it is
/// on (DNS answers, which names and ports are blocked or reset, who signs HTTPS, MTU, the path to
/// the internet, the network's proxy) plus how the last connect went, step by step.
///
/// It looks only at connections this device makes itself; it never listens to anyone else's
/// traffic. Links, keys, account details, the server's name and address and this device's own
/// addresses are taken out before the report is shown, copied or saved.
/// </summary>
internal static class Diagnostics
{
    // Sites people try on school networks, plus a few that are almost never blocked, for contrast.
    private static readonly string[] Sites =
    {
        "www.google.com", "www.youtube.com", "www.wikipedia.org", "github.com", "www.microsoft.com",
        "discord.com", "www.instagram.com", "x.com", "www.reddit.com", "www.tiktok.com", "web.whatsapp.com",
        "telegram.org", "www.twitch.tv", "store.steampowered.com", "www.roblox.com", "chatgpt.com", "claude.ai",
        "www.cloudflare.com", "proton.me", "www.speedtest.net",
    };

    private static readonly (string Host, int Port, string What)[] Ports =
    {
        ("1.1.1.1", 443, "HTTPS to an address"), ("1.1.1.1", 80, "HTTP to an address"), ("1.1.1.1", 53, "DNS over TCP"),
        ("1.1.1.1", 853, "DNS over TLS"), ("8.8.8.8", 443, "HTTPS to an address"), ("8.8.8.8", 853, "DNS over TLS"),
        ("9.9.9.9", 443, "HTTPS to an address"), ("1.1.1.1", 8443, "HTTPS alt port"), ("1.1.1.1", 2053, "HTTPS alt port"),
        ("1.1.1.1", 22, "SSH"), ("1.1.1.1", 5222, "XMPP"),
    };

    private static readonly int[] MtuSizes = { 1472, 1464, 1452, 1440, 1420, 1400, 1380, 1350, 1300, 1280, 1200, 1000, 576 };

    public static bool IsAdmin()
    {
        try { return new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator); }
        catch { return false; }
    }

    /// <summary>Runs every check (about 20 to 40 seconds) and returns the report, already cleaned.</summary>
    public static async Task<string> RunAsync(IProgress<string>? progress = null)
    {
        var clock = Stopwatch.StartNew();
        var sb = new StringBuilder();
        void Line(string s = "") => sb.AppendLine(s);
        void Head(string s)
        {
            sb.AppendLine();
            sb.AppendLine("== " + s + " ==");
        }

        Log.Write("diagnostics: started");
        Line("Freedom Network network diagnostics");
        Line($"time: {DateTime.Now:yyyy-MM-dd HH:mm:ss} (UTC{TimeZoneInfo.Local.GetUtcOffset(DateTime.Now):hh\\:mm})");
        Line($"app: {Assembly.GetExecutingAssembly().GetName().Version}, Windows: {RuntimeInformation.OSDescription} ({RuntimeInformation.OSArchitecture})");
        var admin = IsAdmin();
        Line($"administrator: {(admin ? "yes" : "NO (VPN mode and the kill switch need it)")}");
        Line($"mode: {(AppSettings.Current.Mode == ConnectionMode.FullVpn ? "VPN" : "DPI")}, signed in: {(Account.Current is null ? "no" : "yes")}, plan: {Account.Current?.Tier ?? "-"}");
        if (ConnectionService.Current.IsRunning)
            Line("NOTE: connected while the report ran; in VPN mode the checks below go through the tunnel. Disconnect first for a view of the network itself.");
        Line($"xray.exe: {(XrayCore.Bundled ? "yes" : "NO")}, wintun.dll: {(XrayCore.TunReady ? "yes" : "NO")}, engine dll: {(Engine.Available ? "yes" : "NO")}");

        // Links (when this account has them) name the server, so its name and addresses are hidden.
        IReadOnlyList<string> uris = Array.Empty<string>();
        try
        {
            if (Account.Current is { HasPro: true })
            {
                progress?.Report("links");
                var ticket = await Account.ProvisionAsync().WaitAsync(TimeSpan.FromSeconds(15));
                if (ticket is not null) uris = ticket.XrayUris;
            }
        }
        catch (Exception e)
        {
            Line("links: not loaded (" + e.GetType().Name + ")");
        }
        var links = NetProbe.ParseLinks(uris);
        foreach (var h in links.Select(l => l.Host).Distinct()) Redact.Add(h, "<server>");
        foreach (var h in CloudHosts()) Redact.Add(h, "<server>");

        // ---------------------------------------------------------------- adapters and proxy
        Head("network adapters");
        try { Adapters(Line); }
        catch (Exception e) { Line("failed: " + e.Message); }

        Head("network proxy");
        try { ProxyInfo(Line); }
        catch (Exception e) { Line("failed: " + e.Message); }
        var upstream = XrayCore.SchoolProxy();

        // ---------------------------------------------------------------- the checks, side by side
        progress?.Report("checks");
        var siteTasks = Sites.Select(s => Task.Run(() => Site(s, upstream))).ToList();
        var portTasks = Ports.Select(p => Task.Run(() => Tcp(p.Host, p.Port, 3500))).ToList();
        var udpTask = Task.Run(NetProbe.CheckUdp);
        var mtuTask = Task.Run(Mtu);
        var pathTask = Task.Run(() => Hops("1.1.1.1", 12));
        var pingTask = Task.Run(() => new[] { "1.1.1.1", "8.8.8.8" }.Select(h => (h, PingMs(h, 32, 1500))).ToList());
        Task<NetProbe.Result?> probeTask = links.Count == 0
            ? Task.FromResult<NetProbe.Result?>(null)
            : Task.Run(() => (NetProbe.Result?)NetProbe.Run(links, upstream, upstream is null ? "none" : "auto"));

        var all = siteTasks.Cast<Task>().Concat(portTasks).Concat(new Task[] { udpTask, mtuTask, pathTask, pingTask, probeTask });
        await Task.WhenAny(Task.WhenAll(all), Task.Delay(45000));

        Head("sites (system DNS | encrypted DNS | TCP 443 | HTTPS | plain HTTP)");
        var answers = new List<(string Site, List<string> Ips)>();
        foreach (var t in siteTasks)
        {
            if (!t.IsCompletedSuccessfully)
            {
                Line("(a check did not finish in time)");
                continue;
            }
            var r = t.Result;
            answers.Add((r.Host, r.SysIps));
            Line($"{r.Host}: dns {Ips(r.SysIps, r.SysErr)} | doh {Ips(r.DohIps, "")}{(r.DnsDiffers ? " (DIFFERENT)" : "")} | tcp {r.Tcp} | https {r.Https} | http {r.Http}");
        }
        // One address that many unrelated names point to is a block page.
        var shared = answers.SelectMany(a => a.Ips.Distinct().Select(ip => (ip, a.Site)))
            .GroupBy(x => x.ip).Where(g => g.Count() >= 3).Select(g => $"{g.Key} ({g.Count()} names)").ToList();
        if (shared.Count > 0) Line("likely block page address: " + string.Join(", ", shared));

        Head("ports (TCP connect)");
        for (var i = 0; i < Ports.Length; i++)
        {
            var t = portTasks[i];
            Line($"{Ports[i].Host}:{Ports[i].Port} {Ports[i].What}: {(t.IsCompletedSuccessfully ? t.Result : "no result")}");
        }

        Head("UDP, ping, MTU");
        Line("UDP DNS to public resolvers: " + (udpTask.IsCompletedSuccessfully ? udpTask.Result ? "answers" : "no answer (UDP likely blocked)" : "no result"));
        if (pingTask.IsCompletedSuccessfully)
            foreach (var (h, ms) in pingTask.Result) Line($"ping {h}: {(ms >= 0 ? ms + " ms" : "no answer")}");
        Line("largest packet without splitting: " + (mtuTask.IsCompletedSuccessfully ? mtuTask.Result : "no result"));

        Head("path to 1.1.1.1 (first hops)");
        if (pathTask.IsCompletedSuccessfully) foreach (var l in pathTask.Result) Line(l);
        else Line("no result");

        Head("server routes (this account's links, checked on this network)");
        if (probeTask.IsCompletedSuccessfully && probeTask.Result is { } net)
        {
            Line("dns: " + (net.DnsPoisoned ? "ALTERED by the network" : net.DnsSystemOk ? "ok" : "system DNS failed") + (net.DnsDohOk ? ", encrypted DNS ok" : ", encrypted DNS failed"));
            Line("https toward the server: " + (net.Tls is { } tv ? $"{(tv.Reached ? "reached" : "not reached")}, {(tv.Intercepted ? "INTERCEPTED by " + tv.Issuer : "real certificate")} ({tv.Detail})" : "n/a"));
            Line($"reality: {(net.RealityOk switch { true => "ok", false => "blocked", _ => "n/a" })}, udp: {(net.UdpOk switch { true => "open", false => "blocked", _ => "unknown" })}, hello cut off: {(net.HelloBlocked ? "YES" : "no")}");
            Line("ports: " + string.Join(", ", net.Ports.Select(p => $"{p.Port} {(p.Ok ? p.Ms + "ms" : p.Err)}")));
            foreach (var kv in net.SniChecks) Line($"reality name {kv.Key.Split('|').Last()} on port {kv.Key.Split('|')[1]}: {(kv.Value ? "passes" : "blocked or opened")}");
            if (net.SniClean.Count > 0) Line("names left alone: " + string.Join(", ", net.SniClean));
            if (net.SniInspected.Count > 0) Line("names opened by the network: " + string.Join(", ", net.SniInspected));
            foreach (var p in net.Plan) Line($"route {p.Link.Name} [{p.Link.Scheme}/{p.Link.Type}/{p.Link.Security} port {p.Link.Port}]: {(p.Kept ? "kept" : "left out")} ({p.Reason}, cost {p.Cost})");
            foreach (var ip in net.SystemIps.Concat(net.DohIps)) Redact.Add(ip, "<server-ip>");
        }
        else Line(links.Count == 0 ? "no links (sign in with a Pro account for this part)" : "no result in time");

        // ---------------------------------------------------------------- the last connect
        Head("last connect");
        var c = ConnectionService.Current;
        Line($"state: {c.State}, route: {c.Route}, error: {(c.LastError.Length > 0 ? c.LastError : "-")}");
        Line($"xray: running {XrayCore.IsRunning}, tun {XrayCore.TunMode}, first route {XrayCore.FirstRoute}, https inspected {XrayCore.Intercepted}, network proxy {(XrayCore.Upstream.Length > 0 ? XrayCore.Upstream : "none")}");
        Line("steps: " + (XrayCore.Steps.Length > 0 ? XrayCore.Steps : "-"));
        if (XrayCore.LastError.Length > 0) Line("xray error: " + XrayCore.LastError);
        Line($"kill switch: {(KillSwitch.Active ? "on" : "off")}{(KillSwitch.LastError.Length > 0 ? " (" + KillSwitch.LastError + ")" : "")}");

        Head("log (last 300 lines)");
        foreach (var l in Log.Tail(300)) Line(l);

        Line();
        Line($"report took {clock.ElapsedMilliseconds} ms");
        Log.Write($"diagnostics: done in {clock.ElapsedMilliseconds} ms");
        return Redact.Text(MaskOwnAddresses(sb.ToString()));
    }

    /// <summary>Saves the report on the desktop and returns the file's path.</summary>
    public static string SaveToDesktop(string report)
    {
        var desk = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
        if (string.IsNullOrEmpty(desk) || !Directory.Exists(desk)) desk = Log.Folder;
        var path = System.IO.Path.Combine(desk, $"FreedomNetwork-tanilama-{DateTime.Now:yyyyMMdd-HHmm}.txt");
        File.WriteAllText(path, report, new UTF8Encoding(true));
        return path;
    }

    // ------------------------------------------------------------------ pieces

    private sealed record SiteResult(string Host, List<string> SysIps, string SysErr, List<string> DohIps, bool DnsDiffers, string Tcp, string Https, string Http);

    private static SiteResult Site(string host, (string Host, int Port)? upstream)
    {
        var sys = new List<string>();
        var sysErr = "";
        try
        {
            var t = Dns.GetHostAddressesAsync(host, AddressFamily.InterNetwork);
            if (t.Wait(4000)) sys.AddRange(t.Result.Select(a => a.ToString()));
            else sysErr = "timeout";
        }
        catch (Exception e)
        {
            sysErr = (e is AggregateException a ? a.InnerException ?? e : e) is SocketException se ? se.SocketErrorCode.ToString() : "failed";
        }
        var doh = Doh(host);
        // CDNs answer differently per resolver, so "different" only counts when nothing overlaps
        // and the system answer is a private or shared block address.
        var differs = sys.Count > 0 && doh.Count > 0 && !sys.Intersect(doh).Any() && sys.Any(IsPrivate);

        string tcp;
        if (sys.Count == 0 && upstream is null) tcp = "no address";
        else tcp = Tcp(upstream?.Host ?? sys[0], upstream?.Port ?? 443, 3500);

        string https;
        try
        {
            var v = NetGuard.Inspect(host, 443, host, upstream, 5000);
            https = !v.Reached ? "FAILED " + Short(v.Detail)
                : v.Intercepted ? "INTERCEPTED (" + v.Issuer + ")"
                : "ok (" + v.Issuer + ")";
        }
        catch (Exception e)
        {
            https = "failed " + e.GetType().Name;
        }

        string http;
        try
        {
            using var handler = new HttpClientHandler { AllowAutoRedirect = false, UseProxy = upstream is not null };
            if (upstream is { } up) handler.Proxy = new WebProxy($"http://{XrayCore.HostPort(up)}");
            using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(5) };
            var sw = Stopwatch.StartNew();
            using var resp = client.GetAsync($"http://{host}/", HttpCompletionOption.ResponseHeadersRead).GetAwaiter().GetResult();
            var loc = resp.Headers.Location;
            var where = loc is null ? "" : " to " + (loc.IsAbsoluteUri ? loc.Host : loc.ToString());
            http = $"{(int)resp.StatusCode}{where} {sw.ElapsedMilliseconds}ms";
        }
        catch (Exception e)
        {
            var inner = e is AggregateException a ? a.InnerException ?? e : e;
            http = inner switch
            {
                TaskCanceledException => "timeout",
                HttpRequestException { InnerException: SocketException se } => se.SocketErrorCode.ToString(),
                HttpRequestException hre => "failed (" + Short(hre.Message) + ")",
                _ => "failed " + inner.GetType().Name,
            };
        }
        return new SiteResult(host, sys, sysErr, doh, differs, tcp, https, http);
    }

    private static List<string> Doh(string host)
    {
        var ips = new List<string>();
        foreach (var url in new[]
                 {
                     $"https://1.1.1.1/dns-query?name={Uri.EscapeDataString(host)}&type=A",
                     $"https://8.8.8.8/resolve?name={Uri.EscapeDataString(host)}&type=A",
                 })
        {
            try
            {
                using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(4) };
                using var req = new HttpRequestMessage(HttpMethod.Get, url);
                req.Headers.Accept.ParseAdd("application/dns-json");
                using var resp = http.Send(req);
                if (!resp.IsSuccessStatusCode) continue;
                var body = resp.Content.ReadAsStringAsync().GetAwaiter().GetResult();
                if (JsonNode.Parse(body)?["Answer"] is JsonArray ans)
                    foreach (var a in ans)
                        if ((int?)a?["type"] == 1 && (string?)a?["data"] is { } ip) ips.Add(ip);
                if (ips.Count > 0) break;
            }
            catch { }
        }
        return ips;
    }

    private static string Tcp(string host, int port, int timeoutMs)
    {
        var sw = Stopwatch.StartNew();
        try
        {
            using var tcp = new TcpClient();
            if (!tcp.ConnectAsync(host, port).Wait(timeoutMs) || !tcp.Connected) return $"timeout ({timeoutMs} ms)";
            return $"open {sw.ElapsedMilliseconds}ms";
        }
        catch (Exception e)
        {
            var inner = e is AggregateException a ? a.InnerException ?? e : e;
            return (inner is SocketException se ? se.SocketErrorCode.ToString() : inner.GetType().Name) + $" {sw.ElapsedMilliseconds}ms";
        }
    }

    private static long PingMs(string host, int size, int timeoutMs, bool dontFragment = false)
    {
        try
        {
            using var p = new System.Net.NetworkInformation.Ping();
            var r = p.Send(host, timeoutMs, new byte[size], new PingOptions(64, dontFragment));
            return r.Status == IPStatus.Success ? r.RoundtripTime : -1;
        }
        catch
        {
            return -1;
        }
    }

    private static string Mtu()
    {
        if (PingMs("1.1.1.1", 32, 1500) < 0) return "unknown (ping gets no answer on this network)";
        foreach (var size in MtuSizes)
            if (PingMs("1.1.1.1", size, 1500, true) >= 0)
                return $"{size} bytes of data, so an MTU of {size + 28}";
        return "under 576 bytes";
    }

    private static List<string> Hops(string target, int maxHops)
    {
        var lines = new List<string>();
        using var p = new System.Net.NetworkInformation.Ping();
        for (var ttl = 1; ttl <= maxHops; ttl++)
        {
            try
            {
                var sw = Stopwatch.StartNew();
                var r = p.Send(target, 1200, new byte[32], new PingOptions(ttl, true));
                var who = r.Address is null || r.Address.Equals(IPAddress.Any) ? "*" : MaskPublic(r.Address);
                lines.Add($"{ttl}: {who} {(r.Status is IPStatus.Success or IPStatus.TtlExpired ? sw.ElapsedMilliseconds + "ms" : r.Status.ToString())}");
                if (r.Status == IPStatus.Success) break;
            }
            catch (Exception e)
            {
                lines.Add($"{ttl}: failed {e.GetType().Name}");
                break;
            }
        }
        return lines;
    }

    private static void Adapters(Action<string> line)
    {
        foreach (var n in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (n.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
            if (n.OperationalStatus != OperationalStatus.Up) continue;
            var ip = n.GetIPProperties();
            int? mtu = null;
            try { mtu = ip.GetIPv4Properties()?.Mtu; } catch { }
            var v4 = ip.UnicastAddresses.Where(a => a.Address.AddressFamily == AddressFamily.InterNetwork)
                .Select(a => MaskOwn(a.Address) + "/" + a.PrefixLength).ToList();
            line($"{n.Name} [{n.NetworkInterfaceType}, {n.Description}]: {n.Speed / 1_000_000} Mbit/s, mtu {mtu?.ToString(CultureInfo.InvariantCulture) ?? "?"}, "
                 + $"ipv4 {string.Join(" ", v4)}, ipv6 {(ip.UnicastAddresses.Any(a => a.Address.AddressFamily == AddressFamily.InterNetworkV6 && !a.Address.IsIPv6LinkLocal) ? "yes" : "no")}, "
                 + $"gateway {string.Join(" ", ip.GatewayAddresses.Select(g => MaskPublic(g.Address)))}, dns {string.Join(" ", ip.DnsAddresses.Select(MaskPublic))}, "
                 + $"dns suffix {(ip.DnsSuffix.Length > 0 ? ip.DnsSuffix : "-")}");
        }
    }

    private static void ProxyInfo(Action<string> line)
    {
        using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
        var on = key?.GetValue("ProxyEnable") is int i && i != 0;
        line($"manual proxy: {(on ? key?.GetValue("ProxyServer") as string ?? "?" : "off")}");
        var pac = key?.GetValue("AutoConfigURL") as string;
        line($"setup script (PAC): {(string.IsNullOrEmpty(pac) ? "none" : pac)}");
        var school = XrayCore.SchoolProxy();
        line($"proxy Windows uses for https: {(school is { } s ? XrayCore.HostPort(s) : "none (direct)")}");
        if (school is { } sp) line("proxy port answers: " + Tcp(sp.Host, sp.Port, 3000));
    }

    private static IEnumerable<string> CloudHosts()
    {
        foreach (var t in typeof(CloudApi).GetFields(BindingFlags.Static | BindingFlags.NonPublic | BindingFlags.Public))
        {
            if (t.FieldType != typeof(string)) continue;
            if (t.GetValue(null) is string v && Uri.TryCreate(v, UriKind.Absolute, out var u) && u.Host.Length > 0) yield return u.Host;
        }
    }

    private static string Ips(List<string> ips, string err) =>
        ips.Count == 0 ? (err.Length > 0 ? err : "-") : string.Join(" ", ips.Take(3));

    private static string Short(string s) => s.Length > 90 ? s[..90] : s;

    private static bool IsPrivate(string ip) => IPAddress.TryParse(ip, out var a) && IsPrivate(a);

    private static bool IsPrivate(IPAddress a)
    {
        if (a.AddressFamily != AddressFamily.InterNetwork) return a.IsIPv6LinkLocal || a.IsIPv6SiteLocal;
        var b = a.GetAddressBytes();
        return b[0] == 10 || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) || (b[0] == 192 && b[1] == 168)
               || (b[0] == 100 && b[1] >= 64 && b[1] <= 127) || b[0] == 127 || (b[0] == 169 && b[1] == 254);
    }

    // This device's own addresses lose their last part; the network's (router, DNS) stay when private.
    private static readonly HashSet<string> Own = new();

    private static string MaskOwn(IPAddress a)
    {
        var s = a.ToString();
        var b = a.GetAddressBytes();
        var masked = b.Length == 4 ? $"{b[0]}.{b[1]}.{b[2]}.x" : "<ipv6>";
        lock (Own) Own.Add(s + "\u0001" + masked);
        return masked;
    }

    private static string MaskPublic(IPAddress a)
    {
        if (IsPrivate(a)) return a.ToString();
        var b = a.GetAddressBytes();
        return b.Length == 4 ? $"{b[0]}.{b[1]}.x.x" : "<ipv6>";
    }

    private static string MaskOwnAddresses(string text)
    {
        string[] own;
        lock (Own) own = Own.ToArray();
        foreach (var o in own)
        {
            var p = o.Split('\u0001');
            text = text.Replace(p[0], p[1]);
        }
        return text;
    }
}
