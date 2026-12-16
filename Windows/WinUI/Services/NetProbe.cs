using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.Json.Nodes;

namespace FreedomNetwork.Services;

/// <summary>
/// Tests the network before the tunnel starts and decides which routes to try, in what order.
///
/// Every check runs at the same time and takes a few seconds at most:
/// DNS (the network's answer against encrypted DNS), TCP to every port the routes use,
/// what the network does to HTTPS toward our server, whether the REALITY name gets through,
/// and whether UDP leaves the network at all. The result is also the network report that the
/// app sends to the Freedom server (network facts only, see <see cref="ToReport"/>).
/// </summary>
internal static class NetProbe
{
    public sealed record Link(int Index, string Uri, string Scheme, string Host, int Port, string Security,
        string Type, bool Shielded, string Name, string Sni);

    public sealed record PortResult(string Host, int Port, bool Ok, int Ms, string Err);

    public sealed record RoutePlan(Link Link, bool Kept, string Reason, int Cost);

    public sealed class Result
    {
        public string Proxy = "none";
        public bool DnsSystemOk;
        public bool DnsDohOk;
        public bool DnsPoisoned;
        /// <summary>The server name the DNS check asked about, and what each resolver answered.</summary>
        public string DnsHost = "";
        public List<string> SystemIps = new();
        public List<string> DohIps = new();
        public List<PortResult> Ports = new();
        public NetGuard.TlsView? Tls;
        public int TlsMs;
        public bool? RealityOk;
        public bool? UdpOk;
        public List<RoutePlan> Plan = new();
        public bool Intercepted => Tls is { Reached: true, Intercepted: true };
        /// <summary>REALITY name checks against our server, keyed by <see cref="SniKey"/>: true = real certificate came back.</summary>
        public Dictionary<string, bool> SniChecks = new();
        /// <summary>Well-known names this network leaves alone or opens (checked against the real sites).</summary>
        public List<string> SniClean = new();
        public List<string> SniInspected = new();
        /// <summary>Local, hashed name of this network (never sent).</summary>
        public string NetKey = "";
        /// <summary>Cost changes learned on this network, by route name (see <see cref="RouteMemory"/>).</summary>
        public Dictionary<string, int> Learned = new();
        /// <summary>
        /// The port answers but the TLS handshake toward our server dies (a reset or silence right
        /// after the ClientHello): a filter reading the name. Routes then go with a split ClientHello.
        /// </summary>
        public bool HelloBlocked;
    }

    /// <summary>Names schools and companies often leave uninspected; checked against the real sites.</summary>
    private static readonly string[] SniCandidates =
    {
        "github.com", "www.microsoft.com", "www.apple.com", "dl.google.com", "www.icloud.com",
        "learn.microsoft.com", "www.bing.com", "www.google.com", "update.microsoft.com", "www.youtube.com",
    };

    /// <summary>At most this many routes go to Xray, so its health checks stay light.</summary>
    internal const int MaxKept = 10;

    internal static string SniKey(Link l) => $"{l.Host}|{l.Port}|{l.Sni}".ToLowerInvariant();

    public static List<Link> ParseLinks(IReadOnlyList<string> uris)
    {
        var list = new List<Link>();
        for (var i = 0; i < uris.Count; i++)
        {
            try
            {
                var u = new Uri(uris[i].Trim());
                var q = Query(u.Query);
                var scheme = u.Scheme.ToLowerInvariant();
                var host = u.Host.Trim('[', ']');
                var port = u.Port > 0 ? u.Port : 443;
                var name = Uri.UnescapeDataString(u.Fragment.TrimStart('#'));
                if (name.StartsWith("Freedom ", StringComparison.Ordinal)) name = name[8..];
                var enc = q.GetValueOrDefault("encryption", "none");
                var shielded = scheme == "vless" && enc.Length > 0 && enc != "none";
                var security = scheme is "hysteria2" or "hy2" ? "quic" : q.GetValueOrDefault("security", "");
                var type = q.GetValueOrDefault("type", scheme is "hysteria2" or "hy2" ? "quic" : "tcp");
                if (name.Length == 0) name = $"{scheme} {type} {port}";
                list.Add(new Link(i, uris[i], scheme, host, port, security, type, shielded, name,
                    q.GetValueOrDefault("sni", host)));
            }
            catch
            {
                // an unreadable link is simply not tried
            }
        }
        return list;
    }

    public static Result Run(IReadOnlyList<Link> links, (string Host, int Port)? upstream, string proxyKind)
    {
        var r = new Result { Proxy = upstream is null ? "none" : proxyKind };
        var domain = links.Select(l => l.Host).FirstOrDefault(h => !IPAddress.TryParse(h, out _)) ?? "";

        var dns = Task.Run(() => CheckDns(domain, r));
        var targets = links.Where(l => l.Security != "quic")
            .Select(l => (l.Host, l.Port))
            .Append((Host: domain.Length > 0 ? domain : links.FirstOrDefault()?.Host ?? "", Port: 80))
            .Where(t => t.Host.Length > 0)
            .Distinct()
            .Take(10)
            .ToList();
        var ports = targets.Select(t => Task.Run(() => CheckTcp(t.Host, t.Port, upstream))).ToList();

        var tlsLink = links.FirstOrDefault(l => l.Security == "tls");
        var tls = tlsLink is null
            ? Task.FromResult<(NetGuard.TlsView?, int)>((null, 0))
            : Task.Run(() =>
            {
                var sw = Stopwatch.StartNew();
                var v = NetGuard.Inspect(tlsLink.Host, tlsLink.Port, tlsLink.Sni, upstream);
                return ((NetGuard.TlsView?)v, (int)sw.ElapsedMilliseconds);
            });

        // Every REALITY name the server offers, against our own server: the real site's
        // certificate means this network passes that name through untouched.
        var realityLinks = links.Where(l => l.Security == "reality").DistinctBy(SniKey).Take(12).ToList();
        var realityChecks = realityLinks.Select(l => Task.Run(() =>
        {
            var v = NetGuard.Inspect(l.Host, l.Port, l.Sni, upstream);
            return (Key: SniKey(l), Ok: v.Reached && !v.Intercepted, Reached: v.Reached);
        })).ToList();
        // Well-known names against the real sites, for the report and the server's target list.
        var nameChecks = SniCandidates.Select(n => Task.Run(() =>
        {
            var v = NetGuard.Inspect(n, 443, n, upstream, 5000);
            return (Name: n, v.Reached, v.Intercepted);
        })).ToList();

        var udp = Task.Run(CheckUdp);

        try { Task.WaitAll(new Task[] { dns, tls, udp }.Concat(ports).Concat(realityChecks).Concat(nameChecks).ToArray(), 12000); }
        catch { /* each check reports its own failure */ }

        foreach (var p in ports)
            if (p.IsCompletedSuccessfully) r.Ports.Add(p.Result);
        if (tls.IsCompletedSuccessfully) (r.Tls, r.TlsMs) = tls.Result;
        foreach (var c in realityChecks)
            if (c.IsCompletedSuccessfully && c.Result.Reached) r.SniChecks[c.Result.Key] = c.Result.Ok;
            else if (c.IsCompletedSuccessfully) r.SniChecks[c.Result.Key] = false;
        if (realityLinks.Count > 0 && r.SniChecks.TryGetValue(SniKey(realityLinks[0]), out var first)) r.RealityOk = first;
        bool PortOpen(string host, int port) => r.Ports.Any(p => p.Host == host && p.Port == port && p.Ok);
        r.HelloBlocked = upstream is null && (
            (tlsLink is not null && r.Tls is { Reached: false } && PortOpen(tlsLink.Host, tlsLink.Port))
            || realityChecks.Zip(realityLinks).Any(x => x.First.IsCompletedSuccessfully && !x.First.Result.Reached && PortOpen(x.Second.Host, x.Second.Port)));
        foreach (var c in nameChecks)
        {
            if (!c.IsCompletedSuccessfully || !c.Result.Reached) continue;
            (c.Result.Intercepted ? r.SniInspected : r.SniClean).Add(c.Result.Name);
        }
        r.NetKey = RouteMemory.NetworkKey();
        r.Learned = RouteMemory.Hints(r.NetKey);
        if (udp.IsCompletedSuccessfully) r.UdpOk = udp.Result;
        r.Plan = PlanRoutes(links, r, upstream is not null);
        return r;
    }

    /// <summary>
    /// Keeps the routes this network can carry and orders them by what the checks saw. Xray's
    /// own health checks then pick the fastest of the kept ones, so no single rule decides alone.
    /// </summary>
    internal static List<RoutePlan> PlanRoutes(IReadOnlyList<Link> links, Result r, bool viaProxy)
    {
        var plan = new List<RoutePlan>();
        foreach (var l in links)
        {
            var port = r.Ports.FirstOrDefault(p => p.Host == l.Host && p.Port == l.Port);
            string? drop = null;
            int cost;
            if (l.Security == "quic")
            {
                if (viaProxy) drop = "network proxy carries no UDP";
                else if (r.UdpOk == false) drop = "UDP blocked";
                cost = r.Intercepted ? 40 : 8;
            }
            else
            {
                // A REALITY name this network passes untouched beats everything else, also on a
                // network that opens HTTPS: its traffic looks like a visit to that site.
                bool? sni = l.Security == "reality"
                    ? (r.SniChecks.TryGetValue(SniKey(l), out var c) ? c : r.RealityOk)
                    : null;
                if (port is { Ok: false }) drop = $"port {l.Port} closed";
                else if (l.Security == "reality" && sni == false && !r.HelloBlocked) drop = $"REALITY name {l.Sni} blocked or opened";
                else if (r.Intercepted && !l.Shielded && !(l.Security == "reality" && sni == true))
                    drop = "HTTPS inspected: only shielded routes";
                cost = (r.Intercepted, l.Security, l.Type, l.Shielded) switch
                {
                    (_, "reality", _, _) => 0,
                    (true, _, "xhttp", true) => 4,
                    (true, _, _, true) => 8,
                    (false, _, "xhttp", false) => 10,
                    (false, _, "xhttp", true) => 14,
                    (false, _, _, false) => 20,
                    _ => 24,
                };
                if (l.Security == "reality" && sni == false) cost += 6; // kept only to try with a split ClientHello
                if (port is { Ok: true }) cost += Math.Min(port.Ms, 3000) / 25;
                else if (port is null) cost += 30;
            }
            if (r.Learned.TryGetValue(l.Name, out var learned)) cost += learned;
            plan.Add(new RoutePlan(l, drop is null, drop ?? "kept", cost));
        }
        // Never be stricter than the network: with nothing kept and no inspection, try them all.
        if (!plan.Any(p => p.Kept) && !r.Intercepted)
            plan = plan.Select(p => p with { Kept = true, Reason = "checks found no route, trying all" }).ToList();
        var ordered = plan.OrderByDescending(p => p.Kept).ThenBy(p => p.Cost).ThenBy(p => p.Link.Index).ToList();
        // Keep Xray's own health checks light: the best few go in, the rest wait as spares.
        var kept = 0;
        for (var i = 0; i < ordered.Count; i++)
            if (ordered[i].Kept && ++kept > MaxKept)
                ordered[i] = ordered[i] with { Kept = false, Reason = "spare (enough better routes)" };
        return ordered;
    }

    // ------------------------------------------------------------------ checks

    private static void CheckDns(string host, Result r)
    {
        if (host.Length == 0) return;
        r.DnsHost = host;
        var sys = new HashSet<string>();
        try
        {
            var t = Dns.GetHostAddressesAsync(host, AddressFamily.InterNetwork);
            if (t.Wait(4000)) foreach (var a in t.Result) sys.Add(a.ToString());
        }
        catch { }
        r.DnsSystemOk = sys.Count > 0;
        r.SystemIps = sys.ToList();

        var doh = new HashSet<string>();
        foreach (var url in new[]
                 {
                     $"https://1.1.1.1/dns-query?name={Uri.EscapeDataString(host)}&type=A",
                     $"https://8.8.8.8/resolve?name={Uri.EscapeDataString(host)}&type=A",
                 })
        {
            try
            {
                using var http = new HttpClient(new HttpClientHandler { UseProxy = true }) { Timeout = TimeSpan.FromSeconds(4) };
                using var req = new HttpRequestMessage(HttpMethod.Get, url);
                req.Headers.Accept.ParseAdd("application/dns-json");
                using var resp = http.Send(req);
                if (!resp.IsSuccessStatusCode) continue;
                var body = resp.Content.ReadAsStringAsync().GetAwaiter().GetResult();
                if (JsonNode.Parse(body)?["Answer"] is JsonArray ans)
                    foreach (var a in ans)
                        if ((int?)a?["type"] == 1 && (string?)a?["data"] is { } ip) doh.Add(ip);
                if (doh.Count > 0) break;
            }
            catch { }
        }
        r.DnsDohOk = doh.Count > 0;
        r.DohIps = doh.ToList();
        r.DnsPoisoned = r.DnsDohOk && (!r.DnsSystemOk || !sys.Overlaps(doh));
    }

    private static PortResult CheckTcp(string host, int port, (string Host, int Port)? upstream)
    {
        var sw = Stopwatch.StartNew();
        try
        {
            using var tcp = new TcpClient();
            var target = upstream ?? (host, port);
            if (!tcp.ConnectAsync(target.Host, target.Port).Wait(3500) || !tcp.Connected)
                return new PortResult(host, port, false, (int)sw.ElapsedMilliseconds, "timeout");
            if (upstream is not null)
            {
                var net = tcp.GetStream();
                net.ReadTimeout = 3500;
                net.WriteTimeout = 3500;
                if (!NetGuard.ProxyConnect(net, host, port, out var why))
                    return new PortResult(host, port, false, (int)sw.ElapsedMilliseconds, why);
            }
            return new PortResult(host, port, true, (int)sw.ElapsedMilliseconds, "");
        }
        catch (Exception e)
        {
            var inner = e is AggregateException a ? a.InnerException ?? e : e;
            var err = inner is SocketException se ? se.SocketErrorCode.ToString() : inner.GetType().Name;
            return new PortResult(host, port, false, (int)sw.ElapsedMilliseconds, err);
        }
    }

    /// <summary>One DNS question over UDP to two public resolvers: any answer means UDP gets out.</summary>
    internal static bool CheckUdp()
    {
        var query = new byte[]
        {
            0x46, 0x4e, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            3, (byte)'w', (byte)'w', (byte)'w', 6, (byte)'g', (byte)'o', (byte)'o', (byte)'g', (byte)'l', (byte)'e',
            3, (byte)'c', (byte)'o', (byte)'m', 0, 0x00, 0x01, 0x00, 0x01,
        };
        foreach (var server in new[] { "1.1.1.1", "8.8.8.8" })
        {
            try
            {
                using var u = new UdpClient();
                u.Client.ReceiveTimeout = 2500;
                u.Send(query, query.Length, new IPEndPoint(IPAddress.Parse(server), 53));
                var from = new IPEndPoint(IPAddress.Any, 0);
                var reply = u.Receive(ref from);
                if (reply.Length > 12 && reply[0] == 0x46 && reply[1] == 0x4e) return true;
            }
            catch { }
        }
        return false;
    }

    // ------------------------------------------------------------------ report

    /// <summary>
    /// The network report sent to the Freedom server: ports, DNS, HTTPS, UDP and how the
    /// connection ended. No address, no visited sites, no account details.
    /// </summary>
    public static JsonObject ToReport(Result r, bool connected, string route, string error, int connectMs)
    {
        var tcp = new JsonArray();
        foreach (var p in r.Ports.Take(12))
            tcp.Add(new JsonObject { ["port"] = p.Port, ["ok"] = p.Ok, ["ms"] = p.Ms, ["err"] = p.Err });
        var routes = new JsonArray();
        foreach (var p in r.Plan.Take(16))
            routes.Add(new JsonObject { ["name"] = p.Link.Name, ["port"] = p.Link.Port, ["kept"] = p.Kept, ["reason"] = p.Reason });
        return new JsonObject
        {
            ["v"] = 1,
            ["platform"] = "windows",
            ["app"] = typeof(NetProbe).Assembly.GetName().Version?.ToString(3) ?? "",
            ["os"] = $"Windows {Environment.OSVersion.Version.Major}.{Environment.OSVersion.Version.Minor}.{Environment.OSVersion.Version.Build}",
            ["net"] = NetKind(),
            ["proxy"] = r.Proxy,
            ["dns_system_ok"] = r.DnsSystemOk,
            ["dns_doh_ok"] = r.DnsDohOk,
            ["dns_poisoned"] = r.DnsPoisoned,
            ["tcp"] = tcp,
            ["tls_reached"] = r.Tls?.Reached ?? false,
            ["tls_intercepted"] = r.Intercepted,
            ["tls_issuer"] = r.Tls?.Issuer ?? "",
            ["tls_ms"] = r.TlsMs,
            ["tls_err"] = r.Tls is { Reached: false } t ? t.Detail : "",
            ["reality_sni_ok"] = r.RealityOk,
            ["hello_blocked"] = r.HelloBlocked,
            ["sni_clean"] = new JsonArray(r.SniClean.Take(16).Select(x => (JsonNode?)x).ToArray()),
            ["sni_inspected"] = new JsonArray(r.SniInspected.Take(16).Select(x => (JsonNode?)x).ToArray()),
            ["udp_ok"] = r.UdpOk,
            ["routes"] = routes,
            ["connected"] = connected,
            ["route"] = route,
            ["error"] = error,
            ["connect_ms"] = connectMs,
        };
    }

    private static string NetKind()
    {
        try
        {
            var up = System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces()
                .Where(n => n.OperationalStatus == System.Net.NetworkInformation.OperationalStatus.Up
                            && n.GetIPProperties().GatewayAddresses.Count > 0)
                .Select(n => n.NetworkInterfaceType)
                .ToList();
            if (up.Contains(System.Net.NetworkInformation.NetworkInterfaceType.Wireless80211)) return "wifi";
            if (up.Contains(System.Net.NetworkInformation.NetworkInterfaceType.Ethernet)) return "ethernet";
            if (up.Contains(System.Net.NetworkInformation.NetworkInterfaceType.Wwanpp)
                || up.Contains(System.Net.NetworkInformation.NetworkInterfaceType.Wwanpp2)) return "cellular";
            return up.Count > 0 ? "other" : "none";
        }
        catch
        {
            return "other";
        }
    }

    private static Dictionary<string, string> Query(string raw)
    {
        var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var kv in raw.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var eq = kv.IndexOf('=');
            if (eq <= 0) continue;
            d[Uri.UnescapeDataString(kv[..eq])] = Uri.UnescapeDataString(kv[(eq + 1)..]);
        }
        return d;
    }

}
