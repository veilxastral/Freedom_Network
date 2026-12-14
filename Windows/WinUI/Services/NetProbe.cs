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
        public List<PortResult> Ports = new();
        public NetGuard.TlsView? Tls;
        public int TlsMs;
        public bool? RealityOk;
        public bool? UdpOk;
        public List<RoutePlan> Plan = new();
        public bool Intercepted => Tls is { Reached: true, Intercepted: true };
    }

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

        var realityLink = links.FirstOrDefault(l => l.Security == "reality");
        var reality = realityLink is null
            ? Task.FromResult<bool?>(null)
            : Task.Run(() =>
            {
                var v = NetGuard.Inspect(realityLink.Host, realityLink.Port, realityLink.Sni, upstream);
                return (bool?)(v.Reached && !v.Intercepted);
            });

        var udp = Task.Run(CheckUdp);

        try { Task.WaitAll(new Task[] { dns, tls, reality, udp }.Concat(ports).ToArray(), 12000); }
        catch { /* each check reports its own failure */ }

        foreach (var p in ports)
            if (p.IsCompletedSuccessfully) r.Ports.Add(p.Result);
        if (tls.IsCompletedSuccessfully) (r.Tls, r.TlsMs) = tls.Result;
        if (reality.IsCompletedSuccessfully) r.RealityOk = reality.Result;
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
                if (port is { Ok: false }) drop = $"port {l.Port} closed";
                else if (r.Intercepted && !l.Shielded) drop = "HTTPS inspected: only shielded routes";
                else if (l.Security == "reality" && r.RealityOk == false) drop = "REALITY name blocked";
                cost = (r.Intercepted, l.Security, l.Type, l.Shielded) switch
                {
                    (true, _, "xhttp", true) => 0,
                    (true, _, _, true) => 5,
                    (false, "reality", _, _) => 0,
                    (false, _, "xhttp", false) => 10,
                    (false, _, "xhttp", true) => 14,
                    (false, _, _, false) => 20,
                    _ => 24,
                };
                if (port is { Ok: true }) cost += Math.Min(port.Ms, 3000) / 25;
                else if (port is null) cost += 30;
            }
            plan.Add(new RoutePlan(l, drop is null, drop ?? "kept", cost));
        }
        // Never be stricter than the network: with nothing kept and no inspection, try them all.
        if (!plan.Any(p => p.Kept) && !r.Intercepted)
            plan = plan.Select(p => p with { Kept = true, Reason = "checks found no route, trying all" }).ToList();
        return plan.OrderByDescending(p => p.Kept).ThenBy(p => p.Cost).ThenBy(p => p.Link.Index).ToList();
    }

    // ------------------------------------------------------------------ checks

    private static void CheckDns(string host, Result r)
    {
        if (host.Length == 0) return;
        var sys = new HashSet<string>();
        try
        {
            var t = Dns.GetHostAddressesAsync(host, AddressFamily.InterNetwork);
            if (t.Wait(4000)) foreach (var a in t.Result) sys.Add(a.ToString());
        }
        catch { }
        r.DnsSystemOk = sys.Count > 0;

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
    private static bool CheckUdp()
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
