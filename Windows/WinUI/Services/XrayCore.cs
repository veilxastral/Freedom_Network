using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.Win32;

namespace FreedomNetwork.Services;

/// <summary>
/// Freedom Pro on Windows through Xray-core (MPL-2.0), the same core the Android app uses.
///
/// The server hands every Pro device its own links (VLESS + REALITY + Vision on 443, VLESS + XHTTP
/// and Trojan over WebSocket behind the site's real certificate on 443, Hysteria2 over QUIC). They
/// all become outbounds behind one balancer: Xray's observatory keeps probing them and sends
/// traffic through the fastest one that works, so a network that blocks one way (a school
/// firewall that only lets 443 through, or one that breaks REALITY) still gets the others.
///
/// xray.exe runs as a child process in a Windows job object, so it can never outlive the app.
/// Two ways in:
/// - Proxy (no administrator): HTTP and SOCKS inbounds on 127.0.0.1, and Windows' proxy setting
///   points at the HTTP one. Covers browsers and every app that follows that setting.
/// - TUN (app run as administrator, wintun.dll next to xray.exe): Xray's own Wintun adapter takes
///   the whole system, with Windows Filtering Platform rules against DNS leaks.
///
/// When the network makes every connection go through a proxy of its own (common in schools),
/// the links reach the server through that proxy.
/// </summary>
internal static partial class XrayCore
{
    private const string ProbeUrl = "https://www.gstatic.com/generate_204";
    /// <summary>Xray's own log level; the CI route test raises it to see why a route fails.</summary>
    internal static string XrayLogLevel = "warning";

    // Spelled out instead of geoip:private, so no geoip.dat is needed.
    private static readonly string[] PrivateNets =
    {
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
        "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "255.255.255.255/32",
        "::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
    };

    private static readonly object Gate = new();
    private static Process? _proc;
    private static IntPtr _job;
    private static readonly StringBuilder Tail = new();

    public static string Folder => Path.Combine(AppContext.BaseDirectory, "xray");
    public static string ExePath => Path.Combine(Folder, "xray.exe");
    public static bool Bundled => File.Exists(ExePath);
    public static bool TunReady => Bundled && File.Exists(Path.Combine(Folder, "wintun.dll"));

    public static int HttpPort { get; private set; }
    public static bool TunMode { get; private set; }

    /// <summary>Name of Xray's TUN adapter (the kill switch lets traffic into it).</summary>
    public const string TunName = "Freedom Network";
    public static DateTime StartedAt { get; private set; }
    public static uint ProbeMs { get; private set; }
    public static string LastError { get; private set; } = "";
    public static string Upstream { get; private set; } = "";
    /// <summary>The network opened HTTPS with its own certificate on the last start.</summary>
    public static bool Intercepted { get; private set; }
    /// <summary>The network check of the last start, for the network report.</summary>
    internal static NetProbe.Result? LastProbe { get; private set; }
    /// <summary>The route the checks ranked first on the last start.</summary>
    public static string FirstRoute { get; private set; } = "";

    public static bool IsRunning
    {
        get
        {
            lock (Gate)
            {
                try { return _proc is { HasExited: false }; }
                catch { return false; }
            }
        }
    }

    /// <summary>True when xray.exe was started by us and has since stopped on its own.</summary>
    public static bool Died
    {
        get
        {
            lock (Gate)
            {
                try { return _proc is { HasExited: true }; }
                catch { return false; }
            }
        }
    }

    /// <summary>Raised by every Start and Stop: a start that sees it change has been called off.</summary>
    private static int _epoch;
    private static volatile bool _logXray;
    private static int _xrayLines;
    /// <summary>Times of each step of the last start, for the log and the diagnostics report.</summary>
    public static string Steps { get; private set; } = "";
    private static bool StillMine(int my) => Volatile.Read(ref _epoch) == my;

    // The network check of the last good start, reused for a quick reconnect on the same network.
    private static (string Key, DateTime At, NetProbe.Result Result)? _netCache;
    private static readonly TimeSpan NetCacheLife = TimeSpan.FromMinutes(3);

    /// <summary>Forgets the saved network check, so the next start tests the network again.</summary>
    public static void ForgetNetworkCheck() => _netCache = null;

    /// <summary>
    /// Starts Xray for the links and returns true once a real request went through it.
    /// Blocking; call it off the UI thread. A Stop() from another thread calls it off at the next step.
    /// </summary>
    public static bool Start(IReadOnlyList<string> uris, bool tun, bool freshCheck = false)
    {
        var my = Interlocked.Increment(ref _epoch);
        KillCurrent();
        LastError = "";
        var clock = Stopwatch.StartNew();
        var steps = new List<string>();
        void Step(string what) => steps.Add($"{what} {clock.ElapsedMilliseconds} ms");
        try
        {
            if (!Bundled)
            {
                LastError = Txt("Xray motoru kurulumda yok", "The Xray engine is missing from the install");
                return false;
            }

            var upstream = SchoolProxy();
            Upstream = upstream is null ? "" : $"{upstream.Value.Host}:{upstream.Value.Port}";
            // A network proxy only carries TCP, and the TUN adapter would send that proxy's own traffic
            // into itself, so with one present the app uses the proxy way in.
            if (upstream is not null) tun = false;

            // Test the network first (DNS, ports, HTTPS, REALITY name, UDP) and keep only the routes
            // it can carry, best first. See NetProbe. A reconnect on the same network within a few
            // minutes reuses the last good check, so turning the connection off and on is quick.
            var links = NetProbe.ParseLinks(uris);
            var kind = upstream is null ? "none" : ManualProxy() is not null ? "manual" : "auto";
            var key = RouteMemory.NetworkKey() + "|" + Upstream + "|" + string.Join("\n", uris).GetHashCode();
            NetProbe.Result net;
            if (!freshCheck && _netCache is { } c && c.Key == key && DateTime.UtcNow - c.At < NetCacheLife)
            {
                net = c.Result;
                Step("network check (reused)");
            }
            else
            {
                net = NetProbe.Run(links, upstream, kind);
                Step("network check");
            }
            if (!StillMine(my)) return false;
            LastProbe = net;
            Intercepted = net.Intercepted;
            var view = net.Tls;
            if (view is not null)
                Log.Write($"xray: TLS check toward the server: {(view.Reached ? "" : "not reached, ")}{view.Detail}");
            Log.Write("xray: network check: dns " + (net.DnsPoisoned ? "altered" : net.DnsSystemOk ? "ok" : "failed")
                      + ", udp " + (net.UdpOk switch { true => "open", false => "blocked", _ => "unknown" })
                      + ", reality " + (net.RealityOk switch { true => "ok", false => "blocked", _ => "n/a" })
                      + ", ports " + string.Join(" ", net.Ports.Select(p => $"{p.Port}:{(p.Ok ? p.Ms + "ms" : p.Err)}")));

            // Xray looks up the server's name itself. In TUN mode that question goes into the tunnel
            // it is still building (and the leak guard blocks the other adapters), which held the
            // first answers back for half a minute. So the server's checked address goes in
            // directly; every route keeps its own server name for TLS, REALITY and the Host header.
            // On a network that alters DNS the encrypted-DNS answer is used in proxy mode too.
            string? pin = null;
            if (upstream is null)
            {
                if (net.DnsPoisoned && net.DohIps.Count > 0) pin = net.DohIps[0];
                else if (tun) pin = net.SystemIps.FirstOrDefault() ?? net.DohIps.FirstOrDefault();
            }

            var outbounds = new List<JsonObject>();
            var skipped = 0;
            foreach (var step in net.Plan)
            {
                Log.Write($"xray: route {step.Link.Name}: {(step.Kept ? "kept" : "left out")} ({step.Reason}, cost {step.Cost})");
                if (!step.Kept)
                {
                    skipped++;
                    continue;
                }
                var o = ParseShareUri(step.Link.Uri, "p" + step.Link.Index.ToString(CultureInfo.InvariantCulture));
                if (o is null) continue;
                if (Intercepted && IsShielded(o) && IsTls(o)) ApplyShield(o, view!.Pins);
                if (net.HelloBlocked) ApplyFragment(o);
                if (upstream is not null)
                {
                    if ((string?)o["protocol"] == "hysteria") continue;
                    ViaUpstream(o);
                }
                if (pin is not null && string.Equals(step.Link.Host, net.DnsHost, StringComparison.OrdinalIgnoreCase))
                    PinAddress(o, pin);
                outbounds.Add(o);
            }
            if (pin is not null) Log.Write("xray: server name looked up before the start" + (net.DnsPoisoned ? " (encrypted DNS: this network alters answers)" : ""));
            FirstRoute = net.Plan.FirstOrDefault(p => p.Kept)?.Link.Name ?? "";
            if (Intercepted) Log.Write($"xray: this network inspects HTTPS ({view!.Issuer}); {outbounds.Count} shielded routes, {skipped} left out");
            if (outbounds.Count == 0)
            {
                LastError = Intercepted
                    ? Txt("Bu ağ HTTPS trafiğini kendi sertifikasıyla açıyor ve sunucunun Kalkan yollarına da izin vermiyor",
                          "This network opens HTTPS with its own certificate and lets none of the server's shielded routes through")
                    : Txt("Sunucudan bu ağda kullanılabilir Xray bağlantısı gelmedi", "None of the server's Xray links can be used on this network");
                _netCache = null;
                return false;
            }

            var http = FreePort();
            var socks = FreePort();
            if (http == 0 || socks == 0)
            {
                LastError = Txt("Boş yerel port bulunamadı", "No free local port");
                return false;
            }
            Step("config ready");

            var ok = tun && TryStart(BuildConfig(outbounds, http, socks, true, upstream), http, true, my, Step);
            if (!ok && tun && StillMine(my))
            {
                Log.Write("xray: TUN start failed, using the proxy way in: " + LastError);
                Step("TUN gave up");
            }
            if (!ok && StillMine(my)) ok = TryStart(BuildConfig(outbounds, http, socks, false, upstream), http, false, my, Step);
            if (ok) _netCache = (key, DateTime.UtcNow, net);
            else _netCache = null;
            return ok && StillMine(my);
        }
        finally
        {
            if (!StillMine(my)) steps.Add("called off");
            Steps = string.Join(", ", steps);
            Log.Write("xray: start steps: " + Steps);
        }
    }

    /// <summary>For the route test: one config, started on its own.</summary>
    private static bool TryStart(string config, int http, bool tun)
    {
        var my = Interlocked.Increment(ref _epoch);
        KillCurrent();
        return TryStart(config, http, tun, my, null);
    }

    private static bool TryStart(string config, int http, bool tun, int my, Action<string>? step)
    {
        lock (Gate) Tail.Clear();
        Process? p = null;
        _logXray = true;
        _xrayLines = 0;
        try
        {
            var psi = new ProcessStartInfo(ExePath)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                WorkingDirectory = Folder,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8,
            };
            psi.ArgumentList.Add("run");
            psi.ArgumentList.Add("-format");
            psi.ArgumentList.Add("json");
            psi.ArgumentList.Add("-config");
            psi.ArgumentList.Add("stdin:");
            psi.Environment["XRAY_LOCATION_ASSET"] = Folder;

            p = new Process { StartInfo = psi, EnableRaisingEvents = true };
            p.OutputDataReceived += (_, e) => Keep(e.Data);
            p.ErrorDataReceived += (_, e) => Keep(e.Data);
            if (!p.Start())
            {
                LastError = Txt("Xray başlatılamadı", "Xray did not start");
                return false;
            }
            AttachToJob(p);
            p.BeginOutputReadLine();
            p.BeginErrorReadLine();
            // The config holds this device's credentials: it goes in through a pipe, never a file.
            p.StandardInput.Write(config);
            p.StandardInput.Close();
            lock (Gate)
            {
                if (!StillMine(my))
                {
                    Release(p);
                    return false;
                }
                _proc = p;
            }

            // Wait until the local port answers (or Xray quits on a bad config).
            var until = DateTime.UtcNow.AddSeconds(tun ? 12 : 8);
            while (DateTime.UtcNow < until && StillMine(my) && !p.HasExited && !PortOpen(http)) Thread.Sleep(100);
            if (!StillMine(my))
            {
                Release(p);
                return false;
            }
            if (p.HasExited || !PortOpen(http))
            {
                LastError = Txt("Xray hemen durdu", "Xray stopped right away") + Detail();
                Log.Write("xray: did not come up" + Detail());
                Release(p);
                return false;
            }
            step?.Invoke(tun ? "xray up (tun)" : "xray up (proxy)");

            // In TUN mode Windows needs a moment to bring the adapter and its routes up; asking
            // before that only wastes a try.
            if (tun)
            {
                var seen = WaitForAdapter(my, 8000);
                step?.Invoke(seen ? "TUN adapter up" : "TUN adapter not seen");
            }

            // A real request through Xray. The balancer starts on the best-ranked link and moves to
            // one that works once the observatory has measured them, so keep asking, quickly, for
            // a while: short tries find the moment it works instead of waiting out long ones.
            var watch = Stopwatch.StartNew();
            var window = TimeSpan.FromSeconds(tun ? 25 : 20);
            for (var attempt = 1; watch.Elapsed < window && StillMine(my) && !p.HasExited; attempt++)
            {
                var t = Stopwatch.StartNew();
                if (Probe(http, attempt <= 2 ? 4000 : 6000))
                {
                    lock (Gate)
                    {
                        if (!StillMine(my))
                        {
                            Release(p);
                            return false;
                        }
                        ProbeMs = (uint)t.ElapsedMilliseconds;
                        HttpPort = http;
                        TunMode = tun;
                        StartedAt = DateTime.UtcNow;
                    }
                    step?.Invoke($"first answer (try {attempt}, {ProbeMs} ms)");
                    Log.Write($"xray: up ({(tun ? "tun" : "proxy")}, probe {ProbeMs} ms after {watch.ElapsedMilliseconds} ms, try {attempt}"
                              + (Upstream.Length > 0 ? ", through the network's proxy" : "") + ")");
                    return true;
                }
                if (StillMine(my)) Thread.Sleep(400);
            }
            if (!StillMine(my))
            {
                Release(p);
                return false;
            }
            LastError = Txt("Hiçbir Xray yolu bu ağda sunucuya ulaşamadı", "No Xray route reached the server on this network") + Detail();
            Log.Write("xray: probe failed" + Detail());
            step?.Invoke("no answer");
            Release(p);
            return false;
        }
        catch (Exception e)
        {
            LastError = Txt("Xray başlatılamadı", "Xray did not start") + $" ({e.Message})";
            Log.Write("xray: start failed: " + e);
            if (p is not null) Release(p);
            return false;
        }
        finally
        {
            _logXray = false;
        }
    }

    /// <summary>Waits until Windows shows the tunnel adapter as up, or the start is called off.</summary>
    private static bool WaitForAdapter(int my, int ms)
    {
        var until = DateTime.UtcNow.AddMilliseconds(ms);
        while (DateTime.UtcNow < until && StillMine(my))
        {
            try
            {
                foreach (var n in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces())
                    if (string.Equals(n.Name, TunName, StringComparison.OrdinalIgnoreCase)
                        && n.OperationalStatus == System.Net.NetworkInformation.OperationalStatus.Up
                        && n.GetIPProperties().UnicastAddresses.Any(a => a.Address.AddressFamily == AddressFamily.InterNetwork))
                        return true;
            }
            catch { }
            Thread.Sleep(150);
        }
        return false;
    }

    /// <summary>Stops Xray and calls off any start in progress.</summary>
    public static void Stop()
    {
        Interlocked.Increment(ref _epoch);
        KillCurrent();
    }

    private static void KillCurrent()
    {
        Process? p;
        lock (Gate)
        {
            p = _proc;
            _proc = null;
            HttpPort = 0;
            TunMode = false;
        }
        if (p is not null) Kill(p);
    }

    /// <summary>Kills a process this start launched, and forgets it if it is still the current one.</summary>
    private static void Release(Process p)
    {
        lock (Gate)
        {
            if (ReferenceEquals(_proc, p))
            {
                _proc = null;
                HttpPort = 0;
                TunMode = false;
            }
        }
        Kill(p);
    }

    private static void Kill(Process p)
    {
        try { if (!p.HasExited) p.Kill(true); } catch { }
        try { p.WaitForExit(3000); } catch { }
        try { p.Dispose(); } catch { }
    }

    /// <summary>One request through the running Xray, for the health check.</summary>
    public static bool Healthy()
    {
        var port = HttpPort;
        return port > 0 && IsRunning && Probe(port, 6000);
    }

    private static void PinAddress(JsonObject o, string ip)
    {
        if (o["settings"]?["vnext"]?[0] is JsonObject v) v["address"] = ip;
        else if (o["settings"]?["servers"]?[0] is JsonObject s) s["address"] = ip;
        else if (o["settings"] is JsonObject h && h["address"] is not null) h["address"] = ip;
    }

    private static void Keep(string? line)
    {
        if (string.IsNullOrWhiteSpace(line)) return;
        // Xray's own words go into the log while it starts (they explain a failed start); after
        // that they would name the sites being visited, so they stay in memory only.
        if (_logXray && Interlocked.Increment(ref _xrayLines) <= 80) Log.Write("xray> " + (line.Length > 300 ? line[..300] : line));
        lock (Gate)
        {
            Tail.AppendLine(line.Length > 300 ? line[..300] : line);
            if (Tail.Length > 4000) Tail.Remove(0, Tail.Length - 4000);
        }
    }

    /// <summary>Xray's last line, for the log when it stopped by itself.</summary>
    internal static string LastWords() => Detail();

    private static string Detail()
    {
        string text;
        lock (Gate) text = Tail.ToString();
        var last = text.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).LastOrDefault();
        return string.IsNullOrEmpty(last) ? "" : $": {last}";
    }

    // ------------------------------------------------------------------ config

    // Xray 26.x removed outbound "proxySettings"; the chained dial now lives in sockopt.dialerProxy.
    static void ViaUpstream(JsonObject o)
    {
        if (o["streamSettings"] is not JsonObject ss) o["streamSettings"] = ss = new JsonObject();
        if (ss["sockopt"] is not JsonObject so) ss["sockopt"] = so = new JsonObject();
        so["dialerProxy"] = "upstream";
    }

    internal static string BuildConfig(List<JsonObject> outbounds, int http, int socks, bool tun, (string Host, int Port)? upstream)
    {
        var tags = new JsonArray();
        foreach (var o in outbounds) tags.Add((string?)o["tag"]);

        var all = new JsonArray();
        // Copies: the same parsed routes are built into a second config when TUN mode falls back to
        // the proxy way in, and a JSON node can belong to only one parent.
        foreach (var o in outbounds) all.Add(o.DeepClone());
        all.Add(new JsonObject { ["tag"] = "direct", ["protocol"] = "freedom" });
        all.Add(new JsonObject { ["tag"] = "block", ["protocol"] = "blackhole" });
        if (upstream is { } up)
        {
            all.Add(new JsonObject
            {
                ["tag"] = "upstream",
                ["protocol"] = "http",
                ["settings"] = new JsonObject
                {
                    ["servers"] = new JsonArray { new JsonObject { ["address"] = up.Host, ["port"] = up.Port } },
                },
            });
        }

        var sniff = new JsonObject
        {
            ["enabled"] = true,
            ["destOverride"] = new JsonArray("http", "tls", "quic"),
            ["routeOnly"] = true,
        };
        var inbounds = new JsonArray
        {
            new JsonObject
            {
                ["tag"] = "in-http", ["listen"] = "127.0.0.1", ["port"] = http, ["protocol"] = "http",
                ["settings"] = new JsonObject(), ["sniffing"] = sniff.DeepClone(),
            },
            new JsonObject
            {
                ["tag"] = "in-socks", ["listen"] = "127.0.0.1", ["port"] = socks, ["protocol"] = "socks",
                ["settings"] = new JsonObject { ["udp"] = true, ["ip"] = "127.0.0.1" }, ["sniffing"] = sniff.DeepClone(),
            },
        };
        if (tun)
        {
            inbounds.Add(new JsonObject
            {
                ["tag"] = "in-tun",
                ["protocol"] = "tun",
                ["settings"] = new JsonObject
                {
                    ["name"] = TunName,
                    ["desc"] = "Freedom Network",
                    ["mtu"] = 1500,
                    ["gateway"] = new JsonArray("172.19.77.1/30", "fdfe:dcba:9876::1/126"),
                    ["dns"] = new JsonArray("1.1.1.1", "8.8.8.8"),
                    ["autoSystemRoutingTable"] = new JsonArray("0.0.0.0/0", "::/0"),
                    ["autoOutboundsInterface"] = "auto",
                    ["autoSystemWfpBlockLeak"] = new JsonArray("dns", "misconfigtun"),
                },
                ["sniffing"] = sniff.DeepClone(),
            });
        }

        var root = new JsonObject
        {
            ["log"] = new JsonObject { ["loglevel"] = XrayLogLevel, ["access"] = "none", ["dnsLog"] = false },
            ["inbounds"] = inbounds,
            ["outbounds"] = all,
        };
        if (outbounds.Count > 1)
        {
            root["observatory"] = new JsonObject
            {
                ["subjectSelector"] = tags.DeepClone(),
                ["probeURL"] = ProbeUrl,
                ["probeInterval"] = "30s",
                ["enableConcurrency"] = true,
            };
        }

        var inTags = new JsonArray("in-http", "in-socks");
        if (tun) inTags.Add("in-tun");
        var rules = new JsonArray
        {
            new JsonObject { ["type"] = "field", ["ip"] = new JsonArray(PrivateNets.Select(n => (JsonNode?)n).ToArray()), ["outboundTag"] = "direct" },
        };
        if (tun)
        {
            // Browsers fall back to TCP when QUIC gets no answer; QUIC inside the tunnel is slower.
            rules.Add(new JsonObject { ["type"] = "field", ["inboundTag"] = new JsonArray("in-tun"), ["network"] = "udp", ["port"] = "443", ["outboundTag"] = "block" });
        }
        var routing = new JsonObject { ["domainStrategy"] = "AsIs" };
        if (outbounds.Count > 1)
        {
            routing["balancers"] = new JsonArray
            {
                new JsonObject
                {
                    ["tag"] = "best",
                    ["selector"] = tags.DeepClone(),
                    ["strategy"] = new JsonObject { ["type"] = "leastPing" },
                    ["fallbackTag"] = (string?)tags[0],
                },
            };
            rules.Add(new JsonObject { ["type"] = "field", ["inboundTag"] = inTags, ["balancerTag"] = "best" });
        }
        else
        {
            rules.Add(new JsonObject { ["type"] = "field", ["inboundTag"] = inTags, ["outboundTag"] = (string?)tags[0] });
        }
        routing["rules"] = rules;
        root["routing"] = routing;
        return root.ToJsonString();
    }

    /// <summary>vless://, trojan:// and hysteria2:// share links to one Xray outbound; null when unusable.</summary>
    internal static JsonObject? ParseShareUri(string raw, string tag)
    {
        try
        {
            var uri = new Uri(raw.Trim());
            var scheme = uri.Scheme.ToLowerInvariant();
            var host = uri.Host.Trim('[', ']');
            if (host.Length == 0) return null;
            var port = uri.Port is > 0 and <= 65535 ? uri.Port : 443;
            var secret = Uri.UnescapeDataString(uri.UserInfo);
            if (secret.Length == 0) return null;
            var q = Query(uri.Query);
            var sni = Get(q, "sni", host);
            var fp = Get(q, "fp", "chrome");
            switch (scheme)
            {
                case "vless":
                {
                    var user = new JsonObject { ["id"] = secret, ["encryption"] = Get(q, "encryption", "none") };
                    var flow = Get(q, "flow", "");
                    if (flow.Length > 0) user["flow"] = flow;
                    var stream = StreamSettings(q, sni, fp);
                    if (stream is null) return null;
                    return new JsonObject
                    {
                        ["tag"] = tag,
                        ["protocol"] = "vless",
                        ["settings"] = new JsonObject
                        {
                            ["vnext"] = new JsonArray
                            {
                                new JsonObject { ["address"] = host, ["port"] = port, ["users"] = new JsonArray { user } },
                            },
                        },
                        ["streamSettings"] = stream,
                    };
                }
                case "trojan":
                {
                    var stream = StreamSettings(q, sni, fp);
                    if (stream is null) return null;
                    return new JsonObject
                    {
                        ["tag"] = tag,
                        ["protocol"] = "trojan",
                        ["settings"] = new JsonObject
                        {
                            ["servers"] = new JsonArray
                            {
                                new JsonObject { ["address"] = host, ["port"] = port, ["password"] = secret },
                            },
                        },
                        ["streamSettings"] = stream,
                    };
                }
                case "hysteria2":
                case "hy2":
                    return new JsonObject
                    {
                        ["tag"] = tag,
                        ["protocol"] = "hysteria",
                        ["settings"] = new JsonObject { ["version"] = 2, ["address"] = host, ["port"] = port },
                        ["streamSettings"] = new JsonObject
                        {
                            ["network"] = "hysteria",
                            ["security"] = "tls",
                            ["tlsSettings"] = new JsonObject { ["serverName"] = sni, ["alpn"] = new JsonArray("h3") },
                            ["hysteriaSettings"] = new JsonObject { ["version"] = 2, ["auth"] = secret },
                        },
                    };
                default:
                    return null;
            }
        }
        catch
        {
            return null;
        }
    }

    /// <summary>A VLESS link with its own encryption inside (VLESS Encryption, not "none").</summary>
    internal static bool IsShielded(JsonObject o) =>
        (string?)o["protocol"] == "vless"
        && (string?)o["settings"]?["vnext"]?[0]?["users"]?[0]?["encryption"] is { } enc
        && enc.Length > 0 && enc != "none";

    private static bool IsTls(JsonObject o) => (string?)o["streamSettings"]?["security"] == "tls";

    private static (string Host, int Port, string Sni) Endpoint(JsonObject o)
    {
        var host = (string?)o["settings"]?["vnext"]?[0]?["address"] ?? (string?)o["settings"]?["servers"]?[0]?["address"] ?? "";
        var port = (int?)o["settings"]?["vnext"]?[0]?["port"] ?? (int?)o["settings"]?["servers"]?[0]?["port"] ?? 443;
        var sni = (string?)o["streamSettings"]?["tlsSettings"]?["serverName"] ?? host;
        return (host, port, sni);
    }

    /// <summary>
    /// For a network that re-signs TLS: accept exactly the certificate it showed (pinned by hash),
    /// which is safe only because the route authenticates the server with its own keys inside.
    /// XHTTP goes in short requests (packet-up), which inspecting proxies pass most reliably.
    /// </summary>
    internal static void ApplyShield(JsonObject o, IReadOnlyList<string> pins)
    {
        if (!IsShielded(o) || pins.Count == 0) return;
        if (o["streamSettings"]?["tlsSettings"] is JsonObject ts)
        {
            ts["pinnedPeerCertSha256"] = string.Join(",", pins);
            ts.Remove("alpn");
        }
        if (o["streamSettings"]?["xhttpSettings"] is JsonObject xs) xs["mode"] = "packet-up";
    }

    /// <summary>
    /// Splits the TLS ClientHello into small pieces with short pauses (Xray's finalmask
    /// "fragment"), so a filter that reads the server name from one packet misses it. Used only
    /// when the network check saw handshakes die after the ClientHello: it costs a few tens of
    /// milliseconds per new connection.
    /// </summary>
    internal static void ApplyFragment(JsonObject o)
    {
        if ((string?)o["protocol"] == "hysteria") return;
        if (o["streamSettings"] is not JsonObject ss) return;
        var sec = (string?)ss["security"];
        if (sec is not ("tls" or "reality")) return;
        ss["finalmask"] = new JsonObject
        {
            ["tcp"] = new JsonArray(new JsonObject
            {
                ["type"] = "fragment",
                ["settings"] = new JsonObject
                {
                    ["packets"] = "tlshello",
                    ["lengths"] = new JsonArray("5-10", "100-200"),
                    ["delays"] = new JsonArray("5-10"),
                },
            }),
        };
    }

    private static JsonObject? StreamSettings(Dictionary<string, string> q, string sni, string fp)
    {
        var type = Get(q, "type", "tcp").ToLowerInvariant();
        var stream = new JsonObject();
        switch (type)
        {
            case "tcp":
            case "raw":
                stream["network"] = "raw";
                break;
            case "xhttp":
                stream["network"] = "xhttp";
                stream["xhttpSettings"] = new JsonObject
                {
                    ["host"] = Get(q, "host", sni),
                    ["path"] = Get(q, "path", "/"),
                    ["mode"] = Get(q, "mode", "auto"),
                };
                break;
            case "ws":
                stream["network"] = "ws";
                stream["wsSettings"] = new JsonObject { ["path"] = Get(q, "path", "/"), ["host"] = Get(q, "host", sni) };
                break;
            default:
                return null;
        }
        switch (Get(q, "security", "").ToLowerInvariant())
        {
            case "reality":
            {
                var pbk = Get(q, "pbk", "");
                if (pbk.Length == 0) return null;
                var rs = new JsonObject
                {
                    ["serverName"] = sni,
                    ["fingerprint"] = fp,
                    ["password"] = pbk,
                    ["publicKey"] = pbk,
                    ["shortId"] = Get(q, "sid", ""),
                };
                var spx = Get(q, "spx", "");
                if (spx.Length > 0) rs["spiderX"] = spx;
                stream["security"] = "reality";
                stream["realitySettings"] = rs;
                break;
            }
            case "tls":
            {
                var ts = new JsonObject { ["serverName"] = sni, ["fingerprint"] = fp };
                var alpn = Get(q, "alpn", "");
                if (alpn.Length > 0)
                {
                    var arr = new JsonArray();
                    foreach (var a in alpn.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)) arr.Add(a);
                    ts["alpn"] = arr;
                }
                stream["security"] = "tls";
                stream["tlsSettings"] = ts;
                break;
            }
            default:
                return null; // never send these links in the clear
        }
        return stream;
    }

    private static Dictionary<string, string> Query(string raw)
    {
        var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var kv in raw.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var eq = kv.IndexOf('=');
            if (eq <= 0) continue;
            d[Uri.UnescapeDataString(kv[..eq])] = Uri.UnescapeDataString(kv[(eq + 1)..].Replace('+', ' '));
        }
        return d;
    }

    private static string Get(Dictionary<string, string> q, string key, string fallback) =>
        q.TryGetValue(key, out var v) && v.Length > 0 ? v : fallback;

    /// <summary>
    /// For CI: builds the configs for made-up links in every variant (proxy, TUN, behind a network
    /// proxy) and asks the bundled xray.exe to check each one (<c>xray run -test</c>). Writes one
    /// line per variant to <paramref name="outFile"/>: "name ok" or "name FAIL: reason".
    /// </summary>
    public static void SelfTest(string outFile)
    {
        var lines = new List<string> { "xray.exe present: " + Bundled + ", wintun.dll present: " + TunReady };
        var links = new[]
        {
            "vless://3f1e3a52-9c1d-4c55-8b3a-0d6f1b2c4e5f@203.0.113.10:443?encryption=none&flow=xtls-rprx-vision&security=reality&type=tcp&sni=www.example.com&fp=chrome&pbk=Z84J2IelR9ch3k8VtlVhhs5ycBUlXA7wHBWcBrjqnAw&sid=6ba85179e30d4fc2#R",
            "vless://3f1e3a52-9c1d-4c55-8b3a-0d6f1b2c4e5f@example.org:443?encryption=none&security=tls&type=xhttp&sni=example.org&fp=chrome&alpn=h2&host=example.org&path=%2Fa1b2&mode=packet-up#X",
            "trojan://3f1e3a52-9c1d-4c55-8b3a-0d6f1b2c4e5f@example.org:443?security=tls&type=ws&sni=example.org&fp=chrome&alpn=http%2F1.1&host=example.org&path=%2Fws#T",
            "hysteria2://3f1e3a52-9c1d-4c55-8b3a-0d6f1b2c4e5f@example.org:443?sni=example.org#H",
            // Shielded routes (VLESS Encryption inside TLS), as the panel hands them out.
            "vless://3f1e3a52-9c1d-4c55-8b3a-0d6f1b2c4e5f@example.org:443?encryption=mlkem768x25519plus.random.0rtt.Z84J2IelR9ch3k8VtlVhhs5ycBUlXA7wHBWcBrjqnAw&security=tls&type=xhttp&sni=example.org&fp=chrome&alpn=h2%2Chttp%2F1.1&host=example.org&path=%2Fe1&mode=packet-up#KX",
            "vless://3f1e3a52-9c1d-4c55-8b3a-0d6f1b2c4e5f@example.org:8443?encryption=mlkem768x25519plus.random.0rtt.Z84J2IelR9ch3k8VtlVhhs5ycBUlXA7wHBWcBrjqnAw&security=tls&type=ws&sni=example.org&fp=chrome&alpn=http%2F1.1&host=example.org&path=%2Fe2#KW",
            // REALITY with a name networks often leave alone, on the second port.
            "vless://3f1e3a52-9c1d-4c55-8b3a-0d6f1b2c4e5f@203.0.113.10:8443?encryption=none&flow=xtls-rprx-vision&security=reality&type=tcp&sni=github.com&fp=chrome&pbk=Z84J2IelR9ch3k8VtlVhhs5ycBUlXA7wHBWcBrjqnAw&sid=6ba85179e30d4fc2#RG",
        };
        List<JsonObject> Outs(bool viaProxy)
        {
            var list = new List<JsonObject>();
            for (var i = 0; i < links.Length; i++)
            {
                var o = ParseShareUri(links[i], "p" + i);
                if (o is null) { lines.Add($"link {i} FAIL: not parsed"); continue; }
                if (viaProxy)
                {
                    if ((string?)o["protocol"] == "hysteria") continue;
                    ViaUpstream(o);
                }
                list.Add(o);
            }
            return list;
        }
        var variants = new (string Name, string Config)[]
        {
            ("proxy", BuildConfig(Outs(false), 20801, 20802, false, null)),
            ("tun", BuildConfig(Outs(false), 20803, 20804, true, null)),
            ("network-proxy", BuildConfig(Outs(true), 20805, 20806, false, ("10.1.2.3", 8080))),
            ("single-link", BuildConfig(Outs(false).Take(1).ToList(), 20807, 20808, false, null)),
            ("inspecting-network", BuildConfig(Shielded(), 20809, 20810, false, null)),
            ("inspecting-network-tun", BuildConfig(Shielded(), 20811, 20812, true, null)),
            ("split-hello", BuildConfig(Split(), 20813, 20814, false, null)),
        };
        List<JsonObject> Split()
        {
            var list = Outs(false);
            foreach (var o in list) ApplyFragment(o);
            lines.Add($"routes with a split ClientHello: {list.Count(o => o["streamSettings"]?["finalmask"] is not null)} (expect 6)");
            return list;
        }
        List<JsonObject> Shielded()
        {
            var pins = new[] { new string('a', 64), new string('b', 64) };
            var list = Outs(false).Where(o => IsShielded(o) || (string?)o["protocol"] == "hysteria").ToList();
            foreach (var o in list) ApplyShield(o, pins);
            lines.Add($"shielded routes kept on an inspecting network: {list.Count} (expect 3)");
            return list;
        }
        // The route planner, on made-up network checks.
        var parsed = NetProbe.ParseLinks(links);
        string Kept(NetProbe.Result r, bool viaProxy) =>
            string.Join(",", NetProbe.PlanRoutes(parsed, r, viaProxy).Where(x => x.Kept).Select(x => x.Link.Name));
        List<NetProbe.PortResult> Ports(params int[] closed) => parsed.Where(l => l.Security != "quic")
            .Select(l => new NetProbe.PortResult(l.Host, l.Port, !closed.Contains(l.Port), 40, "")).Distinct().ToList();
        var mitm = new NetGuard.TlsView(true, true, new[] { new string('a', 64) }, "Okul", "test");
        var clean = new NetGuard.TlsView(true, false, Array.Empty<string>(), "Let's Encrypt", "test");
        void Expect(string name, string got, string want) =>
            lines.Add(got == want ? $"planner {name} ok" : $"planner {name} FAIL: got '{got}', want '{want}'");
        Expect("inspecting", Kept(new NetProbe.Result { Tls = mitm, UdpOk = false, RealityOk = false, Ports = Ports() }, false), "KX,KW");
        Expect("inspecting-8443-closed", Kept(new NetProbe.Result { Tls = mitm, UdpOk = false, Ports = Ports(8443) }, false), "KX");
        Expect("clean-first", Kept(new NetProbe.Result { Tls = clean, UdpOk = true, RealityOk = true, Ports = Ports() }, false).Split(',')[0], "R");
        Expect("reality-blocked-udp-closed", Kept(new NetProbe.Result { Tls = clean, UdpOk = false, RealityOk = false, Ports = Ports() }, false), "X,KX,T,KW");
        Expect("via-proxy-no-quic", Kept(new NetProbe.Result { Tls = clean, UdpOk = true, RealityOk = true, Ports = Ports() }, true).Contains('H') ? "H" : "", "");
        Expect("nothing-reachable", Kept(new NetProbe.Result { Tls = clean, UdpOk = false, Ports = Ports(443, 8443) }, false).Split(',').Length.ToString(), "7");
        var rg = parsed.First(l => l.Name == "RG");
        var sniOk = new Dictionary<string, bool> { [NetProbe.SniKey(rg)] = true };
        Expect("inspecting-clean-sni", Kept(new NetProbe.Result { Tls = mitm, UdpOk = false, RealityOk = false, SniChecks = sniOk, Ports = Ports(443) }, false), "RG,KW");
        Expect("learned-moves-down", Kept(new NetProbe.Result { Tls = clean, UdpOk = false, RealityOk = true, Ports = Ports(),
            Learned = new Dictionary<string, int> { ["R"] = 40, ["RG"] = 40 } }, false).Split(',')[0], "X");
        Expect("hello-blocked-keeps-reality", Kept(new NetProbe.Result { Tls = new NetGuard.TlsView(false, false, Array.Empty<string>(), "", "reset"),
            UdpOk = false, RealityOk = false, HelloBlocked = true, Ports = Ports() }, false).Split(',')[0], "R");
        Expect("hello-blocked-reality-kept", Kept(new NetProbe.Result { Tls = new NetGuard.TlsView(false, false, Array.Empty<string>(), "", "reset"),
            UdpOk = false, RealityOk = false, HelloBlocked = true, Ports = Ports() }, false).Contains("RG") ? "yes" : "no", "yes");
        lines.Add(KillSwitch.SelfTest());
        lines.Add("parse school proxy 'http=10.0.0.1:3128;https=10.0.0.1:3128': " + ParseProxyServer("http=10.0.0.1:3128;https=10.0.0.1:3128"));
        lines.Add("parse own proxy '127.0.0.1:9000' (expect empty): " + ParseProxyServer("127.0.0.1:9000"));
        foreach (var (name, config) in variants)
        {
            try
            {
                var psi = new ProcessStartInfo(ExePath)
                {
                    UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = Folder,
                    RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true,
                };
                foreach (var a in new[] { "run", "-test", "-format", "json", "-config", "stdin:" }) psi.ArgumentList.Add(a);
                psi.Environment["XRAY_LOCATION_ASSET"] = Folder;
                using var p = Process.Start(psi)!;
                p.StandardInput.Write(config);
                p.StandardInput.Close();
                var outText = p.StandardOutput.ReadToEndAsync();
                var errText = p.StandardError.ReadToEndAsync();
                if (!p.WaitForExit(30000)) { p.Kill(true); lines.Add($"{name} FAIL: timeout"); continue; }
                var all = (outText.Result + errText.Result).Replace("\r", "").Trim();
                lines.Add(p.ExitCode == 0 ? $"{name} ok" : $"{name} FAIL ({p.ExitCode}): {all}");
            }
            catch (Exception e)
            {
                lines.Add($"{name} FAIL: {e.Message}");
            }
        }
        try { File.WriteAllLines(outFile, lines); } catch { }
    }

    // ------------------------------------------------------------------ the network's own proxy

    /// <summary>
    /// The proxy Windows was told to use before we connected (a school or office proxy), if any.
    /// Our own 127.0.0.1 entry from an earlier run doesn't count.
    /// </summary>
    internal static (string Host, int Port)? SchoolProxy()
    {
        var found = ManualProxy() ?? AutoProxy();
        if (found is not null) Remembered = found;
        return found;
    }

    internal static string HostPort((string Host, int Port) p) =>
        (p.Host.Contains(':') ? "[" + p.Host + "]" : p.Host) + ":" + p.Port.ToString(CultureInfo.InvariantCulture);

    /// <summary>The last network proxy seen, for calls made while our own entry is in the setting.</summary>
    internal static (string Host, int Port)? Remembered { get; private set; }

    private static (string Host, int Port)? ManualProxy()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
            if (key?.GetValue("ProxyEnable") is not int on || on == 0) return null;
            var server = key.GetValue("ProxyServer") as string ?? "";
            return ParseProxyServer(server);
        }
        catch
        {
            return null;
        }
    }

    /// <summary>
    /// A proxy that a PAC script or WPAD hands out (schools often configure it that way), as
    /// Windows itself would pick it for an https site.
    /// </summary>
    private static (string Host, int Port)? AutoProxy()
    {
        try
        {
            var target = new Uri("https://www.google.com/");
            var system = HttpClient.DefaultProxy;
            if (system.IsBypassed(target)) return null;
            var p = system.GetProxy(target);
            if (p is null || p.Host.Equals(target.Host, StringComparison.OrdinalIgnoreCase)) return null;
            return ParseProxyServer($"{p.Host}:{p.Port}");
        }
        catch
        {
            return null;
        }
    }

    internal static (string Host, int Port)? ParseProxyServer(string server)
    {
        // "host:port", or per scheme: "http=host:port;https=host:port;socks=host:port".
        string pick = server.Trim();
        if (pick.Contains('='))
        {
            var parts = pick.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            pick = parts.FirstOrDefault(p => p.StartsWith("https=", StringComparison.OrdinalIgnoreCase))
                   ?? parts.FirstOrDefault(p => p.StartsWith("http=", StringComparison.OrdinalIgnoreCase))
                   ?? "";
            pick = pick.Length > 0 ? pick[(pick.IndexOf('=') + 1)..] : "";
        }
        if (pick.StartsWith("http://", StringComparison.OrdinalIgnoreCase)) pick = pick[7..];
        pick = pick.TrimEnd('/');
        var colon = pick.LastIndexOf(':');
        if (colon <= 0 || !int.TryParse(pick[(colon + 1)..], out var port) || port is <= 0 or > 65535) return null;
        var host = pick[..colon].Trim('[', ']');
        if (host.Length == 0) return null;
        if (host is "localhost" || (IPAddress.TryParse(host, out var ip) && IPAddress.IsLoopback(ip))) return null;
        return (host, port);
    }

    // ------------------------------------------------------------------ helpers

    private static int FreePort()
    {
        try
        {
            var l = new TcpListener(IPAddress.Loopback, 0);
            l.Start();
            var port = ((IPEndPoint)l.LocalEndpoint).Port;
            l.Stop();
            return port;
        }
        catch
        {
            return 0;
        }
    }

    private static bool PortOpen(int port)
    {
        try
        {
            using var c = new TcpClient();
            return c.ConnectAsync(IPAddress.Loopback, port).Wait(300) && c.Connected;
        }
        catch
        {
            return false;
        }
    }

    private static bool Probe(int httpPort, int timeoutMs = 8000)
    {
        try
        {
            using var handler = new HttpClientHandler
            {
                Proxy = new WebProxy($"http://127.0.0.1:{httpPort}"),
                UseProxy = true,
            };
            using var client = new HttpClient(handler) { Timeout = TimeSpan.FromMilliseconds(timeoutMs) };
            using var resp = client.GetAsync(ProbeUrl).GetAwaiter().GetResult();
            return resp.StatusCode is HttpStatusCode.NoContent or HttpStatusCode.OK;
        }
        catch
        {
            return false;
        }
    }

    private static string Txt(string tr, string en) =>
        CultureInfo.CurrentUICulture.TwoLetterISOLanguageName == "tr" ? tr : en;

    // ------------------------------------------------------------------ job object

    private const int JobObjectExtendedLimitInformation = 9;
    private const uint JobObjectLimitKillOnJobClose = 0x2000;

    [StructLayout(LayoutKind.Sequential)]
    private struct JobBasicLimit
    {
        public long PerProcessUserTimeLimit;
        public long PerJobUserTimeLimit;
        public uint LimitFlags;
        public UIntPtr MinimumWorkingSetSize;
        public UIntPtr MaximumWorkingSetSize;
        public uint ActiveProcessLimit;
        public UIntPtr Affinity;
        public uint PriorityClass;
        public uint SchedulingClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IoCounters
    {
        public ulong A, B, C, D, E, F;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct JobExtendedLimit
    {
        public JobBasicLimit Basic;
        public IoCounters Io;
        public UIntPtr ProcessMemoryLimit;
        public UIntPtr JobMemoryLimit;
        public UIntPtr PeakProcessMemoryUsed;
        public UIntPtr PeakJobMemoryUsed;
    }

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr CreateJobObject(IntPtr attributes, string? name);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetInformationJobObject(IntPtr job, int infoClass, ref JobExtendedLimit info, uint length);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);

    /// <summary>Puts xray.exe in a job that Windows closes with the app, so it never keeps running alone.</summary>
    private static void AttachToJob(Process p)
    {
        try
        {
            if (_job == IntPtr.Zero)
            {
                var job = CreateJobObject(IntPtr.Zero, null);
                if (job == IntPtr.Zero) return;
                var info = new JobExtendedLimit { Basic = new JobBasicLimit { LimitFlags = JobObjectLimitKillOnJobClose } };
                if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation, ref info, (uint)Marshal.SizeOf<JobExtendedLimit>()))
                {
                    Log.Write("xray: job limits not set: " + Marshal.GetLastWin32Error());
                }
                _job = job;
            }
            if (!AssignProcessToJobObject(_job, p.Handle)) Log.Write("xray: not in job: " + Marshal.GetLastWin32Error());
        }
        catch (Exception e)
        {
            Log.Write("xray: job failed: " + e.Message);
        }
    }
}
