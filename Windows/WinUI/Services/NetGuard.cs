using System.Globalization;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;

namespace FreedomNetwork.Services;

/// <summary>
/// Looks at what the network does to an HTTPS connection before the tunnel starts.
///
/// Many school and office networks (the MEB network among them) open every HTTPS connection
/// with their own certificate and read it ("TLS inspection"). Behind such a firewall REALITY can
/// never work, and plain TLS routes either fail on the certificate or, worse, show the firewall
/// their password. The shielded routes carry their own end-to-end encryption inside (VLESS
/// Encryption, X25519 + ML-KEM-768), so for them the firewall's certificate only has to be
/// accepted, and that is done by pinning exactly the certificate seen here.
/// </summary>
internal static partial class NetGuard
{
    public sealed record TlsView(bool Reached, bool Intercepted, IReadOnlyList<string> Pins, string Issuer, string Detail);

    // Certificate authorities that sign public web sites. A leaf from anything else, or one
    // Windows doesn't trust, means somebody between us and the server re-signed the connection.
    private static readonly string[] PublicIssuers =
    {
        "Let's Encrypt", "Google Trust Services", "DigiCert", "Sectigo", "COMODO", "Comodo",
        "GlobalSign", "ZeroSSL", "Amazon", "Microsoft Corporation", "Cloudflare", "Entrust",
        "GoDaddy", "Starfield", "Buypass", "SSL Corporation", "IdenTrust", "Apple Inc.",
        "Certainly", "Actalis", "HARICA", "Hellenic Academic", "QuoVadis", "Thawte", "GeoTrust",
        "RapidSSL", "Network Solutions", "Trustwave", "SecureTrust", "Certum", "Asseco",
    };

    /// <summary>
    /// Opens TLS to <paramref name="host"/> (directly, or through the network's proxy) and reports
    /// whether the certificate that came back is the real one. Never sends anything after the
    /// handshake. Blocking, a few seconds at most.
    /// </summary>
    public static TlsView Inspect(string host, int port, string sni, (string Host, int Port)? upstream, int timeoutMs = 6000)
    {
        X509Certificate2? leaf = null;
        var pins = new List<string>();
        var policy = SslPolicyErrors.None;
        try
        {
            using var tcp = new TcpClient();
            var target = upstream ?? (host, port);
            if (!tcp.ConnectAsync(target.Host, target.Port).Wait(timeoutMs) || !tcp.Connected)
                return new TlsView(false, false, pins, "", "no TCP connection");
            var net = tcp.GetStream();
            net.ReadTimeout = timeoutMs;
            net.WriteTimeout = timeoutMs;
            if (upstream is not null && !ProxyConnect(net, host, port, out var why))
                return new TlsView(false, false, pins, "", why);

            using var ssl = new SslStream(net, false, (_, cert, chain, errors) =>
            {
                policy = errors;
                if (cert is not null)
                {
                    leaf = new X509Certificate2(cert);
                    pins.Add(Sha256Hex(leaf.RawData));
                }
                if (chain is not null)
                {
                    foreach (var el in chain.ChainElements)
                    {
                        var h = Sha256Hex(el.Certificate.RawData);
                        if (!pins.Contains(h)) pins.Add(h);
                    }
                }
                return true; // only looking, nothing is sent over this connection
            });
            var opts = new SslClientAuthenticationOptions
            {
                TargetHost = sni,
                ApplicationProtocols = new List<SslApplicationProtocol> { SslApplicationProtocol.Http11 },
                EnabledSslProtocols = SslProtocols.None,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
            };
            if (!ssl.AuthenticateAsClientAsync(opts).Wait(timeoutMs) || leaf is null)
                return new TlsView(false, false, pins, "", "no TLS answer");

            var issuer = IssuerOrg(leaf);
            var known = PublicIssuers.Any(p => issuer.Contains(p, StringComparison.OrdinalIgnoreCase));
            var intercepted = policy != SslPolicyErrors.None || !known;
            return new TlsView(true, intercepted, pins, issuer,
                intercepted ? $"certificate from '{issuer}' ({policy})" : $"real certificate ({issuer})");
        }
        catch (Exception e)
        {
            var inner = e is AggregateException a ? a.InnerException ?? e : e;
            return leaf is null
                ? new TlsView(false, false, pins, "", inner.GetType().Name + ": " + inner.Message)
                : new TlsView(true, true, pins, IssuerOrg(leaf), "handshake broke after the certificate: " + inner.Message);
        }
    }

    /// <summary>The CONNECT step of an HTTP proxy, read byte by byte so TLS starts cleanly.</summary>
    internal static bool ProxyConnect(NetworkStream net, string host, int port, out string why)
    {
        var hp = (host.Contains(':') ? "[" + host + "]" : host) + ":" + port.ToString(CultureInfo.InvariantCulture);
        var req = Encoding.ASCII.GetBytes($"CONNECT {hp} HTTP/1.1\r\nHost: {hp}\r\nProxy-Connection: keep-alive\r\n\r\n");
        net.Write(req, 0, req.Length);
        var head = new StringBuilder();
        while (!head.ToString().EndsWith("\r\n\r\n", StringComparison.Ordinal))
        {
            var b = net.ReadByte();
            if (b < 0 || head.Length > 16384)
            {
                why = "network proxy closed the connection";
                return false;
            }
            head.Append((char)b);
        }
        var status = head.ToString().Split(' ', 3);
        if (status.Length > 1 && status[1].StartsWith('2'))
        {
            why = "";
            return true;
        }
        why = "network proxy refused: " + head.ToString().Split('\r')[0];
        return false;
    }

    private static string IssuerOrg(X509Certificate2 cert)
    {
        var m = OrgRegex().Match(cert.Issuer);
        var org = m.Success ? m.Groups[1].Value.Trim('"', ' ') : "";
        return org.Length > 0 ? org : cert.GetNameInfo(X509NameType.SimpleName, true);
    }

    private static string Sha256Hex(byte[] raw) => Convert.ToHexString(SHA256.HashData(raw)).ToLowerInvariant();

    [GeneratedRegex(@"(?:^|,\s*)O=(""[^""]*""|[^,]*)")]
    private static partial Regex OrgRegex();
}
