using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

namespace FreedomNetwork.Services;

/// <summary>
/// Google sign-in the way Google asks desktop apps to do it: the user signs in in their own browser,
/// Google sends the browser back to a one-time port on this computer (loopback), and the app swaps the
/// code for an ID token with PKCE. The app never sees the Google password.
/// </summary>
internal static class GoogleSignIn
{
    public static bool Configured =>
        BuildConfig.GoogleDesktopClientId.EndsWith(".apps.googleusercontent.com", StringComparison.Ordinal)
        && BuildConfig.GoogleDesktopClientSecret.Length > 0;

    /// <summary>Returns Google's ID token, or null with a reason the page can show.</summary>
    public static async Task<(string? IdToken, string Error)> GetIdTokenAsync(CancellationToken cancel)
    {
        if (!Configured) return (null, Loc.Get("GoogleNotSetUp"));

        var verifier = Base64Url(RandomNumberGenerator.GetBytes(32));
        var challenge = Base64Url(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));
        var state = Base64Url(RandomNumberGenerator.GetBytes(16));

        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var redirect = $"http://127.0.0.1:{port}/";

        var url = "https://accounts.google.com/o/oauth2/v2/auth"
            + "?client_id=" + Uri.EscapeDataString(BuildConfig.GoogleDesktopClientId)
            + "&redirect_uri=" + Uri.EscapeDataString(redirect)
            + "&response_type=code"
            + "&scope=" + Uri.EscapeDataString("openid email")
            + "&code_challenge=" + challenge
            + "&code_challenge_method=S256"
            + "&state=" + state
            + "&prompt=select_account";

        try
        {
            Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
        }
        catch (Exception e)
        {
            Log.Write("browser did not open: " + e.Message);
            return (null, Loc.Get("BrowserFailed"));
        }

        string? code;
        using (var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancel))
        {
            timeout.CancelAfter(TimeSpan.FromMinutes(5));
            try
            {
                code = await WaitForCodeAsync(listener, state, timeout.Token);
            }
            catch (OperationCanceledException)
            {
                return (null, Loc.Get("SignInCancelled"));
            }
        }
        if (code is null) return (null, Loc.Get("SignInCancelled"));

        using var http = new HttpClient(new SocketsHttpHandler { UseProxy = false }) { Timeout = TimeSpan.FromSeconds(20) };
        try
        {
            using var resp = await http.PostAsync("https://oauth2.googleapis.com/token", new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["code"] = code,
                ["client_id"] = BuildConfig.GoogleDesktopClientId,
                ["client_secret"] = BuildConfig.GoogleDesktopClientSecret,
                ["redirect_uri"] = redirect,
                ["grant_type"] = "authorization_code",
                ["code_verifier"] = verifier,
            }), cancel);
            var json = JsonNode.Parse(await resp.Content.ReadAsStringAsync(cancel));
            var idToken = json?["id_token"]?.GetValue<string>();
            if (!resp.IsSuccessStatusCode || string.IsNullOrEmpty(idToken))
            {
                Log.Write($"google token exchange failed: {(int)resp.StatusCode} {json?["error"]}");
                return (null, Loc.Get("GoogleFailed"));
            }
            return (idToken, "");
        }
        catch (Exception e)
        {
            Log.Write("google token exchange failed: " + e.Message);
            return (null, Loc.Get("NetworkError"));
        }
    }

    /// <summary>Waits for the browser to come back to the loopback port and answers it with a short page.</summary>
    private static async Task<string?> WaitForCodeAsync(TcpListener listener, string state, CancellationToken cancel)
    {
        while (true)
        {
            using var client = await listener.AcceptTcpClientAsync(cancel);
            using var stream = client.GetStream();
            using var reader = new StreamReader(stream, Encoding.ASCII, false, 4096, leaveOpen: true);
            var requestLine = await reader.ReadLineAsync(cancel) ?? "";
            // "GET /?state=...&code=... HTTP/1.1"
            var parts = requestLine.Split(' ');
            if (parts.Length < 2 || parts[0] != "GET")
            {
                await RespondAsync(stream, 400, "", cancel);
                continue;
            }
            var query = parts[1].Contains('?') ? parts[1][(parts[1].IndexOf('?') + 1)..] : "";
            var values = query.Split('&', StringSplitOptions.RemoveEmptyEntries)
                .Select(p => p.Split('=', 2))
                .ToDictionary(p => Uri.UnescapeDataString(p[0]), p => p.Length > 1 ? Uri.UnescapeDataString(p[1].Replace('+', ' ')) : "");

            if (!values.ContainsKey("state") && !values.ContainsKey("code") && !values.ContainsKey("error"))
            {
                // A browser's extra request, like the favicon.
                await RespondAsync(stream, 404, "", cancel);
                continue;
            }
            var ok = values.TryGetValue("state", out var s) && s == state && values.TryGetValue("code", out var code) && code.Length > 0;
            await RespondAsync(stream, 200, Page(ok), cancel);
            return ok ? values["code"] : null;
        }
    }

    private static async Task RespondAsync(Stream stream, int status, string html, CancellationToken cancel)
    {
        var body = Encoding.UTF8.GetBytes(html);
        var head = Encoding.ASCII.GetBytes(
            $"HTTP/1.1 {status} {(status == 200 ? "OK" : "Not Found")}\r\nContent-Type: text/html; charset=utf-8\r\n" +
            $"Content-Length: {body.Length}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n");
        await stream.WriteAsync(head, cancel);
        await stream.WriteAsync(body, cancel);
        await stream.FlushAsync(cancel);
    }

    private static string Page(bool ok)
    {
        var title = WebUtility.HtmlEncode(Loc.Get(ok ? "BrowserDoneTitle" : "BrowserFailTitle"));
        var text = WebUtility.HtmlEncode(Loc.Get(ok ? "BrowserDoneText" : "BrowserFailText"));
        return "<!doctype html><html><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\">" +
               "<title>Freedom Network</title><style>body{margin:0;height:100vh;display:grid;place-items:center;" +
               "background:#0E0F11;color:#F3F3F1;font:16px 'Segoe UI',system-ui,sans-serif}main{text-align:center;max-width:420px;padding:24px}" +
               "h1{font-size:22px;font-weight:600;margin:0 0 8px}p{color:#A1A5AD;margin:0}i{display:inline-block;width:12px;height:12px;" +
               $"border-radius:50%;background:{(ok ? "#3DD68C" : "#E5484D")};margin-bottom:16px}}</style></head><body><main><i></i>" +
               $"<h1>{title}</h1><p>{text}</p></main></body></html>";
    }

    private static string Base64Url(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
