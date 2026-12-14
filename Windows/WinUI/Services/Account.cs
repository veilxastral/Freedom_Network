using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace FreedomNetwork.Services;

/// <summary>The signed-in Freedom Cloud account on this computer.</summary>
public sealed class Session
{
    public string AccessToken { get; set; } = "";
    public string RefreshToken { get; set; } = "";
    public string Email { get; set; } = "";
    public string Tier { get; set; } = "free";
    public long ExpiresAt { get; set; }

    /// <summary>The owner's account; shows the admin tab. The server checks every admin call itself.</summary>
    public bool IsAdmin { get; set; }

    /// <summary>The internal "max" tier (owner accounts) counts as Pro; Max is no longer sold.</summary>
    public bool HasPro => Tier is "pro" or "max";
}

/// <summary>A code this computer shows until a phone approves it (see "Sign in on a computer" on Android).</summary>
public sealed record LinkTicket(string Code, string Poll, int ExpiresIn, int Interval);

public enum LinkState
{
    Waiting,
    SignedIn,
    Expired,
    Failed,
}

public enum SignInOutcome
{
    SignedIn,
    NeedsCode,
    WrongCode,
    Failed,
}

/// <summary>
/// Sign-in, the session (kept with DPAPI in %LOCALAPPDATA%\FreedomNetwork\session.bin), refresh,
/// and the Pro tunnel ticket. Access tokens last 15 minutes, so every call refreshes once on a 401.
/// </summary>
internal static class Account
{
    private const string FileName = "session.bin";
    private static readonly SemaphoreSlim RefreshGate = new(1, 1);
    private static string? _pendingIdToken;

    public static Session? Current { get; private set; } = Load();

    public static event Action? Changed;

    /// <summary>The panel owner's address (server: SUPERADMIN_EMAIL).</summary>
    public const string OwnerEmail = "eaquelxonline@gmail.com";

    public static string LastError { get; private set; } = "";

    /// <summary>Google in the browser, then Freedom Cloud. With 2-step verification, call again with the code.</summary>
    public static async Task<SignInOutcome> SignInWithGoogleAsync(string? totpCode, CancellationToken cancel)
    {
        LastError = "";
        string idToken;
        if (totpCode is not null && _pendingIdToken is not null)
        {
            idToken = _pendingIdToken;
        }
        else
        {
            var (token, error) = await GoogleSignIn.GetIdTokenAsync(cancel);
            if (token is null)
            {
                LastError = error;
                return SignInOutcome.Failed;
            }
            idToken = token;
        }

        var body = new Dictionary<string, object?>
        {
            ["id_token"] = idToken,
            ["device_name"] = $"{Environment.MachineName} · Windows",
            ["device_key"] = DeviceKey.PublicKeyBase64,
        };
        if (totpCode is not null) body["totp_code"] = totpCode.Trim();

        var r = await CloudApi.PostAsync("/v1/auth/google", body);
        if (!r.Ok)
        {
            if (r.Flag("totp_required"))
            {
                _pendingIdToken = idToken;
                LastError = r.Error;
                return r.Flag("totp_invalid") ? SignInOutcome.WrongCode : SignInOutcome.NeedsCode;
            }
            _pendingIdToken = null;
            LastError = r.Error;
            return SignInOutcome.Failed;
        }

        _pendingIdToken = null;
        Save(FromAuthResponse(r.Body, null));
        return SignInOutcome.SignedIn;
    }

    /// <summary>Asks the server for a short code to type on the phone.</summary>
    public static async Task<LinkTicket?> LinkStartAsync()
    {
        LastError = "";
        var r = await CloudApi.PostAsync("/v1/auth/link/start", new Dictionary<string, object?>
        {
            ["device_name"] = $"{Environment.MachineName} · Windows",
            ["device_key"] = DeviceKey.PublicKeyBase64,
        });
        var code = r.Body?["code"]?.GetValue<string>() ?? "";
        var poll = r.Body?["poll"]?.GetValue<string>() ?? "";
        if (!r.Ok || code.Length == 0 || poll.Length == 0)
        {
            LastError = r.Error.Length > 0 ? r.Error : Loc.Get("NetworkError");
            return null;
        }
        var expires = r.Body?["expires_in"] is JsonValue e && e.TryGetValue<int>(out var ex) ? ex : 300;
        var interval = r.Body?["interval"] is JsonValue i && i.TryGetValue<int>(out var iv) ? iv : 3;
        return new LinkTicket(code, poll, expires, Math.Clamp(interval, 2, 10));
    }

    /// <summary>Asks once whether the phone approved. On approval the session is saved here.</summary>
    public static async Task<LinkState> LinkPollAsync(string poll)
    {
        var r = await CloudApi.PostAsync("/v1/auth/link/poll", new Dictionary<string, object?> { ["poll"] = poll });
        if (r.Status == HttpStatusCode.Accepted) return LinkState.Waiting;
        if (r.Ok && r.Body?["access_token"] is not null)
        {
            Save(FromAuthResponse(r.Body, null));
            return LinkState.SignedIn;
        }
        if (r.Status == 0) return LinkState.Waiting; // a network blip; try again on the next tick
        LastError = r.Error;
        return r.Status == HttpStatusCode.Gone ? LinkState.Expired : LinkState.Failed;
    }

    public static Task LinkCancelAsync(string poll) =>
        CloudApi.PostAsync("/v1/auth/link/cancel", new Dictionary<string, object?> { ["poll"] = poll });

    /// <summary>A GET with this session (admin screen). Null when signed out.</summary>
    public static Task<ApiResult?> GetAsync(string path) => AuthedAsync(token => CloudApi.GetAsync(path, token));

    /// <summary>A POST with this session (admin screen). Null when signed out.</summary>
    public static Task<ApiResult?> PostAsync(string path, object body) =>
        AuthedAsync(token => CloudApi.PostAsync(path, body, token));

    public static async Task SignOutAsync()
    {
        var s = Current;
        if (s is not null && s.RefreshToken.Length > 0)
            await CloudApi.PostAsync("/v1/auth/logout", new { refresh_token = s.RefreshToken });
        Clear();
    }

    /// <summary>Reads the account again (plan, expiry). Returns false when the session is gone.</summary>
    public static async Task<bool> RefreshProfileAsync()
    {
        var r = await AuthedAsync(token => CloudApi.GetAsync("/v1/account/me", token));
        if (r is null) return false;
        if (r.Ok && Current is not null)
        {
            ApplyProfile(Current, r.Body);
            Save(Current);
        }
        return true;
    }

    /// <summary>
    /// The Pro tunnel ticket, or null with LastError set: the old freedom:// route and its backup,
    /// and this device's own Xray links (REALITY, XHTTP, Trojan, Hysteria2; best first) when the
    /// server hands them out.
    /// </summary>
    public static async Task<TunnelTicket?> ProvisionAsync()
    {
        LastError = "";
        var r = await AuthedAsync(token => CloudApi.PostAsync("/v1/tunnel/provision", new { }, token));
        if (r is null)
        {
            LastError = Loc.Get("SessionEnded");
            return null;
        }
        if (r.Status == 0 && LoadTicket() is { } kept)
        {
            // The account server was out of reach (a school network that opens HTTPS with its own
            // certificate, or blocks the address). The links from the last good provision still
            // work: Xray then goes through the routes that survive such a network.
            Log.Write("provision unreachable, using the saved links");
            return kept;
        }
        if (!r.Ok)
        {
            LastError = r.Error;
            return null;
        }
        var primary = r.Body?["primary_uri"]?.GetValue<string>() ?? "";
        var failover = r.Body?["fallback_uris"] is JsonArray arr && arr.Count > 0 ? arr[0]?.GetValue<string>() ?? "" : "";
        if (Current is not null && r.Body?["tier"]?.GetValue<string>() is string tier)
        {
            Current.Tier = tier;
            Save(Current);
        }
        var xray = new List<string>();
        if (r.Body?["xray_uris"] is JsonArray links)
        {
            foreach (var l in links)
            {
                var u = l?.GetValue<string>()?.Trim() ?? "";
                if (u.StartsWith("vless://", StringComparison.OrdinalIgnoreCase)
                    || u.StartsWith("trojan://", StringComparison.OrdinalIgnoreCase)
                    || u.StartsWith("hysteria2://", StringComparison.OrdinalIgnoreCase))
                {
                    xray.Add(u);
                }
                if (xray.Count == 24) break;
            }
        }
        if (primary.Length == 0 && xray.Count == 0)
        {
            LastError = Loc.Get("NoTicket");
            return null;
        }
        var ticket = new TunnelTicket(primary, failover, xray);
        SaveTicket(ticket);
        return ticket;
    }

    private const string TicketFile = "tunnel-links.bin";

    /// <summary>Keeps the last tunnel links, encrypted for this Windows user (DPAPI).</summary>
    private static void SaveTicket(TunnelTicket t)
    {
        try
        {
            var o = new JsonObject
            {
                ["account"] = Current?.Email ?? "",
                ["primary"] = t.Primary,
                ["failover"] = t.Failover,
                ["xray"] = new JsonArray(t.XrayUris.Select(u => (JsonNode?)JsonValue.Create(u)).ToArray()),
            };
            SecureStore.Write(TicketFile, Encoding.UTF8.GetBytes(o.ToJsonString()));
        }
        catch (Exception e) { Log.Write("tunnel links not saved: " + e.Message); }
    }

    private static TunnelTicket? LoadTicket()
    {
        try
        {
            var raw = SecureStore.Read(TicketFile);
            if (raw is null || Current is null) return null;
            var o = JsonNode.Parse(Encoding.UTF8.GetString(raw));
            if ((o?["account"]?.GetValue<string>() ?? "") != (Current.Email ?? "")) return null;
            var xray = (o?["xray"] as JsonArray)?.Select(n => n?.GetValue<string>() ?? "").Where(u => u.Length > 0).ToList() ?? [];
            var primary = o?["primary"]?.GetValue<string>() ?? "";
            if (xray.Count == 0 && primary.Length == 0) return null;
            return new TunnelTicket(primary, o?["failover"]?.GetValue<string>() ?? "", xray);
        }
        catch
        {
            return null;
        }
    }

    /// <summary>Runs a call with the access token; on a 401, refreshes once and runs it again. Null = signed out.</summary>
    private static async Task<ApiResult?> AuthedAsync(Func<string, Task<ApiResult>> call)
    {
        var s = Current;
        if (s is null) return null;
        var r = await call(s.AccessToken);
        if (r.Status != HttpStatusCode.Unauthorized) return r;
        if (!await RefreshAsync()) return null;
        return Current is null ? null : await call(Current.AccessToken);
    }

    private static async Task<bool> RefreshAsync()
    {
        await RefreshGate.WaitAsync();
        try
        {
            var s = Current;
            if (s is null) return false;
            var (proof, ts) = DeviceKey.SignRefresh(s.RefreshToken);
            var r = await CloudApi.PostAsync("/v1/auth/refresh", new
            {
                refresh_token = s.RefreshToken,
                device_key = DeviceKey.PublicKeyBase64,
                device_proof = proof,
                device_ts = ts,
            });
            if (r.Ok)
            {
                Save(FromAuthResponse(r.Body, s));
                return true;
            }
            if (r.Status is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden)
            {
                Log.Write("session ended on refresh: " + r.Error);
                Clear();
            }
            return false;
        }
        finally
        {
            RefreshGate.Release();
        }
    }

    private static Session FromAuthResponse(JsonNode? body, Session? previous)
    {
        var s = new Session
        {
            AccessToken = body?["access_token"]?.GetValue<string>() ?? "",
            RefreshToken = body?["refresh_token"]?.GetValue<string>() ?? previous?.RefreshToken ?? "",
            Email = previous?.Email ?? "",
            Tier = previous?.Tier ?? "free",
            ExpiresAt = previous?.ExpiresAt ?? 0,
            IsAdmin = previous?.IsAdmin ?? false,
        };
        ApplyProfile(s, body?["user"]);
        return s;
    }

    private static void ApplyProfile(Session s, JsonNode? user)
    {
        if (user is null) return;
        if (user["email"]?.GetValue<string>() is string email) s.Email = email;
        if (user["tier"]?.GetValue<string>() is string tier) s.Tier = tier;
        if (user["expires_at"] is JsonValue v && v.TryGetValue<long>(out var exp)) s.ExpiresAt = exp;
        // Same rule as the server's panel check: only the owner's account sees the admin tab.
        // ("is_admin" is the server's panel-owner check.)
        s.IsAdmin = user["is_admin"]?.GetValueKind() == JsonValueKind.True
            && string.Equals(s.Email, OwnerEmail, StringComparison.OrdinalIgnoreCase);
    }

    private static Session? Load()
    {
        var bytes = SecureStore.Read(FileName);
        if (bytes is null) return null;
        try
        {
            var s = JsonSerializer.Deserialize<Session>(bytes);
            return s is { RefreshToken.Length: > 0 } ? s : null;
        }
        catch (Exception e)
        {
            Log.Write("session unreadable: " + e.Message);
            return null;
        }
    }

    private static void Save(Session s)
    {
        Current = s;
        try { SecureStore.Write(FileName, Encoding.UTF8.GetBytes(JsonSerializer.Serialize(s))); }
        catch (Exception e) { Log.Write("session save failed: " + e.Message); }
        Raise();
    }

    private static void Clear()
    {
        Current = null;
        _pendingIdToken = null;
        SecureStore.Delete(FileName);
        SecureStore.Delete(TicketFile);
        Raise();
    }

    private static void Raise()
    {
        try { Changed?.Invoke(); }
        catch (Exception e) { Log.Write("account listener failed: " + e.Message); }
    }
}

/// <summary>What /v1/tunnel/provision hands this device.</summary>
public sealed record TunnelTicket(string Primary, string Failover, IReadOnlyList<string> XrayUris);
