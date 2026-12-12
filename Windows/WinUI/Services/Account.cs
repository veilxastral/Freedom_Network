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

    /// <summary>The internal "max" tier (owner accounts) counts as Pro; Max is no longer sold.</summary>
    public bool HasPro => Tier is "pro" or "max";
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

    /// <summary>The Pro tunnel ticket and its backups, or null with LastError set.</summary>
    public static async Task<(string Primary, string Failover)?> ProvisionAsync()
    {
        LastError = "";
        var r = await AuthedAsync(token => CloudApi.PostAsync("/v1/tunnel/provision", new { }, token));
        if (r is null)
        {
            LastError = Loc.Get("SessionEnded");
            return null;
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
        if (primary.Length == 0)
        {
            LastError = Loc.Get("NoTicket");
            return null;
        }
        return (primary, failover);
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
        Raise();
    }

    private static void Raise()
    {
        try { Changed?.Invoke(); }
        catch (Exception e) { Log.Write("account listener failed: " + e.Message); }
    }
}
