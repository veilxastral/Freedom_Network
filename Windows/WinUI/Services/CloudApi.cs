using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace FreedomNetwork.Services;

/// <summary>An answer from Freedom Cloud: the JSON body, or the server's own error text.</summary>
public sealed record ApiResult(HttpStatusCode Status, JsonNode? Body, string Error)
{
    public bool Ok => (int)Status is >= 200 and < 300;
    public bool Flag(string name) => Body?[name]?.GetValueKind() == JsonValueKind.True;
}

/// <summary>Freedom Cloud's HTTPS API (Native/Server/src/api.rs), the same endpoints the Android app uses.</summary>
internal static class CloudApi
{
    public const string BaseUrl = "https://freedom.eaquel.blahaj.tr";

    private static readonly HttpClient Http = new(new SocketsHttpHandler
    {
        PooledConnectionLifetime = TimeSpan.FromMinutes(5),
        // Freedom Cloud must stay reachable while the app has pointed Windows' proxy at itself.
        UseProxy = false,
    })
    {
        BaseAddress = new Uri(BaseUrl),
        Timeout = TimeSpan.FromSeconds(20),
    };

    static CloudApi()
    {
        Http.DefaultRequestHeaders.UserAgent.ParseAdd("FreedomNetwork-Windows/1.0");
    }

    public static Task<ApiResult> PostAsync(string path, object body, string? bearer = null) =>
        SendAsync(HttpMethod.Post, path, body, bearer);

    public static Task<ApiResult> GetAsync(string path, string bearer) =>
        SendAsync(HttpMethod.Get, path, null, bearer);

    private static async Task<ApiResult> SendAsync(HttpMethod method, string path, object? body, string? bearer)
    {
        try
        {
            using var req = new HttpRequestMessage(method, path);
            if (bearer is not null) req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer);
            if (body is not null)
                req.Content = new StringContent(JsonSerializer.Serialize(body), Encoding.UTF8, "application/json");
            using var resp = await Http.SendAsync(req);
            var text = await resp.Content.ReadAsStringAsync();
            JsonNode? json = null;
            try { json = string.IsNullOrWhiteSpace(text) ? null : JsonNode.Parse(text); }
            catch (JsonException) { }
            var error = resp.IsSuccessStatusCode ? "" : (json?["error"]?.GetValue<string>() ?? $"HTTP {(int)resp.StatusCode}");
            return new ApiResult(resp.StatusCode, json, error);
        }
        catch (Exception e)
        {
            Log.Write($"api {path} failed: {e.Message}");
            return new ApiResult(0, null, Loc.Get("NetworkError"));
        }
    }
}
