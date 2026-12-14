using System.Text.Json;

namespace FreedomNetwork.Services;

public enum ConnectionMode
{
    Bypass,
    FullVpn,
}

/// <summary>
/// The app's own choices, kept in %LOCALAPPDATA%\FreedomNetwork\winui-settings.json.
/// The connection engine reads these once it is connected in the next step.
/// </summary>
public sealed class AppSettings
{
    public ConnectionMode Mode { get; set; } = ConnectionMode.Bypass;
    public bool AdBlocker { get; set; } = true;
    public bool SecureDns { get; set; } = true;
    public bool WebRtcGuard { get; set; } = true;
    public bool KillSwitch { get; set; }
    /// <summary>Send network facts of each connection attempt to the Freedom server.</summary>
    public bool NetReport { get; set; } = true;

    private static readonly string FilePath = Path.Combine(Log.Folder, "winui-settings.json");
    private static readonly JsonSerializerOptions Json = new() { WriteIndented = true };
    private static AppSettings? _current;

    public static AppSettings Current => _current ??= Load();

    private static AppSettings Load()
    {
        try
        {
            if (File.Exists(FilePath))
                return JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(FilePath), Json) ?? new AppSettings();
        }
        catch (Exception e)
        {
            Log.Write("settings read failed, using defaults: " + e.Message);
        }
        return new AppSettings();
    }

    public void Save()
    {
        try
        {
            Directory.CreateDirectory(Log.Folder);
            var tmp = FilePath + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(this, Json));
            File.Move(tmp, FilePath, overwrite: true);
        }
        catch (Exception e)
        {
            Log.Write("settings save failed: " + e.Message);
        }
    }
}
