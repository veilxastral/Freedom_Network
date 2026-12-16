using System.Text.RegularExpressions;

namespace FreedomNetwork.Services;

/// <summary>
/// Small local log in %LOCALAPPDATA%\FreedomNetwork\winui.log (the one before it is kept as
/// winui.old.log). Never written anywhere else, and links, keys and account details are taken
/// out before a line is written.
/// </summary>
internal static class Log
{
    private static readonly object Gate = new();
    private const long MaxBytes = 2 * 1024 * 1024;

    public static string Folder { get; } =
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "FreedomNetwork");

    public static string FilePath => Path.Combine(Folder, "winui.log");
    private static string OldPath => Path.Combine(Folder, "winui.old.log");

    public static void Write(string line)
    {
        try
        {
            var clean = Redact.Text(line);
            lock (Gate)
            {
                Directory.CreateDirectory(Folder);
                var path = FilePath;
                if (File.Exists(path) && new FileInfo(path).Length > MaxBytes)
                {
                    File.Copy(path, OldPath, true);
                    File.Delete(path);
                }
                File.AppendAllText(path, $"{DateTime.Now:yyyy-MM-dd HH:mm:ss.fff} {clean}{Environment.NewLine}");
            }
        }
        catch
        {
            // Logging must never take the app down.
        }
    }

    /// <summary>The last lines of the log (and of the one before it when the log is short).</summary>
    public static List<string> Tail(int count)
    {
        var lines = new List<string>();
        try
        {
            lock (Gate)
            {
                if (File.Exists(FilePath)) lines.AddRange(File.ReadAllLines(FilePath));
                if (lines.Count < count && File.Exists(OldPath))
                    lines.InsertRange(0, File.ReadAllLines(OldPath).TakeLast(count - lines.Count));
            }
        }
        catch { }
        return lines.Count > count ? lines.GetRange(lines.Count - count, count) : lines;
    }
}

/// <summary>Takes links, keys, account details and personal addresses out of text before it is kept or shared.</summary>
internal static partial class Redact
{
    private static readonly HashSet<string> Extra = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Adds a value (a server name or address, a user name) that is replaced wherever it shows.</summary>
    public static void Add(string value, string label)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length < 3) return;
        lock (Extra) Extra.Add(value + "\u0001" + label);
    }

    public static string Text(string s)
    {
        if (string.IsNullOrEmpty(s)) return s;
        s = ShareLink().Replace(s, "<link>");
        s = Jwt().Replace(s, "<token>");
        s = Uuid().Replace(s, "<id>");
        s = Email().Replace(s, "<email>");
        s = Secret().Replace(s, m => m.Groups[1].Value + "<hidden>");
        s = LongKey().Replace(s, "<key>");
        string[] extra;
        lock (Extra) extra = Extra.ToArray();
        foreach (var e in extra)
        {
            var parts = e.Split('\u0001');
            s = s.Replace(parts[0], parts[1], StringComparison.OrdinalIgnoreCase);
        }
        try
        {
            var user = Environment.UserName;
            if (user.Length >= 3) s = s.Replace(user, "<user>", StringComparison.OrdinalIgnoreCase);
            var pc = Environment.MachineName;
            if (pc.Length >= 3) s = s.Replace(pc, "<pc>", StringComparison.OrdinalIgnoreCase);
        }
        catch { }
        return s;
    }

    [GeneratedRegex(@"\b(?:vless|vmess|trojan|hysteria2|hy2|ss|tuic|freedom)://\S+", RegexOptions.IgnoreCase)]
    private static partial Regex ShareLink();

    [GeneratedRegex(@"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}")]
    private static partial Regex Jwt();

    [GeneratedRegex(@"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")]
    private static partial Regex Uuid();

    [GeneratedRegex(@"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")]
    private static partial Regex Email();

    [GeneratedRegex(@"((?:pbk|sid|password|passwd|pass|auth|token|secret|key|publicKey|shortId|ticket|code)[""']?\s*[=:]\s*[""']?)[^\s""'&,;}]+", RegexOptions.IgnoreCase)]
    private static partial Regex Secret();

    // Base64 or hex runs long enough to be a key; plain words and hashes of certificates are shorter or labelled.
    [GeneratedRegex(@"\b[A-Za-z0-9+/_-]{40,}={0,2}")]
    private static partial Regex LongKey();
}
