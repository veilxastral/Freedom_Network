using System.Runtime.InteropServices;
using Microsoft.UI.Xaml;

namespace FreedomNetwork;

public partial class App : Application
{
    /// <summary>Held while the app runs. The installer looks for the same name to ask for the app to be closed first.</summary>
    public const string RunningMutexName = "FreedomNetworkWinUI";

    private static Mutex? _running;
    private Window? _window;

    /// <summary>Tab to open first ("connection", "shield" or "account"); set by <c>--page</c>.</summary>
    public static string StartPage { get; private set; } = "connection";

    /// <summary>Writes page sizes to winui.log a few seconds after start (<c>--layout-log</c>), for layout checks.</summary>
    public static bool LayoutLog { get; private set; }

    /// <summary>Shows the admin tab with made-up numbers and sends nothing (<c>--admin-preview</c>), for screenshots.</summary>
    public static bool AdminPreview { get; private set; }

    /// <summary>Admin section to open first (<c>--admin-section users|app|ads|notice</c>), for screenshots.</summary>
    public static string AdminSection { get; private set; } = "";

    /// <summary>
    /// File to write a UI self-test report to (<c>--ui-selftest path</c>), for CI: the window opens every tab,
    /// checks that every icon on it drew, writes the report and closes.
    /// </summary>
    public static string? UiSelfTestReport { get; private set; }

    /// <summary>Errors the XAML framework reported while the app ran; the UI self-test fails on any.</summary>
    public static int UnhandledErrors;

    public App()
    {
        // Optional start-up switches, used for screenshots and support:
        // --lang tr-TR|en-US, --theme dark|light, --page connection|shield|account|admin, --admin-preview
        var argv = Environment.GetCommandLineArgs();
        string? Arg(string name)
        {
            var i = Array.FindIndex(argv, a => a.Equals(name, StringComparison.OrdinalIgnoreCase));
            return i >= 0 && i + 1 < argv.Length ? argv[i + 1] : null;
        }
        if (Arg("--lang") is { } lang && (lang == "tr-TR" || lang == "en-US"))
        {
            try { Microsoft.Windows.Globalization.ApplicationLanguages.PrimaryLanguageOverride = lang; }
            catch (Exception e) { Services.Log.Write("language override: " + e.Message); }
        }
        if (Arg("--theme") is { } theme)
        {
            if (theme.Equals("dark", StringComparison.OrdinalIgnoreCase)) RequestedTheme = ApplicationTheme.Dark;
            else if (theme.Equals("light", StringComparison.OrdinalIgnoreCase)) RequestedTheme = ApplicationTheme.Light;
        }
        LayoutLog = argv.Any(a => a.Equals("--layout-log", StringComparison.OrdinalIgnoreCase));
        if (Arg("--admin-section") is { } section) AdminSection = section;
        AdminPreview = argv.Any(a => a.Equals("--admin-preview", StringComparison.OrdinalIgnoreCase));
        if (Arg("--ui-selftest") is { } report) UiSelfTestReport = report;
        if (Arg("--page") is { } page && page is "connection" or "shield" or "account" or "admin") StartPage = page;

        InitializeComponent();
        UnhandledException += (_, e) =>
        {
            Interlocked.Increment(ref UnhandledErrors);
            Services.Log.Write("unhandled: " + e.Exception);
        };
    }

    protected override void OnLaunched(LaunchActivatedEventArgs args)
    {
        // The uninstaller runs "FreedomNetwork.exe --cleanup" so a proxy setting left by a
        // run that was killed never outlives the app.
        if (Environment.GetCommandLineArgs().Skip(1).Any(a => a.Equals("--cleanup", StringComparison.OrdinalIgnoreCase)))
        {
            Services.Engine.RestoreProxy();
            Exit();
            return;
        }

        // CI: checks that the Xray configs this app writes are accepted by the bundled xray.exe.
        var argv2 = Environment.GetCommandLineArgs();
        var xt = Array.FindIndex(argv2, a => a.Equals("--xray-test", StringComparison.OrdinalIgnoreCase));
        if (xt >= 0 && xt + 1 < argv2.Length)
        {
            Services.XrayCore.SelfTest(argv2[xt + 1]);
            Exit();
            return;
        }

        // CI: a real connection test of every route against the server (see Services/RouteTest.cs).
        var rt = Array.FindIndex(argv2, a => a.Equals("--route-test", StringComparison.OrdinalIgnoreCase));
        if (rt >= 0 && rt + 2 < argv2.Length)
        {
            Services.XrayCore.RouteTest(argv2[rt + 1], argv2[rt + 2]);
            Exit();
            return;
        }

        // One copy at a time: two engines would fight over Windows' proxy setting.
        _running = new Mutex(true, RunningMutexName, out var first);
        if (!first && argv2.Any(a => a.Equals("--restarted", StringComparison.OrdinalIgnoreCase)))
        {
            // Opened again as administrator: the copy before it is closing, so wait for it.
            try { first = _running.WaitOne(TimeSpan.FromSeconds(15)); }
            catch (AbandonedMutexException) { first = true; }
        }
        if (!first)
        {
            BringExistingToFront();
            Exit();
            return;
        }

        _window = new MainWindow();
        _window.Activate();
        Services.ThreatList.Start();
    }

    private static void BringExistingToFront()
    {
        var hwnd = FindWindowW(null, "Freedom Network");
        if (hwnd == IntPtr.Zero) return;
        if (IsIconic(hwnd)) ShowWindow(hwnd, 9); // SW_RESTORE
        SetForegroundWindow(hwnd);
    }

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr FindWindowW(string? className, string windowName);

    [DllImport("user32.dll")]
    private static extern bool IsIconic(IntPtr hwnd);

    [DllImport("user32.dll")]
    private static extern bool ShowWindow(IntPtr hwnd, int cmd);

    [DllImport("user32.dll")]
    private static extern bool SetForegroundWindow(IntPtr hwnd);
}
