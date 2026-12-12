using System.Runtime.InteropServices;
using Microsoft.UI.Xaml;

namespace FreedomNetwork;

public partial class App : Application
{
    /// <summary>Held while the app runs. The installer looks for the same name to ask for the app to be closed first.</summary>
    public const string RunningMutexName = "FreedomNetworkWinUI";

    private static Mutex? _running;
    private Window? _window;

    public App()
    {
        InitializeComponent();
        UnhandledException += (_, e) => Services.Log.Write("unhandled: " + e.Exception);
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

        // One copy at a time: two engines would fight over Windows' proxy setting.
        _running = new Mutex(true, RunningMutexName, out var first);
        if (!first)
        {
            BringExistingToFront();
            Exit();
            return;
        }

        _window = new MainWindow();
        _window.Activate();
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
