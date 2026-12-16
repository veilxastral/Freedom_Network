using FreedomNetwork.Services;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Animation;

namespace FreedomNetwork.Pages;

public sealed partial class ShieldPage : Page
{
    private bool _loading = true;

    public ShieldPage()
    {
        InitializeComponent();
        var s = AppSettings.Current;
        AdBlockerSwitch.IsOn = s.AdBlocker;
        SecureDnsSwitch.IsOn = s.SecureDns;
        WebRtcSwitch.IsOn = s.WebRtcGuard;
        KillSwitchSwitch.IsOn = s.KillSwitch;
        NetReportSwitch.IsOn = s.NetReport;
        _loading = false;
        UpdateSummary();
        AdminButton.Visibility = Diagnostics.IsAdmin() ? Visibility.Collapsed : Visibility.Visible;

        // The threat list may land while the page is open, so refresh its count now and then.
        var timer = DispatcherQueue.CreateTimer();
        timer.Interval = TimeSpan.FromSeconds(3);
        timer.Tick += (_, _) => UpdateThreats();
        Loaded += (_, _) => timer.Start();
        Unloaded += (_, _) =>
        {
            timer.Stop();
            if (Resources["Glow"] is Storyboard sb) sb.Stop();
        };
    }

    private bool _diagRunning;

    /// <summary>Runs the network checks, then copies the cleaned report and saves it on the desktop.</summary>
    private async void OnDiagClick(object sender, RoutedEventArgs e)
    {
        if (_diagRunning) return;
        _diagRunning = true;
        DiagButton.IsEnabled = false;
        DiagRing.Visibility = Visibility.Visible;
        DiagRing.IsActive = true;
        DiagStatus.Visibility = Visibility.Visible;
        DiagStatus.Text = Loc.Get("DiagRunning");
        try
        {
            var report = await Diagnostics.RunAsync();
            var path = "";
            try { path = Diagnostics.SaveToDesktop(report); }
            catch (Exception ex) { Log.Write("diagnostics: not saved: " + ex.Message); }
            var copied = false;
            try
            {
                var pkg = new Windows.ApplicationModel.DataTransfer.DataPackage();
                pkg.SetText(report);
                Windows.ApplicationModel.DataTransfer.Clipboard.SetContent(pkg);
                Windows.ApplicationModel.DataTransfer.Clipboard.Flush();
                copied = true;
            }
            catch (Exception ex) { Log.Write("diagnostics: not copied: " + ex.Message); }
            DiagStatus.Text = (copied ? Loc.Get("DiagCopied") : Loc.Get("DiagNotCopied"))
                              + (path.Length > 0 ? " " + Loc.Get("DiagSaved") + " " + System.IO.Path.GetFileName(path) : "");
        }
        catch (Exception ex)
        {
            Log.Write("diagnostics failed: " + ex);
            DiagStatus.Text = Loc.Get("DiagFailed");
        }
        finally
        {
            DiagRing.IsActive = false;
            DiagRing.Visibility = Visibility.Collapsed;
            DiagButton.IsEnabled = true;
            _diagRunning = false;
        }
    }

    /// <summary>Opens the app again with administrator rights (Windows asks first), then closes this copy.</summary>
    private void OnAdminClick(object sender, RoutedEventArgs e)
    {
        try
        {
            var exe = Environment.ProcessPath;
            if (string.IsNullOrEmpty(exe)) return;
            var psi = new System.Diagnostics.ProcessStartInfo(exe) { UseShellExecute = true, Verb = "runas", Arguments = "--restarted --page shield" };
            ConnectionService.StopNow();
            System.Diagnostics.Process.Start(psi);
            Application.Current.Exit();
        }
        catch (System.ComponentModel.Win32Exception)
        {
            // The person said no in Windows' prompt: stay as we are.
        }
        catch (Exception ex)
        {
            Log.Write("run as administrator failed: " + ex.Message);
        }
    }

    private void OnToggled(object sender, RoutedEventArgs e)
    {
        if (_loading) return;
        var s = AppSettings.Current;
        s.AdBlocker = AdBlockerSwitch.IsOn;
        s.SecureDns = SecureDnsSwitch.IsOn;
        s.WebRtcGuard = WebRtcSwitch.IsOn;
        s.KillSwitch = KillSwitchSwitch.IsOn;
        s.NetReport = NetReportSwitch.IsOn;
        s.Save();
        ConnectionService.ApplyKillSwitch();
        UpdateSummary();
    }

    private void UpdateSummary()
    {
        var allOn = AdBlockerSwitch.IsOn && SecureDnsSwitch.IsOn && WebRtcSwitch.IsOn;
        SummaryText.Text = Loc.Get(allOn ? "ShieldAllOn" : "ShieldSomeOff");
        SummaryIcon.Icon = allOn ? "shieldcheck" : "shield";
        SummaryIcon.Foreground = allOn ? new SolidColorBrush(Microsoft.UI.ColorHelper.FromArgb(0xFF, 0x04, 0x15, 0x0D)) : Brush("FnWarn");
        SummaryBadge.Background = Brush(allOn ? "FnAccentGradient" : "FnWarnSoft");
        EmblemGlow.Visibility = allOn ? Visibility.Visible : Visibility.Collapsed;
        if (Resources["Glow"] is Storyboard glow)
        {
            if (allOn && Motion.Enabled) glow.Begin();
            else glow.Stop();
        }
        UpdateThreats();
    }

    private void UpdateThreats()
    {
        var count = ThreatList.HostCount;
        if (!AdBlockerSwitch.IsOn)
        {
            ThreatText.Text = Loc.Get("ThreatOff");
            ThreatBadge.Visibility = Visibility.Collapsed;
        }
        else if (count <= 0)
        {
            ThreatText.Text = Loc.Get("ThreatWaiting");
            ThreatBadge.Visibility = Visibility.Collapsed;
        }
        else
        {
            ThreatText.Text = string.Format(Loc.Get("ThreatCount"), count.ToString("N0"));
            ThreatBadgeText.Text = Loc.Get("ThreatOn");
            ThreatBadge.Visibility = Visibility.Visible;
        }
    }

    private static Brush Brush(string key) =>
        Application.Current.Resources.TryGetValue(key, out var value) && value is Brush b ? b : new SolidColorBrush();
}
