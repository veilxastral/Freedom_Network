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
