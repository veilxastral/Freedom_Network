using FreedomNetwork.Services;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;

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
        _loading = false;
        UpdateSummary();
    }

    private void OnToggled(object sender, RoutedEventArgs e)
    {
        if (_loading) return;
        var s = AppSettings.Current;
        s.AdBlocker = AdBlockerSwitch.IsOn;
        s.SecureDns = SecureDnsSwitch.IsOn;
        s.WebRtcGuard = WebRtcSwitch.IsOn;
        s.KillSwitch = KillSwitchSwitch.IsOn;
        s.Save();
        UpdateSummary();
    }

    private void UpdateSummary()
    {
        var allOn = AdBlockerSwitch.IsOn && SecureDnsSwitch.IsOn && WebRtcSwitch.IsOn;
        SummaryText.Text = Loc.Get(allOn ? "ShieldAllOn" : "ShieldSomeOff");
        SummaryIcon.Foreground = Brush(allOn ? "FnAccent" : "FnWarn");
        SummaryBadge.Background = Brush(allOn ? "FnAccentSoft" : "FnSurface2");
    }

    private static Brush Brush(string key) =>
        Application.Current.Resources.TryGetValue(key, out var value) && value is Brush b ? b : new SolidColorBrush();
}
