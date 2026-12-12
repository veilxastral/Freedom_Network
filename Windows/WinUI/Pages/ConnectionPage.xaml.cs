using FreedomNetwork.Services;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace FreedomNetwork.Pages;

public sealed partial class ConnectionPage : Page
{
    private bool _loading = true;

    public ConnectionPage()
    {
        InitializeComponent();
        var mode = AppSettings.Current.Mode;
        ModeBypass.IsChecked = mode == ConnectionMode.Bypass;
        ModeVpn.IsChecked = mode == ConnectionMode.FullVpn;
        _loading = false;
    }

    // The connection engine (Rust) is wired in the next step; until then the button says so plainly.
    private void OnPowerClick(object sender, RoutedEventArgs e)
    {
        EngineNotice.IsOpen = true;
    }

    private void OnModeChecked(object sender, RoutedEventArgs e)
    {
        if (_loading) return;
        AppSettings.Current.Mode = ModeVpn.IsChecked == true ? ConnectionMode.FullVpn : ConnectionMode.Bypass;
        AppSettings.Current.Save();
    }
}
