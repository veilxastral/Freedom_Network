using FreedomNetwork.Services;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Animation;

namespace FreedomNetwork.Pages;

public sealed partial class ConnectionPage : Page
{
    private bool _loading = true;
    private readonly DispatcherQueue _ui;
    private string _shownState = "";
    private bool _breathing;

    public ConnectionPage()
    {
        InitializeComponent();
        _ui = DispatcherQueue.GetForCurrentThread();

        var mode = AppSettings.Current.Mode;
        ModeBypass.IsChecked = mode == ConnectionMode.Bypass;
        ModeVpn.IsChecked = mode == ConnectionMode.FullVpn;
        _loading = false;

        Loaded += (_, _) =>
        {
            ConnectionService.Changed += OnServiceChanged;
            Render();
            if (!Engine.Available) ShowNotice("EngineMissing", InfoBarSeverity.Error);
        };
        Unloaded += (_, _) =>
        {
            ConnectionService.Changed -= OnServiceChanged;
            Breathing(false);
        };
    }

    private void OnServiceChanged() => _ui.TryEnqueue(Render);

    private async void OnPowerClick(object sender, RoutedEventArgs e)
    {
        if (ConnectionService.Working) return;
        Notice.IsOpen = false;

        if (ConnectionService.Current.IsRunning)
        {
            await ConnectionService.DisconnectAsync();
            return;
        }

        var problem = await ConnectionService.ConnectAsync();
        switch (problem)
        {
            case StartProblem.NoEngine:
                ShowNotice("EngineMissing", InfoBarSeverity.Error);
                break;
            case StartProblem.NeedsSignIn:
                ShowNotice("NeedsSignIn", InfoBarSeverity.Informational);
                break;
            case StartProblem.NeedsProAccount:
                ShowNotice("NeedsPro", InfoBarSeverity.Informational);
                break;
            case StartProblem.NoTicket:
                ShowNotice("NoTicket", InfoBarSeverity.Error, ConnectionService.Current.LastError);
                break;
            case StartProblem.Refused:
                ShowNotice("ConnectFailed", InfoBarSeverity.Error, ConnectionService.Current.LastError);
                break;
            case StartProblem.NoAnswer:
                ShowNotice("ConnectNoAnswer", InfoBarSeverity.Error);
                break;
        }
    }

    private void OnModeChecked(object sender, RoutedEventArgs e)
    {
        if (_loading) return;
        AppSettings.Current.Mode = ModeVpn.IsChecked == true ? ConnectionMode.FullVpn : ConnectionMode.Bypass;
        AppSettings.Current.Save();
    }

    private void ShowNotice(string key, InfoBarSeverity severity, string? detail = null)
    {
        Notice.Title = Loc.Get(key + "Title");
        var message = Loc.Get(key + "Message");
        Notice.Message = string.IsNullOrWhiteSpace(detail) ? message : $"{message} ({detail})";
        Notice.Severity = severity;
        Notice.IsOpen = true;
    }

    private void Render()
    {
        var s = ConnectionService.Current;
        var working = ConnectionService.Working;
        var state = working && !s.IsRunning ? "connecting" : s.State;

        string pill, headline, sub, dot;
        switch (state)
        {
            case "connected":
                pill = "PillProtected"; headline = "HeadConnected";
                sub = s.Transport == "freedom_proxy" ? "SubConnectedPro" : "SubConnected"; dot = "FnAccent";
                break;
            case "connecting":
                pill = "PillConnecting"; headline = "HeadConnecting"; sub = "SubConnecting"; dot = "FnWarn";
                break;
            case "fail_closed":
                pill = "PillLocked"; headline = "HeadLocked"; sub = "SubLocked"; dot = "FnWarn";
                break;
            case "error":
                pill = "PillError"; headline = "HeadNotConnected"; sub = "SubRetry"; dot = "FnDanger";
                break;
            default:
                pill = "PillUnprotected"; headline = "HeadNotConnected"; sub = "SubConnect"; dot = "FnText3";
                break;
        }

        StatusText.Text = Loc.Get(pill);
        HeadlineText.Text = Loc.Get(headline);
        SubText.Text = Loc.Get(sub);
        StatusDot.Fill = Brush(dot);

        var on = state == "connected";
        Halo.Fill = Brush(on ? "FnAccentSoft" : "FnSurface2");
        PowerButton.Background = Brush(on ? "FnAccent" : "FnSurface");
        PowerIcon.Foreground = Brush(on ? "FnAccentInk" : "FnText");
        PowerButton.IsEnabled = !working;
        ModeBypass.IsEnabled = ModeVpn.IsEnabled = !s.IsRunning && !working;
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(
            PowerButton, Loc.Get(s.IsRunning ? "PowerDisconnect" : "PowerConnect"));

        Breathing(state == "connecting");

        if (s.IsRunning)
        {
            var t = TimeSpan.FromSeconds(s.ElapsedSecs);
            TimeText.Text = t.TotalHours >= 1 ? t.ToString(@"h\:mm\:ss") : t.ToString(@"m\:ss");
            ConnText.Text = s.Connections.ToString();
            PingText.Text = s.PingMs > 0 ? $"{s.PingMs} ms" : "—";
        }
        else
        {
            TimeText.Text = ConnText.Text = PingText.Text = "—";
        }

        if (state != _shownState)
        {
            if (state == "connected" && s.SystemProxyLocked)
                ShowNotice("ProxyLocked", InfoBarSeverity.Warning);
            _shownState = state;
        }
    }

    private void Breathing(bool on)
    {
        on = on && Motion.Enabled;
        if (on == _breathing || Resources["Breathe"] is not Storyboard sb) return;
        _breathing = on;
        if (on) sb.Begin();
        else sb.Stop();
    }

    private static Brush Brush(string key) =>
        Application.Current.Resources.TryGetValue(key, out var value) && value is Brush b ? b : new SolidColorBrush();
}
