using System.Reflection;
using FreedomNetwork.Services;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;

namespace FreedomNetwork.Pages;

public sealed partial class AccountPage : Page
{
    private readonly DispatcherQueue _ui;
    private CancellationTokenSource? _signIn;

    public AccountPage()
    {
        InitializeComponent();
        _ui = DispatcherQueue.GetForCurrentThread();
        var v = Assembly.GetExecutingAssembly().GetName().Version;
        VersionText.Text = $"Freedom Network {v?.Major}.{v?.Minor}.{v?.Build} · Windows";

        Fx.Springy(GoogleButton, 1.02f, 0.97f);
        Fx.Springy(SignOutButton, 1.02f, 0.97f);
        Fx.Springy(ProCard, 1.01f, 0.99f);

        Loaded += async (_, _) =>
        {
            if (Motion.Enabled && Resources["ProFlow"] is Microsoft.UI.Xaml.Media.Animation.Storyboard flow) flow.Begin();
            Account.Changed += OnAccountChanged;
            Render();
            if (Account.Current is not null && !await Account.RefreshProfileAsync())
                ShowNotice(Loc.Get("SessionEnded"), InfoBarSeverity.Warning);
        };
        Unloaded += (_, _) =>
        {
            Account.Changed -= OnAccountChanged;
            _signIn?.Cancel();
            if (Resources["ProFlow"] is Microsoft.UI.Xaml.Media.Animation.Storyboard flow) flow.Stop();
        };
    }

    private void OnAccountChanged() => _ui.TryEnqueue(Render);

    private void Render()
    {
        var s = Account.Current;
        var busy = _signIn is not null;

        if (s is null)
        {
            AccountTitle.Text = Loc.Get("SignedOutTitle");
            AccountSub.Text = Loc.Get(GoogleSignIn.Configured ? "SignedOutSub" : "GoogleNotSetUp");
            AvatarBadge.Background = Brush("FnGlassStrong");
            AvatarIcon.Foreground = Brush("FnText2");
            GoogleButton.Visibility = Visibility.Visible;
            GoogleButton.IsEnabled = GoogleSignIn.Configured && !busy;
            GoogleButtonText.Text = Loc.Get(busy ? "SignInWaiting" : "GoogleSignIn");
            SignInRing.IsActive = busy;
            SignInRing.Visibility = busy ? Visibility.Visible : Visibility.Collapsed;
            SignOutButton.Visibility = Visibility.Collapsed;
        }
        else
        {
            AccountTitle.Text = s.Email.Length > 0 ? s.Email : Loc.Get("SignedIn");
            AccountSub.Text = s.HasPro ? ProLine(s) : Loc.Get("PlanFreeLine");
            AvatarBadge.Background = Brush(s.HasPro ? "FnAccentSoft" : "FnGlassStrong");
            AvatarIcon.Foreground = Brush(s.HasPro ? "FnAccent" : "FnText2");
            GoogleButton.Visibility = Visibility.Collapsed;
            SignInRing.IsActive = false;
            SignOutButton.Visibility = Visibility.Visible;
        }

        var pro = s?.HasPro == true;
        FreeBadge.Visibility = pro ? Visibility.Collapsed : Visibility.Visible;
        ProBadge.Visibility = pro ? Visibility.Visible : Visibility.Collapsed;
        ProPrice.Visibility = pro ? Visibility.Collapsed : Visibility.Visible;
        ProNote.Text = Loc.Get(pro ? "ProNoteActive" : "ProNoteBuy");
    }

    private static string ProLine(Session s)
    {
        // Lifetime grants have no end date (0 or far in the future).
        if (s.ExpiresAt <= 0 || s.ExpiresAt > 4_000_000_000) return Loc.Get("PlanProLine");
        var until = DateTimeOffset.FromUnixTimeSeconds(s.ExpiresAt).ToLocalTime().ToString("d");
        return string.Format(Loc.Get("PlanProUntil"), until);
    }

    private async void OnGoogleClick(object sender, RoutedEventArgs e)
    {
        if (_signIn is not null) return;
        AccountNotice.IsOpen = false;
        _signIn = new CancellationTokenSource();
        Render();
        try
        {
            var outcome = await Account.SignInWithGoogleAsync(null, _signIn.Token);
            while (outcome is SignInOutcome.NeedsCode or SignInOutcome.WrongCode)
            {
                var code = await AskForCodeAsync(outcome == SignInOutcome.WrongCode);
                if (code is null)
                {
                    outcome = SignInOutcome.Failed;
                    break;
                }
                outcome = await Account.SignInWithGoogleAsync(code, _signIn.Token);
            }
            if (outcome == SignInOutcome.Failed && Account.LastError.Length > 0)
                ShowNotice(Account.LastError, InfoBarSeverity.Error);
        }
        finally
        {
            _signIn?.Dispose();
            _signIn = null;
            Render();
        }
    }

    private async Task<string?> AskForCodeAsync(bool wrong)
    {
        var box = new TextBox
        {
            PlaceholderText = "123456",
            MaxLength = 8,
            InputScope = new InputScope { Names = { new InputScopeName(InputScopeNameValue.Number) } },
        };
        var panel = new StackPanel { Spacing = 12 };
        panel.Children.Add(new TextBlock
        {
            Text = Loc.Get(wrong ? "TotpWrong" : "TotpBody"),
            TextWrapping = TextWrapping.Wrap,
        });
        panel.Children.Add(box);
        var dialog = new ContentDialog
        {
            XamlRoot = XamlRoot,
            Title = Loc.Get("TotpTitle"),
            Content = panel,
            PrimaryButtonText = Loc.Get("TotpConfirm"),
            CloseButtonText = Loc.Get("Cancel"),
            DefaultButton = ContentDialogButton.Primary,
        };
        var result = await dialog.ShowAsync();
        var code = box.Text.Trim();
        return result == ContentDialogResult.Primary && code.Length > 0 ? code : null;
    }

    private async void OnSignOutClick(object sender, RoutedEventArgs e)
    {
        SignOutButton.IsEnabled = false;
        try
        {
            // A Pro tunnel can't outlive the account that opened it.
            if (ConnectionService.Current.IsRunning && AppSettings.Current.Mode == ConnectionMode.FullVpn)
                await ConnectionService.DisconnectAsync();
            await Account.SignOutAsync();
        }
        finally
        {
            SignOutButton.IsEnabled = true;
        }
    }

    private void ShowNotice(string text, InfoBarSeverity severity)
    {
        AccountNotice.Message = text;
        AccountNotice.Severity = severity;
        AccountNotice.IsOpen = true;
    }

    private static Brush Brush(string key) =>
        Application.Current.Resources.TryGetValue(key, out var value) && value is Brush b ? b : new SolidColorBrush();
}
