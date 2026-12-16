using System.Runtime.InteropServices;
using FreedomNetwork.Controls;
using FreedomNetwork.Pages;
using FreedomNetwork.Services;
using Microsoft.UI;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Animation;
using Windows.Graphics;

namespace FreedomNetwork;

public sealed partial class MainWindow : Window
{
    // Tab order, used to slide the new page in from the side it sits on (same idea as the Android app).
    private static readonly string[] TabOrder = { "connection", "shield", "account", "admin" };
    private bool _adminShown;
    private int _currentIndex = -1;

    public MainWindow()
    {
        InitializeComponent();
        Title = "Freedom Network";

        ExtendsContentIntoTitleBar = true;
        SetTitleBar(AppTitleBar);
        AppWindow.TitleBar.PreferredHeightOption = TitleBarHeightOption.Tall;
        AppWindow.TitleBar.ButtonBackgroundColor = Colors.Transparent;
        AppWindow.TitleBar.ButtonInactiveBackgroundColor = Colors.Transparent;

        var icon = Path.Combine(AppContext.BaseDirectory, "Assets", "AppIcon.ico");
        if (File.Exists(icon)) AppWindow.SetIcon(icon);

        SizeToScreen();

        UpdateAdminTab();
        Navigate("connection");
        if (App.StartPage != "connection") Navigate(App.StartPage);
        Account.Changed += OnAccountChanged;
        TabGrid.SizeChanged += (_, _) => PlaceIndicator(false);

        // The aurora drifts only when Windows' animation effects are on.
        if (Motion.Enabled) AuroraDrift.Begin();

        // The background takes the colour of the connection state.
        ApplyMood(false);
        ConnectionService.Changed += OnConnectionChanged;

        if (App.LayoutLog)
        {
            var timer = DispatcherQueue.CreateTimer();
            timer.Interval = TimeSpan.FromSeconds(4);
            timer.IsRepeating = false;
            timer.Tick += (_, _) => WriteLayoutLog();
            timer.Start();
        }

        if (App.UiSelfTestReport is { } report) _ = RunUiSelfTest(report);

        // Put Windows' proxy setting back before the app goes away.
        Closed += (_, _) =>
        {
            ConnectionService.Changed -= OnConnectionChanged;
            Account.Changed -= OnAccountChanged;
            ConnectionService.StopNow();
        };
    }

    private void OnAccountChanged() => DispatcherQueue.TryEnqueue(UpdateAdminTab);

    // The admin tab shows only for the owner's account; the server checks every call again.
    private void UpdateAdminTab()
    {
        var show = App.AdminPreview || Account.Current?.IsAdmin == true;
        if (show == _adminShown) return;
        _adminShown = show;
        TabAdminColumn.Width = show ? new GridLength(1, GridUnitType.Star) : new GridLength(0);
        TabAdminButton.Visibility = show ? Visibility.Visible : Visibility.Collapsed;
        TabGrid.Width = show ? 544 : 408;
        if (!show && _currentIndex == Array.IndexOf(TabOrder, "admin")) Navigate("account");
        else PlaceIndicator(false);
    }

    private void OnConnectionChanged() => DispatcherQueue.TryEnqueue(() => ApplyMood(true));

    private string _mood = "";

    // Teal at rest, amber while connecting, green when protected, coral after a failure.
    private void ApplyMood(bool animate)
    {
        var snap = ConnectionService.Current;
        var mood = snap.State switch
        {
            "connected" => "on",
            "connecting" => "work",
            _ when !string.IsNullOrEmpty(snap.LastError) => "alert",
            _ => "idle",
        };
        if (mood == _mood) return;
        _mood = mood;
        var target = mood switch
        {
            "on" => Windows.UI.Color.FromArgb(0x5C, 0x46, 0xE0, 0x8F),
            "work" => Windows.UI.Color.FromArgb(0x47, 0xF2, 0xB8, 0x4B),
            "alert" => Windows.UI.Color.FromArgb(0x40, 0xFF, 0x6B, 0x6B),
            _ => Windows.UI.Color.FromArgb(0x2E, 0x2E, 0xC5, 0xD3),
        };
        if (!animate || !Motion.Enabled)
        {
            MoodStop.Color = target;
            return;
        }
        var anim = new ColorAnimation
        {
            To = target,
            Duration = TimeSpan.FromMilliseconds(1200),
            EnableDependentAnimation = true,
            EasingFunction = new SineEase { EasingMode = EasingMode.EaseInOut },
        };
        Storyboard.SetTarget(anim, MoodStop);
        Storyboard.SetTargetProperty(anim, "Color");
        var sb = new Storyboard();
        sb.Children.Add(anim);
        sb.Begin();
    }

    private void SizeToScreen()
    {
        var scale = GetDpiForWindow(WinRT.Interop.WindowNative.GetWindowHandle(this)) / 96.0;
        if (scale <= 0) scale = 1;
        var area = DisplayArea.GetFromWindowId(AppWindow.Id, DisplayAreaFallback.Primary).WorkArea;
        var w = Math.Min((int)(1040 * scale), (int)(area.Width * 0.9));
        var h = Math.Min((int)(720 * scale), (int)(area.Height * 0.9));
        AppWindow.MoveAndResize(new RectInt32(area.X + (area.Width - w) / 2, area.Y + (area.Height - h) / 2, w, h));
    }

    private void OnTabClick(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: string tag }) Navigate(tag);
    }

    // Slides the gradient pill under the picked tab and recolours the tab labels.
    private void PlaceIndicator(bool animate)
    {
        if (_currentIndex < 0) return;
        var width = TabGrid.ActualWidth / (_adminShown ? 4 : 3);
        if (width <= 0) return;
        var target = width * _currentIndex;

        if (animate && Motion.Enabled)
        {
            var slide = new DoubleAnimation
            {
                To = target,
                Duration = new Duration(TimeSpan.FromMilliseconds(420)),
                EasingFunction = new ExponentialEase { EasingMode = EasingMode.EaseOut, Exponent = 6 },
            };
            Storyboard.SetTarget(slide, TabIndicatorMove);
            Storyboard.SetTargetProperty(slide, "X");
            var board = new Storyboard();
            board.Children.Add(slide);
            board.Begin();
        }
        else
        {
            TabIndicatorMove.X = target;
        }

        Button[] tabs = { TabConnectionButton, TabShieldButton, TabAccountButton, TabAdminButton };
        var muted = Application.Current.Resources.TryGetValue("FnText2", out var m) && m is Brush b ? b : null;
        for (var i = 0; i < tabs.Length; i++)
        {
            if (i == _currentIndex) tabs[i].Foreground = new SolidColorBrush(ColorHelper.FromArgb(0xFF, 0x04, 0x15, 0x0D));
            else if (muted != null) tabs[i].ClearValue(Control.ForegroundProperty);
        }
    }

    private void Navigate(string tag)
    {
        var index = Array.IndexOf(TabOrder, tag);
        if (index < 0 || index == _currentIndex) return;
        if (tag == "admin" && !_adminShown) return;

        Type page = tag switch
        {
            "shield" => typeof(ShieldPage),
            "account" => typeof(AccountPage),
            "admin" => typeof(AdminPage),
            _ => typeof(ConnectionPage),
        };

        NavigationTransitionInfo transition;
        if (_currentIndex < 0 || !Motion.Enabled)
            transition = new SuppressNavigationTransitionInfo();
        else
            transition = new SlideNavigationTransitionInfo
            {
                Effect = index > _currentIndex ? SlideNavigationTransitionEffect.FromRight : SlideNavigationTransitionEffect.FromLeft,
            };

        var animate = _currentIndex >= 0;
        _currentIndex = index;
        ContentFrame.Navigate(page, null, transition);
        PlaceIndicator(animate);
    }

    /// <summary>
    /// CI check (<c>--ui-selftest path</c>): builds every icon, opens every tab in turn and checks that each icon on
    /// screen drew and nothing threw, then writes "PASS" or the problems to <paramref name="report"/> and closes.
    /// </summary>
    private async Task RunUiSelfTest(string report)
    {
        var lines = new List<string>();
        var problems = FnIcons.SelfTest();
        lines.Add($"icons {FnIcons.Paths.Count} built, {problems.Count} problem(s)");
        lines.AddRange(problems.Select(p => "FAIL icon " + p));
        var failed = problems.Count;
        try
        {
            await Task.Delay(1500);
            foreach (var tag in TabOrder)
            {
                if (tag == "admin" && !_adminShown) continue;
                Navigate(tag);
                await Task.Delay(1200);
                int drawn = 0, missing = 0;
                foreach (var icon in Descendants(RootGrid).OfType<FnIcon>())
                {
                    if (!icon.IsDrawn) { missing++; lines.Add($"FAIL {tag}: icon '{icon.Icon}' drew nothing"); }
                    else if (icon.StrokeBrush is not SolidColorBrush { Color.A: > 0 })
                    { missing++; lines.Add($"FAIL {tag}: icon '{icon.Icon}' has no colour"); }
                    else drawn++;
                }
                var page = ContentFrame.Content as FrameworkElement;
                if (page is null || page.ActualWidth < 1) { failed++; lines.Add($"FAIL {tag}: the page did not open"); }
                failed += missing;
                lines.Add($"{tag}: {drawn} icons drawn, page {page?.ActualWidth:F0}x{page?.ActualHeight:F0}");
            }
        }
        catch (Exception e)
        {
            failed++;
            lines.Add("FAIL " + e);
        }
        if (App.UnhandledErrors > 0) { failed++; lines.Add($"FAIL {App.UnhandledErrors} unhandled error(s), see winui.log"); }
        lines.Add(failed == 0 ? "PASS" : $"FAILED ({failed})");
        try { File.WriteAllLines(report, lines); } catch (Exception e) { Log.Write("ui selftest report: " + e.Message); }
        Close();
        Application.Current.Exit();
    }

    private static IEnumerable<DependencyObject> Descendants(DependencyObject root)
    {
        var count = VisualTreeHelper.GetChildrenCount(root);
        for (var i = 0; i < count; i++)
        {
            var child = VisualTreeHelper.GetChild(root, i);
            yield return child;
            foreach (var d in Descendants(child)) yield return d;
        }
    }

    private void WriteLayoutLog()
    {
        try
        {
            var size = AppWindow.Size;
            Log.Write($"layout window={size.Width}x{size.Height} root={RootGrid.ActualWidth:F0} tabs={TabBar.ActualWidth:F0} frame={ContentFrame.ActualWidth:F0} page={(ContentFrame.Content as FrameworkElement)?.ActualWidth:F0}");
            if (ContentFrame.Content is Page { Content: ScrollViewer sv })
            {
                Log.Write($"layout scroll viewport={sv.ViewportWidth:F0} extent={sv.ExtentWidth:F0} offset={sv.HorizontalOffset:F0}");
                if ((sv.Content is Microsoft.UI.Xaml.Controls.Panel host && host.Children.Count > 0 && host is not StackPanel ? host.Children[0] : sv.Content) is FrameworkElement panel)
                {
                    var p = panel.TransformToVisual(RootGrid).TransformPoint(new Windows.Foundation.Point(0, 0));
                    Log.Write($"layout panel width={panel.ActualWidth:F0} x={p.X:F0}");
                }
            }
        }
        catch (Exception e)
        {
            Log.Write("layout: " + e.Message);
        }
    }

    [DllImport("user32.dll")]
    private static extern uint GetDpiForWindow(IntPtr hwnd);
}
