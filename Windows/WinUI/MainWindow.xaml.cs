using System.Runtime.InteropServices;
using FreedomNetwork.Pages;
using FreedomNetwork.Services;
using Microsoft.UI;
using Microsoft.UI.Composition.SystemBackdrops;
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
    private static readonly string[] TabOrder = { "connection", "shield", "account" };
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

        ApplyBackdrop();
        SizeToScreen();

        Navigate("connection");
        if (App.StartPage != "connection")
        {
            foreach (var entry in Nav.MenuItems)
                if (entry is NavigationViewItem item && item.Tag as string == App.StartPage) Nav.SelectedItem = item;
        }

        if (App.LayoutLog)
        {
            var timer = DispatcherQueue.CreateTimer();
            timer.Interval = TimeSpan.FromSeconds(4);
            timer.IsRepeating = false;
            timer.Tick += (_, _) => WriteLayoutLog();
            timer.Start();
        }

        // Put Windows' proxy setting back before the app goes away.
        Closed += (_, _) => ConnectionService.StopNow();
    }

    // Mica on Windows 11, acrylic where Mica isn't available, plain app colour on anything older.
    private void ApplyBackdrop()
    {
        if (MicaController.IsSupported())
        {
            SystemBackdrop = new MicaBackdrop { Kind = MicaKind.Base };
        }
        else if (DesktopAcrylicController.IsSupported())
        {
            SystemBackdrop = new DesktopAcrylicBackdrop();
        }
        else if (Application.Current.Resources.TryGetValue("FnBg", out var bg) && bg is Brush brush)
        {
            RootGrid.Background = brush;
        }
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

    private void OnNavSelectionChanged(NavigationView sender, NavigationViewSelectionChangedEventArgs args)
    {
        if (args.SelectedItem is NavigationViewItem item && item.Tag is string tag) Navigate(tag);
    }

    private void Navigate(string tag)
    {
        var index = Array.IndexOf(TabOrder, tag);
        if (index < 0 || index == _currentIndex) return;

        Type page = tag switch
        {
            "shield" => typeof(ShieldPage),
            "account" => typeof(AccountPage),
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

        _currentIndex = index;
        ContentFrame.Navigate(page, null, transition);
    }

    private void WriteLayoutLog()
    {
        try
        {
            var size = AppWindow.Size;
            Log.Write($"layout window={size.Width}x{size.Height} root={RootGrid.ActualWidth:F0} nav={Nav.ActualWidth:F0} frame={ContentFrame.ActualWidth:F0} page={(ContentFrame.Content as FrameworkElement)?.ActualWidth:F0}");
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
