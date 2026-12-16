using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Automation.Peers;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Controls.Primitives;
using Microsoft.UI.Xaml.Data;
using Microsoft.UI.Xaml.Markup;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Shapes;
using XamlPath = Microsoft.UI.Xaml.Shapes.Path;

namespace FreedomNetwork.Controls;

/// <summary>
/// A line icon from the shared set (<see cref="FnIcons.Paths"/>, the same table the Android app draws), drawn as a
/// stroked path on a 24-unit grid. It takes its colour from <see cref="Control.Foreground"/>, which it inherits like
/// text does, so it follows the button or row it sits in. The stroke stays the same width in pixels at every size.
/// </summary>
public sealed partial class FnIcon : UserControl
{
    public static readonly DependencyProperty IconProperty = DependencyProperty.Register(
        nameof(Icon), typeof(string), typeof(FnIcon), new PropertyMetadata("", (d, _) => ((FnIcon)d).Rebuild()));

    public static readonly DependencyProperty SizeProperty = DependencyProperty.Register(
        nameof(Size), typeof(double), typeof(FnIcon), new PropertyMetadata(16.0, (d, _) => ((FnIcon)d).Resize()));

    public static readonly DependencyProperty StrokeWidthProperty = DependencyProperty.Register(
        nameof(StrokeWidth), typeof(double), typeof(FnIcon), new PropertyMetadata(1.7, (d, _) => ((FnIcon)d).Resize()));

    private readonly Viewbox _box;
    private readonly Canvas _canvas;
    private XamlPath? _path;

    public FnIcon()
    {
        IsTabStop = false;
        // Decorative: the button or row next to it carries the words.
        AutomationProperties.SetAccessibilityView(this, AccessibilityView.Raw);
        _canvas = new Canvas { Width = 24, Height = 24 };
        _box = new Viewbox { Stretch = Stretch.Uniform, Child = _canvas };
        Content = _box;
        Resize();
        Loaded += (_, _) => BindStroke();
        RegisterPropertyChangedCallback(ForegroundProperty, (_, _) => BindStroke());
    }

    /// <summary>Name of the icon in Design/icons.json, for example "power" or "shieldcheck".</summary>
    public string Icon
    {
        get => (string)GetValue(IconProperty);
        set => SetValue(IconProperty, value);
    }

    /// <summary>Width and height in pixels.</summary>
    public double Size
    {
        get => (double)GetValue(SizeProperty);
        set => SetValue(SizeProperty, value);
    }

    /// <summary>Line width in pixels, whatever the size.</summary>
    public double StrokeWidth
    {
        get => (double)GetValue(StrokeWidthProperty);
        set => SetValue(StrokeWidthProperty, value);
    }

    /// <summary>True once the icon has a line to draw (false for an empty or unknown name).</summary>
    internal bool IsDrawn => _path is not null;

    private void Resize()
    {
        var size = Size > 0 ? Size : 16;
        _box.Width = size;
        _box.Height = size;
        if (_path is not null) _path.StrokeThickness = StrokeWidth * 24.0 / size;
    }

    private void Rebuild()
    {
        _canvas.Children.Clear();
        _path = FnIcons.NewPath(Icon);
        if (_path is null) return;
        _canvas.Children.Add(_path);
        BindStroke();
        Resize();
    }

    /// <summary>
    /// Where the line takes its colour from. A colour set on the icon itself wins. Otherwise, inside a button the
    /// icon follows the button's content colour (the text next to it), including the hover, pressed and picked
    /// states, as a font icon did; anywhere else it uses its own inherited foreground.
    /// Bound rather than copied, so theme and state changes reach the line.
    /// </summary>
    private void BindStroke()
    {
        if (_path is null) return;
        DependencyObject source = this;
        if (ReadLocalValue(ForegroundProperty) == DependencyProperty.UnsetValue && ButtonPresenter() is { } presenter)
            source = presenter;
        _path.SetBinding(Shape.StrokeProperty, new Binding { Source = source, Path = new PropertyPath("Foreground") });
    }

    /// <summary>The content presenter of the button this icon sits in, if it sits in one.</summary>
    private ContentPresenter? ButtonPresenter()
    {
        ContentPresenter? presenter = null;
        for (var d = VisualTreeHelper.GetParent(this); d is not null; d = VisualTreeHelper.GetParent(d))
        {
            if (presenter is null && d is ContentPresenter cp) presenter = cp;
            if (d is ButtonBase) return presenter;
            if (d is Page or ScrollViewer) return null;
        }
        return null;
    }

    /// <summary>The colour the line is drawn in now (null when it has none), for the UI self-test.</summary>
    internal Brush? StrokeBrush => _path?.Stroke;
}

internal static partial class FnIcons
{
    private const string XamlNs = "http://schemas.microsoft.com/winfx/2006/xaml/presentation";

    /// <summary>A new icon element; <paramref name="foreground"/> null means it takes the colour of where it sits.</summary>
    public static FnIcon Make(string name, double size = 16, Brush? foreground = null)
    {
        var icon = new FnIcon { Icon = name, Size = size };
        if (foreground is not null) icon.Foreground = foreground;
        return icon;
    }

    /// <summary>
    /// A stroked path for <paramref name="name"/>, or null for a name that is not in the set (it then draws nothing
    /// rather than a misleading picture; .github/ci/ui_check.py stops unknown names before they ship).
    /// A geometry can sit in one element only, so every icon gets its own path.
    /// </summary>
    public static XamlPath? NewPath(string? name)
    {
        if (string.IsNullOrEmpty(name) || !Paths.TryGetValue(name, out var data)) return null;
        var path = (XamlPath)XamlReader.Load(
            $"<Path xmlns=\"{XamlNs}\" Data=\"{data}\" StrokeStartLineCap=\"Round\" StrokeEndLineCap=\"Round\" " +
            "StrokeLineJoin=\"Round\" />");
        return path;
    }

    /// <summary>
    /// Builds every icon once and checks it lands on the 24-unit grid (<c>--ui-selftest</c> in CI).
    /// Returns one line for each problem; an empty list means every icon is fine.
    /// </summary>
    public static List<string> SelfTest()
    {
        var problems = new List<string>();
        foreach (var (name, _) in Paths)
        {
            try
            {
                var path = NewPath(name);
                if (path?.Data is not Geometry g) { problems.Add($"{name}: no geometry"); continue; }
                var b = g.Bounds;
                // Some builds only measure a geometry once it is on screen; then only the parse is checked here.
                if (double.IsInfinity(b.X) || b.Width <= 0 || b.Height <= 0) continue;
                if (b.X < 0 || b.Y < 0 || b.X + b.Width > 24 || b.Y + b.Height > 24)
                    problems.Add($"{name}: outside the 24-unit grid ({b.X:0.#},{b.Y:0.#} {b.Width:0.#}x{b.Height:0.#})");
            }
            catch (Exception e)
            {
                problems.Add($"{name}: {e.Message}");
            }
        }
        return problems;
    }
}
