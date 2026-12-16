using System.Numerics;
using Microsoft.UI.Composition;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Hosting;
using Microsoft.UI.Xaml.Input;

namespace FreedomNetwork.Services;

/// <summary>Small motion touches: elements grow a little under the pointer and give when pressed.</summary>
internal static class Fx
{
    /// <summary>
    /// Hover lift and press give on any element, as real springs on the compositor (the same feel as the
    /// Android app's FMotion springs): a press sinks quickly and firmly, the release overshoots a touch and
    /// settles. The compositor runs them, so they never wait on the UI thread.
    /// </summary>
    public static void Springy(FrameworkElement element, float hover = 1.03f, float pressed = 0.95f)
    {
        if (!Motion.Enabled) return;

        Visual visual;
        try { visual = ElementCompositionPreview.GetElementVisual(element); }
        catch (Exception e)
        {
            Log.Write("fx: " + e.Message);
            return;
        }
        var compositor = visual.Compositor;

        void Centre() => visual.CenterPoint = new Vector3((float)element.ActualWidth / 2, (float)element.ActualHeight / 2, 0);
        element.SizeChanged += (_, _) => Centre();

        void To(float s, float damping, int periodMs)
        {
            Centre();
            var spring = compositor.CreateSpringVector3Animation();
            spring.FinalValue = new Vector3(s, s, 1);
            spring.DampingRatio = damping;
            spring.Period = TimeSpan.FromMilliseconds(periodMs);
            visual.StartAnimation("Scale", spring);
        }

        // Hover: soft and slow. Press: firm and quick. Release: a little bounce back.
        element.PointerEntered += (_, _) => To(hover, 0.72f, 55);
        element.PointerExited += (_, _) => To(1f, 0.72f, 55);
        element.PointerCanceled += (_, _) => To(1f, 0.72f, 55);
        element.PointerCaptureLost += (_, _) => To(1f, 0.72f, 55);
        // Buttons mark pointer presses as handled, so listen for handled ones too.
        element.AddHandler(UIElement.PointerPressedEvent, new PointerEventHandler((_, _) => To(pressed, 0.85f, 35)), true);
        element.AddHandler(UIElement.PointerReleasedEvent, new PointerEventHandler((_, _) => To(hover, 0.5f, 50)), true);
    }
}
