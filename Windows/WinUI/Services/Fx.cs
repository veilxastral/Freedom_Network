using System.Numerics;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Input;

namespace FreedomNetwork.Services;

/// <summary>Small motion touches: elements grow a little under the pointer and give when pressed.</summary>
internal static class Fx
{
    /// <summary>Hover lift and press give on any element, done by the compositor so it never blocks the UI thread.</summary>
    public static void Springy(FrameworkElement element, float hover = 1.03f, float pressed = 0.95f)
    {
        if (!Motion.Enabled) return;

        element.ScaleTransition = new Vector3Transition { Duration = TimeSpan.FromMilliseconds(220) };
        element.SizeChanged += (_, e) =>
            element.CenterPoint = new Vector3((float)e.NewSize.Width / 2, (float)e.NewSize.Height / 2, 0);

        void To(float s) => element.Scale = new Vector3(s, s, 1);

        element.PointerEntered += (_, _) => To(hover);
        element.PointerExited += (_, _) => To(1f);
        element.PointerCanceled += (_, _) => To(1f);
        element.PointerCaptureLost += (_, _) => To(1f);
        // Buttons mark pointer presses as handled, so listen for handled ones too.
        element.AddHandler(UIElement.PointerPressedEvent, new PointerEventHandler((_, _) => To(pressed)), true);
        element.AddHandler(UIElement.PointerReleasedEvent, new PointerEventHandler((_, _) => To(hover)), true);
    }
}
