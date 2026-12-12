using Windows.UI.ViewManagement;

namespace FreedomNetwork.Services;

/// <summary>Follows Windows' "Animation effects" setting, the desktop twin of reduce motion on Android.</summary>
internal static class Motion
{
    private static readonly UISettings Ui = new();

    public static bool Enabled
    {
        get
        {
            try { return Ui.AnimationsEnabled; }
            catch { return true; }
        }
    }
}
