using Microsoft.Windows.ApplicationModel.Resources;

namespace FreedomNetwork.Services;

/// <summary>Text from Strings/&lt;language&gt;/Resources.resw. Windows picks Turkish or English from the display language.</summary>
internal static class Loc
{
    private static ResourceLoader? _loader;

    public static string Get(string key)
    {
        try
        {
            _loader ??= new ResourceLoader();
            var value = _loader.GetString(key);
            return string.IsNullOrEmpty(value) ? key : value;
        }
        catch
        {
            return key;
        }
    }
}
