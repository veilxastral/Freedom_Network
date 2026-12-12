using System.Reflection;
using Microsoft.UI.Xaml.Controls;

namespace FreedomNetwork.Pages;

public sealed partial class AccountPage : Page
{
    public AccountPage()
    {
        InitializeComponent();
        var v = Assembly.GetExecutingAssembly().GetName().Version;
        VersionText.Text = $"Freedom Network {v?.Major}.{v?.Minor}.{v?.Build} · Windows";
    }
}
