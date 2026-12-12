# Freedom Network for Windows (WinUI 3)

Windows 10 (1809 and later) and Windows 11, x64. C# on .NET 8 with the Windows App SDK, unpackaged and self-contained, so the zip runs without installing anything.

- Same palette and layout as the Android app: Connection, Shield, Account.
- Mica backdrop on Windows 11, acrylic or the plain app colour on Windows 10.
- Turkish and English, picked from the Windows display language (`Strings/`).
- Follows Windows' "Animation effects" setting.
- Settings are kept in `%LOCALAPPDATA%\FreedomNetwork\winui-settings.json`.

Built by `.github/workflows/windows-winui.yml` on `windows-latest`.

Next steps: connect the Rust engine (`Native/WinApp`) through a C ABI DLL, then account, Google sign-in and Pro, then an installer.
