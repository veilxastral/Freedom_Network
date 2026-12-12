# Freedom Network for Windows (WinUI 3)

Windows 10 (1809 and later) and Windows 11, x64. C# on .NET 8 with the Windows App SDK, unpackaged and self-contained, so the zip runs without installing anything.

- Same palette and layout as the Android app: Connection, Shield, Account.
- Mica backdrop on Windows 11, acrylic or the plain app colour on Windows 10.
- Turkish and English, picked from the Windows display language (`Strings/`).
- Follows Windows' "Animation effects" setting.
- Settings are kept in `%LOCALAPPDATA%\FreedomNetwork\winui-settings.json`.

- Connection engine: `Native/WinBridge` builds `freedom_win.dll` (C ABI over `Native/WinApp`'s engine), with a static C runtime.
- Block bypass works without an account. Full VPN signs in with Google (system browser, loopback, PKCE) and uses the Pro tunnel.
  The Google "Desktop app" client comes from the repo secrets `FN_GOOGLE_DESKTOP_CLIENT_ID` / `FN_GOOGLE_DESKTOP_CLIENT_SECRET`;
  the server accepts it once `google_desktop_client_ids` is set (`freedom-update.sh windows <client-id>`).
- Session and device key are kept with Windows DPAPI in `%LOCALAPPDATA%\FreedomNetwork`.
- One copy runs at a time (mutex `FreedomNetworkWinUI`). `FreedomNetwork.exe --cleanup` only puts back a proxy setting left by a run that was killed.

Built by `.github/workflows/windows-winui.yml` on `windows-latest`: a zip and a per-user Inno Setup installer
(`Installer/FreedomNetwork.iss`, no administrator needed), installed and uninstalled once on the runner as a smoke test.
