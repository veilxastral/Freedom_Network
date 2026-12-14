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

## Connection engines (Dec 2026)

- **Free (bypass):** the Rust DPI proxy in `freedom_win.dll`. Every TLS handshake is sent split
  first; when the split one gets no TLS answer within 3.5 s it is sent again whole and the host is
  remembered. After three such hosts with no split handshake ever working, the whole network is
  treated as one that needs whole handshakes (school and office firewalls that inspect TLS). So the
  app never leaves a network worse off than without it.
- **Pro:** Xray-core (`xray/xray.exe`, MPL-2.0, built in CI from source) with this device's links
  from `/v1/tunnel/provision` (`xray_uris`: REALITY, XHTTP, Trojan-WS on 443, Hysteria2). All links
  sit behind one leastPing balancer with an observatory, so a blocked route is skipped. Runs in a
  job object so it dies with the app.
  - Not administrator: HTTP + SOCKS inbounds on 127.0.0.1 and Windows' proxy setting
    (`fn_proxy_on` / `fn_proxy_off` in the bridge, same crash-safe lock file as the old engine).
  - Run as administrator: Xray's own TUN inbound on Wintun (`xray/wintun.dll`, signed by WireGuard
    LLC) for the whole system, WFP rules against DNS leaks, UDP 443 blocked so browsers use TCP.
  - When Windows already had a proxy (a school or office proxy), every link goes through it
    (`proxySettings` to an `http` outbound) and Hysteria2 is left out.
  - The old `freedom://` route on 9929 is only a last resort, and only kept when it really
    connects.
- CI runs `FreedomNetwork.exe --xray-test <file>`, which has the bundled xray.exe check every
  config variant the app writes (`xray run -test`).
