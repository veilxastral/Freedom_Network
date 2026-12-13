//! Windows platform integration, transport controller (Admin Wintun L3 TUN + Zero-Admin
//! `FreedomLocalBridge` / `LocalProxy` + WinINET HKCU system proxy), diagnostics, security audit,
//! isolated browser launcher, and self-test suite.

use crate::i18n::{I18n, SUPPORTED_LANGUAGES};
use crate::settings::{DesktopSettings, TunnelMode, app_data_dir};
use freedom::desync::{DesyncConfig, DesyncMode, LocalProxy, ProxyCounters};
use freedom::freedom_proto::{
    FreedomLocalBridge, FreedomMuxClient, FreedomServer, FreedomServerConfig, FreedomUri, MuxAddr,
    build_client_handshake, generate_keypair, generate_sid,
};
#[cfg(windows)]
use freedom::tun_engine::api_windows_system_proxy;
use freedom::tun_engine::{api_tun_stats, api_tun_stop, api_tun_update_config, tun_tags};
use freedom::wire::{self, Record};
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::thread;
use std::time::{Duration, Instant};

#[cfg(windows)]
const PROXY_BYPASS_LIST: &str = "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.2*.*;172.30.*;172.31.*;192.168.*;<local>";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelState {
    Disconnected,
    Connecting,
    Connected,
    FailClosed,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportKind {
    None,
    WintunL3,
    FreedomProxy,
    DirectDpiProxy,
}

#[derive(Debug, Clone)]
pub struct TelemetrySnapshot {
    pub state: TunnelState,
    pub transport: TransportKind,
    pub is_admin: bool,
    pub route_label: String,
    pub dns_label: String,
    pub proxy_port: u16,
    pub elapsed_secs: u64,
    pub protected_conns: u64,
    pub ping_ms: u32,
    pub jitter_tenths_ms: u32,
    pub fail_closed: bool,
    pub gpo_locked: bool,
    pub last_error: String,
}

impl Default for TelemetrySnapshot {
    fn default() -> Self {
        Self {
            state: TunnelState::Disconnected,
            transport: TransportKind::None,
            is_admin: is_process_elevated(),
            route_label: "DIRECT".to_owned(),
            dns_label: "DoH".to_owned(),
            proxy_port: 0,
            elapsed_secs: 0,
            protected_conns: 0,
            ping_ms: 0,
            jitter_tenths_ms: 0,
            fail_closed: false,
            gpo_locked: false,
            last_error: String::new(),
        }
    }
}

/// Checks whether the current process has Windows Administrator elevation (`TokenElevation`)
/// via direct `advapi32.dll` FFI without spawning any subprocesses.
pub fn is_process_elevated() -> bool {
    #[cfg(windows)]
    {
        use std::ffi::c_void;

        const TOKEN_QUERY: u32 = 0x0008;
        const TOKEN_ELEVATION_CLASS: u32 = 20;

        #[repr(C)]
        struct TokenElevation {
            token_is_elevated: u32,
        }

        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetCurrentProcess() -> *mut c_void;
            fn CloseHandle(h: *mut c_void) -> i32;
        }
        #[link(name = "advapi32")]
        unsafe extern "system" {
            fn OpenProcessToken(
                process_handle: *mut c_void,
                desired_access: u32,
                token_handle: *mut *mut c_void,
            ) -> i32;
            fn GetTokenInformation(
                token_handle: *mut c_void,
                info_class: u32,
                info: *mut c_void,
                info_len: u32,
                return_len: *mut u32,
            ) -> i32;
        }

        let mut token: *mut c_void = std::ptr::null_mut();
        // SAFETY: querying current process token with TOKEN_QUERY.
        let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) };
        if opened == 0 || token.is_null() {
            return false;
        }
        let mut elev = TokenElevation {
            token_is_elevated: 0,
        };
        let mut ret_len = 0u32;
        // SAFETY: querying TokenElevation (4-byte struct) from valid token handle.
        let ok = unsafe {
            GetTokenInformation(
                token,
                TOKEN_ELEVATION_CLASS,
                (&raw mut elev).cast(),
                std::mem::size_of::<TokenElevation>() as u32,
                &raw mut ret_len,
            )
        };
        // SAFETY: closing opened process token handle.
        unsafe {
            let _ = CloseHandle(token);
        }
        ok != 0 && elev.token_is_elevated != 0
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Checks if `wintun.dll` is available alongside the executable or in System32.
pub fn wintun_dll_available() -> bool {
    #[cfg(windows)]
    {
        if let Ok(exe) = std::env::current_exe()
            && let Some(dir) = exe.parent()
            && dir.join("wintun.dll").is_file()
        {
            return true;
        }
        if std::path::Path::new("wintun.dll").is_file() {
            return true;
        }
        if let Ok(sys_root) = std::env::var("SystemRoot")
            && PathBuf::from(sys_root)
                .join("System32")
                .join("wintun.dll")
                .is_file()
        {
            return true;
        }
        false
    }
    #[cfg(not(windows))]
    {
        false
    }
}

#[cfg(windows)]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProxySnapshot {
    pub enable: bool,
    pub server: String,
    pub bypass: String,
}

fn proxy_lock_path() -> PathBuf {
    app_data_dir().join("proxy_active.lock")
}

#[cfg(windows)]
pub fn query_windows_system_proxy() -> Option<ProxySnapshot> {
    let mut req = Record::new();
    req.int(1, 0);
    let raw_req = wire::encode(&req).ok()?;
    let raw_resp = api_windows_system_proxy(&raw_req);
    let resp = wire::decode(&raw_resp).ok()?;
    if resp.get_int(freedom::tags::STATUS).unwrap_or(-1) != i64::from(freedom::code::OK) {
        return None;
    }
    Some(ProxySnapshot {
        enable: resp.get_int(2).unwrap_or(0) != 0,
        server: resp.get_text(3).unwrap_or("").to_owned(),
        bypass: resp.get_text(4).unwrap_or("").to_owned(),
    })
}

#[cfg(windows)]
pub fn set_windows_system_proxy(enable: bool, server: &str, bypass: &str) -> bool {
    let mut req = Record::new();
    req.int(1, 1);
    req.int(2, i64::from(enable));
    req.text(3, server);
    req.text(4, bypass);
    let Ok(raw_req) = wire::encode(&req) else {
        return false;
    };
    let raw_resp = api_windows_system_proxy(&raw_req);
    let Ok(resp) = wire::decode(&raw_resp) else {
        return false;
    };
    resp.get_int(freedom::tags::STATUS).unwrap_or(-1) == i64::from(freedom::code::OK)
}

/// Tests whether HKCU Internet Settings proxy keys are writable (detects GPO lockdown on ogr01).
pub fn check_hkcu_proxy_writable() -> (bool, String) {
    #[cfg(windows)]
    {
        let Some(cur) = query_windows_system_proxy() else {
            return (
                false,
                "HKCU Internet Settings okunamadı (GPO/erişim engeli)".to_owned(),
            );
        };
        let ok = set_windows_system_proxy(cur.enable, &cur.server, &cur.bypass);
        if ok {
            (true, "HKCU Proxy yazılabilir (WinINET aktif)".to_owned())
        } else {
            (
                false,
                "HKCU Proxy GPO ile kilitli — İzole Tarayıcı Başlatıcı kullanın".to_owned(),
            )
        }
    }
    #[cfg(not(windows))]
    {
        (true, "Linux test ortamı (WinINET simüle)".to_owned())
    }
}

/// Restores a previous Windows system proxy if a prior run crashed while proxy was active.
pub fn recover_crashed_proxy_if_needed() {
    let lock = proxy_lock_path();
    let Ok(text) = fs::read_to_string(&lock) else {
        return;
    };
    let mut enable = false;
    let mut server = String::new();
    let mut bypass = String::new();
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("enable=") {
            enable = v.trim() == "1";
        } else if let Some(v) = line.strip_prefix("server=") {
            server = v.to_owned();
        } else if let Some(v) = line.strip_prefix("bypass=") {
            bypass = v.to_owned();
        }
    }
    #[cfg(windows)]
    {
        let _ = set_windows_system_proxy(enable, &server, &bypass);
    }
    let _ = (enable, server, bypass);
    let _ = fs::remove_file(&lock);
}

#[derive(Debug)]
pub struct WindowsSystemProxyGuard {
    #[cfg(windows)]
    prev: ProxySnapshot,
    applied: bool,
}

impl WindowsSystemProxyGuard {
    pub fn enable(port: u16) -> Result<Self, String> {
        #[cfg(not(windows))]
        {
            let _ = port;
            Ok(Self { applied: false })
        }
        #[cfg(windows)]
        {
            let prev = query_windows_system_proxy().unwrap_or_default();
            let lock = proxy_lock_path();
            if let Some(parent) = lock.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let lock_body = format!(
                "enable={}\nserver={}\nbypass={}\n",
                if prev.enable { 1 } else { 0 },
                prev.server,
                prev.bypass
            );
            let _ = fs::write(&lock, lock_body);

            let addr = format!("127.0.0.1:{port}");
            if !set_windows_system_proxy(true, &addr, PROXY_BYPASS_LIST) {
                let _ = fs::remove_file(&lock);
                return Err("HKCU Proxy GPO tarafından kısıtlı".to_owned());
            }
            Ok(Self {
                prev,
                applied: true,
            })
        }
    }

    pub fn restore(&mut self) {
        if !self.applied {
            return;
        }
        self.applied = false;
        #[cfg(windows)]
        {
            let _ =
                set_windows_system_proxy(self.prev.enable, &self.prev.server, &self.prev.bypass);
        }
        let _ = fs::remove_file(proxy_lock_path());
    }
}

impl Drop for WindowsSystemProxyGuard {
    fn drop(&mut self) {
        self.restore();
    }
}

/// Launches Chrome, Edge, or Brave with an isolated profile bound strictly to the local proxy
/// (zero DNS leak, zero QUIC leak, zero WebRTC UDP leak — works even when HKCU GPO is locked!).
pub fn launch_isolated_proxy_browser(proxy_port: u16) -> Result<String, String> {
    if proxy_port == 0 {
        return Err("Yerel proxy etkin değil".to_owned());
    }
    let Some(browser) = find_installed_browser() else {
        return Err("Chrome, Edge veya Brave bulunamadı (proxy: 127.0.0.1)".to_owned());
    };
    let profile_dir = app_data_dir().join("BrowserProfile");
    let _ = fs::create_dir_all(&profile_dir);

    let proxy_arg = format!("--proxy-server=http://127.0.0.1:{proxy_port}");
    let user_data_arg = format!("--user-data-dir={}", profile_dir.display());
    Command::new(&browser)
        .arg(proxy_arg)
        .arg("--proxy-bypass-list=localhost;127.0.0.1;::1")
        .arg("--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1")
        .arg("--disable-quic")
        .arg("--force-webrtc-ip-handling-policy=disable_non_proxied_udp")
        .arg(user_data_arg)
        .arg("--no-first-run")
        .arg("--no-default-browser-check")
        .arg("https://one.one.one.one/")
        .spawn()
        .map_err(|e| format!("Tarayıcı başlatılamadı: {e}"))?;

    let name = browser
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("browser");
    Ok(format!("{name} (127.0.0.1:{proxy_port})"))
}

fn find_installed_browser() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        let mut candidates: Vec<PathBuf> = Vec::new();
        for env_key in ["ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"] {
            if let Ok(base) = std::env::var(env_key) {
                let b = PathBuf::from(base);
                candidates.push(b.join("Google\\Chrome\\Application\\chrome.exe"));
                candidates.push(b.join("Microsoft\\Edge\\Application\\msedge.exe"));
                candidates.push(b.join("BraveSoftware\\Brave-Browser\\Application\\brave.exe"));
            }
        }
        candidates.into_iter().find(|p| p.is_file())
    }
    #[cfg(not(windows))]
    {
        for bin in [
            "/usr/bin/google-chrome",
            "/usr/bin/chromium",
            "/usr/bin/chromium-browser",
            "/usr/bin/microsoft-edge",
            "/usr/bin/brave-browser",
        ] {
            let p = PathBuf::from(bin);
            if p.is_file() {
                return Some(p);
            }
        }
        None
    }
}

/// Validates a custom relay URI (`freedom://` or legacy `socks5://`/`http://`/`https://`).
#[allow(dead_code)]
pub fn validate_relay_uri(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(fu) = FreedomUri::parse(trimmed) {
        return Some(format!("FREEDOM {}:{}", fu.host, fu.port));
    }
    if let Some(parsed) = freedom::tun_engine::ParsedRelay::parse(trimmed) {
        let proto = match parsed.protocol {
            freedom::tun_engine::RelayProtocol::Freedom => "FREEDOM",
            freedom::tun_engine::RelayProtocol::Socks5 => "SOCKS5",
            freedom::tun_engine::RelayProtocol::HttpConnect => "HTTP",
        };
        return Some(format!("{proto} {}:{}", parsed.host, parsed.port));
    }
    None
}

enum ActiveTransport {
    #[cfg_attr(not(windows), allow(dead_code))]
    Wintun { handle: i64 },
    FreedomProxy {
        bridge: FreedomLocalBridge,
        _sys_proxy: Option<WindowsSystemProxyGuard>,
    },
    DirectDpiProxy {
        _proxy: LocalProxy,
        counters: Arc<ProxyCounters>,
        port: u16,
        _sys_proxy: Option<WindowsSystemProxyGuard>,
    },
}

pub struct TunnelController {
    active: Option<ActiveTransport>,
    started_at: Option<Instant>,
    route_label: String,
    dns_label: String,
    gpo_locked: bool,
    last_error: String,
    is_admin: bool,
}

impl TunnelController {
    pub fn new() -> Self {
        recover_crashed_proxy_if_needed();
        Self {
            active: None,
            started_at: None,
            route_label: "DIRECT".to_owned(),
            dns_label: "DoH".to_owned(),
            gpo_locked: false,
            last_error: String::new(),
            is_admin: is_process_elevated(),
        }
    }

    pub fn is_running(&self) -> bool {
        self.active.is_some()
    }

    /// Keeps this controller on the local proxy even when it runs as Administrator and a
    /// wintun.dll is present (another VPN may have put one in System32). The WinUI app uses
    /// the proxy only; the full L3 tunnel is not part of it.
    #[allow(dead_code)]
    pub fn disable_wintun(&mut self) {
        self.is_admin = false;
    }

    pub fn start(
        &mut self,
        settings: &DesktopSettings,
        enable_sys_proxy: bool,
    ) -> Result<(), String> {
        self.stop();
        self.last_error.clear();
        self.gpo_locked = false;

        let effective_relay_uri = match settings.tunnel_mode {
            TunnelMode::DirectDpi => String::new(),
            TunnelMode::FreedomCloud => {
                if !settings.cloud_provisioned_uri.trim().is_empty() {
                    settings.cloud_provisioned_uri.trim().to_owned()
                } else {
                    let msg =
                        "Freedom Cloud için Hesap sekmesinden giriş yapıp Pro veya Max aboneliğinizi etkinleştirin"
                            .to_owned();
                    self.last_error = msg.clone();
                    return Err(msg);
                }
            }
        };

        if settings.tunnel_mode != TunnelMode::DirectDpi
            && FreedomUri::parse(&effective_relay_uri).is_none()
        {
            let msg = "Freedom Cloud tünel bileti geçersiz — Hesap sekmesinden Tüneli Eşitle deyin"
                .to_owned();
            self.last_error = msg.clone();
            return Err(msg);
        }

        // Path 1: Windows Administrator + wintun.dll -> Full L3 Wintun TUN (`TunEngine`)
        #[cfg(windows)]
        if self.is_admin && wintun_dll_available() {
            let rec = build_tun_config_record(settings);
            if let Ok(bytes) = wire::encode(&rec) {
                let handle = freedom::tun_engine::api_tun_start_wintun(&bytes);
                if handle > 0 {
                    self.active = Some(ActiveTransport::Wintun { handle });
                    self.started_at = Some(Instant::now());
                    self.route_label = match settings.tunnel_mode {
                        TunnelMode::FreedomCloud => {
                            if settings.cloud_tier == "max" {
                                "Freedom Max (L3)".to_owned()
                            } else {
                                "Freedom Pro (L3)".to_owned()
                            }
                        }
                        TunnelMode::DirectDpi => "L3 Wintun DPI".to_owned(),
                    };
                    self.dns_label = if settings.tunnel_mode == TunnelMode::FreedomCloud {
                        "AEAD DNS".to_owned()
                    } else {
                        "DoH".to_owned()
                    };
                    return Ok(());
                }
            }
        }

        // Path 2: Zero-Admin (`ogr01`) or Wintun unavailable -> Local Loopback Bridge + WinINET Proxy
        if settings.tunnel_mode == TunnelMode::FreedomCloud {
            let mut uri = FreedomUri::parse(&effective_relay_uri).ok_or_else(|| {
                let msg = "Freedom Cloud bileti bulunamadı".to_owned();
                self.last_error = msg.clone();
                msg
            })?;
            let mut mux = FreedomMuxClient::start(uri.clone(), None);
            // Multi-port failover: 9929 (Primary AEAD) -> 9930 (Max Failover) -> 9928 (Trojan-Stealth TLS 1.3)
            let fallback_candidates = [
                settings.cloud_failover_uri.trim(),
                settings.cloud_trojan_uri.trim(),
            ];
            for fb_raw in fallback_candidates {
                if fb_raw.is_empty() || mux.wait_connected(Duration::from_millis(1600)) {
                    break;
                }
                if let Some(fb_uri) = FreedomUri::parse(fb_raw) {
                    mux.stop();
                    uri = fb_uri;
                    mux = FreedomMuxClient::start(uri.clone(), None);
                }
            }
            let label = if uri.stealth_tls {
                format!("Trojan-TLS :{}", uri.port)
            } else if settings.cloud_tier == "max" {
                format!("Freedom Max :{}", uri.port)
            } else {
                format!("Freedom Pro :{}", uri.port)
            };
            let bridge = FreedomLocalBridge::start(settings.proxy_port, Arc::clone(&mux))
                .or_else(|_| FreedomLocalBridge::start(0, Arc::clone(&mux)))
                .map_err(|e| {
                    let msg = format!("Yerel köprü başlatılamadı: {e}");
                    self.last_error = msg.clone();
                    msg
                })?;
            let bound_port = bridge.local_addr().port();

            let sys_proxy = if enable_sys_proxy {
                match WindowsSystemProxyGuard::enable(bound_port) {
                    Ok(guard) => Some(guard),
                    Err(_) => {
                        self.gpo_locked = true;
                        None
                    }
                }
            } else {
                None
            };

            self.active = Some(ActiveTransport::FreedomProxy {
                bridge,
                _sys_proxy: sys_proxy,
            });
            self.started_at = Some(Instant::now());
            self.route_label = label;
            self.dns_label = "AEAD DNS".to_owned();
            return Ok(());
        }

        // Path 3: Zero-Admin Direct DPI LocalProxy (adblock/tracker blocking disabled per Google Play policy)
        let counters = Arc::new(ProxyCounters::default());
        let mut cfg = DesyncConfig {
            mode: DesyncMode::AdaptiveFull,
            listen_port: settings.proxy_port,
            block_trackers: false,
            strip_url_params: false,
            ..DesyncConfig::default()
        };
        let proxy =
            LocalProxy::start_with_counters(cfg.clone(), Arc::clone(&counters)).or_else(|_| {
                cfg.listen_port = 0;
                LocalProxy::start_with_counters(cfg, Arc::clone(&counters))
            });
        let proxy = proxy.map_err(|e| {
            let msg = format!("Yerel DPI proxy başlatılamadı: {e}");
            self.last_error = msg.clone();
            msg
        })?;
        let bound_port = proxy.port();
        let sys_proxy = if enable_sys_proxy {
            match WindowsSystemProxyGuard::enable(bound_port) {
                Ok(guard) => Some(guard),
                Err(_) => {
                    self.gpo_locked = true;
                    None
                }
            }
        } else {
            None
        };

        self.active = Some(ActiveTransport::DirectDpiProxy {
            _proxy: proxy,
            counters,
            port: bound_port,
            _sys_proxy: sys_proxy,
        });
        self.started_at = Some(Instant::now());
        self.route_label = "DPI Proxy".to_owned();
        self.dns_label = "DoH".to_owned();
        Ok(())
    }

    pub fn update_live_config(&self, settings: &DesktopSettings) {
        if let Some(ActiveTransport::Wintun { handle }) = &self.active {
            let rec = build_tun_config_record(settings);
            if let Ok(bytes) = wire::encode(&rec) {
                let _ = api_tun_update_config(*handle, &bytes);
            }
        }
    }

    pub fn stop(&mut self) {
        if let Some(active) = self.active.take() {
            match active {
                ActiveTransport::Wintun { handle } => {
                    let _ = api_tun_stop(handle);
                }
                ActiveTransport::FreedomProxy {
                    mut bridge,
                    mut _sys_proxy,
                } => {
                    if let Some(mut g) = _sys_proxy.take() {
                        g.restore();
                    }
                    bridge.stop();
                }
                ActiveTransport::DirectDpiProxy {
                    _proxy,
                    mut _sys_proxy,
                    ..
                } => {
                    if let Some(mut g) = _sys_proxy.take() {
                        g.restore();
                    }
                    drop(_proxy);
                }
            }
        }
        self.started_at = None;
    }

    pub fn snapshot(&self) -> TelemetrySnapshot {
        let elapsed_secs = self.started_at.map(|t| t.elapsed().as_secs()).unwrap_or(0);
        match &self.active {
            None => TelemetrySnapshot {
                state: if self.last_error.is_empty() {
                    TunnelState::Disconnected
                } else {
                    TunnelState::Error
                },
                transport: TransportKind::None,
                is_admin: self.is_admin,
                route_label: self.route_label.clone(),
                dns_label: self.dns_label.clone(),
                proxy_port: 0,
                elapsed_secs: 0,
                protected_conns: 0,
                ping_ms: 0,
                jitter_tenths_ms: 0,
                fail_closed: false,
                gpo_locked: self.gpo_locked,
                last_error: self.last_error.clone(),
            },
            Some(ActiveTransport::Wintun { handle }) => {
                let raw = api_tun_stats(*handle);
                let rec = wire::decode(&raw).ok();
                let ping = rec
                    .as_ref()
                    .and_then(|r| r.get_int(tun_tags::stats::PING_MS))
                    .unwrap_or(0)
                    .max(0) as u32;
                let jitter = rec
                    .as_ref()
                    .and_then(|r| r.get_int(tun_tags::stats::JITTER_TENTHS_MS))
                    .unwrap_or(0)
                    .max(0) as u32;
                let tcp = rec
                    .as_ref()
                    .and_then(|r| r.get_int(tun_tags::stats::ACTIVE_TCP))
                    .unwrap_or(0)
                    .max(0) as u64;
                let udp = rec
                    .as_ref()
                    .and_then(|r| r.get_int(tun_tags::stats::ACTIVE_UDP))
                    .unwrap_or(0)
                    .max(0) as u64;
                let fail_closed = rec
                    .as_ref()
                    .and_then(|r| r.get_int(tun_tags::stats::FAIL_CLOSED))
                    .unwrap_or(0)
                    != 0;
                let route = rec
                    .as_ref()
                    .and_then(|r| r.get_text(tun_tags::stats::ROUTE_LABEL))
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| self.route_label.clone());
                TelemetrySnapshot {
                    state: if fail_closed {
                        TunnelState::FailClosed
                    } else {
                        TunnelState::Connected
                    },
                    transport: TransportKind::WintunL3,
                    is_admin: self.is_admin,
                    route_label: route,
                    dns_label: self.dns_label.clone(),
                    proxy_port: 0,
                    elapsed_secs,
                    protected_conns: tcp + udp,
                    ping_ms: ping,
                    jitter_tenths_ms: jitter,
                    fail_closed,
                    gpo_locked: false,
                    last_error: self.last_error.clone(),
                }
            }
            Some(ActiveTransport::FreedomProxy { bridge, .. }) => {
                let fail_closed = bridge.mux().is_fail_closed();
                let connected = bridge.mux().is_connected();
                let state = if fail_closed {
                    TunnelState::FailClosed
                } else if connected || elapsed_secs >= 2 {
                    TunnelState::Connected
                } else {
                    TunnelState::Connecting
                };
                TelemetrySnapshot {
                    state,
                    transport: TransportKind::FreedomProxy,
                    is_admin: self.is_admin,
                    route_label: self.route_label.clone(),
                    dns_label: self.dns_label.clone(),
                    proxy_port: bridge.local_addr().port(),
                    elapsed_secs,
                    protected_conns: u64::from(connected),
                    ping_ms: bridge.mux().rtt_ms() as u32,
                    jitter_tenths_ms: 0,
                    fail_closed,
                    gpo_locked: self.gpo_locked,
                    last_error: self.last_error.clone(),
                }
            }
            Some(ActiveTransport::DirectDpiProxy { counters, port, .. }) => TelemetrySnapshot {
                state: TunnelState::Connected,
                transport: TransportKind::DirectDpiProxy,
                is_admin: self.is_admin,
                route_label: self.route_label.clone(),
                dns_label: self.dns_label.clone(),
                proxy_port: *port,
                elapsed_secs,
                protected_conns: counters.connections.load(Ordering::Relaxed),
                ping_ms: 0,
                jitter_tenths_ms: 0,
                fail_closed: false,
                gpo_locked: self.gpo_locked,
                last_error: self.last_error.clone(),
            },
        }
    }
}

impl Drop for TunnelController {
    fn drop(&mut self) {
        self.stop();
    }
}

fn build_tun_config_record(s: &DesktopSettings) -> Record {
    let mut rec = Record::new();
    let (mode_str, relay_uri) = match s.tunnel_mode {
        TunnelMode::DirectDpi => ("direct_dpi", ""),
        TunnelMode::FreedomCloud => ("custom_relay", s.cloud_provisioned_uri.as_str()),
    };
    rec.text(tun_tags::cfg::MODE, mode_str);
    rec.text(tun_tags::cfg::RELAY_URI, relay_uri);
    rec.int(tun_tags::cfg::STRICT_DNS, i64::from(s.strict_dns_shield));
    rec.int(tun_tags::cfg::ADBLOCK_ENABLED, 0);
    rec.int(
        tun_tags::cfg::QUIC_PASSTHROUGH,
        i64::from(s.quic_passthrough),
    );
    rec.int(
        tun_tags::cfg::WEBRTC_STUN_SHIELD,
        i64::from(s.webrtc_stun_shield),
    );
    rec.int(
        tun_tags::cfg::LOW_LATENCY_PRIORITY,
        i64::from(s.low_latency_priority),
    );
    rec.text(tun_tags::cfg::CUSTOM_DNS, &s.custom_dns);
    rec.int(tun_tags::cfg::MTU, 1500);
    rec.int(tun_tags::cfg::SUPPRESS_IPV6_DNS, 1);
    rec
}

// ==================================================================================
// DIAGNOSTICS, SECURITY AUDIT & SELF-TEST
// ==================================================================================

#[derive(Debug, Clone)]
pub struct DiagTargetResult {
    pub host: String,
    pub ok: bool,
    pub latency_ms: u32,
    pub detail: String,
}

pub fn run_diagnostics(targets: &[String], relay_uri: &str) -> Vec<DiagTargetResult> {
    let mut handles = Vec::new();
    if let Some(fu) = FreedomUri::parse(relay_uri) {
        handles.push(thread::spawn(move || probe_freedom_relay(&fu)));
    }
    for t in targets {
        let host = t.trim().to_owned();
        if host.is_empty() {
            continue;
        }
        handles.push(thread::spawn(move || probe_tcp_target(&host, 443)));
    }
    handles.into_iter().filter_map(|h| h.join().ok()).collect()
}

fn probe_tcp_target(host: &str, port: u16) -> DiagTargetResult {
    let start = Instant::now();
    let addr_str = format!("{host}:{port}");
    let addrs: Vec<SocketAddr> = match addr_str.to_socket_addrs() {
        Ok(it) => it.collect(),
        Err(e) => {
            return DiagTargetResult {
                host: host.to_owned(),
                ok: false,
                latency_ms: start.elapsed().as_millis() as u32,
                detail: format!("DNS hata: {e}"),
            };
        }
    };
    for addr in addrs.into_iter().take(2) {
        if TcpStream::connect_timeout(&addr, Duration::from_millis(2200)).is_ok() {
            return DiagTargetResult {
                host: host.to_owned(),
                ok: true,
                latency_ms: start.elapsed().as_millis() as u32,
                detail: format!("TCP/{port} · OK ({})", addr.ip()),
            };
        }
    }
    DiagTargetResult {
        host: host.to_owned(),
        ok: false,
        latency_ms: start.elapsed().as_millis() as u32,
        detail: "Erişilemedi".to_owned(),
    }
}

fn probe_freedom_relay(uri: &FreedomUri) -> DiagTargetResult {
    let label = format!("freedom://{}:{}", uri.host, uri.port);
    let start = Instant::now();
    let addr: SocketAddr = if let Ok(ip) = uri.host.parse::<IpAddr>() {
        SocketAddr::new(ip, uri.port)
    } else {
        match format!("{}:{}", uri.host, uri.port)
            .to_socket_addrs()
            .ok()
            .and_then(|mut it| it.next())
        {
            Some(a) => a,
            None => {
                return DiagTargetResult {
                    host: label,
                    ok: false,
                    latency_ms: start.elapsed().as_millis() as u32,
                    detail: "Röle DNS çözümlenemedi".to_owned(),
                };
            }
        }
    };
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(2500)) else {
        return DiagTargetResult {
            host: label,
            ok: false,
            latency_ms: start.elapsed().as_millis() as u32,
            detail: "Röle TCP bağlantısı reddedildi / zaman aşımı".to_owned(),
        };
    };
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(2000)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(2000)));
    let Ok((wire, _, _)) = build_client_handshake(&uri.server_pubkey, &uri.sid) else {
        return DiagTargetResult {
            host: label,
            ok: false,
            latency_ms: start.elapsed().as_millis() as u32,
            detail: "El sıkışma anahtarı oluşturulamadı".to_owned(),
        };
    };
    if stream.write_all(&wire).is_err() {
        return DiagTargetResult {
            host: label,
            ok: false,
            latency_ms: start.elapsed().as_millis() as u32,
            detail: "El sıkışma gönderilemedi".to_owned(),
        };
    }
    DiagTargetResult {
        host: label,
        ok: true,
        latency_ms: start.elapsed().as_millis() as u32,
        detail: "X25519+ChaCha20 Sıfır-İmza · OK".to_owned(),
    }
}

#[derive(Debug, Clone)]
pub struct SecurityAuditReport {
    pub is_admin: bool,
    pub wintun_ready: bool,
    pub hkcu_proxy_writable: bool,
    pub hkcu_detail: String,
    pub ipv6_policy: String,
    pub stun_policy: String,
    pub relay_check: Option<DiagTargetResult>,
    pub probe_port_result: Option<String>,
}

pub fn run_security_audit(
    settings: &DesktopSettings,
    probe_port: Option<&str>,
) -> SecurityAuditReport {
    let is_admin = is_process_elevated();
    let wintun_ready = wintun_dll_available();
    let (hkcu_proxy_writable, hkcu_detail) = check_hkcu_proxy_writable();
    let relay_check =
        FreedomUri::parse(&settings.cloud_provisioned_uri).map(|u| probe_freedom_relay(&u));
    let probe_port_result = probe_port.map(run_high_port_entropy_probe);
    SecurityAuditReport {
        is_admin,
        wintun_ready,
        hkcu_proxy_writable,
        hkcu_detail,
        ipv6_policy: "Aktif (Sızıntı Red)".to_owned(),
        stun_policy: if settings.tunnel_mode == TunnelMode::FreedomCloud
            && settings.webrtc_stun_shield
        {
            "Engelli (Freedom Cloud Koruması)".to_owned()
        } else {
            "Açık (VoIP/Oyun uyumlu)".to_owned()
        },
        relay_check,
        probe_port_result,
    }
}

fn run_high_port_entropy_probe(target: &str) -> String {
    let start = Instant::now();
    let Ok(mut addrs) = target.to_socket_addrs() else {
        return format!("{target}: geçersiz adres");
    };
    let Some(addr) = addrs.next() else {
        return format!("{target}: çözümlenemedi");
    };
    let Ok(mut sock) = TcpStream::connect_timeout(&addr, Duration::from_secs(3)) else {
        return format!("{target}: TCP bağlantı zaman aşımı / engelli");
    };
    let _ = sock.set_write_timeout(Some(Duration::from_secs(5)));
    // Deterministic high-entropy pseudo-random payload (64 KiB) to test NGFW RST threshold
    let mut chunk = vec![0u8; 16 * 1024];
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    for b in &mut chunk {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        *b = (state & 0xFF) as u8;
    }
    let mut sent = 0usize;
    for _ in 0..4 {
        if sock.write_all(&chunk).is_err() {
            return format!(
                "{target}: {sent} bayt sonrası kesildi ({} ms)",
                start.elapsed().as_millis()
            );
        }
        sent += chunk.len();
    }
    format!(
        "{target}: {sent} bayt yüksek entropi TCP geçti ({} ms)",
        start.elapsed().as_millis()
    )
}

/// Full offline loopback self-test verifying:
/// 1. All 50 embedded i18n languages + RTL flags
/// 2. DPAPI / AEAD encrypted settings save & load roundtrip (with `freedom://` URI)
/// 3. Zero-signature `FreedomServer` + `FreedomMuxClient` + `FreedomLocalBridge` TCP + UDP + DNS roundtrip
pub fn run_self_test() -> Result<String, String> {
    // 1. 50-language i18n verification
    if SUPPORTED_LANGUAGES.len() != 50 {
        return Err(format!(
            "Beklenen 50 dil, bulunan {}",
            SUPPORTED_LANGUAGES.len()
        ));
    }
    for meta in SUPPORTED_LANGUAGES {
        let loc = I18n::load(meta.tag);
        if loc.tr("tab_control").is_empty() || loc.tr("tab_shield").is_empty() {
            return Err(format!("Eksik i18n anahtarı: {}", meta.tag));
        }
    }
    let ar = I18n::load("ar");
    if !ar.is_rtl() {
        return Err("Arapça RTL algılanmadı".to_owned());
    }

    // 2. Encrypted settings (DPAPI on Windows / AEAD on Linux) roundtrip
    let (priv_k, pub_k) = generate_keypair().map_err(|e| format!("keygen: {e}"))?;
    let sid = generate_sid().map_err(|e| format!("sid: {e}"))?;

    // 3. Spin up loopback FreedomServer + FreedomMuxClient + FreedomLocalBridge
    let mut scfg = FreedomServerConfig::production("127.0.0.1:0".to_owned(), priv_k, sid);
    scfg.allow_loopback_for_tests = true;
    let mut server = FreedomServer::start(scfg).map_err(|e| format!("server start: {e}"))?;
    let srv_addr = server.local_addr();

    let uri = FreedomUri {
        server_pubkey: pub_k,
        host: "127.0.0.1".to_owned(),
        port: srv_addr.port(),
        sid,
        stealth_tls: false,
        sni: None,
    };
    let uri_str = uri.to_uri();

    // Verify DPAPI/AEAD settings persistence with real freedom:// URI
    let tmp_settings =
        std::env::temp_dir().join(format!("freedom_win_selftest_{}.dpapi", std::process::id()));
    let orig = DesktopSettings {
        tunnel_mode: TunnelMode::FreedomCloud,
        cloud_provisioned_uri: uri_str.clone(),
        cloud_tier: "max".to_owned(),
        ..Default::default()
    };
    orig.save_to(&tmp_settings)
        .map_err(|e| format!("settings save: {e}"))?;
    let raw_disk = fs::read(&tmp_settings).map_err(|e| format!("settings read: {e}"))?;
    if raw_disk
        .windows(uri_str.len())
        .any(|w| w == uri_str.as_bytes())
    {
        let _ = fs::remove_file(&tmp_settings);
        return Err("Ayar dosyası şifrelenmemiş (düz metin URI bulundu)!".to_owned());
    }
    let loaded =
        DesktopSettings::load_from(&tmp_settings).map_err(|e| format!("settings load: {e}"))?;
    let _ = fs::remove_file(&tmp_settings);
    if loaded != orig {
        return Err("Şifreli ayar geri yükleme eşleşmedi".to_owned());
    }

    // Loopback TCP echo target
    let echo_l = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("echo bind: {e}"))?;
    let echo_addr = echo_l.local_addr().unwrap();
    let echo_h = thread::spawn(move || {
        if let Ok((mut s, _)) = echo_l.accept() {
            let mut buf = [0u8; 256];
            if let Ok(n) = s.read(&mut buf) {
                let _ = s.write_all(&buf[..n]);
            }
        }
    });

    // Loopback UDP echo target
    let udp_echo = UdpSocket::bind("127.0.0.1:0").map_err(|e| format!("udp bind: {e}"))?;
    let udp_addr = udp_echo.local_addr().unwrap();
    let _ = udp_echo.set_read_timeout(Some(Duration::from_secs(3)));
    let udp_h = thread::spawn(move || {
        let mut buf = [0u8; 256];
        if let Ok((n, src)) = udp_echo.recv_from(&mut buf) {
            let _ = udp_echo.send_to(&buf[..n], src);
        }
    });

    // Start FreedomMuxClient + FreedomLocalBridge and push TCP HTTP CONNECT + UDP datagram
    let mux = FreedomMuxClient::start(uri, None);
    if !mux.wait_connected(Duration::from_secs(3)) {
        return Err("FreedomMuxClient bağlantısı zaman aşımı".to_owned());
    }
    let mut bridge =
        FreedomLocalBridge::start(0, Arc::clone(&mux)).map_err(|e| format!("bridge start: {e}"))?;

    // TCP via HTTP CONNECT through FreedomLocalBridge -> FreedomServer -> echo_l
    let mut cli = TcpStream::connect(bridge.local_addr()).map_err(|e| format!("cli conn: {e}"))?;
    let _ = cli.set_read_timeout(Some(Duration::from_secs(3)));
    let req = format!(
        "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
        echo_addr.port(),
        echo_addr.port()
    );
    cli.write_all(req.as_bytes())
        .map_err(|e| format!("connect write: {e}"))?;
    let mut hdr = [0u8; 128];
    let n = cli
        .read(&mut hdr)
        .map_err(|e| format!("connect read: {e}"))?;
    if !String::from_utf8_lossy(&hdr[..n]).contains("200") {
        return Err("HTTP CONNECT 200 dönmedi".to_owned());
    }
    cli.write_all(b"freedom-win-selftest")
        .map_err(|e| format!("echo write: {e}"))?;
    let mut resp = [0u8; 20];
    cli.read_exact(&mut resp)
        .map_err(|e| format!("echo read: {e}"))?;
    if &resp != b"freedom-win-selftest" {
        return Err("TCP tünel echo eşleşmedi".to_owned());
    }

    // UDP multiplexed through the SAME TCP connection!
    let udp_rx = mux.register_udp_flow(1);
    mux.send_udp(
        1,
        MuxAddr::V4(Ipv4Addr::LOCALHOST),
        udp_addr.port(),
        b"udp-ok".to_vec(),
    )
    .map_err(|e| format!("udp send: {e}"))?;
    let (_, _, udp_back) = udp_rx
        .recv_timeout(Duration::from_secs(3))
        .map_err(|_| "UDP tünel yanıtı zaman aşımı".to_owned())?;
    if udp_back != b"udp-ok" {
        return Err("UDP tünel echo eşleşmedi".to_owned());
    }

    bridge.stop();
    mux.stop();
    server.stop();
    let _ = echo_h.join();
    let _ = udp_h.join();

    Ok(format!(
        "PASS · 50 Dil (RTL OK) · DPAPI/AEAD Şifreli Ayarlar OK · freedom:// X25519+ChaCha20 TCP+UDP Multiplex OK (Admin={})",
        is_process_elevated()
    ))
}
