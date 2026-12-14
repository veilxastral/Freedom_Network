//! Freedom Network connection engine for the WinUI 3 app (`Windows/WinUI`).
//!
//! It reuses the engine of the earlier egui app (`Native/WinApp`) as it is, and puts a small
//! C ABI in front of it so the C# app can call it through P/Invoke:
//!
//! - `fn_bridge_version() -> u32`
//! - `fn_start(config_json, len) -> i32` (0 = started; otherwise read `last_error` from the snapshot)
//! - `fn_stop()`
//! - `fn_snapshot(buf, cap) -> usize` (writes UTF-8 JSON; returns the length it needs)
//! - `fn_is_admin() -> i32`, `fn_wintun_available() -> i32`
//! - `fn_restore_proxy()` (puts back Windows' proxy setting after a run that didn't close cleanly)
//! - `fn_proxy_on(port) -> i32`, `fn_proxy_off()` (Windows' proxy setting for the Xray engine, which
//!   runs as its own process; same crash-safe lock file as the built-in engine) [version 2]
//!
//! The engine lives on one thread of its own, so nothing here needs to be `Send`, and every
//! call is wrapped in `catch_unwind` so a panic never crosses into the C# side.

#![allow(dead_code)]
#![allow(clippy::undocumented_unsafe_blocks)]

#[path = "../../WinApp/src/cloud.rs"]
mod cloud;
#[path = "../../WinApp/src/i18n.rs"]
mod i18n;
#[path = "../../WinApp/src/platform.rs"]
mod platform;
#[path = "../../WinApp/src/settings.rs"]
mod settings;

use platform::{TelemetrySnapshot, TransportKind, TunnelController, TunnelState};
use serde::Deserialize;
use settings::{DesktopSettings, TunnelMode};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::Duration;

/// Bumped whenever the C ABI changes, so the app can refuse a DLL that doesn't match.
const BRIDGE_VERSION: u32 = 2;

/// What the app sends to `fn_start`, as JSON. Unknown fields are ignored.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct StartConfig {
    /// "bypass" (free, on this computer) or "cloud" (Pro tunnel).
    mode: String,
    /// Point Windows' own proxy setting at the local bridge (Internet settings, per user).
    system_proxy: bool,
    secure_dns: bool,
    webrtc_guard: bool,
    /// Pro tunnel ticket and its backup, from the account (filled in once sign-in is wired).
    relay_uri: String,
    failover_uri: String,
    tier: String,
    proxy_port: u16,
    /// The network's own HTTP proxy ("host:port"), read by the app before it put its own entry
    /// in Windows' proxy setting. The free mode then reaches sites through it. Empty = none.
    upstream_proxy: String,
}

impl StartConfig {
    fn to_settings(&self) -> DesktopSettings {
        let mut s = DesktopSettings::default();
        s.tunnel_mode = if self.mode.eq_ignore_ascii_case("cloud") {
            TunnelMode::FreedomCloud
        } else {
            TunnelMode::DirectDpi
        };
        s.strict_dns_shield = self.secure_dns;
        s.webrtc_stun_shield = self.webrtc_guard;
        s.cloud_provisioned_uri = self.relay_uri.trim().to_owned();
        s.cloud_failover_uri = self.failover_uri.trim().to_owned();
        if !self.tier.trim().is_empty() {
            s.cloud_tier = self.tier.trim().to_owned();
        }
        if self.proxy_port != 0 {
            s.proxy_port = self.proxy_port;
        }
        s
    }
}

enum Command {
    Start(StartConfig, Sender<Result<(), String>>),
    Stop(Sender<()>),
    Snapshot(Sender<TelemetrySnapshot>),
}

struct Engine {
    tx: Mutex<Sender<Command>>,
}

fn engine() -> &'static Engine {
    static ENGINE: OnceLock<Engine> = OnceLock::new();
    ENGINE.get_or_init(|| {
        let (tx, rx) = channel::<Command>();
        thread::Builder::new()
            .name("freedom-engine".to_owned())
            .spawn(move || engine_loop(rx))
            .expect("engine thread");
        Engine { tx: Mutex::new(tx) }
    })
}

fn engine_loop(rx: Receiver<Command>) {
    let mut controller = TunnelController::new();
    controller.disable_wintun();
    while let Ok(cmd) = rx.recv() {
        let outcome = catch_unwind(AssertUnwindSafe(|| match cmd {
            Command::Start(cfg, reply) => {
                let settings = cfg.to_settings();
                freedom::desync::set_upstream_proxy(Some(cfg.upstream_proxy.clone()));
                let result = controller.start(&settings, cfg.system_proxy);
                let _ = reply.send(result);
            }
            Command::Stop(reply) => {
                controller.stop();
                let _ = reply.send(());
            }
            Command::Snapshot(reply) => {
                let _ = reply.send(controller.snapshot());
            }
        }));
        if outcome.is_err() {
            // A panic inside the engine: drop whatever was running (restores the system proxy)
            // and keep serving with a fresh controller.
            controller = TunnelController::new();
            controller.disable_wintun();
        }
    }
    controller.stop();
}

fn send(cmd: Command) -> bool {
    match engine().tx.lock() {
        Ok(tx) => tx.send(cmd).is_ok(),
        Err(_) => false,
    }
}

fn state_name(s: TunnelState) -> &'static str {
    match s {
        TunnelState::Disconnected => "disconnected",
        TunnelState::Connecting => "connecting",
        TunnelState::Connected => "connected",
        TunnelState::FailClosed => "fail_closed",
        TunnelState::Error => "error",
    }
}

fn transport_name(t: TransportKind) -> &'static str {
    match t {
        TransportKind::None => "none",
        TransportKind::WintunL3 => "wintun",
        TransportKind::FreedomProxy => "freedom_proxy",
        TransportKind::DirectDpiProxy => "dpi_proxy",
    }
}

fn snapshot_json(s: &TelemetrySnapshot) -> String {
    serde_json::json!({
        "state": state_name(s.state),
        "transport": transport_name(s.transport),
        "is_admin": s.is_admin,
        "route": s.route_label,
        "dns": s.dns_label,
        "proxy_port": s.proxy_port,
        "elapsed_secs": s.elapsed_secs,
        "connections": s.protected_conns,
        "ping_ms": s.ping_ms,
        "fail_closed": s.fail_closed,
        "system_proxy_locked": s.gpo_locked,
        "last_error": s.last_error,
    })
    .to_string()
}

fn current_snapshot() -> TelemetrySnapshot {
    let (tx, rx) = channel();
    if send(Command::Snapshot(tx))
        && let Ok(s) = rx.recv_timeout(Duration::from_secs(5))
    {
        return s;
    }
    TelemetrySnapshot {
        state: TunnelState::Error,
        last_error: "engine not answering".to_owned(),
        ..TelemetrySnapshot::default()
    }
}

/// Version of this C ABI.
#[unsafe(no_mangle)]
pub extern "C" fn fn_bridge_version() -> u32 {
    BRIDGE_VERSION
}

/// Starts the connection with a JSON config (see `StartConfig`). Returns 0 when it started,
/// 1 when the engine refused (reason in the snapshot's `last_error`), 2 for a bad config,
/// 3 when the engine didn't answer.
///
/// # Safety
/// `config` must point to `len` readable bytes of UTF-8, or be null with `len` 0.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fn_start(config: *const u8, len: usize) -> i32 {
    let bytes: &[u8] = if config.is_null() || len == 0 {
        &[]
    } else {
        // SAFETY: the caller promises `len` readable bytes at `config`.
        unsafe { std::slice::from_raw_parts(config, len) }
    };
    let parsed = if bytes.is_empty() {
        Ok(StartConfig::default())
    } else {
        serde_json::from_slice::<StartConfig>(bytes)
    };
    catch_unwind(AssertUnwindSafe(move || {
        let Ok(cfg) = parsed else { return 2 };
        let (tx, rx) = channel();
        if !send(Command::Start(cfg, tx)) {
            return 3;
        }
        match rx.recv_timeout(Duration::from_secs(20)) {
            Ok(Ok(())) => 0,
            Ok(Err(_)) => 1,
            Err(_) => 3,
        }
    }))
    .unwrap_or(3)
}

/// Stops the connection and restores Windows' proxy setting if the engine changed it.
#[unsafe(no_mangle)]
pub extern "C" fn fn_stop() {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let (tx, rx) = channel();
        if send(Command::Stop(tx)) {
            let _ = rx.recv_timeout(Duration::from_secs(10));
        }
    }));
}

/// Writes the current state as UTF-8 JSON into `buf` and returns its full length.
/// When the return value is larger than `cap`, nothing is written: call again with a bigger buffer.
///
/// # Safety
/// `buf` must point to `cap` writable bytes, or be null with `cap` 0.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fn_snapshot(buf: *mut u8, cap: usize) -> usize {
    let json = catch_unwind(AssertUnwindSafe(|| snapshot_json(&current_snapshot())))
        .unwrap_or_else(|_| r#"{"state":"error","last_error":"engine panic"}"#.to_owned());
    let bytes = json.as_bytes();
    if !buf.is_null() && bytes.len() <= cap {
        // SAFETY: the caller promises `cap` writable bytes at `buf`, and we write at most that.
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), buf, bytes.len()) };
    }
    bytes.len()
}

/// 1 when the app runs as Administrator (needed for the full Wintun tunnel), else 0.
#[unsafe(no_mangle)]
pub extern "C" fn fn_is_admin() -> i32 {
    catch_unwind(AssertUnwindSafe(|| i32::from(platform::is_process_elevated()))).unwrap_or(0)
}

/// 1 when wintun.dll sits next to the app, else 0.
#[unsafe(no_mangle)]
pub extern "C" fn fn_wintun_available() -> i32 {
    catch_unwind(AssertUnwindSafe(|| i32::from(platform::wintun_dll_available()))).unwrap_or(0)
}

/// Puts Windows' proxy setting back the way it was if an earlier run changed it and then ended
/// without closing cleanly (crash, killed by Task Manager or an uninstaller). Does nothing otherwise.
/// Meant for the app's `--cleanup` launch, before any connection starts in this process.
#[unsafe(no_mangle)]
pub extern "C" fn fn_restore_proxy() {
    let _ = catch_unwind(AssertUnwindSafe(platform::recover_crashed_proxy_if_needed));
}

/// Loads the downloaded threat protection list (one host per line) from a UTF-8 file path.
/// Returns how many hosts were loaded, or -1 when the path or the file can't be read.
///
/// # Safety
/// `path` must point to `len` readable bytes of UTF-8.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fn_load_threats(path: *const u8, len: usize) -> i64 {
    if path.is_null() || len == 0 || len > 4096 {
        return -1;
    }
    // SAFETY: the caller promises `len` readable bytes at `path`.
    let bytes = unsafe { std::slice::from_raw_parts(path, len) };
    let Ok(p) = std::str::from_utf8(bytes) else { return -1 };
    let p = p.to_owned();
    catch_unwind(AssertUnwindSafe(move || match freedom::adblock::load_threat_file(&p) {
        Ok(n) => i64::try_from(n).unwrap_or(i64::MAX),
        Err(_) => -1,
    }))
    .unwrap_or(-1)
}

/// Windows' proxy setting while the Xray engine (a separate process) serves on 127.0.0.1.
static XRAY_PROXY: Mutex<Option<platform::WindowsSystemProxyGuard>> = Mutex::new(None);

/// Points Windows' proxy setting (per user) at `127.0.0.1:port`, remembering the old setting in
/// the same lock file the built-in engine uses, so `fn_restore_proxy` and `--cleanup` put it back
/// after a crash. Returns 0 when set, 1 when Windows refused (policy lock), 2 for a bad port.
#[unsafe(no_mangle)]
pub extern "C" fn fn_proxy_on(port: u16) -> i32 {
    if port == 0 {
        return 2;
    }
    catch_unwind(AssertUnwindSafe(|| {
        // Make sure the engine thread exists first: when it starts it puts back any proxy setting
        // left by a crashed run, and that must not happen after we have set ours.
        let _ = current_snapshot();
        let Ok(mut slot) = XRAY_PROXY.lock() else { return 1 };
        if let Some(mut old) = slot.take() {
            old.restore();
        }
        match platform::WindowsSystemProxyGuard::enable(port) {
            Ok(guard) => {
                *slot = Some(guard);
                0
            }
            Err(_) => 1,
        }
    }))
    .unwrap_or(1)
}

/// Puts back the proxy setting that `fn_proxy_on` replaced. Does nothing when it isn't set.
#[unsafe(no_mangle)]
pub extern "C" fn fn_proxy_off() {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if let Ok(mut slot) = XRAY_PROXY.lock()
            && let Some(mut guard) = slot.take()
        {
            guard.restore();
        }
    }));
}
