#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]
//! Freedom Network v1.0.0 — 100% Pure Rust Windows Desktop App (`freedom-win`, ~4 MB single `.exe`).
//! Supports both sleek Matte-Carbon `egui`/`eframe` GUI and full headless CLI (`--cli`, `--audit`,
//! `--self-test`, `--mode`, `--relay`, `--proxy`, `--launch-browser`).

mod cloud;
mod i18n;
mod platform;
mod settings;
mod ui;

use platform::{
    TunnelController, launch_isolated_proxy_browser, recover_crashed_proxy_if_needed,
    run_security_audit, run_self_test,
};
use settings::{DesktopSettings, TunnelMode};
use std::process::ExitCode;
use std::thread;
use std::time::Duration;

fn attach_parent_console_if_windows() {
    #[cfg(windows)]
    {
        const ATTACH_PARENT_PROCESS: u32 = u32::MAX;
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn AttachConsole(dw_process_id: u32) -> i32;
        }
        // SAFETY: attaching to parent CMD/PowerShell console when invoked with CLI flags.
        unsafe {
            let _ = AttachConsole(ATTACH_PARENT_PROCESS);
        }
    }
}

fn print_help() {
    println!(
        "Freedom Network v1.0.0 — Pure Rust Windows Client (Zero-Signature freedom:// + Wintun + Zero-Admin Proxy)\n\
         \n\
         KULLANIM:\n\
           FreedomNetwork.exe                      Grafik arayüzü (Matte-Carbon GUI) başlatır\n\
           FreedomNetwork.exe --cli [SEÇENEKLER]   Konsol modunda tünel/proxy çalıştırır\n\
           FreedomNetwork.exe --audit [--probe-port host:port]\n\
                                                   Yetki, HKCU GPO, IPv6/STUN ve yüksek port denetimi yapar\n\
           FreedomNetwork.exe --self-test          Çevrimdışı uçtan uca X25519+ChaCha20+DPAPI+50-dil testi\n\
         \n\
         SEÇENEKLER:\n\
           --mode <direct|relay>     Çıkış modu (Freedom Free veya Freedom Cloud)\n\
           --relay <URI>             freedom://<64hex>@<ip>:9929?sid=<16hex>\n\
           --proxy <port>            Yerel HTTP+SOCKS5 köprü portu (varsayılan 10808)\n\
           --no-sys-proxy            HKCU WinINET sistem proxy'sini değiştirmeden çalış\n\
           --launch-browser          Bağlantı sonrası izole proxy tarayıcısını aç\n\
           -h, --help                Bu yardım metnini gösterir"
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let has_cli_args = !args.is_empty();
    if has_cli_args {
        attach_parent_console_if_windows();
    }

    recover_crashed_proxy_if_needed();
    let mut cfg = DesktopSettings::load_default();

    if !has_cli_args {
        return match ui::launch_gui(cfg) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                attach_parent_console_if_windows();
                eprintln!("GUI başlatılamadı: {e}");
                ExitCode::FAILURE
            }
        };
    }

    let mut cli_mode = false;
    let mut audit_mode = false;
    let mut self_test_mode = false;
    let mut enable_sys_proxy = true;
    let mut launch_browser = false;
    let mut probe_port: Option<String> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_help();
                return ExitCode::SUCCESS;
            }
            "--cli" => cli_mode = true,
            "--audit" => audit_mode = true,
            "--self-test" => self_test_mode = true,
            "--no-sys-proxy" => enable_sys_proxy = false,
            "--launch-browser" => launch_browser = true,
            "--mode" => {
                i += 1;
                if let Some(m) = args.get(i) {
                    cfg.tunnel_mode = TunnelMode::from_str_lossy(m);
                }
            }
            "--proxy" => {
                i += 1;
                if let Some(p) = args.get(i)
                    && let Ok(port) = p.parse::<u16>()
                {
                    cfg.proxy_port = port;
                }
            }
            "--probe-port" => {
                i += 1;
                if let Some(target) = args.get(i) {
                    probe_port = Some(target.clone());
                }
            }
            other => {
                eprintln!("Bilinmeyen argüman: {other} (--help ile seçenekleri görün)");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    if self_test_mode {
        return match run_self_test() {
            Ok(summary) => {
                println!("[freedom-win self-test] {summary}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("[freedom-win self-test] FAIL: {e}");
                ExitCode::FAILURE
            }
        };
    }

    if audit_mode {
        let rep = run_security_audit(&cfg, probe_port.as_deref());
        println!("=== Freedom Network v1.0.0 Güvenlik & Ağ Denetimi ===");
        println!(
            "Yetki          : {}",
            if rep.is_admin {
                "Yönetici (L3 Wintun)"
            } else {
                "Standart Kullanıcı (Sıfır-Yetki Proxy)"
            }
        );
        println!(
            "Wintun DLL     : {}",
            if rep.wintun_ready { "Hazır" } else { "Yok" }
        );
        println!("HKCU Proxy GPO : {}", rep.hkcu_detail);
        println!("IPv6 Koruması  : {}", rep.ipv6_policy);
        println!("STUN Politikası: {}", rep.stun_policy);
        if let Some(rc) = rep.relay_check {
            println!(
                "Tünel Testi    : {} -> {} ({} ms)",
                rc.host, rc.detail, rc.latency_ms
            );
        }
        if let Some(pp) = rep.probe_port_result {
            println!("Port Entropi   : {pp}");
        }
        return ExitCode::SUCCESS;
    }

    if cli_mode {
        let mut ctrl = TunnelController::new();
        if let Err(e) = ctrl.start(&cfg, enable_sys_proxy) {
            eprintln!("Başlatma hatası: {e}");
            return ExitCode::FAILURE;
        }
        let snap = ctrl.snapshot();
        println!(
            "[freedom-win] Aktif | Rota: {} | Proxy: 127.0.0.1:{} | GPO Kilitli: {}",
            snap.route_label, snap.proxy_port, snap.gpo_locked
        );
        if launch_browser && snap.proxy_port > 0 {
            match launch_isolated_proxy_browser(snap.proxy_port) {
                Ok(b) => println!("[freedom-win] İzole tarayıcı açıldı: {b}"),
                Err(e) => eprintln!("[freedom-win] Tarayıcı uyarısı: {e}"),
            }
        }
        println!("[freedom-win] Durdurmak için Ctrl+C tuşlarına basın...");
        loop {
            thread::sleep(Duration::from_secs(1));
        }
    }

    // Arguments updated settings -> open GUI with those settings
    let _ = cfg.save_default();
    match ui::launch_gui(cfg) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("GUI başlatılamadı: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_50_embedded_languages_load_with_rtl_detection() {
        assert_eq!(i18n::SUPPORTED_LANGUAGES.len(), 50);
        for meta in i18n::SUPPORTED_LANGUAGES {
            let loc = i18n::I18n::load(meta.tag);
            assert_eq!(loc.active_tag(), meta.tag);
            assert!(!loc.tr("tab_control").is_empty());
            assert!(!loc.tr("tab_shield").is_empty());
            assert!(!loc.tr("tab_diagnostics").is_empty());
        }
        assert!(i18n::I18n::load("ar").is_rtl());
        assert!(i18n::I18n::load("fa").is_rtl());
        assert!(i18n::I18n::load("he").is_rtl());
        assert!(i18n::I18n::load("ur").is_rtl());
        assert!(!i18n::I18n::load("tr").is_rtl());
        assert!(!i18n::I18n::load("en").is_rtl());
    }

    #[test]
    fn encrypted_settings_roundtrip_and_tamper_rejection() {
        let tmp = std::env::temp_dir().join(format!(
            "freedom_win_unit_settings_{}.dpapi",
            std::process::id()
        ));
        let s = DesktopSettings {
            tunnel_mode: TunnelMode::FreedomCloud,
            cloud_provisioned_uri: "freedom://0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef@77.216.133.227:9929?sid=0011223344556677".to_owned(),
            language_tag: "tr".to_owned(),
            cloud_email: "eaquelxonline@gmail.com".to_owned(),
            cloud_tier: "max".to_owned(),
            cloud_is_admin: true,
            cloud_is_superadmin: true,
            cloud_access_token: "eyJhbGciOiJIUzI1NiJ9.secret".to_owned(),
            ..Default::default()
        };
        s.save_to(&tmp).expect("save encrypted settings");

        let mut raw = std::fs::read(&tmp).expect("read encrypted blob");
        assert!(
            !raw.windows(16).any(|w| w == b"77.216.133.227:9"),
            "relay IP/secret must never appear in plaintext on disk"
        );
        let loaded = DesktopSettings::load_from(&tmp).expect("load encrypted settings");
        assert_eq!(loaded, s);

        // Tamper 1 byte -> must fail authentication
        let last = raw.len() - 1;
        raw[last] ^= 0xFF;
        std::fs::write(&tmp, &raw).expect("write tampered");
        assert!(DesktopSettings::load_from(&tmp).is_err());
        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn self_test_passes_end_to_end() {
        let res = run_self_test().expect("self-test must pass");
        assert!(res.contains("PASS"));
    }
}
