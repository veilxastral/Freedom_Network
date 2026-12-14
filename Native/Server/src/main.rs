//! Freedom Network v1.0.0 — Unified Commercial VPS Server (`freedom-server`).
//! Runs BOTH:
//!   1. Zero-Signature `freedom://` AEAD Multiplex Data Plane (`0.0.0.0:9929` + `0.0.0.0:44332` Max failover)
//!      supporting 100–500+ concurrent paying subscribers with per-tier device caps (Pro=4, Max=6)
//!   2. Control Plane HTTPS-behind-Caddy REST API (`127.0.0.1:8080`) for Email Auth, Google Sign-In,
//!      Google Play Billing v2 verification, Freedom Cloud provisioning, and Play Store compliance pages.

mod api;
mod security;
mod store;
mod passkey;
mod totp;
mod xray;
mod diag;
mod threats;
mod link;

use api::{ApiConfig, ControlPlaneServer};
use freedom::freedom_proto::{
    DEFAULT_PORT, FreedomServer, FreedomServerConfig, FreedomUri, MultiSidRegistry,
    SubscriptionTier, generate_keypair, generate_sid, hex_decode_exact, hex_encode,
    public_from_private,
};
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::thread;
use std::time::Duration;
use store::{AccountStore, now_unix};
use zeroize::Zeroizing;

const DEFAULT_CONFIG_PATH: &str = "/etc/freedom/server.toml";
const DEFAULT_DB_PATH: &str = "/var/lib/freedom/users.db";
/// SHA-256 of the app's upload certificate (public; Android checks it for passkeys).
const RELEASE_CERT_SHA256: &str =
    "25:8F:59:8B:82:67:F1:2B:FF:BC:7F:A2:12:3D:E1:2E:9C:A7:A1:9F:5B:18:1F:5D:98:97:84:2F:93:8E:1D:35";
const DEFAULT_MAX_FAILOVER_PORT: u16 = 9930;
const DEFAULT_TROJAN_STEALTH_PORT: u16 = 9928;

fn print_help() {
    println!(
        "Freedom Network v1.0.0 — freedom-server (Unified Commercial VPS Data Plane + Control Plane API)\n\
         \n\
         Kullanım:\n\
           freedom-server --init [--config /etc/freedom/server.toml] [--bind 0.0.0.0:9929]\n\
                                 [--public-ip <IP>] [--domain freedom.eaquel.blahaj.tr]\n\
           freedom-server [--config /etc/freedom/server.toml]\n\
           freedom-server --grant-plan <email> <pro|max|free> <days> [--config /etc/freedom/server.toml]\n\
           freedom-server --listen 0.0.0.0:9929 --privkey <64hex> --sid <16hex>\n\
           freedom-server --version | --help"
    );
}

#[derive(Debug, Clone)]
struct ServerFileConfig {
    bind: String,
    extra_binds: Vec<String>,
    trojan_binds: Vec<String>,
    api_bind: String,
    public_domain: String,
    public_tunnel_host: String,
    db_path: String,
    private_key: Zeroizing<[u8; 32]>,
    sid: [u8; 8],
    jwt_secret: Zeroizing<[u8; 32]>,
    upstream_dns: Vec<SocketAddr>,
    max_sessions: usize,
    max_streams_per_session: usize,
    max_udp_flows_per_session: usize,
    max_conns_per_ip_per_min: usize,
    google_client_ids: Vec<String>,
    play_package_name: String,
    play_service_account_path: String,
    rtdn_webhook_secret: Zeroizing<String>,
    integrity_mode: String,
    passkey_android_cert_sha256: Vec<String>,
    google_desktop_client_ids: Vec<String>,
}

struct InitTomlParams<'a> {
    bind: &'a str,
    extra_bind: &'a str,
    trojan_bind: &'a str,
    domain: &'a str,
    public_ip: &'a str,
    priv_hex: &'a str,
    sid_hex: &'a str,
    jwt_hex: &'a str,
    rtdn_hex: &'a str,
}

fn render_toml(p: &InitTomlParams<'_>) -> String {
    let InitTomlParams {
        bind,
        extra_bind,
        trojan_bind,
        domain,
        public_ip,
        priv_hex,
        sid_hex,
        jwt_hex,
        rtdn_hex,
    } = *p;
    format!(
        "# Freedom Network v1.0.0 — Unified Commercial VPS Configuration\n\
         # Keep mode 0600 (contains X25519 private_key, JWT secret, and API keys).\n\
         bind = \"{bind}\"\n\
         extra_binds = [\"{extra_bind}\"]\n\
         trojan_binds = [\"{trojan_bind}\"]\n\
         api_bind = \"127.0.0.1:18080\"\n\
         public_domain = \"{domain}\"\n\
         public_tunnel_host = \"{public_ip}\"\n\
         db_path = \"{DEFAULT_DB_PATH}\"\n\
         \n\
         # Tunnel & Auth Cryptographic Secrets\n\
         private_key = \"{priv_hex}\"\n\
         sid = \"{sid_hex}\"\n\
         jwt_secret = \"{jwt_hex}\"\n\
         \n\
         # Scaling (100-500+ concurrent users on 12 GB RAM Debian 13 VPS)\n\
         upstream_dns = [\"1.1.1.1:53\", \"8.8.8.8:53\"]\n\
         max_sessions = 1024\n\
         max_streams_per_session = 512\n\
         max_udp_flows_per_session = 256\n\
         max_conns_per_ip_per_min = 120\n\
         \n\
         # Google Sign-In & Google Play Billing v2\n\
         # Add your Android + Web OAuth2 Client IDs from Google Cloud Console:\n\
         google_client_ids = [\"490145785577-sknq2ti4pr8vnj4bg430iqokkp6r0qmi.apps.googleusercontent.com\", \"490145785577-50knjiamcc58pjj2n3cui1cb2ius5fik.apps.googleusercontent.com\"]\n\
         play_package_name = \"com.freedom.network\"\n\
         play_service_account_path = \"/etc/freedom/google-play-sa.json\"\n\
         rtdn_webhook_secret = \"{rtdn_hex}\"\n\
         # Play Integrity at sign-in: \"off\", \"report\" (log only) or \"enforce\" (refuse failures).\n\
         # Needs the service account above with the Play Integrity API enabled.\n\
         integrity_mode = \"off\"\n\
         \n\
         # Passkeys: SHA-256 of each certificate the Android app is signed with (upload key,\n\
         # Play app signing key, test key). Served as /.well-known/assetlinks.json; empty = off.\n\
         passkey_android_cert_sha256 = [\"{RELEASE_CERT_SHA256}\"]\n\
         \n"
    )
}

#[allow(dead_code)]
fn render_caddy_snippet(domain: &str) -> String {
    format!(
        "# Nginx reverse_proxy target for {domain}: http://127.0.0.1:18080\n\
         {domain} {{\n\
             encode zstd gzip\n\
             reverse_proxy 127.0.0.1:18080\n\
         }}\n"
    )
}

#[allow(dead_code)]
fn render_systemd_unit(config_path: &Path) -> String {
    let cfg = config_path.display();
    format!(
        "[Unit]\n\
         Description=Freedom Network v1.0.0 Commercial VPS Server (AEAD Multiplex + Cloud API)\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         User=freedom\n\
         Group=freedom\n\
         ExecStart=/usr/local/bin/freedom-server --config {cfg}\n\
         Restart=always\n\
         RestartSec=3\n\
         LimitNOFILE=65536\n\
         NoNewPrivileges=yes\n\
         PrivateTmp=yes\n\
         ProtectSystem=strict\n\
         ProtectHome=yes\n\
         ReadOnlyPaths={cfg}\n\
         ReadWritePaths=/var/lib/freedom\n\
         CapabilityBoundingSet=\n\
         AmbientCapabilities=\n\
         MemoryDenyWriteExecute=yes\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n"
    )
}

fn parse_toml_string_array(val: &str) -> Vec<String> {
    let inner = val.trim().trim_start_matches('[').trim_end_matches(']');
    inner
        .split(',')
        .map(|s| s.trim().trim_matches('"').trim_matches('\'').to_owned())
        .filter(|s| !s.is_empty())
        .collect()
}

fn load_config_toml(path: &Path) -> io::Result<ServerFileConfig> {
    let content = fs::read_to_string(path)?;
    let mut bind = format!("0.0.0.0:{DEFAULT_PORT}");
    let mut extra_binds: Vec<String> = Vec::new();
    let mut trojan_binds: Vec<String> = Vec::new();
    let mut api_bind = "127.0.0.1:18080".to_owned();
    let mut public_domain = "freedom.eaquel.blahaj.tr".to_owned();
    let mut public_tunnel_host = "77.216.133.227".to_owned();
    let mut db_path = DEFAULT_DB_PATH.to_owned();
    let mut priv_hex = Zeroizing::new(String::new());
    let mut sid_hex = String::new();
    let mut jwt_hex = Zeroizing::new(String::new());
    let mut upstream_dns: Vec<SocketAddr> = Vec::new();
    let mut max_sessions = 1024usize;
    let mut max_streams = 512usize;
    let mut max_udp = 256usize;
    let mut max_per_ip = 120usize;
    let mut google_client_ids: Vec<String> = Vec::new();
    let mut play_package_name = "com.freedom.network".to_owned();
    let mut play_service_account_path = String::new();
    let mut rtdn_webhook_secret = Zeroizing::new(String::new());
    let mut integrity_mode = "off".to_owned();
    let mut passkey_android_cert_sha256: Vec<String> = Vec::new();
    let mut google_desktop_client_ids: Vec<String> = Vec::new();

    for line in content.lines() {
        let stripped = line.split('#').next().unwrap_or("").trim();
        if stripped.is_empty() {
            continue;
        }
        let Some((k, v)) = stripped.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        let unquoted = || val.trim_matches('"').trim_matches('\'').to_owned();
        match key {
            "bind" => bind = unquoted(),
            "extra_binds" => extra_binds = parse_toml_string_array(val),
            "trojan_binds" => trojan_binds = parse_toml_string_array(val),
            "api_bind" => api_bind = unquoted(),
            "public_domain" => public_domain = unquoted(),
            "public_tunnel_host" => public_tunnel_host = unquoted(),
            "db_path" => db_path = unquoted(),
            "private_key" => *priv_hex = unquoted(),
            "sid" => sid_hex = unquoted(),
            "jwt_secret" => *jwt_hex = unquoted(),
            "upstream_dns" => {
                upstream_dns = parse_toml_string_array(val)
                    .into_iter()
                    .filter_map(|s| s.parse::<SocketAddr>().ok())
                    .collect();
            }
            "max_sessions" => {
                if let Ok(n) = val.parse() {
                    max_sessions = n;
                }
            }
            "max_streams_per_session" => {
                if let Ok(n) = val.parse() {
                    max_streams = n;
                }
            }
            "max_udp_flows_per_session" => {
                if let Ok(n) = val.parse() {
                    max_udp = n;
                }
            }
            "max_conns_per_ip_per_min" => {
                if let Ok(n) = val.parse() {
                    max_per_ip = n;
                }
            }
            "google_client_ids" => google_client_ids = parse_toml_string_array(val),
            "play_package_name" => play_package_name = unquoted(),
            "play_service_account_path" => play_service_account_path = unquoted(),
            "rtdn_webhook_secret" => *rtdn_webhook_secret = unquoted(),
            "integrity_mode" => integrity_mode = unquoted(),
            "passkey_android_cert_sha256" => passkey_android_cert_sha256 = parse_toml_string_array(val),
            "google_desktop_client_ids" => google_desktop_client_ids = parse_toml_string_array(val),
            _ => {}
        }
    }

    let priv_bytes =
        Zeroizing::new(hex_decode_exact::<32>(&priv_hex).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid private_key hex")
        })?);
    let sid = hex_decode_exact::<8>(&sid_hex)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid sid hex"))?;
    let jwt_secret =
        if jwt_hex.len() == 64 {
            Zeroizing::new(hex_decode_exact::<32>(&jwt_hex).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid jwt_secret hex")
            })?)
        } else {
            // Fallback deterministic derivation from private_key if older server.toml lacks jwt_secret
            let mut derived = Zeroizing::new([0u8; 32]);
            let d = security::sha256_hex(&*priv_bytes);
            if let Some(arr) = hex_decode_exact::<32>(&d) {
                *derived = arr;
            }
            derived
        };
    if upstream_dns.is_empty() {
        upstream_dns = vec![
            "1.1.1.1:53".parse().expect("valid IPv4"),
            "8.8.8.8:53".parse().expect("valid IPv4"),
        ];
    }
    Ok(ServerFileConfig {
        bind,
        extra_binds,
        trojan_binds,
        api_bind,
        public_domain,
        public_tunnel_host,
        db_path,
        private_key: priv_bytes,
        sid,
        jwt_secret,
        upstream_dns,
        max_sessions,
        max_streams_per_session: max_streams,
        max_udp_flows_per_session: max_udp,
        max_conns_per_ip_per_min: max_per_ip,
        google_client_ids,
        play_package_name,
        play_service_account_path,
        rtdn_webhook_secret,
        integrity_mode,
        passkey_android_cert_sha256,
        google_desktop_client_ids,
    })
}

fn write_restricted_file(path: &Path, content: &str) -> io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, content)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

fn run_init(config_path: &Path, bind: &str, public_ip: &str, domain: &str) -> io::Result<()> {
    let (priv_bytes, pub_bytes) = generate_keypair()?;
    let sid = generate_sid()?;
    let mut jwt_raw = Zeroizing::new([0u8; 32]);
    let mut rtdn_raw = [0u8; 16];
    getrandom::fill(&mut *jwt_raw).map_err(|e| io::Error::other(e.to_string()))?;
    getrandom::fill(&mut rtdn_raw).map_err(|e| io::Error::other(e.to_string()))?;

    let extra_bind = format!("0.0.0.0:{DEFAULT_MAX_FAILOVER_PORT}");
    let trojan_bind = format!("0.0.0.0:{DEFAULT_TROJAN_STEALTH_PORT}");
    let priv_hex = hex_encode(&*priv_bytes);
    let sid_hex = hex_encode(&sid);
    let jwt_hex = hex_encode(&*jwt_raw);
    let rtdn_hex = hex_encode(&rtdn_raw);
    let toml = render_toml(&InitTomlParams {
        bind,
        extra_bind: &extra_bind,
        trojan_bind: &trojan_bind,
        domain,
        public_ip,
        priv_hex: &priv_hex,
        sid_hex: &sid_hex,
        jwt_hex: &jwt_hex,
        rtdn_hex: &rtdn_hex,
    });
    write_restricted_file(config_path, &toml)?;

    let port = bind
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .unwrap_or(DEFAULT_PORT);
    let uri = FreedomUri {
        server_pubkey: pub_bytes,
        host: public_ip.to_owned(),
        port,
        sid,
        stealth_tls: false,
        sni: None,
    }
    .to_uri();

    println!("=== Freedom Network v1.0.0 Ticari VPS Yapılandırması Oluşturuldu ===");
    println!("Config dosyası : {}", config_path.display());
    println!(
        "Tünel adresleri: {trojan_bind} (Trojan-TLS) | {bind} (Ana AEAD) | {extra_bind} (Max Yedek)"
    );
    println!("API adresi     : 127.0.0.1:18080 -> https://{domain}");
    println!("Yönetici URI   : {uri}");
    Ok(())
}

fn run_grant_plan(
    config_path: &Path,
    email: &str,
    tier_str: &str,
    days: u64,
) -> Result<(), String> {
    let cfg = load_config_toml(config_path).map_err(|e| format!("Config okunamadı: {e}"))?;
    let registry = MultiSidRegistry::new();
    let store = AccountStore::open(Path::new(&cfg.db_path), registry)
        .map_err(|e| format!("DB açılamadı: {e}"))?;
    let user = store
        .find_by_email(email)
        .ok_or_else(|| format!("Kullanıcı bulunamadı: {email}"))?;
    let tier = SubscriptionTier::from_str_lossy(tier_str);
    let expires_at = if tier == SubscriptionTier::Free {
        0
    } else {
        now_unix() + days.saturating_mul(86400)
    };
    let updated = store.set_subscription(user.id, tier, expires_at, None)?;
    println!(
        "Güncellendi: {} -> tier={} (max {} cihaz, bitiş={})",
        updated.email,
        tier.as_str(),
        tier.max_devices(),
        expires_at
    );
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut init_mode = false;
    let mut config_path = PathBuf::from(DEFAULT_CONFIG_PATH);
    let mut bind_override: Option<String> = None;
    let mut public_ip = "77.216.133.227".to_owned();
    let mut domain = "eaquel.blahaj.tr".to_owned();
    let mut cli_privkey: Option<String> = None;
    let mut cli_sid: Option<String> = None;
    let mut grant_args: Option<(String, String, u64)> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_help();
                return;
            }
            "-v" | "--version" => {
                println!("freedom-server 1.0.0");
                return;
            }
            "--init" => init_mode = true,
            "--config" => {
                i += 1;
                if let Some(p) = args.get(i) {
                    config_path = PathBuf::from(p);
                }
            }
            "--bind" | "--listen" => {
                i += 1;
                if let Some(b) = args.get(i) {
                    bind_override = Some(b.clone());
                }
            }
            "--public-ip" => {
                i += 1;
                if let Some(ip) = args.get(i) {
                    public_ip = ip.clone();
                }
            }
            "--domain" => {
                i += 1;
                if let Some(d) = args.get(i) {
                    domain = d.clone();
                }
            }
            "--privkey" => {
                i += 1;
                if let Some(k) = args.get(i) {
                    cli_privkey = Some(k.clone());
                }
            }
            "--sid" => {
                i += 1;
                if let Some(s) = args.get(i) {
                    cli_sid = Some(s.clone());
                }
            }
            "--grant-plan" => {
                if let (Some(em), Some(tr), Some(d)) =
                    (args.get(i + 1), args.get(i + 2), args.get(i + 3))
                {
                    let days = d.parse::<u64>().unwrap_or(30);
                    grant_args = Some((em.clone(), tr.clone(), days));
                    i += 3;
                } else {
                    eprintln!("Kullanım: --grant-plan <email> <pro|max|free> <days>");
                    process::exit(2);
                }
            }
            other => {
                eprintln!("Bilinmeyen argüman: {other}");
                process::exit(2);
            }
        }
        i += 1;
    }

    if init_mode {
        let bind = bind_override.unwrap_or_else(|| format!("0.0.0.0:{DEFAULT_PORT}"));
        if let Err(e) = run_init(&config_path, &bind, &public_ip, &domain) {
            eprintln!("Hata (--init): {e}");
            process::exit(1);
        }
        return;
    }

    if let Some((em, tr, days)) = grant_args {
        if let Err(e) = run_grant_plan(&config_path, &em, &tr, days) {
            eprintln!("Hata (--grant-plan): {e}");
            process::exit(1);
        }
        return;
    }

    // Legacy CLI standalone mode (single-SID data plane only)
    if let (Some(pk_hex), Some(sid_hex)) = (cli_privkey, cli_sid) {
        let Some(pk) = hex_decode_exact::<32>(&pk_hex) else {
            eprintln!("Hata: --privkey 64 hex karakter olmalıdır");
            process::exit(2);
        };
        let Some(sid) = hex_decode_exact::<8>(&sid_hex) else {
            eprintln!("Hata: --sid 16 hex karakter olmalıdır");
            process::exit(2);
        };
        let bind = bind_override.unwrap_or_else(|| format!("0.0.0.0:{DEFAULT_PORT}"));
        let cfg = FreedomServerConfig::production(bind, Zeroizing::new(pk), sid);
        let server = match FreedomServer::start(cfg) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("freedom-server başlatılamadı: {e}");
                process::exit(1);
            }
        };
        println!(
            "freedom-server v1.0.0 standalone dinliyor: {}",
            server.local_addr()
        );
        loop {
            thread::sleep(Duration::from_secs(60));
        }
    }

    let file_cfg = match load_config_toml(&config_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!(
                "Yapılandırma okunamadı ({}): {e}\nÖnce 'freedom-server --init' çalıştırın.",
                config_path.display()
            );
            process::exit(1);
        }
    };

    let pub_key = public_from_private(&file_cfg.private_key);
    let registry = MultiSidRegistry::new();
    let store = match AccountStore::open(Path::new(&file_cfg.db_path), Arc::clone(&registry)) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Hesap deposu açılamadı ({}): {e}", file_cfg.db_path);
            process::exit(1);
        }
    };

    let primary_bind = bind_override.unwrap_or_else(|| file_cfg.bind.clone());
    let primary_port = primary_bind
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .unwrap_or(DEFAULT_PORT);
    let max_failover_port = file_cfg
        .extra_binds
        .first()
        .and_then(|b| b.rsplit_once(':'))
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .unwrap_or(0);
    let trojan_stealth_port = file_cfg
        .trojan_binds
        .first()
        .and_then(|b| b.rsplit_once(':'))
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .unwrap_or(0);

    let mut srv_cfg =
        FreedomServerConfig::production(primary_bind, file_cfg.private_key.clone(), file_cfg.sid);
    srv_cfg.extra_bind_addrs = file_cfg.extra_binds.clone();
    srv_cfg.trojan_bind_addrs = file_cfg.trojan_binds.clone();
    srv_cfg.multi_sid = Some(Arc::clone(&registry));
    srv_cfg.upstream_dns = file_cfg.upstream_dns.clone();
    srv_cfg.max_sessions = file_cfg.max_sessions;
    srv_cfg.max_streams_per_session = file_cfg.max_streams_per_session;
    srv_cfg.max_udp_flows_per_session = file_cfg.max_udp_flows_per_session;
    srv_cfg.max_conns_per_ip_per_min = file_cfg.max_conns_per_ip_per_min;

    let server = match FreedomServer::start(srv_cfg) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Tünel sunucusu başlatılamadı: {e}");
            process::exit(1);
        }
    };

    // Xray credentials: profile from the installer, users exported for the root sync unit.
    let xray_state = xray::XrayState::new(&file_cfg.jwt_secret);
    xray_state.spawn_exporter(Arc::clone(&store));
    if xray_state.profile().is_some() {
        println!("[xray] profil yüklendi: {}", xray::PROFILE_PATH);
    }

    // Threat protection list for the apps' DNS filter, refreshed daily.
    threats::spawn();

    let api_cfg = ApiConfig {
        bind_addr: file_cfg.api_bind.clone(),
        public_domain: file_cfg.public_domain.clone(),
        public_tunnel_host: file_cfg.public_tunnel_host.clone(),
        primary_tunnel_port: primary_port,
        max_failover_port,
        trojan_stealth_port,
        server_pubkey: pub_key,
        jwt_secret: file_cfg.jwt_secret.clone(),
        google_client_ids: file_cfg.google_client_ids.clone(),
        play_package_name: file_cfg.play_package_name.clone(),
        play_service_account_path: file_cfg.play_service_account_path.clone(),
        rtdn_webhook_secret: file_cfg.rtdn_webhook_secret.clone(),
        integrity_mode: crate::api::IntegrityMode::parse(&file_cfg.integrity_mode),
        passkey_android_cert_sha256: file_cfg.passkey_android_cert_sha256.clone(),
        google_desktop_client_ids: file_cfg.google_desktop_client_ids.clone(),
        xray: Some(Arc::clone(&xray_state)),
    };
    let api_srv =
        match ControlPlaneServer::start(api_cfg, Arc::clone(&store), Arc::clone(server.stats())) {
            Ok(a) => a,
            Err(e) => {
                eprintln!("Kontrol paneli API başlatılamadı: {e}");
                process::exit(1);
            }
        };

    println!(
        "freedom-server v1.0.0 aktif | AEAD: {} (+{:?}) | Trojan-TLS: {:?} | API: {} (https://{}) | pubkey={}... | kapasite={} oturum",
        server.local_addr(),
        server.extra_addrs(),
        server.trojan_addrs(),
        api_srv.local_addr(),
        file_cfg.public_domain,
        &hex_encode(&pub_key)[..12],
        file_cfg.max_sessions
    );

    loop {
        thread::sleep(Duration::from_secs(60));
        // Periodic live sweep to revoke any freshly expired subscriptions
        store.sync_all_sids_to_registry();
        let st = server.stats();
        println!(
            "[stats] active_sessions={} active_devices={} accepted={} tcp={} udp={} dns={} auth_rej={} ssrf_blk={}",
            st.active_sessions.load(Ordering::Relaxed),
            registry.total_active_devices(),
            st.accepted_conns.load(Ordering::Relaxed),
            st.tcp_streams_opened.load(Ordering::Relaxed),
            st.udp_datagrams_relayed.load(Ordering::Relaxed),
            st.dns_queries_resolved.load(Ordering::Relaxed),
            st.rejected_auth.load(Ordering::Relaxed),
            st.blocked_ssrf.load(Ordering::Relaxed),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use freedom::freedom_proto::{FreedomMuxClient, MuxAddr};
    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, TcpListener};

    #[test]
    fn init_generates_valid_commercial_toml_caddy_and_systemd() {
        let tmp = std::env::temp_dir().join(format!(
            "freedom_srv_commercial_init_{}.toml",
            std::process::id()
        ));
        let _ = fs::remove_file(&tmp);
        run_init(
            &tmp,
            "0.0.0.0:9929",
            "77.216.133.227",
            "freedom.eaquel.blahaj.tr",
        )
        .expect("init ok");
        let loaded = load_config_toml(&tmp).expect("load toml ok");
        assert_eq!(loaded.public_domain, "freedom.eaquel.blahaj.tr");
        assert_eq!(loaded.public_tunnel_host, "77.216.133.227");
        assert_eq!(loaded.max_sessions, 1024);
        assert_eq!(loaded.extra_binds, vec!["0.0.0.0:9930".to_owned()]);
        assert_eq!(loaded.trojan_binds, vec!["0.0.0.0:9928".to_owned()]);
        let unit = render_systemd_unit(&tmp);
        assert!(unit.contains("User=freedom"));
        assert!(unit.contains("ReadWritePaths=/var/lib/freedom"));
        assert!(
            render_caddy_snippet("freedom.eaquel.blahaj.tr")
                .contains("reverse_proxy 127.0.0.1:18080")
        );
        let _ = fs::remove_file(&tmp);
    }

    #[test]
    fn commercial_auth_admin_ban_maintenance_trojan_and_delete_e2e() {
        let tmp_db =
            std::env::temp_dir().join(format!("freedom_srv_e2e_{}.db", std::process::id()));
        let _ = fs::remove_file(&tmp_db);

        let (priv_k, pub_k) = generate_keypair().expect("keygen");
        let owner_sid = generate_sid().expect("sid");
        let registry = MultiSidRegistry::new();
        let store = AccountStore::open(&tmp_db, Arc::clone(&registry)).expect("open store");

        let mut scfg = FreedomServerConfig::production("127.0.0.1:0".to_owned(), priv_k, owner_sid);
        scfg.extra_bind_addrs = vec!["127.0.0.1:0".to_owned()];
        scfg.trojan_bind_addrs = vec!["127.0.0.1:0".to_owned()];
        scfg.multi_sid = Some(Arc::clone(&registry));
        scfg.allow_loopback_for_tests = true;
        let mut srv = FreedomServer::start(scfg).expect("start tunnel server");
        assert_eq!(srv.extra_addrs().len(), 1);
        assert_eq!(srv.trojan_addrs().len(), 1);

        let mut jwt_sec = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *jwt_sec).expect("rng");
        let api_cfg = ApiConfig {
            bind_addr: "127.0.0.1:0".to_owned(),
            public_domain: "freedom.eaquel.blahaj.tr".to_owned(),
            public_tunnel_host: "127.0.0.1".to_owned(),
            primary_tunnel_port: srv.local_addr().port(),
            max_failover_port: srv.extra_addrs()[0].port(),
            trojan_stealth_port: srv.trojan_addrs()[0].port(),
            server_pubkey: pub_k,
            jwt_secret: jwt_sec.clone(),
            google_client_ids: vec![],
            play_package_name: "com.freedom.network".to_owned(),
            play_service_account_path: String::new(),
            rtdn_webhook_secret: Zeroizing::new("test-secret".to_owned()),
            integrity_mode: api::IntegrityMode::Off,
            passkey_android_cert_sha256: vec![],
            google_desktop_client_ids: vec![],
            xray: None,
        };
        let mut api =
            ControlPlaneServer::start(api_cfg, Arc::clone(&store), Arc::clone(srv.stats()))
                .expect("start control plane");
        let base = format!("http://{}", api.local_addr());

        // Passkeys stay off until the app's signing certificate is configured.
        match ureq::post(&format!("{base}/v1/auth/passkey/options")).send_json(serde_json::json!({})) {
            Err(ureq::Error::Status(code, _)) => assert_eq!(code, 503),
            other => panic!("passkeys must be off without a certificate: {:?}", other.map(|r| r.status())),
        }

        // 1. Superadmin registration (eaquelxonline@gmail.com) auto-grants Superadmin + Lifetime Max!
        let reg_admin = ureq::post(&format!("{base}/v1/auth/register"))
            .send_json(serde_json::json!({
                "email": "eaquelxonline@gmail.com",
                "password": "AdminMasterPassword123!"
            }))
            .expect("register superadmin");
        assert_eq!(reg_admin.status(), 201);
        let login_admin: serde_json::Value = ureq::post(&format!("{base}/v1/auth/login"))
            .send_json(serde_json::json!({
                "email": "eaquelxonline@gmail.com",
                "password": "AdminMasterPassword123!"
            }))
            .expect("login admin")
            .into_json()
            .expect("json");
        assert_eq!(login_admin["user"]["is_superadmin"], true);
        // A password session never opens /v1/admin, not even for the superadmin.
        assert_eq!(login_admin["user"]["is_admin"], false);
        assert_eq!(login_admin["user"]["tier"], "max");
        let password_token = login_admin["access_token"].as_str().unwrap().to_owned();
        let pw_admin = ureq::get(&format!("{base}/v1/admin/stats"))
            .set("Authorization", &format!("Bearer {password_token}"))
            .call();
        assert!(matches!(pw_admin, Err(ureq::Error::Status(403, _))));

        // Admin session as /v1/admin/auth/google opens it (the Google token check itself
        // needs Google's keys, so the session is made the same way here).
        let admin_user = store
            .upsert_google_user("eaquelxonline@gmail.com", "google-sub-test")
            .expect("google superadmin");
        let admin_family = "test-admin-panel-family".to_owned();
        store
            .save_refresh_token(
                "test-admin-panel-refresh".to_owned(),
                admin_family.clone(),
                admin_user.id,
                3600,
                "Yönetim paneli (web)",
                true,
                true,
                String::new(),
            )
            .expect("admin session");
        let now = now_unix();
        let admin_token = security::issue_access_jwt(
            &jwt_sec,
            &security::AccessClaims {
                sub: admin_user.id,
                email: admin_user.email.clone(),
                tier: "max".to_owned(),
                iat: now,
                exp: now + 600,
                fam: store::family_tag(&admin_family),
            },
        )
        .expect("admin jwt");

        // 2. Regular user registers & verifies
        let reg_user: serde_json::Value = ureq::post(&format!("{base}/v1/auth/register"))
            .send_json(serde_json::json!({
                "email": "pro@example.com",
                "password": "SuperStrongPassword123!"
            }))
            .expect("register user")
            .into_json()
            .unwrap();
        assert!(reg_user["access_token"].as_str().is_some());
        let login: serde_json::Value = ureq::post(&format!("{base}/v1/auth/login"))
            .send_json(serde_json::json!({
                "email": "pro@example.com",
                "password": "SuperStrongPassword123!"
            }))
            .expect("login")
            .into_json()
            .expect("json");
        let access = login["access_token"].as_str().unwrap().to_owned();
        assert_eq!(login["user"]["is_admin"], false);

        // Regular user MUST be denied 403 on /v1/admin/stats
        let non_admin = ureq::get(&format!("{base}/v1/admin/stats"))
            .set("Authorization", &format!("Bearer {access}"))
            .call();
        assert!(matches!(non_admin, Err(ureq::Error::Status(403, _))));

        // 3. Superadmin grants Freedom Max to pro@example.com via Admin API
        let grant_res: serde_json::Value = ureq::post(&format!("{base}/v1/admin/users/grant"))
            .set("Authorization", &format!("Bearer {admin_token}"))
            .send_json(serde_json::json!({
                "email": "pro@example.com",
                "tier": "max",
                "days": 30
            }))
            .expect("admin grant max")
            .into_json()
            .unwrap();
        assert_eq!(grant_res["user"]["tier"], "max");

        // 4. Provision returns Primary (9929) + Max Failover (9930) + Trojan-Stealth (9928)!
        let prov: serde_json::Value = ureq::post(&format!("{base}/v1/tunnel/provision"))
            .set("Authorization", &format!("Bearer {access}"))
            .call()
            .expect("provision max")
            .into_json()
            .unwrap();
        let fbs = prov["fallback_uris"].as_array().unwrap();
        assert_eq!(fbs.len(), 2);
        let trojan_uri_str = fbs
            .iter()
            .find_map(|v| v.as_str().filter(|s| s.starts_with("freedom+tls://")))
            .expect("trojan-stealth uri");

        // 5. Connect REAL FreedomMuxClient over Trojan-Stealth TLS 1.3 (port 9928)!
        let echo_l = TcpListener::bind("127.0.0.1:0").expect("echo");
        let echo_port = echo_l.local_addr().unwrap().port();
        let eh = thread::spawn(move || {
            if let Ok((mut s, _)) = echo_l.accept() {
                let mut b = [0u8; 32];
                if let Ok(n) = s.read(&mut b) {
                    let _ = s.write_all(&b[..n]);
                }
            }
        });
        let fu = FreedomUri::parse(trojan_uri_str).expect("parse trojan uri");
        assert!(fu.stealth_tls);
        let mux = FreedomMuxClient::start(fu, None);
        assert!(mux.wait_connected(Duration::from_secs(3)));
        let mut st = mux
            .open_tcp(
                MuxAddr::V4(Ipv4Addr::LOCALHOST),
                echo_port,
                Duration::from_secs(3),
            )
            .expect("open tcp through Trojan-Stealth");
        st.write_all(b"trj-ok").expect("write");
        let mut back = [0u8; 6];
        st.read_exact(&mut back).expect("read");
        assert_eq!(&back, b"trj-ok");
        mux.stop();
        let _ = eh.join();

        // 6. Admin activates Maintenance Mode + Live Announcement -> regular user gets 503, Admin still gets 200!
        let _ = ureq::post(&format!("{base}/v1/admin/maintenance"))
            .set("Authorization", &format!("Bearer {admin_token}"))
            .send_json(serde_json::json!({
                "enabled": true,
                "message": "Sunucu güncellemesi yapılıyor"
            }))
            .expect("set maintenance");
        let _ = ureq::post(&format!("{base}/v1/admin/announcement"))
            .set("Authorization", &format!("Bearer {admin_token}"))
            .send_json(serde_json::json!({
                "enabled": true,
                "title": "Yeni Sürüm",
                "body": "Trojan-Stealth 9928 aktif!",
                "level": "info"
            }))
            .expect("set announcement");
        let sys_status: serde_json::Value = ureq::get(&format!("{base}/v1/system/status"))
            .call()
            .expect("system status")
            .into_json()
            .unwrap();
        assert_eq!(sys_status["maintenance_enabled"], true);
        assert_eq!(sys_status["announcement_title"], "Yeni Sürüm");

        let prov_maint = ureq::post(&format!("{base}/v1/tunnel/provision"))
            .set("Authorization", &format!("Bearer {access}"))
            .call();
        assert!(matches!(prov_maint, Err(ureq::Error::Status(503, _))));

        // Superadmin bypasses maintenance
        let prov_admin = ureq::post(&format!("{base}/v1/tunnel/provision"))
            .set("Authorization", &format!("Bearer {admin_token}"))
            .call()
            .expect("admin bypasses maintenance");
        assert_eq!(prov_admin.status(), 200);

        // Disable maintenance
        let _ = ureq::post(&format!("{base}/v1/admin/maintenance"))
            .set("Authorization", &format!("Bearer {admin_token}"))
            .send_json(serde_json::json!({ "enabled": false, "message": "" }))
            .expect("clear maintenance");

        // 7. Admin promotes & bans pro@example.com -> login immediately rejected with 403!
        let role_res: serde_json::Value = ureq::post(&format!("{base}/v1/admin/users/role"))
            .set("Authorization", &format!("Bearer {admin_token}"))
            .send_json(serde_json::json!({ "email": "pro@example.com", "is_admin": true }))
            .expect("promote admin")
            .into_json()
            .unwrap();
        // The stored admin flag no longer opens the panel: only the superadmin's Google session does.
        assert_eq!(role_res["user"]["is_admin"], false);

        let ban_res: serde_json::Value = ureq::post(&format!("{base}/v1/admin/users/ban"))
            .set("Authorization", &format!("Bearer {admin_token}"))
            .send_json(serde_json::json!({
                "email": "pro@example.com",
                "banned": true,
                "reason": "Kural ihlali"
            }))
            .expect("ban user")
            .into_json()
            .unwrap();
        assert_eq!(ban_res["user"]["banned"], true);

        let banned_login = ureq::post(&format!("{base}/v1/auth/login"))
            .send_json(serde_json::json!({
                "email": "pro@example.com",
                "password": "SuperStrongPassword123!"
            }));
        assert!(matches!(banned_login, Err(ureq::Error::Status(403, _))));

        // 8. Admin stats & user list
        let stats: serde_json::Value = ureq::get(&format!("{base}/v1/admin/stats"))
            .set("Authorization", &format!("Bearer {admin_token}"))
            .call()
            .expect("admin stats")
            .into_json()
            .unwrap();
        assert_eq!(stats["total_users"], 2);
        assert_eq!(stats["banned_users"], 1);
        assert!(stats["trojan_stealth_sessions"].as_u64().unwrap() >= 1);

        api.stop();
        srv.stop();
        let _ = fs::remove_file(&tmp_db);
    }
}
