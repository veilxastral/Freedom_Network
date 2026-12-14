//! Xray (VLESS + REALITY / XHTTP, Trojan, Hysteria2) credentials for Freedom Cloud devices.
//!
//! `freedom-server` does not run Xray itself. The VPS installer (`freedom-xray-install.sh`)
//! writes a public connection profile to [`PROFILE_PATH`]. This module:
//!
//! * derives one stable credential (a UUID) per signed-in device, from the user's tunnel SID
//!   and the device's refresh-token family, so signing a device out or rotating the SID
//!   changes or removes that device's credential without any new database field;
//! * builds the share URIs (`vless://`, `trojan://`, `hysteria2://`) that provisioning hands
//!   to the app, in failover order;
//! * keeps [`USERS_PATH`] up to date with every entitled device, which a root-owned systemd
//!   path unit (`freedom-xray-sync`) turns into Xray's client list.
//!
//! Nothing here is secret on disk except the derived UUIDs themselves (they are bearer
//! credentials, like the SID), so the users file is written `0600`.

use crate::store::{AccountStore, XrayDevice, now_unix};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::Path;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime};
use zeroize::Zeroizing;

/// Written by the installer, read-only for `freedom-server` (`ReadOnlyPaths=/etc/freedom`).
pub const PROFILE_PATH: &str = "/etc/freedom/xray-profile.json";
/// Written by `freedom-server` (`ReadWritePaths=/var/lib/freedom`), watched by root.
pub const USERS_PATH: &str = "/var/lib/freedom/xray-users.json";

const EXPORT_INTERVAL: Duration = Duration::from_secs(3);

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Default, Deserialize)]
pub struct RealityProfile {
    pub host: String,
    #[serde(default = "default_443")]
    pub port: u16,
    pub sni: String,
    /// Server public key (`xray x25519` "Password"/public key), base64url.
    pub pbk: String,
    /// One of the server's shortIds, hex.
    #[serde(default)]
    pub sid: String,
    #[serde(default = "default_fp")]
    pub fp: String,
    #[serde(default = "default_spx")]
    pub spx: String,
    /// Extra REALITY names (sites networks often leave uninspected), same keys, own target each.
    #[serde(default)]
    pub sni_alt: Vec<String>,
    /// Ports the REALITY split listens on (443 plus the first Kalkan port).
    #[serde(default)]
    pub ports: Vec<u16>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct TlsPathProfile {
    pub host: String,
    #[serde(default = "default_443")]
    pub port: u16,
    pub sni: String,
    pub path: String,
    /// XHTTP mode (`packet-up`, `stream-up`, `auto`). Ignored for Trojan.
    #[serde(default)]
    pub mode: String,
    #[serde(default = "default_fp")]
    pub fp: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Hysteria2Profile {
    pub host: String,
    pub port: u16,
    pub sni: String,
}

/// Shielded routes: VLESS with VLESS Encryption inside TLS (XHTTP on 443, WebSocket on every
/// listed port). Safe on networks that open HTTPS with their own certificate (school firewalls),
/// because the server is authenticated by its own key inside, not by the certificate.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ShieldProfile {
    pub host: String,
    pub sni: String,
    /// Client side of `xray vlessenc` (public, e.g. `mlkem768x25519plus.random.0rtt.<key>`).
    pub encryption: String,
    pub xhttp_path: String,
    pub ws_path: String,
    #[serde(default)]
    pub ports: Vec<u16>,
    #[serde(default = "default_fp")]
    pub fp: String,
}

/// Public connection details of the server's Xray inbounds. Any section may be absent.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct XrayProfile {
    #[serde(default)]
    pub reality: Option<RealityProfile>,
    #[serde(default)]
    pub xhttp: Option<TlsPathProfile>,
    #[serde(default)]
    pub trojan: Option<TlsPathProfile>,
    #[serde(default)]
    pub hysteria2: Option<Hysteria2Profile>,
    #[serde(default)]
    pub shield: Option<ShieldProfile>,
}

fn default_443() -> u16 {
    443
}
fn default_fp() -> String {
    "chrome".to_owned()
}
fn default_spx() -> String {
    "/".to_owned()
}

impl XrayProfile {
    pub fn load(path: &Path) -> Option<Self> {
        let text = fs::read_to_string(path).ok()?;
        match serde_json::from_str::<Self>(&text) {
            Ok(p) => Some(p),
            Err(e) => {
                eprintln!("[xray] profil okunamadı ({}): {e}", path.display());
                None
            }
        }
    }

    pub fn is_empty(&self) -> bool {
        self.reality.is_none()
            && self.xhttp.is_none()
            && self.trojan.is_none()
            && self.hysteria2.is_none()
            && self.shield.is_none()
    }
}

/// Key for device credentials, derived from the control plane's JWT secret so no new
/// configuration is needed. Rotating `jwt_secret` re-keys every device (they re-provision).
pub fn derive_key(jwt_secret: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(jwt_secret).expect("HMAC accepts any key length");
    mac.update(b"freedom-xray-device-key-v1");
    let out = mac.finalize().into_bytes();
    let mut k = Zeroizing::new([0u8; 32]);
    k.copy_from_slice(&out);
    k
}

/// Stable UUID (RFC 4122 v4 layout) for one device of one user.
pub fn device_uuid(key: &[u8; 32], user_id: i64, sid_hex: &str, fam_tag: &str) -> String {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(format!("{user_id}|{sid_hex}|{fam_tag}").as_bytes());
    let d = mac.finalize().into_bytes();
    let mut b = [0u8; 16];
    b.copy_from_slice(&d[..16]);
    format_uuid_v4(b)
}

pub fn format_uuid_v4(mut b: [u8; 16]) -> String {
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

/// Xray client "email" tag, used for per-device stats and removal. Not an address.
pub fn device_tag(user_id: i64, fam_tag: &str) -> String {
    let short: String = fam_tag.chars().take(8).collect();
    format!("u{user_id}.{short}")
}

/// Percent-encodes a URI query value or fragment (RFC 3986 unreserved kept).
pub fn pct(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn host_part(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    }
}

/// Share URIs for one device, best first: REALITY, XHTTP, Trojan, Hysteria2, then the shielded
/// routes (the apps measure them all and use the fastest that works).
fn reality_uri(r: &RealityProfile, uuid: &str, sni: &str, port: u16, name: &str) -> String {
    let mut q = format!(
        "encryption=none&flow=xtls-rprx-vision&security=reality&type=tcp&sni={}&fp={}&pbk={}",
        pct(sni),
        pct(&r.fp),
        pct(&r.pbk)
    );
    if !r.sid.is_empty() {
        q.push_str(&format!("&sid={}", pct(&r.sid)));
    }
    if !r.spx.is_empty() {
        q.push_str(&format!("&spx={}", pct(&r.spx)));
    }
    format!("vless://{uuid}@{}:{port}?{q}#{}", host_part(&r.host), pct(name))
}

/// REALITY on the other ports and names, after the main routes: the apps check which names the
/// network leaves uninspected and keep only those.
fn reality_variants(r: &RealityProfile, uuid: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut ports: Vec<u16> = r.ports.iter().copied().filter(|p| *p != 0).collect();
    if ports.is_empty() {
        ports.push(r.port);
    }
    ports.dedup();
    ports.truncate(2);
    for port in ports.iter().copied().filter(|p| *p != r.port) {
        out.push(reality_uri(r, uuid, &r.sni, port, &format!("Freedom REALITY {port}")));
    }
    for sni in r.sni_alt.iter().filter(|s| !s.is_empty() && **s != r.sni).take(5) {
        for port in ports.iter().copied() {
            let name = if port == r.port {
                format!("Freedom REALITY {sni}")
            } else {
                format!("Freedom REALITY {sni} {port}")
            };
            out.push(reality_uri(r, uuid, sni, port, &name));
        }
    }
    out
}

pub fn device_uris(p: &XrayProfile, uuid: &str) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(r) = &p.reality {
        out.push(reality_uri(r, uuid, &r.sni, r.port, "Freedom REALITY"));
    }
    if let Some(x) = &p.xhttp {
        let mode = if x.mode.is_empty() {
            "packet-up"
        } else {
            x.mode.as_str()
        };
        out.push(format!(
            "vless://{uuid}@{}:{}?encryption=none&security=tls&type=xhttp&sni={}&fp={}&alpn=h2&host={}&path={}&mode={}#{}",
            host_part(&x.host),
            x.port,
            pct(&x.sni),
            pct(&x.fp),
            pct(&x.sni),
            pct(&x.path),
            pct(mode),
            pct("Freedom XHTTP")
        ));
    }
    if let Some(t) = &p.trojan {
        out.push(format!(
            "trojan://{uuid}@{}:{}?security=tls&type=ws&sni={}&fp={}&alpn=http%2F1.1&host={}&path={}#{}",
            host_part(&t.host),
            t.port,
            pct(&t.sni),
            pct(&t.fp),
            pct(&t.sni),
            pct(&t.path),
            pct("Freedom Trojan")
        ));
    }
    if let Some(h) = &p.hysteria2 {
        out.push(format!(
            "hysteria2://{uuid}@{}:{}?sni={}#{}",
            host_part(&h.host),
            h.port,
            pct(&h.sni),
            pct("Freedom Hysteria2")
        ));
    }
    if let Some(k) = &p.shield
        && k.encryption.starts_with("mlkem768x25519plus.")
    {
        out.extend(shield_uris(k, uuid));
    }
    if let Some(r) = &p.reality {
        out.extend(reality_variants(r, uuid));
    }
    out
}

fn shield_uris(k: &ShieldProfile, uuid: &str) -> Vec<String> {
    let mut out = vec![format!(
        "vless://{uuid}@{}:443?encryption={}&security=tls&type=xhttp&sni={}&fp={}&alpn=h2%2Chttp%2F1.1&host={}&path={}&mode=packet-up#{}",
        host_part(&k.host),
        pct(&k.encryption),
        pct(&k.sni),
        pct(&k.fp),
        pct(&k.sni),
        pct(&k.xhttp_path),
        pct("Freedom Kalkan XHTTP")
    )];
    let mut ports = if k.ports.is_empty() {
        vec![443]
    } else {
        k.ports.clone()
    };
    ports.dedup();
    for port in ports.into_iter().take(4) {
        out.push(format!(
            "vless://{uuid}@{}:{port}?encryption={}&security=tls&type=ws&sni={}&fp={}&alpn=http%2F1.1&host={}&path={}#{}",
            host_part(&k.host),
            pct(&k.encryption),
            pct(&k.sni),
            pct(&k.fp),
            pct(&k.sni),
            pct(&k.ws_path),
            pct(&format!("Freedom Kalkan WS {port}"))
        ));
    }
    out
}

#[derive(Debug, Serialize, PartialEq, Eq, PartialOrd, Ord)]
struct ExportedUser {
    id: String,
    email: String,
}

#[derive(Debug, Serialize)]
struct ExportFile<'a> {
    version: u32,
    users: &'a [ExportedUser],
}

fn render_users(key: &[u8; 32], devices: &[XrayDevice]) -> Vec<u8> {
    let mut users: Vec<ExportedUser> = devices
        .iter()
        .map(|d| ExportedUser {
            id: device_uuid(key, d.user_id, &d.sid_hex, &d.fam_tag),
            email: device_tag(d.user_id, &d.fam_tag),
        })
        .collect();
    users.sort();
    users.dedup();
    serde_json::to_vec_pretty(&ExportFile {
        version: 1,
        users: &users,
    })
    .unwrap_or_default()
}

fn write_atomic_0600(path: &Path, body: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension("json.tmp");
    {
        let mut f = File::create(&tmp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        f.write_all(body)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)
}

fn mtime(path: &Path) -> Option<SystemTime> {
    fs::metadata(path).and_then(|m| m.modified()).ok()
}

/// Live view of the profile, reloaded when the installer rewrites it.
#[derive(Debug)]
pub struct XrayState {
    key: Zeroizing<[u8; 32]>,
    profile: std::sync::RwLock<(Option<SystemTime>, Option<XrayProfile>)>,
}

impl XrayState {
    pub fn new(jwt_secret: &[u8; 32]) -> Arc<Self> {
        let st = Arc::new(Self {
            key: derive_key(jwt_secret),
            profile: std::sync::RwLock::new((None, None)),
        });
        st.reload_if_changed();
        st
    }

    fn reload_if_changed(&self) {
        let path = Path::new(PROFILE_PATH);
        let now_m = mtime(path);
        let same = {
            let g = self.profile.read().unwrap_or_else(|e| e.into_inner());
            g.0 == now_m
        };
        if same {
            return;
        }
        let loaded = now_m.and_then(|_| XrayProfile::load(path));
        let mut g = self.profile.write().unwrap_or_else(|e| e.into_inner());
        *g = (now_m, loaded.filter(|p| !p.is_empty()));
    }

    pub fn profile(&self) -> Option<XrayProfile> {
        self.profile
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .1
            .clone()
    }

    /// URIs for one signed-in device, or none when Xray is not set up or the access token
    /// predates device tags.
    pub fn uris_for(&self, user_id: i64, sid_hex: &str, fam_tag: &str) -> Vec<String> {
        if fam_tag.is_empty() {
            return Vec::new();
        }
        let Some(p) = self.profile() else {
            return Vec::new();
        };
        let uuid = device_uuid(&self.key, user_id, sid_hex, fam_tag);
        device_uris(&p, &uuid)
    }

    /// Background thread: keeps [`USERS_PATH`] equal to the set of entitled devices.
    /// Writes only when the content changes, so the root sync unit fires only on real changes.
    pub fn spawn_exporter(self: &Arc<Self>, store: Arc<AccountStore>) {
        let me = Arc::clone(self);
        let _ = thread::Builder::new()
            .name("xray-export".to_owned())
            .spawn(move || {
                let out = Path::new(USERS_PATH);
                let mut last: Vec<u8> = fs::read(out).unwrap_or_default();
                loop {
                    me.reload_if_changed();
                    if me.profile().is_some() {
                        let body = render_users(&me.key, &store.xray_devices(now_unix()));
                        if body != last {
                            match write_atomic_0600(out, &body) {
                                Ok(()) => last = body,
                                Err(e) => eprintln!("[xray] {USERS_PATH} yazılamadı: {e}"),
                            }
                        }
                    }
                    thread::sleep(EXPORT_INTERVAL);
                }
            });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuid_is_v4_shaped_and_stable() {
        let k = derive_key(&[7u8; 32]);
        let a = device_uuid(&k, 12, "00112233aabbccdd", "0123456789abcdef");
        let b = device_uuid(&k, 12, "00112233aabbccdd", "0123456789abcdef");
        let c = device_uuid(&k, 12, "00112233aabbccdd", "fedcba9876543210");
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(a.len(), 36);
        assert_eq!(&a[14..15], "4");
        assert!(matches!(&a[19..20], "8" | "9" | "a" | "b"));
    }

    #[test]
    fn reality_variants_for_uninspected_names() {
        let j = r#"{"reality":{"host":"203.0.113.7","sni":"www.example.com","pbk":"abc","sid":"6b",
                     "sni_alt":["github.com","www.microsoft.com"],"ports":[443,8443]}}"#;
        let p: XrayProfile = serde_json::from_str(j).unwrap();
        let u = device_uris(&p, "11111111-2222-4333-8444-555555555555");
        // main, main on 8443, then each extra name on 443 and 8443
        assert_eq!(u.len(), 6);
        assert!(u[0].contains("sni=www.example.com") && u[0].contains("@203.0.113.7:443?"));
        assert!(u[1].contains(":8443?") && u[1].ends_with("#Freedom%20REALITY%208443"));
        assert!(u[2].contains("sni=github.com") && u[2].contains(":443?"));
        assert!(u[3].contains("sni=github.com") && u[3].contains(":8443?"));
        assert!(u[5].contains("sni=www.microsoft.com") && u[5].contains(":8443?"));
    }

    #[test]
    fn uris_in_failover_order() {
        let p = XrayProfile {
            reality: Some(RealityProfile {
                host: "203.0.113.7".into(),
                port: 443,
                sni: "www.example.com".into(),
                pbk: "abc_DEF-123".into(),
                sid: "6ba85179e30d4fc2".into(),
                fp: "chrome".into(),
                spx: "/".into(),
                sni_alt: Vec::new(),
                ports: Vec::new(),
            }),
            xhttp: Some(TlsPathProfile {
                host: "vpn.example.org".into(),
                port: 443,
                sni: "vpn.example.org".into(),
                path: "/a1b2".into(),
                mode: String::new(),
                fp: "chrome".into(),
            }),
            trojan: None,
            hysteria2: Some(Hysteria2Profile {
                host: "vpn.example.org".into(),
                port: 8443,
                sni: "vpn.example.org".into(),
            }),
            shield: None,
        };
        let u = device_uris(&p, "11111111-2222-4333-8444-555555555555");
        assert_eq!(u.len(), 3);
        assert!(u[0].starts_with("vless://11111111-2222-4333-8444-555555555555@203.0.113.7:443?"));
        assert!(u[0].contains("security=reality") && u[0].contains("spx=%2F"));
        assert!(u[1].contains("type=xhttp") && u[1].contains("path=%2Fa1b2"));
        assert!(u[1].contains("mode=packet-up"));
        assert!(u[2].starts_with("hysteria2://"));
    }

    #[test]
    fn shield_routes_from_the_installer_profile() {
        let json = r#"{"version":1,
            "shield":{"host":"vpn.example.org","sni":"vpn.example.org",
                      "encryption":"mlkem768x25519plus.random.0rtt.Z84J2IelR9ch3k8VtlVhhs5ycBUlXA7wHBWcBrjqnAw",
                      "xhttp_path":"/e1","ws_path":"/e2/w","ports":[443,8443,2053],"fp":"chrome"}}"#;
        let p: XrayProfile = serde_json::from_str(json).unwrap();
        assert!(!p.is_empty());
        let u = device_uris(&p, "11111111-2222-4333-8444-555555555555");
        assert_eq!(u.len(), 4);
        assert!(u[0].contains("type=xhttp") && u[0].contains("mode=packet-up") && u[0].contains("path=%2Fe1"));
        assert!(u[0].contains("encryption=mlkem768x25519plus.random.0rtt.Z84J2IelR9ch3k8VtlVhhs5ycBUlXA7wHBWcBrjqnAw"));
        assert!(u[1].contains("@vpn.example.org:443?") && u[1].contains("type=ws") && u[1].contains("path=%2Fe2%2Fw"));
        assert!(u[2].contains("@vpn.example.org:8443?"));
        assert!(u[3].contains("@vpn.example.org:2053?"));

        // A profile with a broken key gives no shielded links at all.
        let bad: XrayProfile = serde_json::from_str(&json.replace("mlkem768x25519plus.", "none.")).unwrap();
        assert!(device_uris(&bad, "11111111-2222-4333-8444-555555555555").is_empty());
    }
}
