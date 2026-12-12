//! Encrypted desktop settings persistence for `freedom-win`.
//! - Windows: Win32 DPAPI (`crypt32.dll` `CryptProtectData` / `CryptUnprotectData`) at
//!   `%LOCALAPPDATA%\FreedomNetwork\settings.dpapi`.
//! - Non-Windows (unit tests / dev builds): authenticated `ChaCha20-Poly1305` sealed blob.
//!
//! Zero adblock state (100% Google Play & commercial policy aligned).

use crate::cloud::DEFAULT_CLOUD_API_BASE;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const DPAPI_ENTROPY: &[u8] = b"FreedomNetwork-v1.0.0-Settings-DPAPI";
#[cfg(windows)]
const MAGIC_DPAPI: &[u8; 4] = b"FNDP";
#[cfg(not(windows))]
const MAGIC_AEAD: &[u8; 4] = b"FNAE";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelMode {
    DirectDpi,
    FreedomCloud,
}

impl TunnelMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DirectDpi => "direct",
            Self::FreedomCloud => "cloud",
        }
    }

    pub fn from_str_lossy(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "cloud" | "freedom_cloud" | "pro" | "max" => Self::FreedomCloud,
            _ => Self::DirectDpi,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesktopSettings {
    pub tunnel_mode: TunnelMode,
    pub strict_dns_shield: bool,
    pub low_latency_priority: bool,
    pub quic_passthrough: bool,
    pub webrtc_stun_shield: bool,
    pub test_targets: Vec<String>,
    pub custom_dns: String,
    pub language_tag: String,
    pub proxy_port: u16,
    // Auth Gate & Compliance
    pub guest_mode: bool,
    pub terms_accepted: bool,
    // Freedom Cloud Commercial Account (encrypted at rest via Windows DPAPI)
    pub cloud_api_base: String,
    pub cloud_email: String,
    pub cloud_access_token: String,
    pub cloud_refresh_token: String,
    pub cloud_tier: String,
    pub cloud_is_admin: bool,
    pub cloud_is_superadmin: bool,
    pub cloud_provisioned_uri: String,
    pub cloud_failover_uri: String,
    pub cloud_trojan_uri: String,
}

impl Default for DesktopSettings {
    fn default() -> Self {
        Self {
            tunnel_mode: TunnelMode::DirectDpi,
            strict_dns_shield: true,
            low_latency_priority: true,
            quic_passthrough: false,
            webrtc_stun_shield: true,
            test_targets: vec![
                "cloudflare.com".to_owned(),
                "google.com".to_owned(),
                "github.com".to_owned(),
                "wikipedia.org".to_owned(),
                "youtube.com".to_owned(),
                "discord.com".to_owned(),
            ],
            custom_dns: "https://1.1.1.1/dns-query".to_owned(),
            language_tag: String::new(),
            proxy_port: 10808,
            guest_mode: false,
            terms_accepted: false,
            cloud_api_base: DEFAULT_CLOUD_API_BASE.to_owned(),
            cloud_email: String::new(),
            cloud_access_token: String::new(),
            cloud_refresh_token: String::new(),
            cloud_tier: "free".to_owned(),
            cloud_is_admin: false,
            cloud_is_superadmin: false,
            cloud_provisioned_uri: String::new(),
            cloud_failover_uri: String::new(),
            cloud_trojan_uri: String::new(),
        }
    }
}

impl DesktopSettings {
    pub fn serialize_kv(&self) -> Zeroizing<String> {
        let mut s = String::with_capacity(768);
        s.push_str("version=3\n");
        s.push_str(&format!("tunnel_mode={}\n", self.tunnel_mode.as_str()));
        s.push_str(&format!("strict_dns_shield={}\n", self.strict_dns_shield));
        s.push_str(&format!(
            "low_latency_priority={}\n",
            self.low_latency_priority
        ));
        s.push_str(&format!("quic_passthrough={}\n", self.quic_passthrough));
        s.push_str(&format!("webrtc_stun_shield={}\n", self.webrtc_stun_shield));
        s.push_str(&format!(
            "test_targets={}\n",
            escape_val(&self.test_targets.join(","))
        ));
        s.push_str(&format!("custom_dns={}\n", escape_val(&self.custom_dns)));
        s.push_str(&format!(
            "language_tag={}\n",
            escape_val(&self.language_tag)
        ));
        s.push_str(&format!("proxy_port={}\n", self.proxy_port));
        s.push_str(&format!("guest_mode={}\n", self.guest_mode));
        s.push_str(&format!("terms_accepted={}\n", self.terms_accepted));
        s.push_str(&format!(
            "cloud_api_base={}\n",
            escape_val(&self.cloud_api_base)
        ));
        s.push_str(&format!("cloud_email={}\n", escape_val(&self.cloud_email)));
        s.push_str(&format!(
            "cloud_access_token={}\n",
            escape_val(&self.cloud_access_token)
        ));
        s.push_str(&format!(
            "cloud_refresh_token={}\n",
            escape_val(&self.cloud_refresh_token)
        ));
        s.push_str(&format!("cloud_tier={}\n", escape_val(&self.cloud_tier)));
        s.push_str(&format!("cloud_is_admin={}\n", self.cloud_is_admin));
        s.push_str(&format!(
            "cloud_is_superadmin={}\n",
            self.cloud_is_superadmin
        ));
        s.push_str(&format!(
            "cloud_provisioned_uri={}\n",
            escape_val(&self.cloud_provisioned_uri)
        ));
        s.push_str(&format!(
            "cloud_failover_uri={}\n",
            escape_val(&self.cloud_failover_uri)
        ));
        s.push_str(&format!(
            "cloud_trojan_uri={}\n",
            escape_val(&self.cloud_trojan_uri)
        ));
        Zeroizing::new(s)
    }

    pub fn deserialize_kv(raw: &str) -> Self {
        let mut out = Self::default();
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let Some(eq) = trimmed.find('=') else {
                continue;
            };
            let k = trimmed[..eq].trim();
            let v = unescape_val(trimmed[eq + 1..].trim());
            match k {
                "tunnel_mode" => out.tunnel_mode = TunnelMode::from_str_lossy(&v),
                "strict_dns_shield" => out.strict_dns_shield = parse_bool(&v, true),
                "low_latency_priority" => out.low_latency_priority = parse_bool(&v, true),
                "quic_passthrough" => out.quic_passthrough = parse_bool(&v, false),
                "webrtc_stun_shield" => out.webrtc_stun_shield = parse_bool(&v, true),
                "test_targets" => {
                    let parsed: Vec<String> = v
                        .split(',')
                        .map(|d| d.trim().to_ascii_lowercase())
                        .filter(|d| !d.is_empty())
                        .collect();
                    if !parsed.is_empty() {
                        out.test_targets = parsed;
                    }
                }
                "custom_dns" if !v.is_empty() => out.custom_dns = v,
                "language_tag" => out.language_tag = v,
                "proxy_port" => {
                    if let Ok(p) = v.parse::<u16>()
                        && p >= 1024
                    {
                        out.proxy_port = p;
                    }
                }
                "guest_mode" => out.guest_mode = parse_bool(&v, false),
                "terms_accepted" => out.terms_accepted = parse_bool(&v, false),
                "cloud_api_base" if !v.is_empty() => out.cloud_api_base = v,
                "cloud_email" => out.cloud_email = v,
                "cloud_access_token" => out.cloud_access_token = v,
                "cloud_refresh_token" => out.cloud_refresh_token = v,
                "cloud_tier" if !v.is_empty() => out.cloud_tier = v,
                "cloud_is_admin" => out.cloud_is_admin = parse_bool(&v, false),
                "cloud_is_superadmin" => out.cloud_is_superadmin = parse_bool(&v, false),
                "cloud_provisioned_uri" => out.cloud_provisioned_uri = v,
                "cloud_failover_uri" => out.cloud_failover_uri = v,
                "cloud_trojan_uri" => out.cloud_trojan_uri = v,
                _ => {}
            }
        }
        out
    }

    pub fn load_default() -> Self {
        let path = default_settings_path();
        Self::load_from(&path).unwrap_or_default()
    }

    pub fn save_default(&self) -> io::Result<()> {
        let path = default_settings_path();
        self.save_to(&path)
    }

    pub fn load_from(path: &Path) -> io::Result<Self> {
        let blob = fs::read(path)?;
        let plain = unprotect_bytes(&blob)?;
        let text = String::from_utf8(plain.to_vec())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid utf-8 settings"))?;
        Ok(Self::deserialize_kv(&text))
    }

    pub fn save_to(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let plain = self.serialize_kv();
        let sealed = protect_bytes(plain.as_bytes())?;
        let tmp = path.with_extension("dpapi.tmp");
        fs::write(&tmp, &sealed)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        }
        if path.exists() {
            let _ = fs::remove_file(path);
        }
        fs::rename(&tmp, path)?;
        Ok(())
    }

    pub fn clear_cloud_session(&mut self) {
        self.cloud_email.clear();
        self.cloud_access_token.clear();
        self.cloud_refresh_token.clear();
        self.cloud_tier = "free".to_owned();
        self.cloud_provisioned_uri.clear();
        self.cloud_failover_uri.clear();
    }
}

pub fn app_data_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Ok(local) = std::env::var("LOCALAPPDATA")
            && !local.trim().is_empty()
        {
            return PathBuf::from(local).join("FreedomNetwork");
        }
        if let Ok(profile) = std::env::var("USERPROFILE")
            && !profile.trim().is_empty()
        {
            return PathBuf::from(profile)
                .join("AppData")
                .join("Local")
                .join("FreedomNetwork");
        }
        PathBuf::from(".").join("FreedomNetwork")
    }
    #[cfg(not(windows))]
    {
        if let Ok(xdg) = std::env::var("XDG_DATA_HOME")
            && !xdg.trim().is_empty()
        {
            return PathBuf::from(xdg).join("FreedomNetwork");
        }
        if let Ok(home) = std::env::var("HOME")
            && !home.trim().is_empty()
        {
            return PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("FreedomNetwork");
        }
        PathBuf::from("/tmp/FreedomNetwork")
    }
}

pub fn default_settings_path() -> PathBuf {
    app_data_dir().join("settings.dpapi")
}

fn parse_bool(v: &str, default: bool) -> bool {
    match v.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => true,
        "0" | "false" | "no" | "off" => false,
        _ => default,
    }
}

fn escape_val(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}

fn unescape_val(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('\\') => out.push('\\'),
                Some(other) => out.push(other),
                None => {}
            }
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(windows)]
pub fn protect_bytes(plaintext: &[u8]) -> io::Result<Vec<u8>> {
    use std::ffi::c_void;

    #[repr(C)]
    struct DataBlob {
        cb_data: u32,
        pb_data: *mut u8,
    }

    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x01;

    #[link(name = "crypt32")]
    unsafe extern "system" {
        fn CryptProtectData(
            p_data_in: *const DataBlob,
            sz_data_descr: *const u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut c_void,
            p_prompt_struct: *mut c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    }

    let mut plain_copy = Zeroizing::new(plaintext.to_vec());
    let mut entropy_copy = DPAPI_ENTROPY.to_vec();
    let in_blob = DataBlob {
        cb_data: u32::try_from(plain_copy.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "settings too large"))?,
        pb_data: plain_copy.as_mut_ptr(),
    };
    let ent_blob = DataBlob {
        cb_data: entropy_copy.len() as u32,
        pb_data: entropy_copy.as_mut_ptr(),
    };
    let mut out_blob = DataBlob {
        cb_data: 0,
        pb_data: std::ptr::null_mut(),
    };
    let desc: Vec<u16> = "FreedomNetwork"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    // SAFETY: valid input/entropy/output DATA_BLOB pointers; output buffer freed with LocalFree.
    let ok = unsafe {
        CryptProtectData(
            &raw const in_blob,
            desc.as_ptr(),
            &raw const ent_blob,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &raw mut out_blob,
        )
    };
    if ok == 0 || out_blob.pb_data.is_null() {
        return Err(io::Error::last_os_error());
    }
    let mut sealed = Vec::with_capacity(4 + out_blob.cb_data as usize);
    sealed.extend_from_slice(MAGIC_DPAPI);
    // SAFETY: `pb_data` is valid for `cb_data` bytes until `LocalFree`.
    let slice = unsafe { std::slice::from_raw_parts(out_blob.pb_data, out_blob.cb_data as usize) };
    sealed.extend_from_slice(slice);
    // SAFETY: freeing DPAPI-allocated buffer.
    unsafe {
        let _ = LocalFree(out_blob.pb_data.cast());
    }
    Ok(sealed)
}

#[cfg(windows)]
pub fn unprotect_bytes(blob: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
    use std::ffi::c_void;

    #[repr(C)]
    struct DataBlob {
        cb_data: u32,
        pb_data: *mut u8,
    }

    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x01;

    #[link(name = "crypt32")]
    unsafe extern "system" {
        fn CryptUnprotectData(
            p_data_in: *const DataBlob,
            ppsz_data_descr: *mut *mut u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut c_void,
            p_prompt_struct: *mut c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    }

    if blob.len() < 4 || &blob[..4] != MAGIC_DPAPI {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid DPAPI settings header",
        ));
    }
    let mut ct = blob[4..].to_vec();
    let mut entropy_copy = DPAPI_ENTROPY.to_vec();
    let in_blob = DataBlob {
        cb_data: u32::try_from(ct.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "blob too large"))?,
        pb_data: ct.as_mut_ptr(),
    };
    let ent_blob = DataBlob {
        cb_data: entropy_copy.len() as u32,
        pb_data: entropy_copy.as_mut_ptr(),
    };
    let mut out_blob = DataBlob {
        cb_data: 0,
        pb_data: std::ptr::null_mut(),
    };

    // SAFETY: valid DATA_BLOB pointers; output buffer zeroed and freed with LocalFree.
    let ok = unsafe {
        CryptUnprotectData(
            &raw const in_blob,
            std::ptr::null_mut(),
            &raw const ent_blob,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &raw mut out_blob,
        )
    };
    if ok == 0 || out_blob.pb_data.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `pb_data` holds `cb_data` plaintext bytes.
    let plain_slice =
        unsafe { std::slice::from_raw_parts_mut(out_blob.pb_data, out_blob.cb_data as usize) };
    let plain = Zeroizing::new(plain_slice.to_vec());
    for b in plain_slice.iter_mut() {
        *b = 0;
    }
    // SAFETY: freeing DPAPI-allocated buffer.
    unsafe {
        let _ = LocalFree(out_blob.pb_data.cast());
    }
    Ok(plain)
}

#[cfg(not(windows))]
fn fallback_key() -> Zeroizing<[u8; 32]> {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(DPAPI_ENTROPY);
    hasher.update(std::env::var("USER").unwrap_or_default().as_bytes());
    hasher.update(std::env::var("HOME").unwrap_or_default().as_bytes());
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&hasher.finalize());
    out
}

#[cfg(not(windows))]
pub fn protect_bytes(plaintext: &[u8]) -> io::Result<Vec<u8>> {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};

    let key = fallback_key();
    let mut nonce_bytes = [0u8; 12];
    getrandom::fill(&mut nonce_bytes)
        .map_err(|e| io::Error::other(format!("CSPRNG failure: {e}")))?;
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&*key));
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad: DPAPI_ENTROPY,
            },
        )
        .map_err(|_| io::Error::other("settings AEAD encrypt failed"))?;
    let mut out = Vec::with_capacity(4 + 12 + ct.len());
    out.extend_from_slice(MAGIC_AEAD);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

#[cfg(not(windows))]
pub fn unprotect_bytes(blob: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};

    if blob.len() < 4 + 12 + 16 || &blob[..4] != MAGIC_AEAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid encrypted settings header",
        ));
    }
    let key = fallback_key();
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&*key));
    let pt = cipher
        .decrypt(
            Nonce::from_slice(&blob[4..16]),
            Payload {
                msg: &blob[16..],
                aad: DPAPI_ENTROPY,
            },
        )
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "settings tamper detected"))?;
    Ok(Zeroizing::new(pt))
}
