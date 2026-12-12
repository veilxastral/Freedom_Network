//! Freedom Cloud Control Plane HTTPS client for `freedom-win`.
//! Connects over TLS 1.3 (`rustls` via `ureq`) to `https://eaquel.blahaj.tr` (configurable for
//! future migration to `https://eaquelstudios.com`), supporting Email+OTP auth, Google Sign-In,
//! Pro (4-device) / Max (6-device) subscription status, dynamic `freedom://` provisioning,
//! Freedom Max cryptographic SID rotation, and Google Play compliant account deletion.

use serde::Deserialize;
use std::time::Duration;

pub const DEFAULT_CLOUD_API_BASE: &str = "https://freedom.eaquel.blahaj.tr";

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct CloudUserProfile {
    #[serde(default)]
    pub id: i64,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub email_verified: bool,
    #[serde(default)]
    pub tier: String,
    #[serde(default)]
    pub expires_at: u64,
    #[serde(default)]
    pub max_devices: u32,
    #[serde(default)]
    pub active_devices: u32,
    #[serde(default)]
    pub adaptive_padding: bool,
    #[serde(default)]
    pub sid_rotation: bool,
    #[serde(default)]
    pub multi_port_failover: bool,
    #[serde(default)]
    pub is_admin: bool,
    #[serde(default)]
    pub is_superadmin: bool,
    #[serde(default)]
    pub banned: bool,
    #[serde(default)]
    pub ban_reason: String,
}

impl CloudUserProfile {
    pub fn tier_display(&self) -> &'static str {
        if self.is_superadmin {
            return "Superadmin · Max";
        }
        match self.tier.as_str() {
            "max" => "Freedom Max",
            "pro" => "Freedom Pro",
            _ => "Ücretsiz",
        }
    }

    pub fn is_paid(&self) -> bool {
        self.is_superadmin || matches!(self.tier.as_str(), "pro" | "max")
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[allow(dead_code)]
pub struct SystemStatus {
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub maintenance_enabled: bool,
    #[serde(default)]
    pub maintenance_message: String,
    #[serde(default)]
    pub announcement_enabled: bool,
    #[serde(default)]
    pub announcement_title: String,
    #[serde(default)]
    pub announcement_body: String,
    #[serde(default)]
    pub announcement_level: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[allow(dead_code)]
pub struct AdminStats {
    #[serde(default)]
    pub total_users: usize,
    #[serde(default)]
    pub pro_users: usize,
    #[serde(default)]
    pub max_users: usize,
    #[serde(default)]
    pub admin_users: usize,
    #[serde(default)]
    pub banned_users: usize,
    #[serde(default)]
    pub active_sessions: u64,
    #[serde(default)]
    pub active_devices: u32,
    #[serde(default)]
    pub trojan_stealth_sessions: u64,
    #[serde(default)]
    pub trojan_decoy_served: u64,
    #[serde(default)]
    pub uptime_secs: u64,
    #[serde(default)]
    pub memory_rss_mb: u64,
    #[serde(default)]
    pub maintenance_enabled: bool,
    #[serde(default)]
    pub maintenance_message: String,
    #[serde(default)]
    pub announcement_enabled: bool,
    #[serde(default)]
    pub announcement_title: String,
    #[serde(default)]
    pub announcement_body: String,
    #[serde(default)]
    pub announcement_level: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AuthSessionResponse {
    pub access_token: String,
    pub refresh_token: String,
    pub user: CloudUserProfile,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TunnelProvisionTicket {
    pub tier: String,
    pub primary_uri: String,
    #[serde(default)]
    pub fallback_uris: Vec<String>,
    pub max_devices: u32,
    pub active_devices: u32,
    pub adaptive_padding: bool,
    pub expires_at: u64,
}

#[derive(Debug, Deserialize)]
struct ErrorEnvelope {
    error: Option<String>,
}

fn clean_base(api_base: &str) -> String {
    let trimmed = api_base.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        DEFAULT_CLOUD_API_BASE.to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn map_ureq_err(err: ureq::Error) -> String {
    match err {
        ureq::Error::Status(code, resp) => {
            if let Ok(body) = resp.into_string()
                && let Ok(env) = serde_json::from_str::<ErrorEnvelope>(&body)
                && let Some(msg) = env.error
            {
                return msg;
            }
            format!("Sunucu hatası (HTTP {code})")
        }
        ureq::Error::Transport(t) => format!("Bağlantı hatası: {t}"),
    }
}

pub fn fetch_system_status(api_base: &str) -> Result<SystemStatus, String> {
    let url = format!("{}/v1/system/status", clean_base(api_base));
    let resp = ureq::get(&url)
        .timeout(Duration::from_secs(6))
        .call()
        .map_err(map_ureq_err)?;
    resp.into_json().map_err(|e| e.to_string())
}

pub fn register_email(
    api_base: &str,
    email: &str,
    password: &str,
) -> Result<AuthSessionResponse, String> {
    let url = format!("{}/v1/auth/register", clean_base(api_base));
    let resp = ureq::post(&url)
        .timeout(Duration::from_secs(10))
        .send_json(serde_json::json!({ "email": email.trim(), "password": password }))
        .map_err(map_ureq_err)?;
    resp.into_json().map_err(|e| e.to_string())
}

pub fn login_email(
    api_base: &str,
    email: &str,
    password: &str,
) -> Result<AuthSessionResponse, String> {
    let url = format!("{}/v1/auth/login", clean_base(api_base));
    let resp = ureq::post(&url)
        .timeout(Duration::from_secs(10))
        .send_json(serde_json::json!({ "email": email.trim(), "password": password }))
        .map_err(map_ureq_err)?;
    resp.into_json().map_err(|e| e.to_string())
}

#[allow(dead_code)]
pub fn login_google_id_token(
    api_base: &str,
    id_token: &str,
) -> Result<AuthSessionResponse, String> {
    let url = format!("{}/v1/auth/google", clean_base(api_base));
    let resp = ureq::post(&url)
        .timeout(Duration::from_secs(10))
        .send_json(serde_json::json!({ "id_token": id_token.trim() }))
        .map_err(map_ureq_err)?;
    resp.into_json().map_err(|e| e.to_string())
}

pub fn refresh_tokens(api_base: &str, refresh_token: &str) -> Result<AuthSessionResponse, String> {
    let url = format!("{}/v1/auth/refresh", clean_base(api_base));
    let resp = ureq::post(&url)
        .timeout(Duration::from_secs(10))
        .send_json(serde_json::json!({ "refresh_token": refresh_token.trim() }))
        .map_err(map_ureq_err)?;
    resp.into_json().map_err(|e| e.to_string())
}

pub fn fetch_profile(api_base: &str, access_token: &str) -> Result<CloudUserProfile, String> {
    let url = format!("{}/v1/account/me", clean_base(api_base));
    let resp = ureq::get(&url)
        .set("Authorization", &format!("Bearer {}", access_token.trim()))
        .timeout(Duration::from_secs(10))
        .call()
        .map_err(map_ureq_err)?;
    resp.into_json().map_err(|e| e.to_string())
}

pub fn provision_cloud_tunnel(
    api_base: &str,
    access_token: &str,
) -> Result<TunnelProvisionTicket, String> {
    let url = format!("{}/v1/tunnel/provision", clean_base(api_base));
    let resp = ureq::post(&url)
        .set("Authorization", &format!("Bearer {}", access_token.trim()))
        .timeout(Duration::from_secs(10))
        .call()
        .map_err(map_ureq_err)?;
    resp.into_json().map_err(|e| e.to_string())
}

pub fn rotate_max_sid(api_base: &str, access_token: &str) -> Result<TunnelProvisionTicket, String> {
    let url = format!("{}/v1/tunnel/rotate-sid", clean_base(api_base));
    let resp = ureq::post(&url)
        .set("Authorization", &format!("Bearer {}", access_token.trim()))
        .timeout(Duration::from_secs(10))
        .call()
        .map_err(map_ureq_err)?;
    resp.into_json().map_err(|e| e.to_string())
}

pub fn delete_cloud_account(api_base: &str, access_token: &str) -> Result<(), String> {
    let url = format!("{}/v1/account", clean_base(api_base));
    ureq::delete(&url)
        .set("Authorization", &format!("Bearer {}", access_token.trim()))
        .timeout(Duration::from_secs(10))
        .call()
        .map_err(map_ureq_err)?;
    Ok(())
}

pub fn admin_fetch_stats(api_base: &str, access_token: &str) -> Result<AdminStats, String> {
    let url = format!("{}/v1/admin/stats", clean_base(api_base));
    let resp = ureq::get(&url)
        .set("Authorization", &format!("Bearer {}", access_token.trim()))
        .timeout(Duration::from_secs(10))
        .call()
        .map_err(map_ureq_err)?;
    resp.into_json().map_err(|e| e.to_string())
}

#[derive(Deserialize)]
struct AdminUsersResp {
    users: Vec<CloudUserProfile>,
}

pub fn admin_list_users(
    api_base: &str,
    access_token: &str,
    query: &str,
) -> Result<Vec<CloudUserProfile>, String> {
    let encoded_q = query.trim().replace('@', "%40").replace(' ', "+");
    let url = format!("{}/v1/admin/users?q={encoded_q}", clean_base(api_base));
    let resp = ureq::get(&url)
        .set("Authorization", &format!("Bearer {}", access_token.trim()))
        .timeout(Duration::from_secs(10))
        .call()
        .map_err(map_ureq_err)?;
    let parsed: AdminUsersResp = resp.into_json().map_err(|e| e.to_string())?;
    Ok(parsed.users)
}

pub fn admin_set_role(
    api_base: &str,
    access_token: &str,
    email: &str,
    is_admin: bool,
) -> Result<String, String> {
    let url = format!("{}/v1/admin/users/role", clean_base(api_base));
    ureq::post(&url)
        .set("Authorization", &format!("Bearer {}", access_token.trim()))
        .timeout(Duration::from_secs(10))
        .send_json(serde_json::json!({ "email": email.trim(), "is_admin": is_admin }))
        .map_err(map_ureq_err)?;
    Ok(if is_admin {
        format!("{email} yönetici yapıldı")
    } else {
        format!("{email} yönetici yetkisi alındı")
    })
}

pub fn admin_set_ban(
    api_base: &str,
    access_token: &str,
    email: &str,
    banned: bool,
    reason: &str,
) -> Result<String, String> {
    let url = format!("{}/v1/admin/users/ban", clean_base(api_base));
    ureq::post(&url)
        .set("Authorization", &format!("Bearer {}", access_token.trim()))
        .timeout(Duration::from_secs(10))
        .send_json(serde_json::json!({
            "email": email.trim(),
            "banned": banned,
            "reason": reason.trim()
        }))
        .map_err(map_ureq_err)?;
    Ok(if banned {
        format!("{email} banlandı ve tüm oturumları kesildi")
    } else {
        format!("{email} yasağı kaldırıldı")
    })
}

pub fn admin_grant_plan(
    api_base: &str,
    access_token: &str,
    email: &str,
    tier: &str,
    days: u64,
) -> Result<String, String> {
    let url = format!("{}/v1/admin/users/grant", clean_base(api_base));
    ureq::post(&url)
        .set("Authorization", &format!("Bearer {}", access_token.trim()))
        .timeout(Duration::from_secs(10))
        .send_json(serde_json::json!({
            "email": email.trim(),
            "tier": tier,
            "days": days
        }))
        .map_err(map_ureq_err)?;
    Ok(format!("{email} -> {} ({days} gün) tanımlandı", tier.to_uppercase()))
}

pub fn admin_set_maintenance(
    api_base: &str,
    access_token: &str,
    enabled: bool,
    message: &str,
) -> Result<String, String> {
    let url = format!("{}/v1/admin/maintenance", clean_base(api_base));
    ureq::post(&url)
        .set("Authorization", &format!("Bearer {}", access_token.trim()))
        .timeout(Duration::from_secs(10))
        .send_json(serde_json::json!({ "enabled": enabled, "message": message.trim() }))
        .map_err(map_ureq_err)?;
    Ok(if enabled {
        "Sunucu Bakım Moduna alındı".to_owned()
    } else {
        "Sunucu Bakım Modundan çıkarıldı".to_owned()
    })
}

pub fn admin_set_announcement(
    api_base: &str,
    access_token: &str,
    enabled: bool,
    title: &str,
    body: &str,
    level: &str,
) -> Result<String, String> {
    let url = format!("{}/v1/admin/announcement", clean_base(api_base));
    ureq::post(&url)
        .set("Authorization", &format!("Bearer {}", access_token.trim()))
        .timeout(Duration::from_secs(10))
        .send_json(serde_json::json!({
            "enabled": enabled,
            "title": title.trim(),
            "body": body.trim(),
            "level": level
        }))
        .map_err(map_ureq_err)?;
    Ok(if enabled {
        "Canlı duyuru yayınlandı".to_owned()
    } else {
        "Canlı duyuru kaldırıldı".to_owned()
    })
}
