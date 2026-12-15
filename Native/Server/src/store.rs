//! ACID atomic zero-log user, OTP, refresh-token, and subscription store for `freedom-server`.
//! Persists state to a `0600` JSON store via write-fsync-rename while keeping an in-memory
//! `RwLock` index synced live with `MultiSidRegistry` for sub-millisecond tunnel auth.

use freedom::freedom_proto::{
    MultiSidRegistry, SidEntitlement, SubscriptionTier, generate_sid, hex_decode_exact, hex_encode,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub const SUPERADMIN_EMAIL: &str = "eaquelxonline@gmail.com";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SystemState {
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
    #[serde(default)]
    pub announcement_updated_at: u64,
    /// Rewarded "watch to earn Pro" slot. `promo` plays our own video, `admob` a real ad unit.
    #[serde(default)]
    pub ads_disabled: bool,
    #[serde(default)]
    pub ads_provider: String,
    #[serde(default)]
    pub ads_promo_video_url: String,
    #[serde(default)]
    pub ads_promo_click_url: String,
    #[serde(default)]
    pub ads_admob_unit_id: String,
    #[serde(default)]
    pub ads_reward_minutes: u64,
    #[serde(default)]
    pub ads_daily_cap: u32,
    #[serde(default)]
    pub ads_min_watch_secs: u64,
    /// Promo videos played in turn (https). Empty: the five bundled ads under /promo/.
    #[serde(default)]
    pub ads_promo_videos: Vec<String>,
    /// App control from the admin panel. Versions are dotted numbers ("1.0.0"); empty means no rule.
    #[serde(default)]
    pub app_android_min_version: String,
    #[serde(default)]
    pub app_android_latest_version: String,
    #[serde(default)]
    pub app_windows_min_version: String,
    #[serde(default)]
    pub app_windows_latest_version: String,
    #[serde(default)]
    pub app_update_message: String,
    #[serde(default)]
    pub app_android_update_url: String,
    #[serde(default)]
    pub app_windows_update_url: String,
    /// New accounts (e-mail or first Google sign-in) are refused while this is on.
    #[serde(default)]
    pub signups_disabled: bool,
    /// Rewarded-ad claims, per UTC day: (day number, claims). Kept for the admin stats.
    #[serde(default)]
    pub ads_claims_day: u64,
    #[serde(default)]
    pub ads_claims_today: u32,
}

pub const DEFAULT_AD_REWARD_MINUTES: u64 = 180;
pub const DEFAULT_AD_DAILY_CAP: u32 = 3;
pub const DEFAULT_AD_MIN_WATCH_SECS: u64 = 28;

/// Resolved rewarded-ad settings (empty/zero fields fall back to defaults).
#[derive(Debug, Clone, Serialize)]
pub struct AdSettings {
    pub enabled: bool,
    pub provider: String,
    pub promo_video_url: String,
    /// Every promo video in turn; `promo_video_url` is the first one (older apps play only that).
    pub promo_videos: Vec<String>,
    pub promo_click_url: String,
    pub admob_unit_id: String,
    pub reward_minutes: u64,
    pub daily_cap: u32,
    pub min_watch_secs: u64,
}

/// The five ads shipped with the server (put under /promo/ by freedom-update.sh).
pub const BUNDLED_PROMO_COUNT: usize = 5;

pub fn bundled_promo_videos(domain: &str) -> Vec<String> {
    (1..=BUNDLED_PROMO_COUNT)
        .map(|i| format!("https://{domain}/promo/reklam-{i}.mp4"))
        .collect()
}

/// App rules the apps read from /v1/system/status.
#[derive(Debug, Clone, Serialize)]
pub struct AppControl {
    pub android_min_version: String,
    pub android_latest_version: String,
    pub windows_min_version: String,
    pub windows_latest_version: String,
    pub update_message: String,
    pub android_update_url: String,
    pub windows_update_url: String,
    pub signups_disabled: bool,
}

/// Admin update for the app rules. Missing fields stay as they are.
#[derive(Debug, Default, Deserialize)]
pub struct AppControlUpdate {
    pub android_min_version: Option<String>,
    pub android_latest_version: Option<String>,
    pub windows_min_version: Option<String>,
    pub windows_latest_version: Option<String>,
    pub update_message: Option<String>,
    pub android_update_url: Option<String>,
    pub windows_update_url: Option<String>,
    pub signups_disabled: Option<bool>,
}

fn clean_version(raw: &str) -> Result<String, String> {
    let v = raw.trim().trim_start_matches(['v', 'V']);
    if v.is_empty() {
        return Ok(String::new());
    }
    let parts: Vec<&str> = v.split('.').collect();
    if parts.len() > 4 || v.len() > 24 || parts.iter().any(|p| p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit())) {
        return Err("Sürüm 1.2.3 biçiminde olmalı".to_owned());
    }
    Ok(v.to_owned())
}

impl SystemState {
    pub fn app_control(&self) -> AppControl {
        AppControl {
            android_min_version: self.app_android_min_version.clone(),
            android_latest_version: self.app_android_latest_version.clone(),
            windows_min_version: self.app_windows_min_version.clone(),
            windows_latest_version: self.app_windows_latest_version.clone(),
            update_message: self.app_update_message.clone(),
            android_update_url: self.app_android_update_url.clone(),
            windows_update_url: self.app_windows_update_url.clone(),
            signups_disabled: self.signups_disabled,
        }
    }

    pub fn ad_settings(&self, domain: &str) -> AdSettings {
        // The Mod's video went with The Mod; an old saved address of it means "the bundled ads".
        let single = if self.ads_promo_video_url.contains("/promo/the-mod.mp4") {
            String::new()
        } else {
            self.ads_promo_video_url.clone()
        };
        let videos = if !self.ads_promo_videos.is_empty() {
            self.ads_promo_videos.clone()
        } else if !single.is_empty() {
            vec![single]
        } else {
            bundled_promo_videos(domain)
        };
        let mut out = self.ad_settings_base();
        out.promo_video_url = videos.first().cloned().unwrap_or_default();
        out.promo_videos = videos;
        out
    }

    fn ad_settings_base(&self) -> AdSettings {
        AdSettings {
            enabled: !self.ads_disabled,
            provider: if self.ads_provider == "admob" {
                "admob"
            } else {
                "promo"
            }
            .to_owned(),
            promo_video_url: String::new(),
            promo_videos: Vec::new(),
            promo_click_url: self.ads_promo_click_url.clone(),
            admob_unit_id: self.ads_admob_unit_id.clone(),
            reward_minutes: if self.ads_reward_minutes == 0 {
                DEFAULT_AD_REWARD_MINUTES
            } else {
                self.ads_reward_minutes
            },
            daily_cap: if self.ads_daily_cap == 0 {
                DEFAULT_AD_DAILY_CAP
            } else {
                self.ads_daily_cap
            },
            min_watch_secs: if self.ads_min_watch_secs == 0 {
                DEFAULT_AD_MIN_WATCH_SECS
            } else {
                self.ads_min_watch_secs
            },
        }
    }
}

/// Admin update for the rewarded-ad slot. Every field is optional; missing ones stay as they are.
#[derive(Debug, Default, Deserialize)]
pub struct AdSettingsUpdate {
    pub enabled: Option<bool>,
    pub provider: Option<String>,
    pub promo_video_url: Option<String>,
    pub promo_videos: Option<Vec<String>>,
    pub promo_click_url: Option<String>,
    pub admob_unit_id: Option<String>,
    pub reward_minutes: Option<u64>,
    pub daily_cap: Option<u32>,
    pub min_watch_secs: Option<u64>,
}

fn clean_https_url(raw: &str) -> Result<String, String> {
    let v = raw.trim();
    if v.is_empty() {
        return Ok(String::new());
    }
    if !v.starts_with("https://")
        || v.len() > 400
        || v.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err("Adres https:// ile başlamalı ve boşluk içermemeli".to_owned());
    }
    Ok(v.to_owned())
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UserRecord {
    pub id: i64,
    pub email: String,
    pub password_hash: String,
    pub google_sub: Option<String>,
    pub email_verified: bool,
    pub tier: String,
    pub subscription_expires_at: u64,
    pub play_purchase_token_hash: Option<String>,
    pub tunnel_sid_hex: String,
    #[serde(default)]
    pub is_admin: bool,
    #[serde(default)]
    pub is_superadmin: bool,
    #[serde(default)]
    pub banned: bool,
    #[serde(default)]
    pub ban_reason: String,
    #[serde(default)]
    pub banned_at: u64,
    /// UTC day number (unix / 86400) of the last rewarded-ad claim, and claims on that day.
    #[serde(default)]
    pub ad_day: u64,
    #[serde(default)]
    pub ad_count: u32,
    /// Public handle, unique, 3 to 20 of a-z 0-9 _ .
    #[serde(default)]
    pub username: Option<String>,
    /// Two-step verification (TOTP). `totp_pending` holds a secret not yet confirmed.
    #[serde(default)]
    pub totp_secret: String,
    #[serde(default)]
    pub totp_enabled: bool,
    #[serde(default)]
    pub totp_pending: String,
    #[serde(default)]
    pub totp_last_step: u64,
    /// Passkeys (WebAuthn) this account signs in with; see `passkey.rs`.
    #[serde(default)]
    pub passkeys: Vec<PasskeyRecord>,
    /// The last plan the admin gave this account, shown to its owner once as a full-screen note.
    #[serde(default)]
    pub gift: Option<GiftNotice>,
    pub created_at: u64,
    pub updated_at: u64,
}

/// A plan the admin gave by hand (not a purchase).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct GiftNotice {
    pub tier: String,
    /// 0 with `lifetime`.
    pub days: u64,
    #[serde(default)]
    pub lifetime: bool,
    pub at: u64,
}

/// One passkey. Only the public half is kept; nothing here is secret.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PasskeyRecord {
    /// Credential id, base64url.
    pub id: String,
    /// Uncompressed P-256 point, base64url.
    pub public_key: String,
    #[serde(default)]
    pub sign_count: u32,
    /// Device it was made on, as the app named it.
    #[serde(default)]
    pub name: String,
    pub created_at: u64,
    #[serde(default)]
    pub last_used_at: u64,
}

impl UserRecord {
    pub fn apply_superadmin_invariant(&mut self) {
        if self.email.eq_ignore_ascii_case(SUPERADMIN_EMAIL) {
            self.is_admin = true;
            self.is_superadmin = true;
            self.banned = false;
            self.ban_reason.clear();
            self.banned_at = 0;
            if self.tier != "max" {
                self.tier = "max".to_owned();
                self.subscription_expires_at = 0; // Lifetime Max for superadmin
            }
        }
    }

    pub fn effective_tier(&self, now: u64) -> SubscriptionTier {
        if self.banned {
            return SubscriptionTier::Free;
        }
        if self.is_superadmin {
            return SubscriptionTier::Max;
        }
        let t = SubscriptionTier::from_str_lossy(&self.tier);
        if t == SubscriptionTier::Free {
            return SubscriptionTier::Free;
        }
        if self.subscription_expires_at == 0 || now < self.subscription_expires_at {
            t
        } else {
            SubscriptionTier::Free
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RefreshTokenRecord {
    pub token_hash: String,
    pub family_id: String,
    pub user_id: i64,
    pub expires_at: u64,
    pub revoked: bool,
    /// Device label sent by the app at sign-in, and when the session started and was last used.
    #[serde(default)]
    pub device_name: String,
    #[serde(default)]
    pub created_at: u64,
    #[serde(default)]
    pub last_seen: u64,
    /// Session made by a Google sign-in of the superadmin; only these reach /v1/admin.
    #[serde(default)]
    pub admin: bool,
    /// Session of the web admin panel (short, not extended on refresh).
    #[serde(default)]
    pub panel: bool,
    /// Public key (base64, uncompressed P-256 point) of the phone this session belongs to.
    /// Empty for sessions from older apps or the web panel. Once set, every refresh must be
    /// signed with the matching private key, which never leaves that phone's Keystore.
    #[serde(default)]
    pub device_key: String,
}

/// Dashboard numbers (see `AccountStore::admin_overview`).
#[derive(Debug, Clone, Default, Serialize)]
pub struct AdminOverview {
    pub total_users: usize,
    pub free_users: usize,
    pub pro_users: usize,
    pub max_users: usize,
    pub banned_users: usize,
    pub google_users: usize,
    pub email_users: usize,
    pub totp_users: usize,
    pub passkey_users: usize,
    pub new_24h: usize,
    pub new_7d: usize,
    pub signed_in_devices: usize,
    pub android_devices: usize,
    pub windows_devices: usize,
    pub active_24h_devices: usize,
    pub ads_claims_today: u32,
    /// New accounts per day, oldest first, the last entry is today (UTC).
    pub signups_14d: Vec<u32>,
}

/// One device allowed on the Xray transports (see `xray.rs`).
#[derive(Debug, Clone)]
pub struct XrayDevice {
    pub user_id: i64,
    pub sid_hex: String,
    pub fam_tag: String,
}

/// One signed-in device (a refresh-token family), as shown to its owner.
#[derive(Debug, Clone, Serialize)]
pub struct DeviceSession {
    pub id: String,
    pub device_name: String,
    pub created_at: u64,
    pub last_seen: u64,
}

pub fn clean_username(raw: &str) -> Result<String, String> {
    let v = raw.trim().trim_start_matches('@').to_ascii_lowercase();
    if v.len() < 3 || v.len() > 20 {
        return Err("Kullanıcı adı 3 ile 20 karakter arasında olmalıdır".to_owned());
    }
    if !v
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'.')
    {
        return Err("Kullanıcı adında yalnızca harf, rakam, _ ve . olabilir".to_owned());
    }
    if v.starts_with('.') || v.ends_with('.') || v.contains("..") {
        return Err("Kullanıcı adı nokta ile başlayamaz veya bitemez".to_owned());
    }
    Ok(v)
}

fn clean_device_name(raw: &str) -> String {
    let v: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .take(60)
        .collect::<String>()
        .trim()
        .to_owned();
    if v.is_empty() { "Bilinmeyen cihaz".to_owned() } else { v }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct StoreData {
    next_user_id: i64,
    users: Vec<UserRecord>,
    refresh_tokens: Vec<RefreshTokenRecord>,
    /// Tracks processed purchase token hashes -> user_id to prevent duplicate/replay claims.
    purchase_owners: HashMap<String, i64>,
    #[serde(default)]
    system: SystemState,
}

#[derive(Debug)]
pub struct AccountStore {
    path: PathBuf,
    data: RwLock<StoreData>,
    registry: Arc<MultiSidRegistry>,
    /// In-memory rewarded-ad watch sessions: token -> (user_id, started_at).
    ad_sessions: Mutex<HashMap<String, (i64, u64)>>,
    /// Wrong two-step codes per user: (count, first failure time). Locks after 5 in 15 minutes.
    totp_fails: Mutex<HashMap<i64, (u32, u64)>>,
}

impl AccountStore {
    pub fn open(path: &Path, registry: Arc<MultiSidRegistry>) -> io::Result<Arc<Self>> {
        let mut loaded = if path.is_file() {
            let text = fs::read_to_string(path)?;
            serde_json::from_str::<StoreData>(&text).unwrap_or_default()
        } else {
            StoreData::default()
        };
        if loaded.next_user_id <= 0 {
            loaded.next_user_id = loaded.users.iter().map(|u| u.id).max().unwrap_or(0) + 1;
        }
        for u in &mut loaded.users {
            u.apply_superadmin_invariant();
        }
        let store = Arc::new(Self {
            path: path.to_path_buf(),
            data: RwLock::new(loaded),
            registry,
            ad_sessions: Mutex::new(HashMap::new()),
            totp_fails: Mutex::new(HashMap::new()),
        });
        store.sync_all_sids_to_registry();
        Ok(store)
    }

    pub fn registry(&self) -> &Arc<MultiSidRegistry> {
        &self.registry
    }

    fn persist_locked(&self, st: &StoreData) -> io::Result<()> {
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let body = serde_json::to_vec_pretty(st).map_err(io::Error::other)?;
        let tmp = self.path.with_extension("db.tmp");
        {
            let mut f = File::create(&tmp)?;
            f.write_all(&body)?;
            f.sync_all()?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        }
        fs::rename(&tmp, &self.path)?;
        Ok(())
    }

    fn sync_user_sid(&self, u: &UserRecord) {
        let Some(sid) = hex_decode_exact::<8>(&u.tunnel_sid_hex) else {
            return;
        };
        if u.banned {
            self.registry.remove_sid(&sid);
            return;
        }
        let now = now_unix();
        let eff = u.effective_tier(now);
        if eff == SubscriptionTier::Free {
            self.registry.remove_sid(&sid);
        } else {
            self.registry.upsert(SidEntitlement::for_tier(
                u.id,
                sid,
                eff,
                u.subscription_expires_at,
            ));
        }
    }

    pub fn sync_all_sids_to_registry(&self) {
        let st = self.data.read().unwrap_or_else(|e| e.into_inner());
        for u in &st.users {
            self.sync_user_sid(u);
        }
    }

    pub fn find_by_email(&self, email: &str) -> Option<UserRecord> {
        let norm = email.trim().to_ascii_lowercase();
        let st = self.data.read().unwrap_or_else(|e| e.into_inner());
        st.users.iter().find(|u| u.email == norm).cloned()
    }

    pub fn find_by_id(&self, id: i64) -> Option<UserRecord> {
        let st = self.data.read().unwrap_or_else(|e| e.into_inner());
        st.users.iter().find(|u| u.id == id).cloned()
    }

    pub fn create_email_user(
        &self,
        email: &str,
        password_hash: String,
    ) -> Result<UserRecord, String> {
        let norm = email.trim().to_ascii_lowercase();
        let mut st = self.data.write().unwrap_or_else(|e| e.into_inner());
        if st.users.iter().any(|u| u.email == norm) {
            return Err("Bu e-posta adresi zaten kayıtlı".to_owned());
        }
        let sid = generate_sid().map_err(|e| format!("CSPRNG error: {e}"))?;
        let now = now_unix();
        let id = st.next_user_id;
        st.next_user_id += 1;
        let mut user = UserRecord {
            id,
            email: norm,
            password_hash,
            google_sub: None,
            email_verified: false,
            tier: "free".to_owned(),
            subscription_expires_at: 0,
            play_purchase_token_hash: None,
            tunnel_sid_hex: hex_encode(&sid),
            is_admin: false,
            is_superadmin: false,
            banned: false,
            ban_reason: String::new(),
            banned_at: 0,
            created_at: now,
            updated_at: now,
            ..UserRecord::default()
        };
        user.apply_superadmin_invariant();
        st.users.push(user.clone());
        self.persist_locked(&st).map_err(|e| e.to_string())?;
        drop(st);
        self.sync_user_sid(&user);
        Ok(user)
    }

    pub fn upsert_google_user(&self, email: &str, google_sub: &str) -> Result<UserRecord, String> {
        let norm = email.trim().to_ascii_lowercase();
        let mut st = self.data.write().unwrap_or_else(|e| e.into_inner());
        let now = now_unix();
        if let Some(existing) = st
            .users
            .iter_mut()
            .find(|u| u.google_sub.as_deref() == Some(google_sub) || u.email == norm)
        {
            existing.google_sub = Some(google_sub.to_owned());
            existing.email_verified = true;
            existing.updated_at = now;
            existing.apply_superadmin_invariant();
            let cloned = existing.clone();
            self.persist_locked(&st).map_err(|e| e.to_string())?;
            drop(st);
            self.sync_user_sid(&cloned);
            return Ok(cloned);
        }
        let sid = generate_sid().map_err(|e| format!("CSPRNG error: {e}"))?;
        let id = st.next_user_id;
        st.next_user_id += 1;
        let mut user = UserRecord {
            id,
            email: norm,
            password_hash: String::new(),
            google_sub: Some(google_sub.to_owned()),
            email_verified: true,
            tier: "free".to_owned(),
            subscription_expires_at: 0,
            play_purchase_token_hash: None,
            tunnel_sid_hex: hex_encode(&sid),
            is_admin: false,
            is_superadmin: false,
            banned: false,
            ban_reason: String::new(),
            banned_at: 0,
            created_at: now,
            updated_at: now,
            ..UserRecord::default()
        };
        user.apply_superadmin_invariant();
        st.users.push(user.clone());
        self.persist_locked(&st).map_err(|e| e.to_string())?;
        drop(st);
        self.sync_user_sid(&user);
        Ok(user)
    }

    pub fn mark_email_verified(&self, email: &str) -> Result<UserRecord, String> {
        let norm = email.trim().to_ascii_lowercase();
        let mut st = self.data.write().unwrap_or_else(|e| e.into_inner());
        let Some(u) = st.users.iter_mut().find(|u| u.email == norm) else {
            return Err("Hesap bulunamadı".to_owned());
        };
        u.email_verified = true;
        u.updated_at = now_unix();
        let out = u.clone();
        self.persist_locked(&st).map_err(|e| e.to_string())?;
        Ok(out)
    }

    pub fn save_refresh_token(
        &self,
        token_hash: String,
        family_id: String,
        user_id: i64,
        ttl_secs: u64,
        device_name: &str,
        admin: bool,
        panel: bool,
        device_key: String,
    ) -> Result<(), String> {
        let now = now_unix();
        let mut st = self.data.write().unwrap_or_else(|e| e.into_inner());
        st.refresh_tokens.retain(|r| r.expires_at > now);
        st.refresh_tokens.push(RefreshTokenRecord {
            token_hash,
            family_id,
            user_id,
            expires_at: now + ttl_secs,
            revoked: false,
            device_name: clean_device_name(device_name),
            created_at: now,
            last_seen: now,
            admin,
            panel,
            device_key,
        });
        self.persist_locked(&st).map_err(|e| e.to_string())
    }

    /// Rotates a refresh token. If an already-revoked token is presented (stolen token reuse),
    /// immediately revokes the ENTIRE token family!
    ///
    /// `device_check` sees the live record before anything changes. It refuses the refresh with
    /// an error (nothing is rotated), or approves it and may return a device key to tie a
    /// not-yet-tied session to.
    pub fn rotate_refresh_token(
        &self,
        old_hash: &str,
        new_hash: String,
        ttl_secs: u64,
        device_check: impl FnOnce(&RefreshTokenRecord) -> Result<Option<String>, String>,
    ) -> Result<(i64, String), String> {
        let now = now_unix();
        let mut st = self.data.write().unwrap_or_else(|e| e.into_inner());
        let Some(pos) = st
            .refresh_tokens
            .iter()
            .position(|r| ct_eq_str(&r.token_hash, old_hash))
        else {
            return Err("Oturum yenileme belirteci geçersiz".to_owned());
        };
        let rec = st.refresh_tokens[pos].clone();
        if rec.revoked {
            // Reuse attack detected -> revoke entire family!
            for rt in &mut st.refresh_tokens {
                if rt.family_id == rec.family_id {
                    rt.revoked = true;
                }
            }
            let _ = self.persist_locked(&st);
            return Err("Güvenlik ihlali algılandı — tekrar giriş yapın".to_owned());
        }
        if rec.expires_at <= now {
            st.refresh_tokens[pos].revoked = true;
            let _ = self.persist_locked(&st);
            return Err("Oturum süresi doldu — tekrar giriş yapın".to_owned());
        }
        let bind = device_check(&rec)?;
        let device_key = if rec.device_key.is_empty() { bind.unwrap_or_default() } else { rec.device_key.clone() };
        st.refresh_tokens[pos].revoked = true;
        st.refresh_tokens.push(RefreshTokenRecord {
            token_hash: new_hash,
            family_id: rec.family_id.clone(),
            user_id: rec.user_id,
            // A panel session keeps its first end time: refreshing never stretches it.
            expires_at: if rec.panel { rec.expires_at } else { now + ttl_secs },
            revoked: false,
            device_name: rec.device_name.clone(),
            created_at: if rec.created_at == 0 { now } else { rec.created_at },
            last_seen: now,
            admin: rec.admin,
            panel: rec.panel,
            device_key,
        });
        self.persist_locked(&st).map_err(|e| e.to_string())?;
        Ok((rec.user_id, rec.family_id))
    }

    /// The family of the presented refresh token, without rotating it (used at sign-out).
    pub fn family_of_refresh(&self, token_hash: &str) -> Option<(i64, String)> {
        let st = self.data.read().unwrap_or_else(|e| e.into_inner());
        st.refresh_tokens
            .iter()
            .find(|r| ct_eq_str(&r.token_hash, token_hash))
            .map(|r| (r.user_id, r.family_id.clone()))
    }

    /// True while the session family still has a live (unrevoked, unexpired) refresh token.
    /// Access tokens carry a short tag of their family so a sign-out ends them at once.
    pub fn family_tag_active(&self, user_id: i64, fam_tag: &str) -> bool {
        let now = now_unix();
        let st = self.data.read().unwrap_or_else(|e| e.into_inner());
        st.refresh_tokens.iter().any(|r| {
            r.user_id == user_id
                && !r.revoked
                && r.expires_at > now
                && ct_eq_str(&family_tag(&r.family_id), fam_tag)
        })
    }

    /// True while the session family is live and was opened by a Google sign-in of the
    /// superadmin. Password sign-ins and other accounts never get admin rights.
    pub fn family_is_admin(&self, user_id: i64, fam_tag: &str) -> bool {
        let now = now_unix();
        let st = self.data.read().unwrap_or_else(|e| e.into_inner());
        st.refresh_tokens.iter().any(|r| {
            r.user_id == user_id
                && r.admin
                && !r.revoked
                && r.expires_at > now
                && ct_eq_str(&family_tag(&r.family_id), fam_tag)
        })
    }

    /// Signed-in devices of a user, newest activity first. `id` is the family tag.
    pub fn list_devices(&self, user_id: i64) -> Vec<DeviceSession> {
        let now = now_unix();
        let st = self.data.read().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<DeviceSession> = st
            .refresh_tokens
            .iter()
            .filter(|r| r.user_id == user_id && !r.revoked && r.expires_at > now)
            .map(|r| DeviceSession {
                id: family_tag(&r.family_id),
                device_name: if r.device_name.is_empty() {
                    "Bilinmeyen cihaz".to_owned()
                } else {
                    r.device_name.clone()
                },
                created_at: r.created_at,
                last_seen: r.last_seen,
            })
            .collect();
        out.sort_by(|a, b| b.last_seen.cmp(&a.last_seen));
        out.dedup_by(|a, b| a.id == b.id);
        out
    }

    /// Devices that may use the Xray transports now: entitled, not banned users, each signed-in
    /// device (refresh-token family), newest first, capped at the plan's device limit.
    pub fn xray_devices(&self, now: u64) -> Vec<XrayDevice> {
        let st = self.data.read().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::new();
        for u in &st.users {
            if u.banned {
                continue;
            }
            let eff = u.effective_tier(now);
            if eff == SubscriptionTier::Free {
                continue;
            }
            let mut fams: Vec<(u64, String)> = Vec::new();
            for r in &st.refresh_tokens {
                if r.user_id != u.id || r.revoked || r.expires_at <= now {
                    continue;
                }
                let tag = family_tag(&r.family_id);
                let seen = r.last_seen.max(r.created_at);
                if let Some(f) = fams.iter_mut().find(|f| f.1 == tag) {
                    f.0 = f.0.max(seen);
                } else {
                    fams.push((seen, tag));
                }
            }
            fams.sort_by(|a, b| b.0.cmp(&a.0));
            fams.truncate(eff.max_devices() as usize);
            for (_, tag) in fams {
                out.push(XrayDevice {
                    user_id: u.id,
                    sid_hex: u.tunnel_sid_hex.clone(),
                    fam_tag: tag,
                });
            }
        }
        out
    }

    /// Ends one device session by removing all tokens of that family, so a later refresh from
    /// that device reads as signed out (not as token theft). Returns false if none matched.
    pub fn revoke_device(&self, user_id: i64, fam_tag: &str) -> Result<bool, String> {
        let mut st = self.data.write().unwrap_or_else(|e| e.into_inner());
        let before = st.refresh_tokens.len();
        st.refresh_tokens
            .retain(|rt| !(rt.user_id == user_id && ct_eq_str(&family_tag(&rt.family_id), fam_tag)));
        let hit = st.refresh_tokens.len() != before;
        if hit {
            self.persist_locked(&st).map_err(|e| e.to_string())?;
        }
        Ok(hit)
    }

    /// Ends every session of the user except the one with `keep_tag`. Returns how many ended.
    pub fn revoke_other_devices(&self, user_id: i64, keep_tag: &str) -> Result<usize, String> {
        let mut st = self.data.write().unwrap_or_else(|e| e.into_inner());
        let mut ended = std::collections::HashSet::new();
        st.refresh_tokens.retain(|rt| {
            let other = rt.user_id == user_id && !ct_eq_str(&family_tag(&rt.family_id), keep_tag);
            if other && !rt.revoked {
                ended.insert(rt.family_id.clone());
            }
            !other
        });
        if !ended.is_empty() {
            self.persist_locked(&st).map_err(|e| e.to_string())?;
        }
        Ok(ended.len())
    }

    pub fn set_username(&self, user_id: i64, raw: &str) -> Result<UserRecord, String> {
        let name = clean_username(raw)?;
        let mut st = self.data.write().unwrap_or_else(|e| e.into_inner());
        if st
            .users
            .iter()
            .any(|u| u.id != user_id && u.username.as_deref() == Some(name.as_str()))
        {
            return Err("Bu kullanıcı adı alınmış".to_owned());
        }
        let Some(u) = st.users.iter_mut().find(|u| u.id == user_id) else {
            return Err("Hesap bulunamadı".to_owned());
        };
        u.username = Some(name);
        u.updated_at = now_unix();
        let out = u.clone();
        self.persist_locked(&st).map_err(|e| e.to_string())?;
        Ok(out)
    }

    /// Starts two-step setup: stores a new pending secret and returns it (base32).
    pub fn totp_begin(&self, user_id: i64) -> Result<(String, String), String> {
        let secret = crate::totp::new_secret_b32()?;
        let mut st = self.data.write().unwrap_or_else(|e| e.into_inner());
        let Some(u) = st.users.iter_mut().find(|u| u.id == user_id) else {
            return Err("Hesap bulunamadı".to_owned());
        };
        if u.totp_enabled {
            return Err("İki adımlı doğrulama zaten açık".to_owned());
        }
        u.totp_pending = secret.clone();
        u.updated_at = now_unix();
        let account = u.email.clone();
        self.persist_locked(&st).map_err(|e| e.to_string())?;
        Ok((secret, account))
    }

    /// Adds a passkey to an account. A credential id belongs to one account only.
    pub fn passkey_add(&self, user_id: i64, rec: PasskeyRecord) -> Result<Vec<PasskeyRecord>, String> {
        let mut st = self.data.write().unwrap_or_else(|e| e.into_inner());
        if st.users.iter().any(|u| u.passkeys.iter().any(|p| p.id == rec.id)) {
            return Err("Bu geçiş anahtarı zaten kayıtlı".to_owned());
        }
        let Some(u) = st.users.iter_mut().find(|u| u.id == user_id) else {
            return Err("Hesap bulunamadı".to_owned());
        };
        if u.passkeys.len() >= crate::passkey::MAX_PASSKEYS_PER_USER {
            return Err("En fazla 10 geçiş anahtarı eklenebilir".to_owned());
        }
        u.passkeys.push(rec);
        u.updated_at = now_unix();
        let out = u.passkeys.clone();
        self.persist_locked(&st).map_err(|e| e.to_string())?;
        Ok(out)
    }

    /// The account a credential id belongs to, and that passkey.
    pub fn passkey_lookup(&self, cred_id: &str) -> Option<(UserRecord, PasskeyRecord)> {
        let st = self.data.read().unwrap_or_else(|e| e.into_inner());
        st.users.iter().find_map(|u| {
            u.passkeys.iter().find(|p| p.id == cred_id).map(|p| (u.clone(), p.clone()))
        })
    }

    /// Records a sign-in. A counter that goes backwards points to a copied key and is refused
    /// (authenticators that always send 0, like Google Password Manager, are left alone).
    pub fn passkey_used(&self, user_id: i64, cred_id: &str, sign_count: u32) -> Result<(), String> {
        let now = now_unix();
        let mut st = self.data.write().unwrap_or_else(|e| e.into_inner());
        let Some(p) = st
            .users
            .iter_mut()
            .find(|u| u.id == user_id)
            .and_then(|u| u.passkeys.iter_mut().find(|p| p.id == cred_id))
        else {
            return Err("Geçiş anahtarı bulunamadı".to_owned());
        };
        if p.sign_count > 0 && sign_count <= p.sign_count {
            return Err("Bu geçiş anahtarı kopyalanmış olabilir; hesabınızdan silip yeniden ekleyin".to_owned());
        }
        p.sign_count = sign_count;
        p.last_used_at = now;
        self.persist_locked(&st).map_err(|e| e.to_string())
    }

    /// Removes one of the account's passkeys.
    pub fn passkey_remove(&self, user_id: i64, cred_id: &str) -> Result<Vec<PasskeyRecord>, String> {
        let mut st = self.data.write().unwrap_or_else(|e| e.into_inner());
        let Some(u) = st.users.iter_mut().find(|u| u.id == user_id) else {
            return Err("Hesap bulunamadı".to_owned());
        };
        let before = u.passkeys.len();
        u.passkeys.retain(|p| p.id != cred_id);
        if u.passkeys.len() == before {
            return Err("Geçiş anahtarı bulunamadı".to_owned());
        }
        u.updated_at = now_unix();
        let out = u.passkeys.clone();
        self.persist_locked(&st).map_err(|e| e.to_string())?;
        Ok(out)
    }

    /// Confirms setup with a code from the authenticator app and turns two-step on.
    pub fn totp_enable(&self, user_id: i64, code: &str) -> Result<UserRecord, String> {
        let now = now_unix();
        let mut st = self.data.write().unwrap_or_else(|e| e.into_inner());
        let Some(u) = st.users.iter_mut().find(|u| u.id == user_id) else {
            return Err("Hesap bulunamadı".to_owned());
        };
        if u.totp_pending.is_empty() {
            return Err("Önce kurulumu başlatın".to_owned());
        }
        let Some(step) = crate::totp::verify(&u.totp_pending, code, now, 0) else {
            return Err("Kod doğru değil".to_owned());
        };
        u.totp_secret = std::mem::take(&mut u.totp_pending);
        u.totp_enabled = true;
        u.totp_last_step = step;
        u.updated_at = now;
        let out = u.clone();
        self.persist_locked(&st).map_err(|e| e.to_string())?;
        Ok(out)
    }

    /// Turns two-step off; needs a valid current code.
    pub fn totp_disable(&self, user_id: i64, code: &str) -> Result<UserRecord, String> {
        let now = now_unix();
        let mut st = self.data.write().unwrap_or_else(|e| e.into_inner());
        let Some(u) = st.users.iter_mut().find(|u| u.id == user_id) else {
            return Err("Hesap bulunamadı".to_owned());
        };
        if !u.totp_enabled {
            return Err("İki adımlı doğrulama kapalı".to_owned());
        }
        if crate::totp::verify(&u.totp_secret, code, now, u.totp_last_step).is_none() {
            return Err("Kod doğru değil".to_owned());
        }
        u.totp_enabled = false;
        u.totp_secret.clear();
        u.totp_pending.clear();
        u.totp_last_step = 0;
        u.updated_at = now;
        let out = u.clone();
        self.persist_locked(&st).map_err(|e| e.to_string())?;
        Ok(out)
    }

    /// Checks a sign-in code and records its step so it can't be used twice.
    /// After 5 wrong codes in 15 minutes every code is refused until the window passes.
    pub fn totp_check(&self, user_id: i64, code: &str) -> bool {
        let now = now_unix();
        {
            let mut fails = self.totp_fails.lock().unwrap_or_else(|e| e.into_inner());
            fails.retain(|_, (_, first)| now.saturating_sub(*first) < 900);
            if fails.get(&user_id).is_some_and(|(n, _)| *n >= 5) {
                return false;
            }
        }
        let ok = self.totp_check_inner(user_id, code, now);
        let mut fails = self.totp_fails.lock().unwrap_or_else(|e| e.into_inner());
        if ok {
            fails.remove(&user_id);
        } else {
            fails.entry(user_id).or_insert((0, now)).0 += 1;
        }
        ok
    }

    fn totp_check_inner(&self, user_id: i64, code: &str, now: u64) -> bool {
        let mut st = self.data.write().unwrap_or_else(|e| e.into_inner());
        let Some(u) = st.users.iter_mut().find(|u| u.id == user_id) else {
            return false;
        };
        if !u.totp_enabled {
            return true;
        }
        match crate::totp::verify(&u.totp_secret, code, now, u.totp_last_step) {
            Some(step) => {
                u.totp_last_step = step;
                let _ = self.persist_locked(&st);
                true
            }
            None => false,
        }
    }

    pub fn revoke_refresh_token(&self, token_hash: &str) {
        let mut st = self.data.write().unwrap_or_else(|e| e.into_inner());
        for rt in &mut st.refresh_tokens {
            if ct_eq_str(&rt.token_hash, token_hash) {
                rt.revoked = true;
            }
        }
        let _ = self.persist_locked(&st);
    }

    pub fn set_subscription(
        &self,
        user_id: i64,
        tier: SubscriptionTier,
        expires_at: u64,
        purchase_token_hash: Option<String>,
    ) -> Result<UserRecord, String> {
        let mut st = self.data.write().unwrap_or_else(|e| e.into_inner());
        if let Some(ref pth) = purchase_token_hash
            && let Some(&owner_id) = st.purchase_owners.get(pth)
            && owner_id != user_id
        {
            return Err("Bu Google Play aboneliği başka bir hesaba bağlı".to_owned());
        }
        let Some(u) = st.users.iter_mut().find(|u| u.id == user_id) else {
            return Err("Kullanıcı bulunamadı".to_owned());
        };
        u.tier = tier.as_str().to_owned();
        u.subscription_expires_at = expires_at;
        if let Some(ref pth) = purchase_token_hash {
            u.play_purchase_token_hash = Some(pth.clone());
        }
        u.updated_at = now_unix();
        let updated = u.clone();
        if let Some(pth) = purchase_token_hash {
            st.purchase_owners.insert(pth, user_id);
        }
        self.persist_locked(&st).map_err(|e| e.to_string())?;
        drop(st);
        self.sync_user_sid(&updated);
        Ok(updated)
    }

    pub fn update_by_purchase_hash(
        &self,
        purchase_token_hash: &str,
        tier: SubscriptionTier,
        expires_at: u64,
    ) -> Option<UserRecord> {
        let user_id = {
            let st = self.data.read().unwrap_or_else(|e| e.into_inner());
            st.purchase_owners.get(purchase_token_hash).copied()
        }?;
        self.set_subscription(user_id, tier, expires_at, None).ok()
    }

    /// Freedom Max exclusive: cryptographically rotates the user's 8-byte `sid` and
    /// immediately revokes the previous `sid` in the live `MultiSidRegistry`.
    pub fn rotate_user_sid(&self, user_id: i64) -> Result<UserRecord, String> {
        let new_sid = generate_sid().map_err(|e| format!("CSPRNG error: {e}"))?;
        let new_hex = hex_encode(&new_sid);
        let (old_hex, updated) = {
            let mut st = self.data.write().unwrap_or_else(|e| e.into_inner());
            let Some(u) = st.users.iter_mut().find(|u| u.id == user_id) else {
                return Err("Kullanıcı bulunamadı".to_owned());
            };
            if u.effective_tier(now_unix()) != SubscriptionTier::Max {
                return Err(
                    "Anlık SID rotasyonu yalnızca Freedom Max aboneliğinde aktiftir".to_owned(),
                );
            }
            let old = std::mem::replace(&mut u.tunnel_sid_hex, new_hex);
            u.updated_at = now_unix();
            let cloned = u.clone();
            self.persist_locked(&st).map_err(|e| e.to_string())?;
            (old, cloned)
        };
        if let Some(old_sid) = hex_decode_exact::<8>(&old_hex) {
            self.registry.remove_sid(&old_sid);
        }
        self.sync_user_sid(&updated);
        Ok(updated)
    }

    /// Google Play Account Deletion compliance: deletes user account, revokes all refresh tokens,
    /// and immediately revokes their live tunnel SID.
    pub fn delete_user(&self, user_id: i64) -> Result<(), String> {
        let old_sid_hex = {
            let mut st = self.data.write().unwrap_or_else(|e| e.into_inner());
            let Some(pos) = st.users.iter().position(|u| u.id == user_id) else {
                return Err("Hesap bulunamadı".to_owned());
            };
            let removed = st.users.remove(pos);
            st.refresh_tokens.retain(|r| r.user_id != user_id);
            st.purchase_owners.retain(|_, &mut uid| uid != user_id);
            self.persist_locked(&st).map_err(|e| e.to_string())?;
            removed.tunnel_sid_hex
        };
        if let Some(old_sid) = hex_decode_exact::<8>(&old_sid_hex) {
            self.registry.remove_sid(&old_sid);
        }
        Ok(())
    }

    pub fn user_count(&self) -> usize {
        self.data
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .users
            .len()
    }

    pub fn system_state(&self) -> SystemState {
        self.data
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .system
            .clone()
    }

    pub fn set_maintenance(&self, enabled: bool, message: String) -> Result<SystemState, String> {
        let mut st = self.data.write().unwrap_or_else(|e| e.into_inner());
        st.system.maintenance_enabled = enabled;
        st.system.maintenance_message = if message.trim().is_empty() && enabled {
            "Sunucu planlı bakımda. Kısa süre içinde tekrar hizmetinizdeyiz.".to_owned()
        } else {
            message.trim().chars().take(280).collect()
        };
        let cloned = st.system.clone();
        self.persist_locked(&st).map_err(|e| e.to_string())?;
        Ok(cloned)
    }

    pub fn set_announcement(
        &self,
        enabled: bool,
        title: String,
        body: String,
        level: String,
    ) -> Result<SystemState, String> {
        let mut st = self.data.write().unwrap_or_else(|e| e.into_inner());
        st.system.announcement_enabled = enabled;
        st.system.announcement_title = title.trim().chars().take(120).collect();
        st.system.announcement_body = body.trim().chars().take(400).collect();
        st.system.announcement_level = match level.trim().to_ascii_lowercase().as_str() {
            "warning" | "critical" => level.trim().to_ascii_lowercase(),
            _ => "info".to_owned(),
        };
        st.system.announcement_updated_at = now_unix();
        let cloned = st.system.clone();
        self.persist_locked(&st).map_err(|e| e.to_string())?;
        Ok(cloned)
    }

    pub fn set_ad_settings(&self, upd: AdSettingsUpdate) -> Result<SystemState, String> {
        let mut st = self.data.write().unwrap_or_else(|e| e.into_inner());
        let sys = &mut st.system;
        if let Some(v) = upd.enabled {
            sys.ads_disabled = !v;
        }
        if let Some(v) = upd.provider {
            sys.ads_provider = match v.trim() {
                "admob" => "admob".to_owned(),
                _ => "promo".to_owned(),
            };
        }
        if let Some(v) = upd.promo_video_url {
            sys.ads_promo_video_url = clean_https_url(&v)?;
        }
        if let Some(list) = upd.promo_videos {
            let mut clean = Vec::new();
            for v in list.iter().take(20) {
                let v = clean_https_url(v)?;
                if !v.is_empty() && !clean.contains(&v) {
                    clean.push(v);
                }
            }
            sys.ads_promo_videos = clean;
        }
        if let Some(v) = upd.promo_click_url {
            sys.ads_promo_click_url = clean_https_url(&v)?;
        }
        if let Some(v) = upd.admob_unit_id {
            let v = v.trim();
            if !v.is_empty() && (!v.starts_with("ca-app-pub-") || !v.contains('/') || v.len() > 80)
            {
                return Err(
                    "AdMob reklam birimi kimliği ca-app-pub-…/… biçiminde olmalı".to_owned(),
                );
            }
            sys.ads_admob_unit_id = v.to_owned();
        }
        if let Some(v) = upd.reward_minutes {
            sys.ads_reward_minutes = v.clamp(5, 24 * 60);
        }
        if let Some(v) = upd.daily_cap {
            sys.ads_daily_cap = v.clamp(1, 24);
        }
        if let Some(v) = upd.min_watch_secs {
            sys.ads_min_watch_secs = v.clamp(5, 120);
        }
        let cloned = st.system.clone();
        self.persist_locked(&st).map_err(|e| e.to_string())?;
        Ok(cloned)
    }

    /// Checks whether `u` may earn rewarded Pro right now and returns claims left today.
    fn ad_reward_remaining(u: &UserRecord, cfg: &AdSettings, now: u64) -> Result<u32, String> {
        if !cfg.enabled {
            return Err("Ödüllü reklam şu an kapalı".to_owned());
        }
        if u.banned {
            return Err("Hesabın askıya alınmış".to_owned());
        }
        let eff = u.effective_tier(now);
        if u.is_superadmin
            || eff == SubscriptionTier::Max
            || (eff == SubscriptionTier::Pro && u.subscription_expires_at == 0)
        {
            return Err("Paketin zaten aktif, reklam izlemene gerek yok".to_owned());
        }
        let used = if u.ad_day == now / 86_400 {
            u.ad_count
        } else {
            0
        };
        if used >= cfg.daily_cap {
            return Err("Bugünkü reklam hakkın doldu, yarın tekrar deneyebilirsin".to_owned());
        }
        Ok(cfg.daily_cap - used)
    }

    /// Opens a watch session for the rewarded slot. Returns (min_watch_secs, claims left today).
    pub fn start_ad_session(&self, user_id: i64, token: String) -> Result<(u64, u32), String> {
        let now = now_unix();
        let (cfg, remaining) = {
            let st = self.data.read().unwrap_or_else(|e| e.into_inner());
            let cfg = st.system.ad_settings("");
            let Some(u) = st.users.iter().find(|u| u.id == user_id) else {
                return Err("Kullanıcı bulunamadı".to_owned());
            };
            let rem = Self::ad_reward_remaining(u, &cfg, now)?;
            (cfg, rem)
        };
        let mut sess = self.ad_sessions.lock().unwrap_or_else(|e| e.into_inner());
        sess.retain(|_, (uid, started)| *uid != user_id && now.saturating_sub(*started) < 3600);
        if sess.len() > 10_000 {
            return Err("Sunucu meşgul, biraz sonra tekrar dene".to_owned());
        }
        sess.insert(token, (user_id, now));
        Ok((cfg.min_watch_secs, remaining))
    }

    /// Grants rewarded Pro time after a full watch. Returns the updated user and claims left today.
    pub fn claim_ad_reward(&self, user_id: i64, token: &str) -> Result<(UserRecord, u32), String> {
        let now = now_unix();
        let min_secs = self.system_state().ad_settings("").min_watch_secs;
        {
            let mut sess = self.ad_sessions.lock().unwrap_or_else(|e| e.into_inner());
            match sess.get(token) {
                Some(&(uid, started)) if uid == user_id && now.saturating_sub(started) < 3600 => {
                    if now.saturating_sub(started) < min_secs {
                        return Err("Video bitmeden ödül verilemez".to_owned());
                    }
                }
                _ => return Err("Reklam oturumu geçersiz veya süresi dolmuş".to_owned()),
            }
            sess.remove(token);
        }
        let mut st = self.data.write().unwrap_or_else(|e| e.into_inner());
        let cfg = st.system.ad_settings("");
        let Some(u) = st.users.iter_mut().find(|u| u.id == user_id) else {
            return Err("Kullanıcı bulunamadı".to_owned());
        };
        let left = Self::ad_reward_remaining(u, &cfg, now)?;
        let day = now / 86_400;
        if u.ad_day != day {
            u.ad_day = day;
            u.ad_count = 0;
        }
        let base = if u.effective_tier(now) == SubscriptionTier::Pro {
            u.subscription_expires_at.max(now)
        } else {
            now
        };
        u.tier = SubscriptionTier::Pro.as_str().to_owned();
        u.subscription_expires_at = base + cfg.reward_minutes * 60;
        u.ad_count += 1;
        u.updated_at = now;
        let updated = u.clone();
        if st.system.ads_claims_day != day {
            st.system.ads_claims_day = day;
            st.system.ads_claims_today = 0;
        }
        st.system.ads_claims_today = st.system.ads_claims_today.saturating_add(1);
        self.persist_locked(&st).map_err(|e| e.to_string())?;
        drop(st);
        self.sync_user_sid(&updated);
        Ok((updated, left.saturating_sub(1)))
    }

    /// Records a plan the admin gave by hand, for the owner's one-time note in the app.
    pub fn set_gift_notice(&self, user_id: i64, notice: Option<GiftNotice>) -> Result<(), String> {
        let mut st = self.data.write().unwrap_or_else(|e| e.into_inner());
        let Some(u) = st.users.iter_mut().find(|u| u.id == user_id) else {
            return Err("Kullanıcı bulunamadı".to_owned());
        };
        u.gift = notice;
        u.updated_at = now_unix();
        self.persist_locked(&st).map_err(|e| e.to_string())
    }

    pub fn set_admin_by_email(&self, email: &str, is_admin: bool) -> Result<UserRecord, String> {
        let norm = email.trim().to_ascii_lowercase();
        let mut st = self.data.write().unwrap_or_else(|e| e.into_inner());
        let Some(u) = st.users.iter_mut().find(|u| u.email == norm) else {
            return Err("Kullanıcı bulunamadı".to_owned());
        };
        if u.is_superadmin && !is_admin {
            return Err("Ana yönetici (Superadmin) yetkisi alınamaz".to_owned());
        }
        u.is_admin = is_admin;
        u.updated_at = now_unix();
        let cloned = u.clone();
        self.persist_locked(&st).map_err(|e| e.to_string())?;
        Ok(cloned)
    }

    /// Immediately bans or unbans a user. Banning revokes all refresh tokens AND removes
    /// their live SID from `MultiSidRegistry` so active tunnels drop immediately.
    pub fn set_banned_by_email(
        &self,
        email: &str,
        banned: bool,
        reason: String,
    ) -> Result<UserRecord, String> {
        let norm = email.trim().to_ascii_lowercase();
        let updated = {
            let mut st = self.data.write().unwrap_or_else(|e| e.into_inner());
            let Some(idx) = st.users.iter().position(|u| u.email == norm) else {
                return Err("Kullanıcı bulunamadı".to_owned());
            };
            if st.users[idx].is_superadmin && banned {
                return Err("Ana yönetici (Superadmin) banlanamaz".to_owned());
            }
            let uid = st.users[idx].id;
            let now = now_unix();
            st.users[idx].banned = banned;
            st.users[idx].ban_reason = if banned {
                reason.trim().chars().take(240).collect()
            } else {
                String::new()
            };
            st.users[idx].banned_at = if banned { now } else { 0 };
            st.users[idx].updated_at = now;
            if banned {
                st.refresh_tokens.retain(|r| r.user_id != uid);
            }
            let cloned = st.users[idx].clone();
            self.persist_locked(&st).map_err(|e| e.to_string())?;
            cloned
        };
        self.sync_user_sid(&updated);
        Ok(updated)
    }


    pub fn set_app_control(&self, upd: AppControlUpdate) -> Result<SystemState, String> {
        let mut st = self.data.write().unwrap_or_else(|e| e.into_inner());
        let sys = &mut st.system;
        if let Some(v) = upd.android_min_version {
            sys.app_android_min_version = clean_version(&v)?;
        }
        if let Some(v) = upd.android_latest_version {
            sys.app_android_latest_version = clean_version(&v)?;
        }
        if let Some(v) = upd.windows_min_version {
            sys.app_windows_min_version = clean_version(&v)?;
        }
        if let Some(v) = upd.windows_latest_version {
            sys.app_windows_latest_version = clean_version(&v)?;
        }
        if let Some(v) = upd.update_message {
            sys.app_update_message = v.trim().chars().filter(|c| !c.is_control()).take(280).collect();
        }
        if let Some(v) = upd.android_update_url {
            sys.app_android_update_url = clean_https_url(&v)?;
        }
        if let Some(v) = upd.windows_update_url {
            sys.app_windows_update_url = clean_https_url(&v)?;
        }
        if let Some(v) = upd.signups_disabled {
            sys.signups_disabled = v;
        }
        let cloned = st.system.clone();
        self.persist_locked(&st).map_err(|e| e.to_string())?;
        Ok(cloned)
    }

    /// Ends every session of a user (all devices). Returns how many devices were signed out.
    pub fn revoke_all_sessions(&self, user_id: i64) -> Result<usize, String> {
        let mut st = self.data.write().unwrap_or_else(|e| e.into_inner());
        let mut ended = std::collections::HashSet::new();
        st.refresh_tokens.retain(|rt| {
            if rt.user_id == user_id {
                if !rt.revoked {
                    ended.insert(rt.family_id.clone());
                }
                false
            } else {
                true
            }
        });
        self.persist_locked(&st).map_err(|e| e.to_string())?;
        Ok(ended.len())
    }

    /// Turns two-step verification off for a user who lost their authenticator.
    pub fn admin_reset_totp(&self, user_id: i64) -> Result<UserRecord, String> {
        let mut st = self.data.write().unwrap_or_else(|e| e.into_inner());
        let Some(u) = st.users.iter_mut().find(|u| u.id == user_id) else {
            return Err("Kullanıcı bulunamadı".to_owned());
        };
        u.totp_enabled = false;
        u.totp_secret.clear();
        u.totp_pending.clear();
        u.totp_last_step = 0;
        u.updated_at = now_unix();
        let out = u.clone();
        self.persist_locked(&st).map_err(|e| e.to_string())?;
        drop(st);
        self.totp_fails.lock().unwrap_or_else(|e| e.into_inner()).remove(&user_id);
        Ok(out)
    }

    /// Sets the plan of a user directly (admin). `expires_at` 0 with Pro means no end date.
    pub fn admin_set_plan(&self, user_id: i64, tier: SubscriptionTier, expires_at: u64) -> Result<UserRecord, String> {
        if self.find_by_id(user_id).is_some_and(|u| u.is_superadmin) {
            return Err("Ana yöneticinin paketi değiştirilemez".to_owned());
        }
        self.set_subscription(user_id, tier, expires_at, None)
    }

    pub fn admin_delete_user(&self, user_id: i64) -> Result<(), String> {
        if self.find_by_id(user_id).is_some_and(|u| u.is_superadmin) {
            return Err("Ana yönetici silinemez".to_owned());
        }
        self.delete_user(user_id)
    }

    /// Bans or unbans by id (see `set_banned_by_email`).
    pub fn set_banned_by_id(&self, user_id: i64, banned: bool, reason: String) -> Result<UserRecord, String> {
        let Some(u) = self.find_by_id(user_id) else {
            return Err("Kullanıcı bulunamadı".to_owned());
        };
        self.set_banned_by_email(&u.email, banned, reason)
    }

    /// Numbers for the admin dashboard.
    pub fn admin_overview(&self) -> AdminOverview {
        let now = now_unix();
        let today = now / 86_400;
        let st = self.data.read().unwrap_or_else(|e| e.into_inner());
        let mut o = AdminOverview { total_users: st.users.len(), ..Default::default() };
        let mut days = [0u32; 14];
        for u in &st.users {
            if u.banned {
                o.banned_users += 1;
            } else {
                match u.effective_tier(now) {
                    SubscriptionTier::Pro => o.pro_users += 1,
                    SubscriptionTier::Max => o.max_users += 1,
                    SubscriptionTier::Free => o.free_users += 1,
                }
            }
            if u.google_sub.is_some() {
                o.google_users += 1;
            }
            if !u.password_hash.is_empty() {
                o.email_users += 1;
            }
            if u.totp_enabled {
                o.totp_users += 1;
            }
            if !u.passkeys.is_empty() {
                o.passkey_users += 1;
            }
            let age = now.saturating_sub(u.created_at);
            if age < 86_400 {
                o.new_24h += 1;
            }
            if age < 7 * 86_400 {
                o.new_7d += 1;
            }
            let d = today.saturating_sub(u.created_at / 86_400);
            if d < 14 {
                days[13 - d as usize] += 1;
            }
        }
        let mut fams = std::collections::HashMap::<&str, (&str, u64)>::new();
        for r in &st.refresh_tokens {
            if r.revoked || r.expires_at <= now {
                continue;
            }
            let seen = r.last_seen.max(r.created_at);
            let e = fams.entry(r.family_id.as_str()).or_insert((r.device_name.as_str(), seen));
            e.1 = e.1.max(seen);
        }
        for (name, seen) in fams.values() {
            o.signed_in_devices += 1;
            if name.to_ascii_lowercase().contains("windows") {
                o.windows_devices += 1;
            } else if !name.starts_with("Yönetim paneli") {
                o.android_devices += 1;
            }
            if now.saturating_sub(*seen) < 86_400 {
                o.active_24h_devices += 1;
            }
        }
        o.ads_claims_today = if st.system.ads_claims_day == today { st.system.ads_claims_today } else { 0 };
        o.signups_14d = days.to_vec();
        o
    }

    pub fn list_users(&self, query: &str, limit: usize) -> Vec<UserRecord> {
        let q = query.trim().to_ascii_lowercase();
        let st = self.data.read().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<UserRecord> = st
            .users
            .iter()
            .filter(|u| {
                q.is_empty()
                    || u.email.contains(&q)
                    || u.username.as_deref().is_some_and(|n| n.contains(q.trim_start_matches('@')))
                    || u.id.to_string() == q
            })
            .cloned()
            .collect();
        out.sort_by(|a, b| {
            b.is_superadmin
                .cmp(&a.is_superadmin)
                .then(b.is_admin.cmp(&a.is_admin))
                .then(b.updated_at.cmp(&a.updated_at))
        });
        out.truncate(limit.clamp(1, 200));
        out
    }

    /// Returns `(total_users, pro_count, max_count, admin_count, banned_count)`.
    pub fn user_stats_counts(&self) -> (usize, usize, usize, usize, usize) {
        let now = now_unix();
        let st = self.data.read().unwrap_or_else(|e| e.into_inner());
        let mut pro = 0usize;
        let mut max = 0usize;
        let mut admins = 0usize;
        let mut banned = 0usize;
        for u in &st.users {
            if u.is_admin || u.is_superadmin {
                admins += 1;
            }
            if u.banned {
                banned += 1;
                continue;
            }
            match u.effective_tier(now) {
                SubscriptionTier::Pro => pro += 1,
                SubscriptionTier::Max => max += 1,
                SubscriptionTier::Free => {}
            }
        }
        (st.users.len(), pro, max, admins, banned)
    }
}

fn ct_eq_str(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Short public tag of a refresh-token family, safe to show and to carry in an access token.
pub fn family_tag(family_id: &str) -> String {
    crate::security::sha256_hex(family_id.as_bytes())[..16].to_owned()
}
