//! Multithreaded HTTP/1.1 Control Plane API for `freedom-server` (runs on `127.0.0.1:8080`
//! behind Caddy TLS 1.3 at `https://eaquel.blahaj.tr` / `https://eaquelstudios.com`).
//! Handles Email Auth (Argon2id), Google Sign-In (RS256 JWKS), Rotating Refresh Tokens,
//! Google Play Subscriptions v2 Verification + RTDN Webhook, Freedom Cloud Tunnel Provisioning,
//! Freedom Max SID Rotation, and Google Play compliant Web Privacy/Terms/Account-Deletion pages.

use crate::security::{
    AccessClaims, GoogleJwksCache, generate_random_token_b64,
    hash_password, issue_access_jwt, sha256_hex, verify_access_jwt,
    verify_google_play_subscription, verify_password,
};
use crate::passkey::{ChallengeBook, Purpose, RelyingParty};
use crate::link::{LinkBook, PollState};
use crate::store::{
    AccountStore, AdSettingsUpdate, AppControlUpdate, GiftNotice, PasskeyRecord, SUPERADMIN_EMAIL, UserRecord,
    family_tag, now_unix,
};
use crate::xray::XrayState;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64_STD;
use freedom::freedom_proto::{FreedomServerStats, FreedomUri, SubscriptionTier, hex_decode_exact};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const MAX_HTTP_BODY_BYTES: usize = 64 * 1024;
/// Request line plus headers; a longer head is dropped before it can fill memory.
/// A real password hash to check against when the address is unknown (see handle_login).
static DUMMY_PASSWORD_HASH: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    crate::security::hash_password("freedom-unknown-account").unwrap_or_default()
});
const MAX_HTTP_HEAD_BYTES: u64 = 16 * 1024;
/// Open requests at once; more are turned away so a flood can't spawn threads without end.
const MAX_OPEN_REQUESTS: usize = 512;
/// Wrong passwords or 2FA codes for one account before it is paused, and for how long.
const MAX_ACCOUNT_FAILURES: u32 = 8;
const ACCOUNT_LOCK_SECS: u64 = 15 * 60;

/// Counts wrong passwords and 2FA codes per account (not per address, which a client can vary),
/// so guessing is slow even from many addresses.
#[derive(Default)]
struct FailBook {
    map: HashMap<String, (u32, u64)>,
}

impl FailBook {
    /// Seconds left while this key is paused.
    fn locked(&mut self, key: &str, now: u64) -> Option<u64> {
        match self.map.get(key) {
            Some(&(n, since)) if n >= MAX_ACCOUNT_FAILURES && now < since + ACCOUNT_LOCK_SECS => {
                Some(since + ACCOUNT_LOCK_SECS - now)
            }
            Some(&(_, since)) if now >= since + ACCOUNT_LOCK_SECS => {
                self.map.remove(key);
                None
            }
            _ => None,
        }
    }
    fn fail(&mut self, key: &str, now: u64) {
        if self.map.len() > 100_000 {
            self.map.retain(|_, v| now < v.1 + ACCOUNT_LOCK_SECS);
        }
        let e = self.map.entry(key.to_owned()).or_insert((0, now));
        if now >= e.1 + ACCOUNT_LOCK_SECS {
            *e = (0, now);
        }
        e.0 += 1;
    }
    fn clear(&mut self, key: &str) {
        self.map.remove(key);
    }
}

fn write_locked(stream: &mut TcpStream, secs: u64) {
    write_json(
        stream,
        429,
        &serde_json::json!({
            "error": format!("Çok fazla hatalı deneme. {} dakika sonra tekrar dene.", secs.div_ceil(60).max(1)),
            "retry_after": secs,
        }),
    );
}
const ACCESS_TOKEN_TTL_SECS: u64 = 15 * 60; // 15 minutes
const REFRESH_TOKEN_TTL_SECS: u64 = 30 * 86400; // 30 days
const ADMIN_PANEL_SESSION_SECS: u64 = 12 * 3600; // web admin panel: 12 hours, never extended
const ADMIN_PANEL_DEVICE: &str = "Yönetim paneli (web)";

#[derive(Clone)]
pub struct ApiConfig {
    pub bind_addr: String,
    pub public_domain: String,
    pub public_tunnel_host: String,
    pub primary_tunnel_port: u16,
    pub max_failover_port: u16,
    pub trojan_stealth_port: u16,
    pub server_pubkey: [u8; 32],
    pub jwt_secret: Zeroizing<[u8; 32]>,
    pub google_client_ids: Vec<String>,
    pub play_package_name: String,
    pub play_service_account_path: String,
    pub rtdn_webhook_secret: Zeroizing<String>,
    /// What Play Integrity at sign-in does (see `integrity_gate`).
    pub integrity_mode: IntegrityMode,
    /// SHA-256 of each certificate the Android app is signed with (`AA:BB:…`). Passkeys are
    /// accepted only from these builds and are off while the list is empty.
    pub passkey_android_cert_sha256: Vec<String>,
    /// OAuth client ids of the Windows app ("Desktop app" clients). Their Google sign-ins are
    /// accepted like the Android ones, and skip Play Integrity, which only Android apps can give.
    pub google_desktop_client_ids: Vec<String>,
    /// Xray device credentials and share URIs; `None` disables them.
    pub xray: Option<Arc<XrayState>>,
}

/// What a sign-in does with the app's Play Integrity statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntegrityMode {
    /// Not checked.
    Off,
    /// Checked and logged; sign-in goes ahead either way.
    Report,
    /// A missing or failing statement refuses the sign-in.
    Enforce,
}

impl IntegrityMode {
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "report" => Self::Report,
            "enforce" => Self::Enforce,
            _ => Self::Off,
        }
    }
}

#[derive(Debug, Default)]
struct ApiRateLimiter {
    hits: HashMap<IpAddr, VecDeque<Instant>>,
}

impl ApiRateLimiter {
    fn allow(&mut self, ip: IpAddr, max_per_min: usize) -> bool {
        let now = Instant::now();
        let window = Duration::from_secs(60);
        if self.hits.len() > 4096 {
            self.hits.retain(|_, q| {
                q.back()
                    .is_some_and(|t| now.saturating_duration_since(*t) < window)
            });
        }
        let q = self.hits.entry(ip).or_default();
        while q
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= window)
        {
            q.pop_front();
        }
        if q.len() >= max_per_min {
            return false;
        }
        q.push_back(now);
        true
    }
}

pub struct ControlPlaneServer {
    local_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl ControlPlaneServer {
    pub fn start(
        cfg: ApiConfig,
        store: Arc<AccountStore>,
        tunnel_stats: Arc<FreedomServerStats>,
    ) -> io::Result<Self> {
        let listener = TcpListener::bind(&cfg.bind_addr)?;
        listener.set_nonblocking(true)?;
        let local_addr = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let jwks = Arc::new(Mutex::new(GoogleJwksCache::default()));
        let rl = Arc::new(Mutex::new(ApiRateLimiter::default()));

        let ctx = Arc::new(ApiContext {
            cfg,
            store,
            tunnel_stats,
            jwks,
            rl,
            passkeys: Arc::new(Mutex::new(ChallengeBook::default())),
            links: LinkBook::default(),
            diag: crate::diag::DiagBook::default(),
            started_at: Instant::now(),
            fails: Mutex::new(FailBook::default()),
        });
        let open = Arc::new(AtomicUsize::new(0));
        let stop_c = Arc::clone(&stop);
        let handle = thread::Builder::new()
            .name("freedom-api-accept".to_owned())
            .spawn(move || {
                while !stop_c.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, peer)) => {
                            if open.fetch_add(1, Ordering::AcqRel) >= MAX_OPEN_REQUESTS {
                                open.fetch_sub(1, Ordering::AcqRel);
                                drop(stream);
                                continue;
                            }
                            let c = Arc::clone(&ctx);
                            let o = Arc::clone(&open);
                            let spawned = thread::Builder::new()
                                .name("freedom-api-req".to_owned())
                                .stack_size(256 * 1024)
                                .spawn(move || {
                                    handle_http_conn(stream, peer.ip(), &c);
                                    o.fetch_sub(1, Ordering::AcqRel);
                                });
                            if spawned.is_err() {
                                open.fetch_sub(1, Ordering::AcqRel);
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(8));
                        }
                        Err(_) => break,
                    }
                }
            })?;
        Ok(Self {
            local_addr,
            stop,
            handle: Some(handle),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for ControlPlaneServer {
    fn drop(&mut self) {
        self.stop();
    }
}

struct ApiContext {
    cfg: ApiConfig,
    store: Arc<AccountStore>,
    tunnel_stats: Arc<FreedomServerStats>,
    jwks: Arc<Mutex<GoogleJwksCache>>,
    rl: Arc<Mutex<ApiRateLimiter>>,
    passkeys: Arc<Mutex<ChallengeBook>>,
    links: LinkBook,
    diag: crate::diag::DiagBook,
    started_at: Instant,
    fails: Mutex<FailBook>,
}

struct HttpReq {
    method: String,
    path: String,
    query: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
    /// Address the request came from (X-Forwarded-For behind the local proxy).
    client_ip: IpAddr,
}

fn handle_http_conn(mut stream: TcpStream, peer_ip: IpAddr, ctx: &ApiContext) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

    let Some(mut req) = read_http_request(&mut stream) else {
        return;
    };

    // Behind the local proxy, trust only what the proxy itself adds: X-Real-IP (set from
    // $remote_addr) or the last X-Forwarded-For entry. The first entry is whatever the client
    // sent and would let one client look like many.
    let client_ip = if peer_ip.is_loopback() {
        req.headers
            .get("x-real-ip")
            .and_then(|s| s.trim().parse::<IpAddr>().ok())
            .or_else(|| {
                req.headers
                    .get("x-forwarded-for")
                    .and_then(|v| v.rsplit(',').next())
                    .and_then(|s| s.trim().parse::<IpAddr>().ok())
            })
            .unwrap_or(peer_ip)
    } else {
        peer_ip
    };
    req.client_ip = client_ip;

    let allowed = ctx
        .rl
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .allow(client_ip, 120);
    if !allowed {
        write_json(
            &mut stream,
            429,
            &serde_json::json!({ "error": "Çok fazla istek — lütfen bir dakika bekleyin" }),
        );
        return;
    }

    dispatch(req, &mut stream, ctx);
}

fn read_http_request(stream: &mut TcpStream) -> Option<HttpReq> {
    // The head is read through a cap, so an endless header line can't fill memory.
    let mut reader = BufReader::new(stream).take(MAX_HTTP_HEAD_BYTES);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line).ok()? == 0 {
        return None;
    }
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_ascii_uppercase();
    let full_target = parts.next()?;
    let (path, query) = match full_target.split_once('?') {
        Some((p, q)) => (p.to_owned(), q.to_owned()),
        None => (full_target.to_owned(), String::new()),
    };

    let mut headers = HashMap::new();
    for _ in 0..64 {
        let mut line = String::new();
        let n = reader.read_line(&mut line).ok()?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }

    let content_len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    if content_len > MAX_HTTP_BODY_BYTES {
        return None;
    }
    reader.set_limit(content_len as u64);
    let mut body = vec![0u8; content_len];
    if content_len > 0 {
        reader.read_exact(&mut body).ok()?;
    }

    Some(HttpReq {
        method,
        path,
        query,
        headers,
        body,
        client_ip: IpAddr::from([0, 0, 0, 0]),
    })
}

fn dispatch(req: HttpReq, stream: &mut TcpStream, ctx: &ApiContext) {
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/health") => {
            write_json(
                stream,
                200,
                &serde_json::json!({
                    "status": "ok",
                    "version": "1.0.0",
                }),
            );
        }
        ("GET", "/privacy") => {
            write_html(stream, 200, &render_privacy_html(&ctx.cfg.public_domain))
        }
        ("GET", "/terms") => write_html(stream, 200, &render_terms_html(&ctx.cfg.public_domain)),
        ("GET", "/account/delete") => write_html(
            stream,
            200,
            &render_delete_account_html(&ctx.cfg.public_domain),
        ),
        ("GET", "/v1/system/status") => handle_system_status(stream, ctx),
        ("GET", "/v1/threats/domains") => handle_threat_list(&req, stream),
        ("GET", "/v1/plans") => {
            write_json(
                stream,
                200,
                &serde_json::json!({
                    "plans": [
                        {
                            "id": "freedom_pro_monthly",
                            "tier": "pro",
                            "name": "Freedom Pro",
                            "price_usd": "2.99",
                            "billing_period": "P1M",
                            "local_prices": "google_play",
                            "max_devices": 4,
                            "max_streams": 512,
                            "max_udp_flows": 256,
                            "adaptive_padding": false,
                            "sid_rotation": false,
                            "multi_port_failover": false,
                            "features": [
                                "Tüm trafik şifreli tünelden geçer",
                                "4 eş zamanlı cihaz (Android + Windows)",
                                "Reklam ve izleyici engelleyici",
                                "DNS, IPv6 ve WebRTC sızıntı koruması",
                                "Oyun ve sesli aramalar için düşük gecikme"
                            ]
                        }
                    ]
                }),
            );
        }
        ("POST", "/v1/auth/register") => handle_register(&req.body, stream, ctx),
        ("POST", "/v1/auth/login") => handle_login(&req.body, stream, ctx),
        ("POST", "/v1/auth/google") => handle_google_login(&req.body, stream, ctx),
        ("POST", "/v1/auth/passkey/options") => handle_passkey_login_options(stream, ctx),
        ("POST", "/v1/auth/passkey") => handle_passkey_login(&req.body, stream, ctx),
        ("GET", "/.well-known/assetlinks.json") => handle_assetlinks(stream, ctx),
        ("POST", "/v1/admin/auth/google") => handle_admin_google_login(&req.body, stream, ctx),
        ("POST", "/v1/auth/refresh") => handle_refresh(&req.body, stream, ctx),
        ("POST", "/v1/auth/logout") => handle_logout(&req.body, stream, ctx),
        ("GET", "/v1/account/me") => handle_me(&req, stream, ctx),
        ("GET", "/v1/account/devices") => handle_list_devices(&req, stream, ctx),
        ("POST", "/v1/account/devices/revoke") => handle_revoke_device(&req, stream, ctx),
        ("POST", "/v1/account/devices/revoke-others") => handle_revoke_others(&req, stream, ctx),
        ("POST", "/v1/account/username") => handle_set_username(&req, stream, ctx),
        ("POST", "/v1/account/2fa/setup") => handle_totp_setup(&req, stream, ctx),
        ("POST", "/v1/account/2fa/enable") => handle_totp_enable(&req, stream, ctx),
        ("POST", "/v1/account/2fa/disable") => handle_totp_disable(&req, stream, ctx),
        ("GET", "/v1/account/passkeys") => handle_passkey_list(&req, stream, ctx),
        ("POST", "/v1/account/passkeys/options") => handle_passkey_register_options(&req, stream, ctx),
        ("POST", "/v1/account/passkeys") => handle_passkey_register(&req, stream, ctx),
        ("POST", "/v1/account/passkeys/delete") => handle_passkey_delete(&req, stream, ctx),
        ("DELETE", "/v1/account") => handle_delete_account(&req, stream, ctx),
        ("POST", "/v1/billing/google/verify") => handle_play_verify(&req, stream, ctx),
        ("POST", "/v1/billing/google/rtdn") => handle_play_rtdn(&req, stream, ctx),
        ("POST", "/v1/tunnel/provision") => handle_provision(&req, stream, ctx),
        ("POST", "/v1/tunnel/rotate-sid") => handle_rotate_sid(&req, stream, ctx),
        // Admin Control Plane (Superadmin eaquelxonline@gmail.com & promoted admins)
        ("GET", "/v1/admin/stats") => handle_admin_stats(&req, stream, ctx),
        ("GET", "/v1/admin/users") => handle_admin_list_users(&req, stream, ctx),
        ("POST", "/v1/admin/users/role") => handle_admin_set_role(&req, stream, ctx),
        ("POST", "/v1/admin/users/ban") => handle_admin_set_ban(&req, stream, ctx),
        ("POST", "/v1/admin/users/grant") => handle_admin_grant_plan(&req, stream, ctx),
        ("POST", "/v1/admin/maintenance") => handle_admin_set_maintenance(&req, stream, ctx),
        ("POST", "/v1/admin/announcement") => handle_admin_set_announcement(&req, stream, ctx),
        // Rewarded "watch to earn Pro" slot (own promo video now, AdMob later)
        ("GET", "/v1/ads/config") => handle_ads_config(stream, ctx),
        ("POST", "/v1/ads/start") => handle_ads_start(&req, stream, ctx),
        ("POST", "/v1/ads/reward") => handle_ads_reward(&req, stream, ctx),
        ("GET", "/v1/admin/ads") => handle_admin_get_ads(&req, stream, ctx),
        ("POST", "/v1/admin/ads") => handle_admin_set_ads(&req, stream, ctx),
        // Sign-in on a computer approved from a signed-in phone
        ("POST", "/v1/auth/link/start") => handle_link_start(&req.body, stream, ctx),
        ("POST", "/v1/auth/link/poll") => handle_link_poll(&req.body, stream, ctx),
        ("POST", "/v1/auth/link/cancel") => handle_link_cancel(&req.body, stream, ctx),
        ("POST", "/v1/account/link/approve") => handle_link_approve(&req, stream, ctx),
        // Admin: dashboard, one user, app rules
        ("GET", "/v1/admin/overview") => handle_admin_overview(&req, stream, ctx),
        ("GET", "/v1/admin/user") => handle_admin_user_detail(&req, stream, ctx),
        ("POST", "/v1/admin/user/plan") => handle_admin_user_plan(&req, stream, ctx),
        ("POST", "/v1/admin/user/ban") => handle_admin_user_ban(&req, stream, ctx),
        ("POST", "/v1/admin/user/revoke") => handle_admin_user_revoke(&req, stream, ctx),
        ("POST", "/v1/admin/user/reset-2fa") => handle_admin_user_reset_totp(&req, stream, ctx),
        ("POST", "/v1/admin/user/rotate-key") => handle_admin_user_rotate_key(&req, stream, ctx),
        ("POST", "/v1/admin/user/delete") => handle_admin_user_delete(&req, stream, ctx),
        ("GET", "/v1/admin/app") => handle_admin_get_app(&req, stream, ctx),
        ("POST", "/v1/diag") => handle_diag_report(&req, stream, ctx),
        ("GET", "/v1/admin/diag") => handle_admin_diag(&req, stream, ctx),
        ("POST", "/v1/admin/app") => handle_admin_set_app(&req, stream, ctx),
        _ => write_json(stream, 404, &serde_json::json!({ "error": "Bulunamadı" })),
    }
}

const SIGNUPS_CLOSED: &str = "Yeni hesap açılışı şu an kapalı";

/// True when new accounts are closed and `email` has no account yet (the owner is never refused).
fn signups_closed(email: &str, ctx: &ApiContext) -> bool {
    ctx.store.system_state().signups_disabled
        && !email.trim().eq_ignore_ascii_case(SUPERADMIN_EMAIL)
        && ctx.store.find_by_email(email).is_none()
}

fn is_valid_email(email: &str) -> bool {
    let e = email.trim();
    if e.len() < 5 || e.len() > 254 || e.contains(char::is_whitespace) {
        return false;
    }
    let Some((local, dom)) = e.split_once('@') else {
        return false;
    };
    !local.is_empty() && dom.contains('.') && !dom.starts_with('.') && !dom.ends_with('.')
}

fn authenticate_bearer(req: &HttpReq, ctx: &ApiContext) -> Option<UserRecord> {
    authenticate_bearer_session(req, ctx).map(|(u, _)| u)
}

/// The signed-in user and the tag of their session. A session that was signed out
/// (from this device or another) stops working at once, not when its token expires.
fn authenticate_bearer_session(req: &HttpReq, ctx: &ApiContext) -> Option<(UserRecord, String)> {
    let auth = req.headers.get("authorization")?;
    let token = auth
        .strip_prefix("Bearer ")
        .or_else(|| auth.strip_prefix("bearer "))?
        .trim();
    let claims = verify_access_jwt(&ctx.cfg.jwt_secret, token, now_unix())?;
    // Every session token names its device family, so signing a device out takes effect at once.
    if claims.fam.is_empty() || !ctx.store.family_tag_active(claims.sub, &claims.fam) {
        return None;
    }
    let user = ctx.store.find_by_id(claims.sub)?;
    Some((user, claims.fam))
}

fn access_jwt_for(user: &UserRecord, fam: String, ctx: &ApiContext) -> Result<String, String> {
    let now = now_unix();
    issue_access_jwt(
        &ctx.cfg.jwt_secret,
        &AccessClaims {
            sub: user.id,
            email: user.email.clone(),
            tier: user.effective_tier(now).as_str().to_owned(),
            iat: now,
            exp: now + ACCESS_TOKEN_TTL_SECS,
            fam,
        },
    )
}

/// Two-step gate at sign-in. Returns true when the caller may go on; otherwise it has
/// already answered 401 with `totp_required` so the app can ask for the code.
fn totp_gate(user: &UserRecord, code: Option<&str>, stream: &mut TcpStream, ctx: &ApiContext) -> bool {
    if !user.totp_enabled {
        return true;
    }
    let code = code.unwrap_or("").trim();
    if code.is_empty() {
        write_json(
            stream,
            401,
            &serde_json::json!({ "error": "İki adımlı doğrulama kodu gerekli", "totp_required": true }),
        );
        return false;
    }
    let key = format!("totp:{}", user.id);
    let now = now_unix();
    if let Some(left) = ctx.fails.lock().unwrap_or_else(|e| e.into_inner()).locked(&key, now) {
        write_locked(stream, left);
        return false;
    }
    if !ctx.store.totp_check(user.id, code) {
        ctx.fails.lock().unwrap_or_else(|e| e.into_inner()).fail(&key, now);
        write_json(
            stream,
            401,
            &serde_json::json!({ "error": "Doğrulama kodu hatalı", "totp_required": true, "totp_invalid": true }),
        );
        return false;
    }
    ctx.fails.lock().unwrap_or_else(|e| e.into_inner()).clear(&key);
    true
}

fn build_user_profile_json(user: &UserRecord, ctx: &ApiContext) -> serde_json::Value {
    let now = now_unix();
    let eff = user.effective_tier(now);
    let active_devices = hex_decode_exact::<8>(&user.tunnel_sid_hex)
        .map(|sid| ctx.store.registry().active_devices_for(&sid))
        .unwrap_or(0);
    serde_json::json!({
        "id": user.id,
        "email": user.email,
        "email_verified": user.email_verified,
        "tier": eff.as_str(),
        "expires_at": user.subscription_expires_at,
        "max_devices": eff.max_devices(),
        "active_devices": active_devices,
        "adaptive_padding": eff.adaptive_padding(),
        "sid_rotation": eff == SubscriptionTier::Max,
        "multi_port_failover": eff == SubscriptionTier::Max,
        "is_admin": is_panel_owner(user),
        "is_superadmin": user.is_superadmin,
        "banned": user.banned,
        "ban_reason": user.ban_reason,
        "banned_at": user.banned_at,
        // A plan the admin gave by hand in the last 30 days; the app shows it once.
        "gift": user.gift.as_ref().filter(|g| now.saturating_sub(g.at) < 30 * 86_400).map(|g| serde_json::json!({
            "tier": g.tier, "days": g.days, "lifetime": g.lifetime, "at": g.at,
        })),
        "username": user.username,
        "totp_enabled": user.totp_enabled,
        "passkeys": user.passkeys.len(),
        "has_password": !user.password_hash.is_empty(),
    })
}

fn issue_session_pair(
    user: &UserRecord,
    device_name: &str,
    device_key: &str,
    ctx: &ApiContext,
) -> Result<(String, String), String> {
    issue_session_pair_with(user, device_name, false, false, device_key, ctx)
}

/// The one account that may use /v1/admin, and only from a Google sign-in.
fn is_panel_owner(user: &UserRecord) -> bool {
    user.is_superadmin && user.email.eq_ignore_ascii_case(SUPERADMIN_EMAIL) && user.google_sub.is_some()
}

fn issue_session_pair_with(
    user: &UserRecord,
    device_name: &str,
    admin: bool,
    panel: bool,
    device_key: &str,
    ctx: &ApiContext,
) -> Result<(String, String), String> {
    // A key the app sent but that cannot be read leaves the session untied rather than
    // refusing the sign-in.
    let device_key = if device_key.trim().is_empty() {
        String::new()
    } else {
        crate::security::normalize_device_key(device_key).unwrap_or_default()
    };
    let refresh_raw = generate_random_token_b64()?;
    let family_id = generate_random_token_b64()?;
    let refresh_hash = sha256_hex(refresh_raw.as_bytes());
    let access = access_jwt_for(user, family_tag(&family_id), ctx)?;
    let ttl = if panel { ADMIN_PANEL_SESSION_SECS } else { REFRESH_TOKEN_TTL_SECS };
    ctx.store.save_refresh_token(
        refresh_hash,
        family_id,
        user.id,
        ttl,
        device_name,
        admin,
        panel,
        device_key,
    )?;
    Ok((access, refresh_raw))
}

#[derive(Deserialize)]
struct RegisterReq {
    email: String,
    password: String,
    #[serde(default)]
    device_name: String,
    #[serde(default)]
    device_key: String,
    #[serde(default)]
    integrity_token: String,
}

/// Play Integrity at sign-in. Returns false after writing the refusal.
///
/// A Google outage never locks people out: when the statement cannot be read, the sign-in goes
/// ahead and the problem is logged. A statement that is read and fails is refused in enforce mode.
fn integrity_gate(device_key: &str, token: &str, stream: &mut TcpStream, ctx: &ApiContext) -> bool {
    let mode = ctx.cfg.integrity_mode;
    if mode == IntegrityMode::Off {
        return true;
    }
    let refuse = |stream: &mut TcpStream| {
        write_json(
            stream,
            403,
            &serde_json::json!({
                "error": "Uygulama doğrulanamadı. Freedom Network'ü Google Play'den yükleyip tekrar dene.",
                "integrity_failed": true,
            }),
        );
        false
    };
    if token.trim().is_empty() || device_key.trim().is_empty() {
        eprintln!("[integrity] sign-in without a statement");
        return if mode == IntegrityMode::Enforce { refuse(stream) } else { true };
    }
    match crate::security::verify_play_integrity(
        &ctx.cfg.play_service_account_path,
        &ctx.cfg.play_package_name,
        token,
        device_key,
        now_unix(),
    ) {
        Ok(v) if v.passed => true,
        Ok(v) => {
            eprintln!("[integrity] failed: {}", v.problems.join(", "));
            if mode == IntegrityMode::Enforce { refuse(stream) } else { true }
        }
        Err(e) => {
            eprintln!("[integrity] could not read the statement: {e}");
            true
        }
    }
}

fn handle_register(body: &[u8], stream: &mut TcpStream, ctx: &ApiContext) {
    let Ok(r) = serde_json::from_slice::<RegisterReq>(body) else {
        write_json(
            stream,
            400,
            &serde_json::json!({ "error": "Geçersiz JSON" }),
        );
        return;
    };
    if !integrity_gate(&r.device_key, &r.integrity_token, stream, ctx) {
        return;
    }
    if !is_valid_email(&r.email) {
        write_json(
            stream,
            400,
            &serde_json::json!({ "error": "Geçerli bir e-posta adresi girin" }),
        );
        return;
    }
    if signups_closed(&r.email, ctx) {
        write_json(stream, 403, &serde_json::json!({ "error": SIGNUPS_CLOSED, "signups_disabled": true }));
        return;
    }
    let pw_hash = match hash_password(&r.password) {
        Ok(h) => h,
        Err(e) => {
            write_json(stream, 400, &serde_json::json!({ "error": e }));
            return;
        }
    };
    let user = match ctx.store.create_email_user(&r.email, pw_hash) {
        Ok(u) => u,
        Err(e) => {
            write_json(stream, 409, &serde_json::json!({ "error": e }));
            return;
        }
    };
    let user = match ctx.store.mark_email_verified(&user.email) {
        Ok(u) => u,
        Err(e) => {
            write_json(stream, 500, &serde_json::json!({ "error": e }));
            return;
        }
    };
    match issue_session_pair(&user, &r.device_name, &r.device_key, ctx) {
        Ok((access, refresh)) => write_json(
            stream,
            201,
            &serde_json::json!({
                "access_token": access,
                "refresh_token": refresh,
                "user": build_user_profile_json(&user, ctx),
            }),
        ),
        Err(e) => write_json(stream, 500, &serde_json::json!({ "error": e })),
    }
}

#[derive(Deserialize)]
struct LoginReq {
    email: String,
    password: String,
    #[serde(default)]
    device_name: String,
    #[serde(default)]
    device_key: String,
    #[serde(default)]
    integrity_token: String,
    #[serde(default)]
    totp_code: Option<String>,
}

fn handle_login(body: &[u8], stream: &mut TcpStream, ctx: &ApiContext) {
    let Ok(r) = serde_json::from_slice::<LoginReq>(body) else {
        write_json(
            stream,
            400,
            &serde_json::json!({ "error": "Geçersiz JSON" }),
        );
        return;
    };
    if !integrity_gate(&r.device_key, &r.integrity_token, stream, ctx) {
        return;
    }
    let Some(user) = ctx.store.find_by_email(&r.email) else {
        // Same work as a real check, so the answer time doesn't tell which addresses exist.
        let _ = verify_password(&r.password, DUMMY_PASSWORD_HASH.as_str());
        write_json(
            stream,
            401,
            &serde_json::json!({ "error": "E-posta veya parola hatalı" }),
        );
        return;
    };
    let pw_key = format!("pw:{}", user.id);
    let now = now_unix();
    if let Some(left) = ctx.fails.lock().unwrap_or_else(|e| e.into_inner()).locked(&pw_key, now) {
        write_locked(stream, left);
        return;
    }
    if !verify_password(&r.password, &user.password_hash) {
        ctx.fails.lock().unwrap_or_else(|e| e.into_inner()).fail(&pw_key, now);
        write_json(
            stream,
            401,
            &serde_json::json!({ "error": "E-posta veya parola hatalı" }),
        );
        return;
    }
    ctx.fails.lock().unwrap_or_else(|e| e.into_inner()).clear(&pw_key);
    if user.banned {
        let msg = if user.ban_reason.is_empty() {
            "Hesabınız yönetici tarafından askıya alındı".to_owned()
        } else {
            format!("Hesabınız askıya alındı: {}", user.ban_reason)
        };
        write_json(
            stream,
            403,
            &serde_json::json!({ "error": msg, "banned": true, "ban_reason": user.ban_reason }),
        );
        return;
    }
    if !user.email_verified {
        write_json(
            stream,
            403,
            &serde_json::json!({
                "error": "E-posta doğrulaması gerekli",
                "requires_verification": true
            }),
        );
        return;
    }
    if !totp_gate(&user, r.totp_code.as_deref(), stream, ctx) {
        return;
    }
    match issue_session_pair(&user, &r.device_name, &r.device_key, ctx) {
        Ok((access, refresh)) => write_json(
            stream,
            200,
            &serde_json::json!({
                "access_token": access,
                "refresh_token": refresh,
                "user": build_user_profile_json(&user, ctx),
            }),
        ),
        Err(e) => write_json(stream, 500, &serde_json::json!({ "error": e })),
    }
}

#[derive(Deserialize)]
struct GoogleLoginReq {
    id_token: String,
    #[serde(default)]
    device_name: String,
    #[serde(default)]
    device_key: String,
    #[serde(default)]
    integrity_token: String,
    #[serde(default)]
    totp_code: Option<String>,
}

fn handle_google_login(body: &[u8], stream: &mut TcpStream, ctx: &ApiContext) {
    let Ok(r) = serde_json::from_slice::<GoogleLoginReq>(body) else {
        write_json(
            stream,
            400,
            &serde_json::json!({ "error": "Geçersiz JSON" }),
        );
        return;
    };
    let mut accepted_ids = ctx.cfg.google_client_ids.clone();
    accepted_ids.extend(ctx.cfg.google_desktop_client_ids.iter().cloned());
    let claims = match GoogleJwksCache::verify_id_token(
        &ctx.jwks,
        &r.id_token,
        &accepted_ids,
        now_unix(),
    ) {
        Ok(c) => c,
        Err(e) => {
            write_json(stream, 401, &serde_json::json!({ "error": e }));
            return;
        }
    };
    // The Windows app can't give a Play Integrity statement, so only Android sign-ins go through the gate.
    let from_desktop = ctx.cfg.google_desktop_client_ids.iter().any(|id| *id == claims.aud);
    if !from_desktop && !integrity_gate(&r.device_key, &r.integrity_token, stream, ctx) {
        return;
    }
    if signups_closed(&claims.email, ctx) {
        write_json(stream, 403, &serde_json::json!({ "error": SIGNUPS_CLOSED, "signups_disabled": true }));
        return;
    }
    let user = match ctx.store.upsert_google_user(&claims.email, &claims.sub) {
        Ok(u) => u,
        Err(e) => {
            write_json(stream, 500, &serde_json::json!({ "error": e }));
            return;
        }
    };
    if user.banned {
        let msg = if user.ban_reason.is_empty() {
            "Hesabınız yönetici tarafından askıya alındı".to_owned()
        } else {
            format!("Hesabınız askıya alındı: {}", user.ban_reason)
        };
        write_json(
            stream,
            403,
            &serde_json::json!({ "error": msg, "banned": true, "ban_reason": user.ban_reason }),
        );
        return;
    }
    if !totp_gate(&user, r.totp_code.as_deref(), stream, ctx) {
        return;
    }
    let admin = is_panel_owner(&user);
    match issue_session_pair_with(&user, &r.device_name, admin, false, &r.device_key, ctx) {
        Ok((access, refresh)) => write_json(
            stream,
            200,
            &serde_json::json!({
                "access_token": access,
                "refresh_token": refresh,
                "user": build_user_profile_json(&user, ctx),
            }),
        ),
        Err(e) => write_json(stream, 500, &serde_json::json!({ "error": e })),
    }
}

// ---------------------------------------------------------------------------------------
// Passkeys (WebAuthn). Checks live in passkey.rs; these handlers move the JSON around.
// ---------------------------------------------------------------------------------------

/// The relying party, or `None` (and a 503 already written) while no app certificate is set.
fn passkey_rp(stream: &mut TcpStream, ctx: &ApiContext) -> Option<RelyingParty> {
    let rp = RelyingParty::new(&ctx.cfg.public_domain, &ctx.cfg.passkey_android_cert_sha256);
    if rp.origins.len() < 2 {
        write_json(
            stream,
            503,
            &serde_json::json!({ "error": "Geçiş anahtarı sunucuda henüz açık değil" }),
        );
        return None;
    }
    Some(rp)
}

fn issue_passkey_challenge(purpose: Purpose, stream: &mut TcpStream, ctx: &ApiContext) -> Option<String> {
    let c = ctx.passkeys.lock().unwrap_or_else(|e| e.into_inner()).issue(purpose, now_unix());
    if c.is_none() {
        write_json(stream, 429, &serde_json::json!({ "error": "Çok fazla istek, biraz sonra deneyin" }));
    }
    c
}

/// Takes the challenge a client data blob answers; it must be open and for `purpose`.
fn take_passkey_challenge(client_data_b64: &str, purpose: Purpose, ctx: &ApiContext) -> Result<String, String> {
    let c = crate::passkey::client_data_challenge(client_data_b64).ok_or("clientDataJSON okunamadı")?;
    let got = ctx.passkeys.lock().unwrap_or_else(|e| e.into_inner()).take(&c, now_unix());
    if got != Some(purpose) {
        return Err("Geçiş anahtarı isteğinin süresi doldu, tekrar deneyin".to_owned());
    }
    Ok(c)
}

/// Reads the standard WebAuthn response JSON the app passes on; the app may send it as an
/// object or as the string Credential Manager returned.
fn credential_json(v: &serde_json::Value) -> Option<serde_json::Value> {
    match v {
        serde_json::Value::String(s) => serde_json::from_str(s).ok(),
        serde_json::Value::Object(_) => Some(v.clone()),
        _ => None,
    }
}

fn str_at<'a>(v: &'a serde_json::Value, path: &[&str]) -> &'a str {
    let mut cur = v;
    for k in path {
        cur = match cur.get(*k) {
            Some(n) => n,
            None => return "",
        };
    }
    cur.as_str().unwrap_or_default()
}

fn passkeys_json(list: &[PasskeyRecord]) -> serde_json::Value {
    serde_json::Value::Array(
        list.iter()
            .map(|p| {
                serde_json::json!({
                    "id": p.id,
                    "name": p.name,
                    "created_at": p.created_at,
                    "last_used_at": p.last_used_at,
                })
            })
            .collect(),
    )
}

fn handle_passkey_list(req: &HttpReq, stream: &mut TcpStream, ctx: &ApiContext) {
    let Some(user) = authenticate_bearer(req, ctx) else {
        unauthorized(stream);
        return;
    };
    let rp = RelyingParty::new(&ctx.cfg.public_domain, &ctx.cfg.passkey_android_cert_sha256);
    write_json(
        stream,
        200,
        &serde_json::json!({ "passkeys": passkeys_json(&user.passkeys), "available": rp.origins.len() > 1 }),
    );
}

/// Options for Credential Manager's CreatePublicKeyCredentialRequest.
fn handle_passkey_register_options(req: &HttpReq, stream: &mut TcpStream, ctx: &ApiContext) {
    let Some(user) = authenticate_bearer(req, ctx) else {
        unauthorized(stream);
        return;
    };
    if user.banned {
        write_json(stream, 403, &serde_json::json!({ "error": "Hesabınız askıya alındı" }));
        return;
    }
    let Some(rp) = passkey_rp(stream, ctx) else { return };
    let Some(challenge) = issue_passkey_challenge(Purpose::Register(user.id), stream, ctx) else {
        return;
    };
    let display = user.username.clone().filter(|u| !u.is_empty()).unwrap_or_else(|| user.email.clone());
    let exclude: Vec<serde_json::Value> = user
        .passkeys
        .iter()
        .map(|p| serde_json::json!({ "type": "public-key", "id": p.id }))
        .collect();
    write_json(
        stream,
        200,
        &serde_json::json!({
            "options": {
                "challenge": challenge,
                "rp": { "id": rp.id, "name": "Freedom Network" },
                "user": {
                    "id": crate::passkey::b64u_encode(format!("fn-user-{}", user.id).as_bytes()),
                    "name": user.email,
                    "displayName": display,
                },
                "pubKeyCredParams": [{ "type": "public-key", "alg": crate::passkey::ALG_ES256 }],
                "timeout": 120000,
                "attestation": "none",
                "excludeCredentials": exclude,
                "authenticatorSelection": {
                    "residentKey": "required",
                    "requireResidentKey": true,
                    "userVerification": "required",
                },
            }
        }),
    );
}

#[derive(Deserialize)]
struct PasskeyRegisterReq {
    response: serde_json::Value,
    #[serde(default)]
    device_name: String,
}

fn handle_passkey_register(req: &HttpReq, stream: &mut TcpStream, ctx: &ApiContext) {
    let Some(user) = authenticate_bearer(req, ctx) else {
        unauthorized(stream);
        return;
    };
    let Ok(r) = serde_json::from_slice::<PasskeyRegisterReq>(&req.body) else {
        write_json(stream, 400, &serde_json::json!({ "error": "Geçersiz JSON" }));
        return;
    };
    let Some(rp) = passkey_rp(stream, ctx) else { return };
    let Some(cred) = credential_json(&r.response) else {
        write_json(stream, 400, &serde_json::json!({ "error": "Geçiş anahtarı yanıtı okunamadı" }));
        return;
    };
    let client_data = str_at(&cred, &["response", "clientDataJSON"]);
    let result = take_passkey_challenge(client_data, Purpose::Register(user.id), ctx).and_then(|c| {
        crate::passkey::verify_registration(
            &rp,
            &c,
            client_data,
            str_at(&cred, &["response", "attestationObject"]),
        )
    });
    let new = match result {
        Ok(n) => n,
        Err(e) => {
            write_json(stream, 400, &serde_json::json!({ "error": e }));
            return;
        }
    };
    let now = now_unix();
    let name: String = r.device_name.trim().chars().take(60).collect();
    let rec = PasskeyRecord {
        id: crate::passkey::b64u_encode(&new.id),
        public_key: crate::passkey::b64u_encode(&new.public_key),
        sign_count: new.sign_count,
        name,
        created_at: now,
        last_used_at: 0,
    };
    match ctx.store.passkey_add(user.id, rec) {
        Ok(list) => write_json(stream, 200, &serde_json::json!({ "passkeys": passkeys_json(&list) })),
        Err(e) => write_json(stream, 409, &serde_json::json!({ "error": e })),
    }
}

#[derive(Deserialize)]
struct PasskeyDeleteReq {
    id: String,
}

fn handle_passkey_delete(req: &HttpReq, stream: &mut TcpStream, ctx: &ApiContext) {
    let Some(user) = authenticate_bearer(req, ctx) else {
        unauthorized(stream);
        return;
    };
    let Ok(r) = serde_json::from_slice::<PasskeyDeleteReq>(&req.body) else {
        write_json(stream, 400, &serde_json::json!({ "error": "Geçersiz JSON" }));
        return;
    };
    match ctx.store.passkey_remove(user.id, r.id.trim()) {
        Ok(list) => write_json(stream, 200, &serde_json::json!({ "passkeys": passkeys_json(&list) })),
        Err(e) => write_json(stream, 404, &serde_json::json!({ "error": e })),
    }
}

/// Options for Credential Manager's GetPublicKeyCredentialOption. No account is named:
/// the phone offers whichever passkey it holds for this domain.
fn handle_passkey_login_options(stream: &mut TcpStream, ctx: &ApiContext) {
    let Some(rp) = passkey_rp(stream, ctx) else { return };
    let Some(challenge) = issue_passkey_challenge(Purpose::Login, stream, ctx) else {
        return;
    };
    write_json(
        stream,
        200,
        &serde_json::json!({
            "options": {
                "challenge": challenge,
                "rpId": rp.id,
                "timeout": 120000,
                "userVerification": "required",
                "allowCredentials": [],
            }
        }),
    );
}

#[derive(Deserialize)]
struct PasskeyLoginReq {
    response: serde_json::Value,
    #[serde(default)]
    device_name: String,
    #[serde(default)]
    device_key: String,
    #[serde(default)]
    integrity_token: String,
}

/// Sign-in with a passkey. The passkey already needs the phone's screen lock, so two-step
/// codes are not asked again.
fn handle_passkey_login(body: &[u8], stream: &mut TcpStream, ctx: &ApiContext) {
    let Ok(r) = serde_json::from_slice::<PasskeyLoginReq>(body) else {
        write_json(stream, 400, &serde_json::json!({ "error": "Geçersiz JSON" }));
        return;
    };
    let Some(rp) = passkey_rp(stream, ctx) else { return };
    if !integrity_gate(&r.device_key, &r.integrity_token, stream, ctx) {
        return;
    }
    let Some(cred) = credential_json(&r.response) else {
        write_json(stream, 400, &serde_json::json!({ "error": "Geçiş anahtarı yanıtı okunamadı" }));
        return;
    };
    let client_data = str_at(&cred, &["response", "clientDataJSON"]);
    let challenge = match take_passkey_challenge(client_data, Purpose::Login, ctx) {
        Ok(c) => c,
        Err(e) => {
            write_json(stream, 401, &serde_json::json!({ "error": e }));
            return;
        }
    };
    let cred_id = {
        let raw = str_at(&cred, &["rawId"]);
        let id = if raw.is_empty() { str_at(&cred, &["id"]) } else { raw };
        id.trim_end_matches('=').to_owned()
    };
    let Some((user, pk)) = ctx.store.passkey_lookup(&cred_id) else {
        write_json(
            stream,
            401,
            &serde_json::json!({ "error": "Bu geçiş anahtarı hiçbir hesaba bağlı değil; hesabınızdan silip yeniden ekleyin" }),
        );
        return;
    };
    let Some(public_key) = crate::passkey::b64u_decode(&pk.public_key) else {
        write_json(stream, 500, &serde_json::json!({ "error": "Kayıtlı anahtar okunamadı" }));
        return;
    };
    let count = match crate::passkey::verify_assertion(
        &rp,
        &challenge,
        client_data,
        str_at(&cred, &["response", "authenticatorData"]),
        str_at(&cred, &["response", "signature"]),
        &public_key,
    ) {
        Ok(n) => n,
        Err(e) => {
            write_json(stream, 401, &serde_json::json!({ "error": e }));
            return;
        }
    };
    if user.banned {
        let msg = if user.ban_reason.is_empty() {
            "Hesabınız yönetici tarafından askıya alındı".to_owned()
        } else {
            format!("Hesabınız askıya alındı: {}", user.ban_reason)
        };
        write_json(
            stream,
            403,
            &serde_json::json!({ "error": msg, "banned": true, "ban_reason": user.ban_reason }),
        );
        return;
    }
    if let Err(e) = ctx.store.passkey_used(user.id, &cred_id, count) {
        write_json(stream, 401, &serde_json::json!({ "error": e }));
        return;
    }
    let admin = is_panel_owner(&user);
    match issue_session_pair_with(&user, &r.device_name, admin, false, &r.device_key, ctx) {
        Ok((access, refresh)) => write_json(
            stream,
            200,
            &serde_json::json!({
                "access_token": access,
                "refresh_token": refresh,
                "user": build_user_profile_json(&user, ctx),
            }),
        ),
        Err(e) => write_json(stream, 500, &serde_json::json!({ "error": e })),
    }
}

/// Digital Asset Links: tells Android that the app may use this domain's passkeys.
fn handle_assetlinks(stream: &mut TcpStream, ctx: &ApiContext) {
    let fps: Vec<String> = ctx
        .cfg
        .passkey_android_cert_sha256
        .iter()
        .filter_map(|f| crate::passkey::parse_fingerprint(f))
        .map(|b| crate::passkey::fingerprint_colon(&b))
        .collect();
    if fps.is_empty() {
        write_json(stream, 404, &serde_json::json!({ "error": "Bulunamadı" }));
        return;
    }
    write_json(
        stream,
        200,
        &serde_json::json!([{
            "relation": ["delegate_permission/common.get_login_creds"],
            "target": {
                "namespace": "android_app",
                "package_name": ctx.cfg.play_package_name,
                "sha256_cert_fingerprints": fps,
            }
        }]),
    );
}

#[derive(Deserialize)]
struct AdminGoogleLoginReq {
    id_token: String,
    #[serde(default)]
    totp_code: Option<String>,
}

/// Web admin panel sign-in. Only a verified Google token of the superadmin opens a
/// session; any other account is refused before an account is made or touched.
fn handle_admin_google_login(body: &[u8], stream: &mut TcpStream, ctx: &ApiContext) {
    let Ok(r) = serde_json::from_slice::<AdminGoogleLoginReq>(body) else {
        write_json(stream, 400, &serde_json::json!({ "error": "Geçersiz JSON" }));
        return;
    };
    let claims = match GoogleJwksCache::verify_id_token(
        &ctx.jwks,
        &r.id_token,
        &ctx.cfg.google_client_ids,
        now_unix(),
    ) {
        Ok(c) => c,
        Err(e) => {
            write_json(stream, 401, &serde_json::json!({ "error": e }));
            return;
        }
    };
    if !claims.email.trim().eq_ignore_ascii_case(SUPERADMIN_EMAIL) {
        eprintln!("[admin] panel sign-in refused for another Google account");
        write_json(
            stream,
            403,
            &serde_json::json!({ "error": "Bu Google hesabı yönetim paneline giremez" }),
        );
        return;
    }
    let user = match ctx.store.upsert_google_user(&claims.email, &claims.sub) {
        Ok(u) => u,
        Err(e) => {
            write_json(stream, 500, &serde_json::json!({ "error": e }));
            return;
        }
    };
    if !is_panel_owner(&user) {
        write_json(
            stream,
            403,
            &serde_json::json!({ "error": "Bu Google hesabı yönetim paneline giremez" }),
        );
        return;
    }
    if !totp_gate(&user, r.totp_code.as_deref(), stream, ctx) {
        return;
    }
    match issue_session_pair_with(&user, ADMIN_PANEL_DEVICE, true, true, "", ctx) {
        Ok((access, refresh)) => {
            eprintln!("[admin] panel sign-in for user {}", user.id);
            write_json(
                stream,
                200,
                &serde_json::json!({
                    "access_token": access,
                    "refresh_token": refresh,
                    "user": build_user_profile_json(&user, ctx),
                }),
            )
        }
        Err(e) => write_json(stream, 500, &serde_json::json!({ "error": e })),
    }
}

#[derive(Deserialize)]
struct RefreshReq {
    refresh_token: String,
    /// This phone's public key, signature and signing time (see `security::verify_device_proof`).
    #[serde(default)]
    device_key: String,
    #[serde(default)]
    device_proof: String,
    #[serde(default)]
    device_ts: u64,
}

/// Decides whether a refresh may go ahead for the session in `rec`.
///
/// A session tied to a phone needs that phone's signature. A session not yet tied (older app)
/// is tied now when the app sends a key with a valid signature, and otherwise still refreshes.
fn check_refresh_device(rec: &crate::store::RefreshTokenRecord, r: &RefreshReq) -> Result<Option<String>, String> {
    let now = now_unix();
    if !rec.device_key.is_empty() {
        return if crate::security::verify_device_proof(&rec.device_key, &r.refresh_token, r.device_ts, &r.device_proof, now) {
            Ok(None)
        } else {
            Err("Bu oturum başka bir cihaza ait — tekrar giriş yapın".to_owned())
        };
    }
    if r.device_key.trim().is_empty() || r.device_proof.trim().is_empty() {
        return Ok(None);
    }
    match crate::security::normalize_device_key(&r.device_key) {
        Ok(key) if crate::security::verify_device_proof(&key, &r.refresh_token, r.device_ts, &r.device_proof, now) => Ok(Some(key)),
        _ => Ok(None),
    }
}

fn handle_refresh(body: &[u8], stream: &mut TcpStream, ctx: &ApiContext) {
    let Ok(r) = serde_json::from_slice::<RefreshReq>(body) else {
        write_json(
            stream,
            400,
            &serde_json::json!({ "error": "Geçersiz JSON" }),
        );
        return;
    };
    let old_hash = sha256_hex(r.refresh_token.as_bytes());
    let Ok(new_raw) = generate_random_token_b64() else {
        write_json(
            stream,
            500,
            &serde_json::json!({ "error": "Token üretilemedi" }),
        );
        return;
    };
    let new_hash = sha256_hex(new_raw.as_bytes());
    let (user_id, family_id) =
        match ctx
            .store
            .rotate_refresh_token(&old_hash, new_hash, REFRESH_TOKEN_TTL_SECS, |rec| {
                check_refresh_device(rec, &r)
            })
        {
            Ok(res) => res,
            Err(e) => {
                write_json(stream, 401, &serde_json::json!({ "error": e }));
                return;
            }
        };
    let Some(user) = ctx.store.find_by_id(user_id) else {
        write_json(
            stream,
            401,
            &serde_json::json!({ "error": "Kullanıcı bulunamadı" }),
        );
        return;
    };
    if user.banned {
        write_json(
            stream,
            403,
            &serde_json::json!({ "error": "Hesabınız askıya alındı", "banned": true }),
        );
        return;
    }
    let Ok(access) = access_jwt_for(&user, family_tag(&family_id), ctx) else {
        write_json(stream, 500, &serde_json::json!({ "error": "JWT hatası" }));
        return;
    };
    write_json(
        stream,
        200,
        &serde_json::json!({
            "access_token": access,
            "refresh_token": new_raw,
            "user": build_user_profile_json(&user, ctx),
        }),
    );
}

fn handle_logout(body: &[u8], stream: &mut TcpStream, ctx: &ApiContext) {
    if let Ok(r) = serde_json::from_slice::<RefreshReq>(body) {
        let hash = sha256_hex(r.refresh_token.as_bytes());
        // End the whole session on this device, so its access token stops at once too.
        if let Some((user_id, family_id)) = ctx.store.family_of_refresh(&hash) {
            let _ = ctx.store.revoke_device(user_id, &family_tag(&family_id));
        } else {
            ctx.store.revoke_refresh_token(&hash);
        }
    }
    write_json(stream, 200, &serde_json::json!({ "ok": true }));
}

fn unauthorized(stream: &mut TcpStream) {
    write_json(stream, 401, &serde_json::json!({ "error": "Oturum gerekli" }));
}

fn handle_list_devices(req: &HttpReq, stream: &mut TcpStream, ctx: &ApiContext) {
    let Some((user, fam)) = authenticate_bearer_session(req, ctx) else {
        unauthorized(stream);
        return;
    };
    let devices: Vec<serde_json::Value> = ctx
        .store
        .list_devices(user.id)
        .into_iter()
        .map(|d| {
            serde_json::json!({
                "id": d.id,
                "name": d.device_name,
                "created_at": d.created_at,
                "last_seen": d.last_seen,
                "current": !fam.is_empty() && d.id == fam,
            })
        })
        .collect();
    write_json(stream, 200, &serde_json::json!({ "devices": devices }));
}

#[derive(Deserialize)]
struct DeviceIdReq {
    id: String,
}

fn handle_revoke_device(req: &HttpReq, stream: &mut TcpStream, ctx: &ApiContext) {
    let Some((user, _)) = authenticate_bearer_session(req, ctx) else {
        unauthorized(stream);
        return;
    };
    let Ok(r) = serde_json::from_slice::<DeviceIdReq>(&req.body) else {
        write_json(stream, 400, &serde_json::json!({ "error": "Geçersiz JSON" }));
        return;
    };
    match ctx.store.revoke_device(user.id, r.id.trim()) {
        Ok(true) => write_json(stream, 200, &serde_json::json!({ "ok": true })),
        Ok(false) => write_json(stream, 404, &serde_json::json!({ "error": "Cihaz bulunamadı" })),
        Err(e) => write_json(stream, 500, &serde_json::json!({ "error": e })),
    }
}

fn handle_revoke_others(req: &HttpReq, stream: &mut TcpStream, ctx: &ApiContext) {
    let Some((user, fam)) = authenticate_bearer_session(req, ctx) else {
        unauthorized(stream);
        return;
    };
    if fam.is_empty() {
        write_json(
            stream,
            409,
            &serde_json::json!({ "error": "Bu cihazda bir kez çıkış yapıp yeniden girin" }),
        );
        return;
    }
    match ctx.store.revoke_other_devices(user.id, &fam) {
        Ok(n) => write_json(stream, 200, &serde_json::json!({ "ok": true, "ended": n })),
        Err(e) => write_json(stream, 500, &serde_json::json!({ "error": e })),
    }
}

#[derive(Deserialize)]
struct UsernameReq {
    username: String,
}

fn handle_set_username(req: &HttpReq, stream: &mut TcpStream, ctx: &ApiContext) {
    let Some(user) = authenticate_bearer(req, ctx) else {
        unauthorized(stream);
        return;
    };
    let Ok(r) = serde_json::from_slice::<UsernameReq>(&req.body) else {
        write_json(stream, 400, &serde_json::json!({ "error": "Geçersiz JSON" }));
        return;
    };
    match ctx.store.set_username(user.id, &r.username) {
        Ok(u) => write_json(stream, 200, &build_user_profile_json(&u, ctx)),
        Err(e) => write_json(stream, 409, &serde_json::json!({ "error": e })),
    }
}

fn handle_totp_setup(req: &HttpReq, stream: &mut TcpStream, ctx: &ApiContext) {
    let Some(user) = authenticate_bearer(req, ctx) else {
        unauthorized(stream);
        return;
    };
    match ctx.store.totp_begin(user.id) {
        Ok((secret, account)) => write_json(
            stream,
            200,
            &serde_json::json!({
                "secret": secret,
                "otpauth_uri": crate::totp::otpauth_uri(&secret, &account),
            }),
        ),
        Err(e) => write_json(stream, 409, &serde_json::json!({ "error": e })),
    }
}

#[derive(Deserialize)]
struct TotpCodeReq {
    code: String,
}

fn handle_totp_enable(req: &HttpReq, stream: &mut TcpStream, ctx: &ApiContext) {
    let Some(user) = authenticate_bearer(req, ctx) else {
        unauthorized(stream);
        return;
    };
    let Ok(r) = serde_json::from_slice::<TotpCodeReq>(&req.body) else {
        write_json(stream, 400, &serde_json::json!({ "error": "Geçersiz JSON" }));
        return;
    };
    match ctx.store.totp_enable(user.id, &r.code) {
        Ok(u) => write_json(stream, 200, &build_user_profile_json(&u, ctx)),
        Err(e) => write_json(stream, 400, &serde_json::json!({ "error": e })),
    }
}

fn handle_totp_disable(req: &HttpReq, stream: &mut TcpStream, ctx: &ApiContext) {
    let Some(user) = authenticate_bearer(req, ctx) else {
        unauthorized(stream);
        return;
    };
    let Ok(r) = serde_json::from_slice::<TotpCodeReq>(&req.body) else {
        write_json(stream, 400, &serde_json::json!({ "error": "Geçersiz JSON" }));
        return;
    };
    match ctx.store.totp_disable(user.id, &r.code) {
        Ok(u) => write_json(stream, 200, &build_user_profile_json(&u, ctx)),
        Err(e) => write_json(stream, 400, &serde_json::json!({ "error": e })),
    }
}

fn handle_me(req: &HttpReq, stream: &mut TcpStream, ctx: &ApiContext) {
    let Some(user) = authenticate_bearer(req, ctx) else {
        write_json(
            stream,
            401,
            &serde_json::json!({ "error": "Oturum gerekli" }),
        );
        return;
    };
    write_json(stream, 200, &build_user_profile_json(&user, ctx));
}

fn handle_delete_account(req: &HttpReq, stream: &mut TcpStream, ctx: &ApiContext) {
    let Some(user) = authenticate_bearer(req, ctx) else {
        write_json(
            stream,
            401,
            &serde_json::json!({ "error": "Oturum gerekli" }),
        );
        return;
    };
    if let Err(e) = ctx.store.delete_user(user.id) {
        write_json(stream, 500, &serde_json::json!({ "error": e }));
        return;
    }
    write_json(
        stream,
        200,
        &serde_json::json!({ "deleted": true, "message": "Hesabınız ve tüm ilişkili veriler kalıcı olarak silindi" }),
    );
}

#[derive(Deserialize)]
struct PlayVerifyReq {
    purchase_token: String,
    #[allow(dead_code)]
    product_id: Option<String>,
}

fn handle_play_verify(req: &HttpReq, stream: &mut TcpStream, ctx: &ApiContext) {
    let Some(user) = authenticate_bearer(req, ctx) else {
        write_json(
            stream,
            401,
            &serde_json::json!({ "error": "Oturum gerekli" }),
        );
        return;
    };
    let Ok(r) = serde_json::from_slice::<PlayVerifyReq>(&req.body) else {
        write_json(
            stream,
            400,
            &serde_json::json!({ "error": "Geçersiz JSON" }),
        );
        return;
    };
    if r.purchase_token.trim().len() < 12 {
        write_json(
            stream,
            400,
            &serde_json::json!({ "error": "Geçersiz Google Play satın alma belirteci" }),
        );
        return;
    }
    let verified = match verify_google_play_subscription(
        &ctx.cfg.play_service_account_path,
        &ctx.cfg.play_package_name,
        r.purchase_token.trim(),
        now_unix(),
    ) {
        Ok(v) => v,
        Err(e) => {
            write_json(stream, 502, &serde_json::json!({ "error": e }));
            return;
        }
    };
    let pth = sha256_hex(r.purchase_token.trim().as_bytes());
    let updated = match ctx.store.set_subscription(
        user.id,
        if verified.active {
            verified.tier
        } else {
            SubscriptionTier::Free
        },
        verified.expires_at_unix,
        Some(pth),
    ) {
        Ok(u) => u,
        Err(e) => {
            write_json(stream, 409, &serde_json::json!({ "error": e }));
            return;
        }
    };
    write_json(
        stream,
        200,
        &serde_json::json!({
            "verified": verified.active,
            "user": build_user_profile_json(&updated, ctx),
        }),
    );
}

#[derive(Deserialize)]
struct PubSubEnvelope {
    message: Option<PubSubMessage>,
}

#[derive(Deserialize)]
struct PubSubMessage {
    data: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PlayRtdnPayload {
    subscription_notification: Option<PlayRtdnSub>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PlayRtdnSub {
    purchase_token: String,
}

fn handle_play_rtdn(req: &HttpReq, stream: &mut TcpStream, ctx: &ApiContext) {
    if !ctx.cfg.rtdn_webhook_secret.is_empty() {
        let provided = req
            .query
            .split('&')
            .find_map(|kv| kv.strip_prefix("secret="))
            .unwrap_or("");
        if provided != ctx.cfg.rtdn_webhook_secret.as_str() {
            write_json(stream, 403, &serde_json::json!({ "error": "Forbidden" }));
            return;
        }
    }
    if let Ok(env) = serde_json::from_slice::<PubSubEnvelope>(&req.body)
        && let Some(data_b64) = env.message.and_then(|m| m.data)
        && let Ok(decoded) = B64_STD.decode(data_b64)
        && let Ok(rtdn) = serde_json::from_slice::<PlayRtdnPayload>(&decoded)
        && let Some(sub) = rtdn.subscription_notification
        && let Ok(verified) = verify_google_play_subscription(
            &ctx.cfg.play_service_account_path,
            &ctx.cfg.play_package_name,
            &sub.purchase_token,
            now_unix(),
        )
    {
        let pth = sha256_hex(sub.purchase_token.as_bytes());
        let _ = ctx.store.update_by_purchase_hash(
            &pth,
            if verified.active {
                verified.tier
            } else {
                SubscriptionTier::Free
            },
            verified.expires_at_unix,
        );
    }
    write_json(stream, 200, &serde_json::json!({ "ack": true }));
}

#[derive(Serialize)]
struct ProvisionResp {
    tier: String,
    primary_uri: String,
    fallback_uris: Vec<String>,
    max_devices: u32,
    active_devices: u32,
    adaptive_padding: bool,
    expires_at: u64,
    /// Xray transports for this device, best first (REALITY, XHTTP, Trojan, Hysteria2).
    /// The app tries these before `primary_uri`; empty when Xray is not set up.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    xray_uris: Vec<String>,
}

fn build_provision_resp(user: &UserRecord, ctx: &ApiContext) -> Result<ProvisionResp, String> {
    if user.banned {
        return Err(if user.ban_reason.is_empty() {
            "Hesabınız yönetici tarafından askıya alındı".to_owned()
        } else {
            format!("Hesabınız askıya alındı: {}", user.ban_reason)
        });
    }
    let sys = ctx.store.system_state();
    if sys.maintenance_enabled && !user.is_admin && !user.is_superadmin {
        return Err(if sys.maintenance_message.is_empty() {
            "Sunucu şu anda bakımda, lütfen kısa süre sonra tekrar deneyin".to_owned()
        } else {
            sys.maintenance_message
        });
    }
    let now = now_unix();
    let eff = user.effective_tier(now);
    if eff == SubscriptionTier::Free {
        return Err(
            "Freedom Cloud için aktif Freedom Pro aboneliği gerekli".to_owned(),
        );
    }
    let sid = hex_decode_exact::<8>(&user.tunnel_sid_hex)
        .ok_or_else(|| "Kullanıcı tünel SID bozuk".to_owned())?;
    let primary = FreedomUri {
        server_pubkey: ctx.cfg.server_pubkey,
        host: ctx.cfg.public_tunnel_host.clone(),
        port: ctx.cfg.primary_tunnel_port,
        sid,
        stealth_tls: false,
        sni: None,
    }
    .to_uri();

    let mut fallbacks = Vec::new();
    // 1. Max Multi-Port AEAD Failover (9930/tcp)
    if eff == SubscriptionTier::Max && ctx.cfg.max_failover_port > 0 {
        fallbacks.push(
            FreedomUri {
                server_pubkey: ctx.cfg.server_pubkey,
                host: ctx.cfg.public_tunnel_host.clone(),
                port: ctx.cfg.max_failover_port,
                sid,
                stealth_tls: false,
                sni: None,
            }
            .to_uri(),
        );
    }
    // 2. Rust Trojan-Stealth TLS 1.3 Camouflage (9928/tcp) — available to all Pro & Max users
    if ctx.cfg.trojan_stealth_port > 0 {
        fallbacks.push(
            FreedomUri {
                server_pubkey: ctx.cfg.server_pubkey,
                host: ctx.cfg.public_tunnel_host.clone(),
                port: ctx.cfg.trojan_stealth_port,
                sid,
                stealth_tls: true,
                sni: Some(ctx.cfg.public_domain.clone()),
            }
            .to_uri(),
        );
    }
    Ok(ProvisionResp {
        tier: eff.as_str().to_owned(),
        primary_uri: primary,
        fallback_uris: fallbacks,
        max_devices: eff.max_devices(),
        active_devices: ctx.store.registry().active_devices_for(&sid),
        adaptive_padding: eff.adaptive_padding(),
        expires_at: user.subscription_expires_at,
        xray_uris: Vec::new(),
    })
}

/// Xray URIs for the device that holds this access token, if it is within the plan's device
/// limit (the same set `xray.rs` exports to the server's Xray client list).
fn xray_uris_for(user: &UserRecord, fam: &str, ctx: &ApiContext) -> Vec<String> {
    let Some(x) = ctx.cfg.xray.as_ref() else {
        return Vec::new();
    };
    if fam.is_empty() {
        return Vec::new();
    }
    let allowed = ctx
        .store
        .xray_devices(now_unix())
        .iter()
        .any(|d| d.user_id == user.id && d.fam_tag == fam);
    if !allowed {
        return Vec::new();
    }
    x.uris_for(user.id, &user.tunnel_sid_hex, fam)
}

fn handle_provision(req: &HttpReq, stream: &mut TcpStream, ctx: &ApiContext) {
    let Some((user, fam)) = authenticate_bearer_session(req, ctx) else {
        write_json(
            stream,
            401,
            &serde_json::json!({ "error": "Oturum gerekli" }),
        );
        return;
    };
    if user.banned {
        write_json(
            stream,
            403,
            &serde_json::json!({ "error": "Hesabınız yönetici tarafından askıya alındı", "banned": true, "ban_reason": user.ban_reason }),
        );
        return;
    }
    let sys = ctx.store.system_state();
    if sys.maintenance_enabled && !user.is_admin && !user.is_superadmin {
        write_json(
            stream,
            503,
            &serde_json::json!({ "error": sys.maintenance_message, "maintenance": true }),
        );
        return;
    }
    match build_provision_resp(&user, ctx) {
        Ok(mut resp) => {
            resp.xray_uris = xray_uris_for(&user, &fam, ctx);
            write_json(stream, 200, &resp);
        }
        Err(e) => write_json(stream, 402, &serde_json::json!({ "error": e })),
    }
}

fn handle_rotate_sid(req: &HttpReq, stream: &mut TcpStream, ctx: &ApiContext) {
    let Some((user, fam)) = authenticate_bearer_session(req, ctx) else {
        write_json(
            stream,
            401,
            &serde_json::json!({ "error": "Oturum gerekli" }),
        );
        return;
    };
    if user.banned {
        write_json(
            stream,
            403,
            &serde_json::json!({ "error": "Hesabınız askıya alındı", "banned": true }),
        );
        return;
    }
    let updated = match ctx.store.rotate_user_sid(user.id) {
        Ok(u) => u,
        Err(e) => {
            write_json(stream, 403, &serde_json::json!({ "error": e }));
            return;
        }
    };
    match build_provision_resp(&updated, ctx) {
        Ok(mut resp) => {
            resp.xray_uris = xray_uris_for(&updated, &fam, ctx);
            write_json(stream, 200, &resp);
        }
        Err(e) => write_json(stream, 500, &serde_json::json!({ "error": e })),
    }
}

// ==================================================================================
// PUBLIC SYSTEM STATUS & ADMIN CONTROL PLANE (`eaquelxonline@gmail.com` + ADMINS)
// ==================================================================================

fn handle_system_status(stream: &mut TcpStream, ctx: &ApiContext) {
    let sys = ctx.store.system_state();
    write_json(
        stream,
        200,
        &serde_json::json!({
            "status": if sys.maintenance_enabled { "maintenance" } else { "ok" },
            "version": "1.0.0",
            "domain": ctx.cfg.public_domain,
            "ports": {
                "trojan_stealth": ctx.cfg.trojan_stealth_port,
                "aead_primary": ctx.cfg.primary_tunnel_port,
                "aead_max_failover": ctx.cfg.max_failover_port,
            },
            "maintenance_enabled": sys.maintenance_enabled,
            "maintenance_message": sys.maintenance_message,
            "announcement_enabled": sys.announcement_enabled,
            "announcement_title": sys.announcement_title,
            "announcement_body": sys.announcement_body,
            "announcement_level": sys.announcement_level,
            "announcement_updated_at": sys.announcement_updated_at,
            "app": sys.app_control(),
        }),
    );
}

/// Admin calls need the superadmin's account AND a session that was opened with a
/// Google sign-in of that account. A stolen password or another admin flag is not enough.
fn require_admin(req: &HttpReq, stream: &mut TcpStream, ctx: &ApiContext) -> Option<UserRecord> {
    let Some((user, fam)) = authenticate_bearer_session(req, ctx) else {
        write_json(
            stream,
            401,
            &serde_json::json!({ "error": "Oturum gerekli" }),
        );
        return None;
    };
    if user.banned
        || !is_panel_owner(&user)
        || fam.is_empty()
        || !ctx.store.family_is_admin(user.id, &fam)
    {
        write_json(
            stream,
            403,
            &serde_json::json!({ "error": "Yönetim için bu hesapla Google ile giriş yapılmalı" }),
        );
        return None;
    }
    Some(user)
}

fn read_process_rss_mb() -> u64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(s) = std::fs::read_to_string("/proc/self/status") {
            for line in s.lines() {
                if let Some(rest) = line.strip_prefix("VmRSS:")
                    && let Some(kb_str) = rest.split_whitespace().next()
                    && let Ok(kb) = kb_str.parse::<u64>()
                {
                    return kb / 1024;
                }
            }
        }
    }
    0
}

fn handle_admin_stats(req: &HttpReq, stream: &mut TcpStream, ctx: &ApiContext) {
    if require_admin(req, stream, ctx).is_none() {
        return;
    }
    let (total_users, pro_users, max_users, admin_users, banned_users) =
        ctx.store.user_stats_counts();
    let sys = ctx.store.system_state();
    write_json(
        stream,
        200,
        &serde_json::json!({
            "total_users": total_users,
            "pro_users": pro_users,
            "max_users": max_users,
            "admin_users": admin_users,
            "banned_users": banned_users,
            "active_sessions": ctx.tunnel_stats.active_sessions.load(Ordering::Relaxed),
            "active_devices": ctx.store.registry().total_active_devices(),
            "accepted_conns": ctx.tunnel_stats.accepted_conns.load(Ordering::Relaxed),
            "trojan_stealth_sessions": ctx.tunnel_stats.trojan_stealth_sessions.load(Ordering::Relaxed),
            "trojan_decoy_served": ctx.tunnel_stats.trojan_decoy_served.load(Ordering::Relaxed),
            "uptime_secs": ctx.started_at.elapsed().as_secs(),
            "memory_rss_mb": read_process_rss_mb(),
            "maintenance_enabled": sys.maintenance_enabled,
            "maintenance_message": sys.maintenance_message,
            "announcement_enabled": sys.announcement_enabled,
            "announcement_title": sys.announcement_title,
            "announcement_body": sys.announcement_body,
            "announcement_level": sys.announcement_level,
        }),
    );
}

fn handle_admin_list_users(req: &HttpReq, stream: &mut TcpStream, ctx: &ApiContext) {
    if require_admin(req, stream, ctx).is_none() {
        return;
    }
    let q = req
        .query
        .split('&')
        .find_map(|kv| kv.strip_prefix("q="))
        .unwrap_or("");
    let q = percent_decode(q);
    let users: Vec<serde_json::Value> = ctx
        .store
        .list_users(&q, 200)
        .iter()
        .map(|u| admin_user_json(u, ctx))
        .collect();
    write_json(
        stream,
        200,
        &serde_json::json!({ "count": users.len(), "users": users }),
    );
}

#[derive(Deserialize)]
struct AdminRoleReq {
    email: String,
    is_admin: bool,
}

fn handle_admin_set_role(req: &HttpReq, stream: &mut TcpStream, ctx: &ApiContext) {
    if require_admin(req, stream, ctx).is_none() {
        return;
    }
    let Ok(r) = serde_json::from_slice::<AdminRoleReq>(&req.body) else {
        write_json(
            stream,
            400,
            &serde_json::json!({ "error": "Geçersiz JSON" }),
        );
        return;
    };
    match ctx.store.set_admin_by_email(&r.email, r.is_admin) {
        Ok(u) => write_json(
            stream,
            200,
            &serde_json::json!({ "ok": true, "user": build_user_profile_json(&u, ctx) }),
        ),
        Err(e) => write_json(stream, 400, &serde_json::json!({ "error": e })),
    }
}

#[derive(Deserialize)]
struct AdminBanReq {
    email: String,
    banned: bool,
    #[serde(default)]
    reason: String,
}

fn handle_admin_set_ban(req: &HttpReq, stream: &mut TcpStream, ctx: &ApiContext) {
    if require_admin(req, stream, ctx).is_none() {
        return;
    }
    let Ok(r) = serde_json::from_slice::<AdminBanReq>(&req.body) else {
        write_json(
            stream,
            400,
            &serde_json::json!({ "error": "Geçersiz JSON" }),
        );
        return;
    };
    match ctx.store.set_banned_by_email(&r.email, r.banned, r.reason) {
        Ok(u) => write_json(
            stream,
            200,
            &serde_json::json!({ "ok": true, "user": build_user_profile_json(&u, ctx) }),
        ),
        Err(e) => write_json(stream, 400, &serde_json::json!({ "error": e })),
    }
}

#[derive(Deserialize)]
struct AdminGrantReq {
    email: String,
    tier: String,
    #[serde(default = "default_grant_days")]
    days: u64,
}

fn default_grant_days() -> u64 {
    30
}

fn handle_admin_grant_plan(req: &HttpReq, stream: &mut TcpStream, ctx: &ApiContext) {
    if require_admin(req, stream, ctx).is_none() {
        return;
    }
    let Ok(r) = serde_json::from_slice::<AdminGrantReq>(&req.body) else {
        write_json(
            stream,
            400,
            &serde_json::json!({ "error": "Geçersiz JSON" }),
        );
        return;
    };
    let Some(target) = ctx.store.find_by_email(&r.email) else {
        write_json(
            stream,
            404,
            &serde_json::json!({ "error": "Kullanıcı bulunamadı" }),
        );
        return;
    };
    let tier = SubscriptionTier::from_str_lossy(&r.tier);
    let expires = if tier == SubscriptionTier::Free {
        0
    } else {
        now_unix() + r.days.clamp(1, 3650) * 86_400
    };
    match ctx.store.set_subscription(target.id, tier, expires, None) {
        Ok(u) => {
            let u = note_gift(ctx, u, tier, r.days.clamp(1, 3650), false);
            write_json(
            stream,
            200,
            &serde_json::json!({ "ok": true, "user": build_user_profile_json(&u, ctx) }),
            )
        }
        Err(e) => write_json(stream, 400, &serde_json::json!({ "error": e })),
    }
}

/// Keeps a note of a plan the admin gave, so its owner sees it once in the app.
fn note_gift(ctx: &ApiContext, u: UserRecord, tier: SubscriptionTier, days: u64, lifetime: bool) -> UserRecord {
    let notice = (tier != SubscriptionTier::Free).then(|| GiftNotice {
        tier: tier.as_str().to_owned(),
        days: if lifetime { 0 } else { days },
        lifetime,
        at: now_unix(),
    });
    if ctx.store.set_gift_notice(u.id, notice).is_err() {
        return u;
    }
    ctx.store.find_by_id(u.id).unwrap_or(u)
}

#[derive(Deserialize)]
struct AdminMaintenanceReq {
    enabled: bool,
    #[serde(default)]
    message: String,
}

fn handle_admin_set_maintenance(req: &HttpReq, stream: &mut TcpStream, ctx: &ApiContext) {
    if require_admin(req, stream, ctx).is_none() {
        return;
    }
    let Ok(r) = serde_json::from_slice::<AdminMaintenanceReq>(&req.body) else {
        write_json(
            stream,
            400,
            &serde_json::json!({ "error": "Geçersiz JSON" }),
        );
        return;
    };
    match ctx.store.set_maintenance(r.enabled, r.message) {
        Ok(sys) => write_json(stream, 200, &serde_json::json!({ "ok": true, "system": sys })),
        Err(e) => write_json(stream, 500, &serde_json::json!({ "error": e })),
    }
}

#[derive(Deserialize)]
struct AdminAnnouncementReq {
    enabled: bool,
    #[serde(default)]
    title: String,
    #[serde(default)]
    body: String,
    #[serde(default)]
    level: String,
}

fn handle_admin_set_announcement(req: &HttpReq, stream: &mut TcpStream, ctx: &ApiContext) {
    if require_admin(req, stream, ctx).is_none() {
        return;
    }
    let Ok(r) = serde_json::from_slice::<AdminAnnouncementReq>(&req.body) else {
        write_json(
            stream,
            400,
            &serde_json::json!({ "error": "Geçersiz JSON" }),
        );
        return;
    };
    match ctx
        .store
        .set_announcement(r.enabled, r.title, r.body, r.level)
    {
        Ok(sys) => write_json(stream, 200, &serde_json::json!({ "ok": true, "system": sys })),
        Err(e) => write_json(stream, 500, &serde_json::json!({ "error": e })),
    }
}

fn ads_config_json(ctx: &ApiContext) -> serde_json::Value {
    let cfg = ctx.store.system_state().ad_settings(&ctx.cfg.public_domain);
    serde_json::to_value(cfg).unwrap_or_else(|_| serde_json::json!({ "enabled": false }))
}

static PROMO_TURN: AtomicUsize = AtomicUsize::new(0);

/// Config for one watch: `promo_video_url` is the next video of the list, so viewers rotate
/// through all of them (older apps only read that field).
fn ads_config_for_play(ctx: &ApiContext) -> serde_json::Value {
    let mut cfg = ctx.store.system_state().ad_settings(&ctx.cfg.public_domain);
    if !cfg.promo_videos.is_empty() {
        let i = PROMO_TURN.fetch_add(1, Ordering::Relaxed) % cfg.promo_videos.len();
        cfg.promo_video_url = cfg.promo_videos[i].clone();
    }
    serde_json::to_value(cfg).unwrap_or_else(|_| serde_json::json!({ "enabled": false }))
}

fn handle_ads_config(stream: &mut TcpStream, ctx: &ApiContext) {
    write_json(stream, 200, &ads_config_json(ctx));
}

fn handle_ads_start(req: &HttpReq, stream: &mut TcpStream, ctx: &ApiContext) {
    let Some(user) = authenticate_bearer(req, ctx) else {
        write_json(stream, 401, &serde_json::json!({ "error": "Oturum gerekli" }));
        return;
    };
    let token = match generate_random_token_b64() {
        Ok(t) => t,
        Err(e) => {
            write_json(stream, 500, &serde_json::json!({ "error": e }));
            return;
        }
    };
    match ctx.store.start_ad_session(user.id, token.clone()) {
        Ok((min_secs, remaining)) => write_json(
            stream,
            200,
            &serde_json::json!({
                "session": token,
                "min_watch_secs": min_secs,
                "remaining_today": remaining,
                "config": ads_config_for_play(ctx),
            }),
        ),
        Err(e) => write_json(stream, 409, &serde_json::json!({ "error": e })),
    }
}

#[derive(Deserialize)]
struct AdRewardReq {
    session: String,
}

fn handle_ads_reward(req: &HttpReq, stream: &mut TcpStream, ctx: &ApiContext) {
    let Some(user) = authenticate_bearer(req, ctx) else {
        write_json(stream, 401, &serde_json::json!({ "error": "Oturum gerekli" }));
        return;
    };
    let Ok(r) = serde_json::from_slice::<AdRewardReq>(&req.body) else {
        write_json(stream, 400, &serde_json::json!({ "error": "Geçersiz JSON" }));
        return;
    };
    match ctx.store.claim_ad_reward(user.id, r.session.trim()) {
        Ok((u, remaining)) => write_json(
            stream,
            200,
            &serde_json::json!({
                "ok": true,
                "remaining_today": remaining,
                "user": build_user_profile_json(&u, ctx),
            }),
        ),
        Err(e) => write_json(stream, 409, &serde_json::json!({ "error": e })),
    }
}

fn handle_admin_get_ads(req: &HttpReq, stream: &mut TcpStream, ctx: &ApiContext) {
    if require_admin(req, stream, ctx).is_none() {
        return;
    }
    write_json(stream, 200, &serde_json::json!({ "ok": true, "ads": ads_config_json(ctx) }));
}

fn handle_admin_set_ads(req: &HttpReq, stream: &mut TcpStream, ctx: &ApiContext) {
    if require_admin(req, stream, ctx).is_none() {
        return;
    }
    let Ok(upd) = serde_json::from_slice::<AdSettingsUpdate>(&req.body) else {
        write_json(stream, 400, &serde_json::json!({ "error": "Geçersiz JSON" }));
        return;
    };
    match ctx.store.set_ad_settings(upd) {
        Ok(_) => write_json(stream, 200, &serde_json::json!({ "ok": true, "ads": ads_config_json(ctx) })),
        Err(e) => write_json(stream, 400, &serde_json::json!({ "error": e })),
    }
}


// ---------------------------------------------------------------------------------------
// Sign-in on a computer with a phone. See link.rs.
// ---------------------------------------------------------------------------------------

#[derive(Deserialize)]
struct LinkStartReq {
    #[serde(default)]
    device_name: String,
    /// The computer's public key (see DeviceKey); its session is bound to it.
    #[serde(default)]
    device_key: String,
}

fn handle_link_start(body: &[u8], stream: &mut TcpStream, ctx: &ApiContext) {
    let r = serde_json::from_slice::<LinkStartReq>(body).unwrap_or(LinkStartReq { device_name: String::new(), device_key: String::new() });
    // Checked again when the session is made; a key that can't be read leaves it untied.
    let key: String = r.device_key.trim().chars().take(1024).collect();
    match ctx.links.start_with_key(&r.device_name, &key, now_unix()) {
        Ok((code, poll)) => write_json(
            stream,
            200,
            &serde_json::json!({
                "code": code,
                "poll": poll,
                "expires_in": crate::link::LINK_TTL_SECS,
                "interval": 3,
            }),
        ),
        Err(e) => write_json(stream, 503, &serde_json::json!({ "error": e })),
    }
}

#[derive(Deserialize)]
struct LinkPollReq {
    poll: String,
}

fn handle_link_poll(body: &[u8], stream: &mut TcpStream, ctx: &ApiContext) {
    let Ok(r) = serde_json::from_slice::<LinkPollReq>(body) else {
        write_json(stream, 400, &serde_json::json!({ "error": "Geçersiz JSON" }));
        return;
    };
    match ctx.links.poll(&r.poll, now_unix()) {
        PollState::Waiting => write_json(stream, 202, &serde_json::json!({ "pending": true })),
        PollState::Gone => write_json(
            stream,
            410,
            &serde_json::json!({ "error": "Kodun süresi doldu. Yeni kod al." }),
        ),
        PollState::Approved { user_id, admin, device_name, device_key } => {
            let Some(user) = ctx.store.find_by_id(user_id) else {
                write_json(stream, 410, &serde_json::json!({ "error": "Hesap bulunamadı" }));
                return;
            };
            if user.banned {
                write_json(
                    stream,
                    403,
                    &serde_json::json!({ "error": "Hesabınız askıya alındı", "banned": true }),
                );
                return;
            }
            let admin = admin && is_panel_owner(&user);
            match issue_session_pair_with(&user, &device_name, admin, false, &device_key, ctx) {
                Ok((access, refresh)) => {
                    eprintln!("[link] computer signed in for user {}", user.id);
                    write_json(
                        stream,
                        200,
                        &serde_json::json!({
                            "access_token": access,
                            "refresh_token": refresh,
                            "user": build_user_profile_json(&user, ctx),
                        }),
                    )
                }
                Err(e) => write_json(stream, 500, &serde_json::json!({ "error": e })),
            }
        }
    }
}

fn handle_link_cancel(body: &[u8], stream: &mut TcpStream, ctx: &ApiContext) {
    if let Ok(r) = serde_json::from_slice::<LinkPollReq>(body) {
        ctx.links.cancel(&r.poll);
    }
    write_json(stream, 200, &serde_json::json!({ "ok": true }));
}

#[derive(Deserialize)]
struct LinkApproveReq {
    code: String,
    #[serde(default)]
    confirm: bool,
}

fn handle_link_approve(req: &HttpReq, stream: &mut TcpStream, ctx: &ApiContext) {
    let Some((user, fam)) = authenticate_bearer_session(req, ctx) else {
        unauthorized(stream);
        return;
    };
    if user.banned {
        write_json(stream, 403, &serde_json::json!({ "error": "Hesabınız askıya alındı" }));
        return;
    }
    let Ok(r) = serde_json::from_slice::<LinkApproveReq>(&req.body) else {
        write_json(stream, 400, &serde_json::json!({ "error": "Geçersiz JSON" }));
        return;
    };
    // Signing a computer in with a code is for the admin account only, from its own
    // Google-signed admin session; anyone else is refused here, not just hidden in the app.
    let admin = is_panel_owner(&user) && !fam.is_empty() && ctx.store.family_is_admin(user.id, &fam);
    if !admin {
        write_json(
            stream,
            403,
            &serde_json::json!({ "error": "Bilgisayarda kodla oturum açma yalnızca yönetici hesabında açık" }),
        );
        return;
    }
    match ctx.links.approve(&r.code, user.id, admin, r.confirm, now_unix()) {
        Ok((device_name, left)) => write_json(
            stream,
            200,
            &serde_json::json!({
                "ok": true,
                "approved": r.confirm,
                "device_name": device_name,
                "expires_in": left,
            }),
        ),
        Err(e) => write_json(stream, 400, &serde_json::json!({ "error": e })),
    }
}

// ---------------------------------------------------------------------------------------
// Admin: dashboard, one user, app rules
// ---------------------------------------------------------------------------------------

fn percent_decode(raw: &str) -> String {
    let b = raw.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => {
                let hex = std::str::from_utf8(&b[i + 1..i + 3]).ok().and_then(|h| u8::from_str_radix(h, 16).ok());
                if let Some(v) = hex {
                    out.push(v);
                    i += 2;
                } else {
                    out.push(b'%');
                }
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn query_param(req: &HttpReq, name: &str) -> String {
    req.query
        .split('&')
        .find_map(|kv| kv.split_once('=').filter(|(k, _)| *k == name).map(|(_, v)| percent_decode(v)))
        .unwrap_or_default()
}

/// A user as the admin screens show them: the profile plus account facts only admins see.
fn admin_user_json(user: &UserRecord, ctx: &ApiContext) -> serde_json::Value {
    let mut v = build_user_profile_json(user, ctx);
    let now = now_unix();
    if let Some(o) = v.as_object_mut() {
        o.insert("created_at".into(), user.created_at.into());
        o.insert("updated_at".into(), user.updated_at.into());
        o.insert("google".into(), user.google_sub.is_some().into());
        o.insert("banned_at".into(), user.banned_at.into());
        o.insert("devices".into(), ctx.store.list_devices(user.id).len().into());
        o.insert(
            "ads_today".into(),
            (if user.ad_day == now / 86_400 { user.ad_count } else { 0 }).into(),
        );
    }
    v
}

#[derive(Deserialize)]
struct AdminUserIdReq {
    id: i64,
}

fn admin_target(req: &HttpReq, stream: &mut TcpStream, ctx: &ApiContext) -> Option<(UserRecord, UserRecord)> {
    let admin = require_admin(req, stream, ctx)?;
    let Ok(r) = serde_json::from_slice::<AdminUserIdReq>(&req.body) else {
        write_json(stream, 400, &serde_json::json!({ "error": "Geçersiz JSON" }));
        return None;
    };
    let Some(target) = ctx.store.find_by_id(r.id) else {
        write_json(stream, 404, &serde_json::json!({ "error": "Kullanıcı bulunamadı" }));
        return None;
    };
    Some((admin, target))
}

fn write_admin_user(stream: &mut TcpStream, user: &UserRecord, ctx: &ApiContext) {
    let fresh = ctx.store.find_by_id(user.id).unwrap_or_else(|| user.clone());
    write_json(stream, 200, &serde_json::json!({ "ok": true, "user": admin_user_json(&fresh, ctx) }));
}

fn handle_admin_overview(req: &HttpReq, stream: &mut TcpStream, ctx: &ApiContext) {
    if require_admin(req, stream, ctx).is_none() {
        return;
    }
    let o = ctx.store.admin_overview();
    let sys = ctx.store.system_state();
    write_json(
        stream,
        200,
        &serde_json::json!({
            "users": o,
            "server": {
                "uptime_secs": ctx.started_at.elapsed().as_secs(),
                "memory_rss_mb": read_process_rss_mb(),
                "active_sessions": ctx.tunnel_stats.active_sessions.load(Ordering::Relaxed),
                "active_devices": ctx.store.registry().total_active_devices(),
                "accepted_conns": ctx.tunnel_stats.accepted_conns.load(Ordering::Relaxed),
                "xray": ctx.cfg.xray.is_some(),
            },
            "system": {
                "maintenance_enabled": sys.maintenance_enabled,
                "maintenance_message": sys.maintenance_message,
                "announcement_enabled": sys.announcement_enabled,
                "announcement_title": sys.announcement_title,
                "announcement_body": sys.announcement_body,
                "announcement_level": sys.announcement_level,
            },
            "app": sys.app_control(),
            "ads": ads_config_json(ctx),
        }),
    );
}

fn handle_admin_user_detail(req: &HttpReq, stream: &mut TcpStream, ctx: &ApiContext) {
    if require_admin(req, stream, ctx).is_none() {
        return;
    }
    let Ok(id) = query_param(req, "id").parse::<i64>() else {
        write_json(stream, 400, &serde_json::json!({ "error": "Kullanıcı kimliği gerekli" }));
        return;
    };
    let Some(user) = ctx.store.find_by_id(id) else {
        write_json(stream, 404, &serde_json::json!({ "error": "Kullanıcı bulunamadı" }));
        return;
    };
    let devices: Vec<serde_json::Value> = ctx
        .store
        .list_devices(user.id)
        .into_iter()
        .map(|d| {
            serde_json::json!({
                "id": d.id,
                "name": d.device_name,
                "created_at": d.created_at,
                "last_seen": d.last_seen,
            })
        })
        .collect();
    let passkeys: Vec<serde_json::Value> = user
        .passkeys
        .iter()
        .map(|p| serde_json::json!({ "name": p.name, "created_at": p.created_at, "last_used_at": p.last_used_at }))
        .collect();
    write_json(
        stream,
        200,
        &serde_json::json!({
            "ok": true,
            "user": admin_user_json(&user, ctx),
            "sessions": devices,
            "passkey_list": passkeys,
        }),
    );
}

#[derive(Deserialize)]
struct AdminPlanReq {
    id: i64,
    tier: String,
    #[serde(default)]
    days: u64,
    /// Pro with no end date.
    #[serde(default)]
    lifetime: bool,
}

fn handle_admin_user_plan(req: &HttpReq, stream: &mut TcpStream, ctx: &ApiContext) {
    if require_admin(req, stream, ctx).is_none() {
        return;
    }
    let Ok(r) = serde_json::from_slice::<AdminPlanReq>(&req.body) else {
        write_json(stream, 400, &serde_json::json!({ "error": "Geçersiz JSON" }));
        return;
    };
    let tier = SubscriptionTier::from_str_lossy(&r.tier);
    let expires = if tier == SubscriptionTier::Free || r.lifetime {
        0
    } else {
        now_unix() + r.days.clamp(1, 3650) * 86_400
    };
    match ctx.store.admin_set_plan(r.id, tier, expires) {
        Ok(u) => {
            let u = note_gift(ctx, u, tier, r.days.clamp(1, 3650), r.lifetime);
            write_admin_user(stream, &u, ctx)
        }
        Err(e) => write_json(stream, 400, &serde_json::json!({ "error": e })),
    }
}

#[derive(Deserialize)]
struct AdminBanIdReq {
    id: i64,
    banned: bool,
    #[serde(default)]
    reason: String,
}

fn handle_admin_user_ban(req: &HttpReq, stream: &mut TcpStream, ctx: &ApiContext) {
    if require_admin(req, stream, ctx).is_none() {
        return;
    }
    let Ok(r) = serde_json::from_slice::<AdminBanIdReq>(&req.body) else {
        write_json(stream, 400, &serde_json::json!({ "error": "Geçersiz JSON" }));
        return;
    };
    match ctx.store.set_banned_by_id(r.id, r.banned, r.reason) {
        Ok(u) => write_admin_user(stream, &u, ctx),
        Err(e) => write_json(stream, 400, &serde_json::json!({ "error": e })),
    }
}

#[derive(Deserialize)]
struct AdminRevokeReq {
    id: i64,
    /// One device (its tag); empty signs out every device.
    #[serde(default)]
    device: String,
}

fn handle_admin_user_revoke(req: &HttpReq, stream: &mut TcpStream, ctx: &ApiContext) {
    let Some(admin) = require_admin(req, stream, ctx) else {
        return;
    };
    let Ok(r) = serde_json::from_slice::<AdminRevokeReq>(&req.body) else {
        write_json(stream, 400, &serde_json::json!({ "error": "Geçersiz JSON" }));
        return;
    };
    let Some(user) = ctx.store.find_by_id(r.id) else {
        write_json(stream, 404, &serde_json::json!({ "error": "Kullanıcı bulunamadı" }));
        return;
    };
    let res = if r.device.trim().is_empty() {
        if user.id == admin.id {
            write_json(
                stream,
                400,
                &serde_json::json!({ "error": "Kendi oturumlarını Hesap > Cihazlar bölümünden kapat" }),
            );
            return;
        }
        ctx.store.revoke_all_sessions(user.id)
    } else {
        ctx.store.revoke_device(user.id, r.device.trim()).map(usize::from)
    };
    match res {
        Ok(n) => write_json(
            stream,
            200,
            &serde_json::json!({ "ok": true, "ended": n, "user": admin_user_json(&user, ctx) }),
        ),
        Err(e) => write_json(stream, 500, &serde_json::json!({ "error": e })),
    }
}

fn handle_admin_user_reset_totp(req: &HttpReq, stream: &mut TcpStream, ctx: &ApiContext) {
    let Some((_, target)) = admin_target(req, stream, ctx) else {
        return;
    };
    match ctx.store.admin_reset_totp(target.id) {
        Ok(u) => write_admin_user(stream, &u, ctx),
        Err(e) => write_json(stream, 400, &serde_json::json!({ "error": e })),
    }
}

fn handle_admin_user_rotate_key(req: &HttpReq, stream: &mut TcpStream, ctx: &ApiContext) {
    let Some((_, target)) = admin_target(req, stream, ctx) else {
        return;
    };
    match ctx.store.rotate_user_sid(target.id) {
        Ok(u) => write_admin_user(stream, &u, ctx),
        Err(e) => write_json(stream, 400, &serde_json::json!({ "error": e })),
    }
}

#[derive(Deserialize)]
struct AdminDeleteReq {
    id: i64,
    /// The account's e-mail typed again, so a slip of the finger deletes nothing.
    confirm_email: String,
}

fn handle_admin_user_delete(req: &HttpReq, stream: &mut TcpStream, ctx: &ApiContext) {
    if require_admin(req, stream, ctx).is_none() {
        return;
    }
    let Ok(r) = serde_json::from_slice::<AdminDeleteReq>(&req.body) else {
        write_json(stream, 400, &serde_json::json!({ "error": "Geçersiz JSON" }));
        return;
    };
    let Some(user) = ctx.store.find_by_id(r.id) else {
        write_json(stream, 404, &serde_json::json!({ "error": "Kullanıcı bulunamadı" }));
        return;
    };
    if !user.email.eq_ignore_ascii_case(r.confirm_email.trim()) {
        write_json(stream, 400, &serde_json::json!({ "error": "Onay için hesabın e-postasını aynen yaz" }));
        return;
    }
    match ctx.store.admin_delete_user(user.id) {
        Ok(()) => {
            eprintln!("[admin] deleted user {}", user.id);
            write_json(stream, 200, &serde_json::json!({ "ok": true }))
        }
        Err(e) => write_json(stream, 400, &serde_json::json!({ "error": e })),
    }
}

fn handle_admin_get_app(req: &HttpReq, stream: &mut TcpStream, ctx: &ApiContext) {
    if require_admin(req, stream, ctx).is_none() {
        return;
    }
    write_json(stream, 200, &serde_json::json!({ "ok": true, "app": ctx.store.system_state().app_control() }));
}

fn handle_admin_set_app(req: &HttpReq, stream: &mut TcpStream, ctx: &ApiContext) {
    if require_admin(req, stream, ctx).is_none() {
        return;
    }
    let Ok(upd) = serde_json::from_slice::<AppControlUpdate>(&req.body) else {
        write_json(stream, 400, &serde_json::json!({ "error": "Geçersiz JSON" }));
        return;
    };
    match ctx.store.set_app_control(upd) {
        Ok(sys) => write_json(stream, 200, &serde_json::json!({ "ok": true, "app": sys.app_control() })),
        Err(e) => write_json(stream, 400, &serde_json::json!({ "error": e })),
    }
}

/// The apps send one network report after they test a network (see `diag.rs`). Needs a
/// signed-in session so the list can't be filled by strangers; the account itself is not kept.
fn handle_diag_report(req: &HttpReq, stream: &mut TcpStream, ctx: &ApiContext) {
    let Some((user, _fam)) = authenticate_bearer_session(req, ctx) else {
        write_json(stream, 401, &serde_json::json!({ "error": "Oturum gerekli" }));
        return;
    };
    if user.banned || req.body.len() > 16 * 1024 {
        write_json(stream, 400, &serde_json::json!({ "error": "Rapor kabul edilmedi" }));
        return;
    }
    let Ok(report) = serde_json::from_slice::<crate::diag::DiagReport>(&req.body) else {
        write_json(stream, 400, &serde_json::json!({ "error": "Geçersiz JSON" }));
        return;
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    if ctx.diag.push(req.client_ip, report, now, is_panel_owner(&user)) {
        write_json(stream, 200, &serde_json::json!({ "ok": true }));
    } else {
        write_json(stream, 429, &serde_json::json!({ "error": "Bu saat için yeterli rapor alındı" }));
    }
}

fn handle_admin_diag(req: &HttpReq, stream: &mut TcpStream, ctx: &ApiContext) {
    if require_admin(req, stream, ctx).is_none() {
        return;
    }
    let limit = req
        .query
        .split('&')
        .find_map(|kv| kv.strip_prefix("limit="))
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(60);
    let mut snap = ctx.diag.snapshot(limit);
    snap["ok"] = serde_json::Value::Bool(true);
    write_json(stream, 200, &snap);
}

// ==================================================================================
// HTTP RESPONSE WRITERS & HOSTED PLAY-STORE COMPLIANCE HTML PAGES
// ==================================================================================

fn status_reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        401 => "Unauthorized",
        402 => "Payment Required",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Status",
    }
}

fn write_json<T: Serialize>(stream: &mut TcpStream, code: u16, payload: &T) {
    let body = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
    let header = format!(
        "HTTP/1.1 {code} {}\r\n\
         Content-Type: application/json; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: DENY\r\n\
         Connection: close\r\n\r\n",
        status_reason(code),
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(&body);
}

/// The apps' threat protection list (gzip, one host per line). Answers 304 when the app
/// already has this version.
fn handle_threat_list(req: &HttpReq, stream: &mut TcpStream) {
    let Some(list) = crate::threats::served() else {
        write_json(stream, 503, &serde_json::json!({ "error": "Liste henüz hazır değil" }));
        return;
    };
    let fresh = req
        .headers
        .get("if-none-match")
        .is_some_and(|v| v.split(',').any(|t| t.trim() == list.etag));
    if fresh {
        let header = format!(
            "HTTP/1.1 304 Not Modified\r\nETag: {}\r\nCache-Control: public, max-age=3600\r\nConnection: close\r\n\r\n",
            list.etag
        );
        let _ = stream.write_all(header.as_bytes());
        return;
    }
    let header = format!(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: application/gzip\r\n\
         Content-Length: {}\r\n\
         ETag: {}\r\n\
         X-Threat-Hosts: {}\r\n\
         X-Threat-Updated: {}\r\n\
         Cache-Control: public, max-age=3600\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Connection: close\r\n\r\n",
        list.gz.len(),
        list.etag,
        list.hosts,
        list.updated_unix
    );
    let _ = stream.set_write_timeout(Some(Duration::from_secs(120)));
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(&list.gz);
}

fn write_html(stream: &mut TcpStream, code: u16, html: &str) {
    let body = html.as_bytes();
    let header = format!(
        "HTTP/1.1 {code} {}\r\n\
         Content-Type: text/html; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: DENY\r\n\
         Connection: close\r\n\r\n",
        status_reason(code),
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body);
}

fn render_privacy_html(domain: &str) -> String {
    format!(
        "<!doctype html><html lang=\"tr\"><head><meta charset=\"utf-8\">\
         <title>Freedom Network — Gizlilik Politikası</title>\
         <style>body{{font-family:Inter,system-ui,sans-serif;background:#090B0E;color:#F3F4F6;max-width:760px;margin:40px auto;padding:0 20px;line-height:1.65}}h1,h2{{color:#10B981}}a{{color:#34D399}}.card{{background:#12151B;border:1px solid #1F2530;border-radius:14px;padding:24px}}</style>\
         </head><body><div class=\"card\"><h1>Freedom Network — Gizlilik Politikası</h1>\
         <p><strong>Sıfır Kayıt (Zero-Log) Taahhüdü:</strong> Freedom Network tarama geçmişinizi, ziyaret ettiğiniz alan adlarını, DNS sorgularınızı, hedef IP adreslerinizi veya trafik içeriğinizi kesinlikle toplamaz, kaydetmez ve üçüncü taraflarla paylaşmaz.</p>\
         <h2>1. Android VpnService Kullanımı</h2>\
         <p>Uygulama, yalnızca şifreli DNS koruması, bağlantı bütünlüğü ve (isteğe bağlı olarak seçtiğinizde) şifreli Özel Röle veya Freedom Cloud tünellemesi için cihazınızda yerel şifreli tünel oluşturmak amacıyla Android VpnService API'sini kullanır. Diğer uygulamaların reklamlarını engellemez veya içeriklerine müdahale etmez.</p>\
         <h2>2. Hesap ve Abonelik Verileri</h2>\
         <p>Yalnızca Freedom Cloud (Pro/Max) hesabına kaydolmayı seçerseniz e-posta adresiniz, Argon2id ile özetlenmiş parolanız (veya Google hesap kimliğiniz) ve Google Play abonelik durumunuz abonelik doğrulama amacıyla saklanır.</p>\
         <h2>3. Hesap ve Veri Silme</h2>\
         <p>Hesabınızı ve ilişkili tüm verileri uygulama içinden veya <a href=\"https://{domain}/account/delete\">https://{domain}/account/delete</a> adresinden anında kalıcı olarak silebilirsiniz.</p>\
         </div></body></html>"
    )
}

fn render_terms_html(domain: &str) -> String {
    format!(
        "<!doctype html><html lang=\"tr\"><head><meta charset=\"utf-8\">\
         <title>Freedom Network — Kullanım Koşulları</title>\
         <style>body{{font-family:Inter,system-ui,sans-serif;background:#090B0E;color:#F3F4F6;max-width:760px;margin:40px auto;padding:0 20px;line-height:1.65}}h1,h2{{color:#10B981}}.card{{background:#12151B;border:1px solid #1F2530;border-radius:14px;padding:24px}}</style>\
         </head><body><div class=\"card\"><h1>Freedom Network — Kullanım Koşulları</h1>\
         <p>Freedom Network ({domain}) kişisel gizlilik ve güvenli ağ erişimi sunar. Ücretsiz Doğrudan DPI ve Özel Röle modları her zaman ücretsizdir. Freedom Pro (4 eş zamanlı cihaz) ve Freedom Max (6 eş zamanlı cihaz + gelişmiş koruma) aylık abonelikler Google Play üzerinden yönetilir ve istenildiği zaman iptal edilebilir.</p>\
         </div></body></html>"
    )
}

fn render_delete_account_html(domain: &str) -> String {
    format!(
        "<!doctype html><html lang=\"tr\"><head><meta charset=\"utf-8\">\
         <title>Freedom Network — Hesap Silme</title>\
         <style>body{{font-family:Inter,system-ui,sans-serif;background:#090B0E;color:#F3F4F6;max-width:520px;margin:48px auto;padding:0 20px}}h1{{color:#10B981}}input,button{{width:100%;box-sizing:border-box;padding:12px;margin:8px 0;border-radius:10px;border:1px solid #1F2530;background:#12151B;color:#F3F4F6}}button{{background:#EF4444;border:none;font-weight:700;cursor:pointer}}.card{{background:#12151B;border:1px solid #1F2530;border-radius:14px;padding:24px}}</style>\
         </head><body><div class=\"card\"><h1>Hesap ve Veri Silme</h1>\
         <p>Freedom Network ({domain}) hesabınızı, oturum anahtarlarınızı ve abonelik eşleşmenizi kalıcı olarak silmek için giriş yapın. (Google Play aboneliğinizi Play Store → Abonelikler menüsünden ayrıca iptal etmeyi unutmayın.)</p>\
         <input id=\"em\" type=\"email\" placeholder=\"E-posta adresiniz\">\
         <input id=\"pw\" type=\"password\" placeholder=\"Parolanız\">\
         <button onclick=\"delAcc()\">Hesabımı Kalıcı Olarak Sil</button>\
         <p id=\"msg\"></p>\
         <script>async function delAcc(){{const m=document.getElementById('msg');m.textContent='İşleniyor...';\
         const r1=await fetch('/v1/auth/login',{{method:'POST',headers:{{'Content-Type':'application/json'}},body:JSON.stringify({{email:em.value,password:pw.value}})}});\
         const j1=await r1.json();if(!r1.ok){{m.textContent=j1.error||'Giriş başarısız';return;}}\
         const r2=await fetch('/v1/account',{{method:'DELETE',headers:{{'Authorization':'Bearer '+j1.access_token}}}});\
         const j2=await r2.json();m.textContent=j2.message||j2.error;}}</script>\
         </div></body></html>"
    )
}

#[cfg(test)]
mod fail_book_tests {
    use super::*;

    #[test]
    fn pauses_after_too_many_failures_and_resets_after_the_pause() {
        let mut b = FailBook::default();
        for _ in 0..MAX_ACCOUNT_FAILURES - 1 {
            b.fail("pw:1", 100);
        }
        assert_eq!(b.locked("pw:1", 100), None);
        b.fail("pw:1", 100);
        assert_eq!(b.locked("pw:1", 160), Some(ACCOUNT_LOCK_SECS - 60));
        assert_eq!(b.locked("pw:2", 160), None);
        assert_eq!(b.locked("pw:1", 100 + ACCOUNT_LOCK_SECS), None);
        b.fail("pw:1", 100 + ACCOUNT_LOCK_SECS);
        assert_eq!(b.locked("pw:1", 100 + ACCOUNT_LOCK_SECS), None);
    }

    #[test]
    fn success_clears_the_count() {
        let mut b = FailBook::default();
        for _ in 0..MAX_ACCOUNT_FAILURES - 1 {
            b.fail("totp:7", 5);
        }
        b.clear("totp:7");
        b.fail("totp:7", 6);
        assert_eq!(b.locked("totp:7", 6), None);
    }
}
