//! Zero-signature `freedom://` AEAD multiplex protocol (X25519 + ChaCha20-Poly1305 + HKDF-SHA256).
//!
//! Designed for restrictive enterprise SSL-MITM NGFW networks (e.g. MEB FATİH) where TCP/443 is
//! actively MITM'd, external UDP/53 + DoT/853 + DoH 503 + QUIC + SSH are blocked, while unclassified
//! high-entropy binary TCP on high ports (e.g. `9929/tcp`) passes untouched:
//! - **Zero plaintext protocol signature**: first flight is 80 high-entropy bytes
//!   `[client_ephemeral_x25519_pub (32B)][auth_box (48B)]` with no fixed magic bytes.
//! - **Active-probing & replay resistance**: ±60 s timestamp window + 120 s TTL ephemeral-key
//!   replay cache; any auth/replay/timeout error closes silently with zero oracle bytes.
//! - **Forward secrecy & length hiding**: per-session `HKDF-SHA256` directional keys (`c2s`, `s2c`)
//!   with monotonic 96-bit nonces and AEAD-encrypted 2-byte frame lengths.
//! - **Single-TCP TCP + UDP + DNS multiplexer**: carries concurrent TCP streams, real UDP datagrams
//!   (Discord voice / Roblox / gaming), and clean remote DNS queries over one persistent 9929/TCP link.
//! - **Strict SSRF & DoS defenses**: blocks all RFC1918/loopback/link-local/CGNAT/ULA/IPv4-mapped
//!   private targets before connecting, enforces 3 s handshake timeout, per-IP rate limits, and stream caps.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use sha2::Sha256;
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{
    IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs,
    UdpSocket,
};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

pub const DEFAULT_PORT: u16 = 9929;
pub const HANDSHAKE_LEN: usize = 80;
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(3);
pub const MAX_TIMESTAMP_SKEW_SECS: u64 = 60;
pub const REPLAY_TTL: Duration = Duration::from_secs(120);
pub const MAX_FRAME_PAYLOAD: usize = 65_500;

pub const FRAME_TCP_OPEN: u8 = 0x01;
pub const FRAME_TCP_DATA: u8 = 0x02;
pub const FRAME_TCP_CLOSE: u8 = 0x03;
pub const FRAME_UDP_DATAGRAM: u8 = 0x04;
pub const FRAME_DNS_QUERY: u8 = 0x05;
pub const FRAME_DNS_REPLY: u8 = 0x06;
pub const FRAME_PADDING: u8 = 0x07;
pub const FRAME_TCP_OPEN_ACK: u8 = 0x08;

const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

const HS_INFO: &[u8] = b"freedom-hs-v1";
const C2S_INFO: &[u8] = b"freedom-c2s-v1";
const S2C_INFO: &[u8] = b"freedom-s2c-v1";

// ==================================================================================
// RANDOMNESS & HEX HELPERS
// ==================================================================================

pub fn fill_csprng(buf: &mut [u8]) -> io::Result<()> {
    getrandom::fill(buf).map_err(|e| io::Error::other(format!("CSPRNG failed: {e}")))
}

pub fn generate_keypair() -> io::Result<(Zeroizing<[u8; 32]>, [u8; 32])> {
    let mut raw = Zeroizing::new([0u8; 32]);
    fill_csprng(&mut *raw)?;
    let secret = StaticSecret::from(*raw);
    let public = PublicKey::from(&secret);
    Ok((raw, public.to_bytes()))
}

pub fn public_from_private(priv_bytes: &[u8; 32]) -> [u8; 32] {
    let secret = StaticSecret::from(*priv_bytes);
    PublicKey::from(&secret).to_bytes()
}

pub fn generate_sid() -> io::Result<[u8; 8]> {
    let mut sid = [0u8; 8];
    fill_csprng(&mut sid)?;
    Ok(sid)
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

pub fn hex_decode_exact<const N: usize>(hex: &str) -> Option<[u8; N]> {
    let b = hex.trim().as_bytes();
    if b.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    for i in 0..N {
        let hi = hex_nibble(b[i * 2])?;
        let lo = hex_nibble(b[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

#[inline]
fn hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

#[inline]
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn unix_secs_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ==================================================================================
// URI PARSER (`freedom://<64hex_pubkey>@<host_or_ip>:<port>?sid=<16hex>`)
// ==================================================================================

#[derive(Clone, PartialEq, Eq)]
pub struct FreedomUri {
    pub server_pubkey: [u8; 32],
    pub host: String,
    pub port: u16,
    pub sid: [u8; 8],
    /// When `true` (`freedom+tls://` or `?stealth=tls`), wraps the initial X25519+AEAD handshake
    /// inside a genuine TLS 1.3 ClientHello/ServerHello frame (Trojan-Stealth on port 9928).
    pub stealth_tls: bool,
    /// Optional SNI hostname embedded in the Trojan-Stealth TLS 1.3 ClientHello.
    pub sni: Option<String>,
}

impl fmt::Debug for FreedomUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FreedomUri")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("stealth_tls", &self.stealth_tls)
            .field("sni", &self.sni)
            .field("pubkey_prefix", &hex_encode(&self.server_pubkey[..4]))
            .field("sid_prefix", &hex_encode(&self.sid[..2]))
            .finish()
    }
}

impl FreedomUri {
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        let (stealth_scheme, rest) = if let Some(r) = trimmed
            .strip_prefix("freedom+tls://")
            .or_else(|| trimmed.strip_prefix("FREEDOM+TLS://"))
        {
            (true, r)
        } else {
            let r = trimmed
                .strip_prefix("freedom://")
                .or_else(|| trimmed.strip_prefix("FREEDOM://"))?;
            (false, r)
        };
        let (authority, query) = rest.split_once('?')?;
        let authority = authority.trim_end_matches('/');
        let (pub_hex, hostport) = authority.split_once('@')?;
        let server_pubkey = hex_decode_exact::<32>(pub_hex)?;
        if server_pubkey.iter().all(|&b| b == 0) {
            return None;
        }
        let (host, port) = parse_host_port(hostport, DEFAULT_PORT)?;
        if host.is_empty() || host.contains(char::is_whitespace) {
            return None;
        }
        let mut sid: Option<[u8; 8]> = None;
        let mut stealth_tls = stealth_scheme;
        let mut sni: Option<String> = None;
        for kv in query.split('&') {
            if let Some((k, v)) = kv.split_once('=') {
                if k.eq_ignore_ascii_case("sid") {
                    sid = hex_decode_exact::<8>(v);
                } else if k.eq_ignore_ascii_case("stealth") && v.eq_ignore_ascii_case("tls") {
                    stealth_tls = true;
                } else if k.eq_ignore_ascii_case("sni") {
                    let clean = v.trim();
                    if !clean.is_empty() && clean.len() <= 253 && !clean.contains(char::is_whitespace)
                    {
                        sni = Some(clean.to_owned());
                    }
                }
            }
        }
        Some(Self {
            server_pubkey,
            host,
            port,
            sid: sid?,
            stealth_tls,
            sni,
        })
    }

    pub fn is_ip_literal(&self) -> bool {
        self.host.parse::<IpAddr>().is_ok()
    }

    pub fn to_uri(&self) -> String {
        let host_fmt = if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let scheme = if self.stealth_tls {
            "freedom+tls"
        } else {
            "freedom"
        };
        let mut out = format!(
            "{scheme}://{}@{}:{}?sid={}",
            hex_encode(&self.server_pubkey),
            host_fmt,
            self.port,
            hex_encode(&self.sid)
        );
        if self.stealth_tls
            && let Some(ref sni) = self.sni
        {
            out.push_str("&sni=");
            out.push_str(sni);
        }
        out
    }

    pub fn label(&self) -> String {
        if self.stealth_tls {
            format!("TROJAN-TLS {}:{}", self.host, self.port)
        } else {
            format!("FREEDOM {}:{}", self.host, self.port)
        }
    }
}

fn parse_host_port(hostport: &str, default_port: u16) -> Option<(String, u16)> {
    let s = hostport.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(rest) = s.strip_prefix('[') {
        let (h, after) = rest.split_once(']')?;
        let port = if let Some(p_str) = after.strip_prefix(':') {
            let p: u16 = p_str.parse().ok()?;
            if p == 0 {
                return None;
            }
            p
        } else if after.is_empty() {
            default_port
        } else {
            return None;
        };
        return Some((h.to_owned(), port));
    }
    match s.rsplit_once(':') {
        Some((h, p_str)) if !h.contains(':') => {
            let p: u16 = p_str.parse().ok()?;
            if p == 0 || h.is_empty() {
                return None;
            }
            Some((h.to_owned(), p))
        }
        _ => Some((s.to_owned(), default_port)),
    }
}

// ==================================================================================
// STRICT SSRF IP / DOMAIN FILTER
// ==================================================================================

/// Returns `true` if `ip` belongs to a loopback, RFC1918 private, link-local, CGNAT,
/// multicast, broadcast, unspecified, ULA, or IPv4-mapped private range.
pub fn is_forbidden_ssrf_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_forbidden_ipv4(mapped);
            }
            let seg = v6.segments();
            v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                // fc00::/7 (Unique Local Address)
                || (seg[0] & 0xfe00) == 0xfc00
                // fe80::/10 (Link-Local)
                || (seg[0] & 0xffc0) == 0xfe80
                // fec0::/10 (Deprecated Site-Local)
                || (seg[0] & 0xffc0) == 0xfec0
                // 2001:db8::/32 (Documentation)
                || (seg[0] == 0x2001 && seg[1] == 0x0db8)
        }
    }
}

fn is_forbidden_ipv4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_unspecified()
        || v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_multicast()
        || v4.is_documentation()
        // 0.0.0.0/8
        || o[0] == 0
        // 100.64.0.0/10 (RFC 6598 CGNAT)
        || (o[0] == 100 && (o[1] & 0xC0) == 64)
        // 198.18.0.0/15 (Benchmarking)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        // 240.0.0.0/4 (Reserved)
        || o[0] >= 240
}

pub fn is_forbidden_ssrf_domain(host: &str) -> bool {
    let lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if lower.is_empty()
        || lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
        || lower == "metadata.google.internal"
    {
        return true;
    }
    if let Ok(ip) = lower.parse::<IpAddr>() {
        return is_forbidden_ssrf_ip(ip);
    }
    false
}

// ==================================================================================
// CRYPTO HANDSHAKE & LENGTH-ENCRYPTED AEAD FRAMING
// ==================================================================================

#[inline]
fn nonce_from_seq(seq: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..12].copy_from_slice(&seq.to_le_bytes());
    n
}

fn derive_handshake_key(shared: &[u8; 32], client_eph_pub: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(Some(client_eph_pub), shared);
    let mut out = Zeroizing::new([0u8; 32]);
    let _ = hk.expand(HS_INFO, &mut *out);
    out
}

fn derive_session_keys(
    shared: &[u8; 32],
    client_eph_pub: &[u8; 32],
    auth_tag: &[u8; 16],
) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let mut salt = [0u8; 48];
    salt[..32].copy_from_slice(client_eph_pub);
    salt[32..48].copy_from_slice(auth_tag);
    let hk = Hkdf::<Sha256>::new(Some(&salt), shared);
    let mut c2s = Zeroizing::new([0u8; 32]);
    let mut s2c = Zeroizing::new([0u8; 32]);
    let _ = hk.expand(C2S_INFO, &mut *c2s);
    let _ = hk.expand(S2C_INFO, &mut *s2c);
    (c2s, s2c)
}

/// 120-second TTL replay cache keyed by `client_ephemeral_pubkey`.
#[derive(Debug, Default)]
pub struct ReplayCache {
    seen: HashMap<[u8; 32], Instant>,
}

impl ReplayCache {
    pub fn new() -> Self {
        Self {
            seen: HashMap::with_capacity(256),
        }
    }

    /// Returns `true` if `pub_key` is fresh and inserted; `false` if replayed within `REPLAY_TTL`.
    pub fn check_and_insert(&mut self, pub_key: [u8; 32]) -> bool {
        let now = Instant::now();
        if self.seen.len() >= 1024 {
            self.seen
                .retain(|_, ts| now.saturating_duration_since(*ts) < REPLAY_TTL);
        }
        if let Some(&prev) = self.seen.get(&pub_key)
            && now.saturating_duration_since(prev) < REPLAY_TTL
        {
            return false;
        }
        self.seen.insert(pub_key, now);
        true
    }
}

/// Client handshake output: `(wire_80_bytes, client_to_server_key, server_to_client_key)`.
pub type ClientHandshake = (
    [u8; HANDSHAKE_LEN],
    Zeroizing<[u8; 32]>,
    Zeroizing<[u8; 32]>,
);

/// Directional session AEAD keys: `(client_to_server_key, server_to_client_key)`.
pub type SessionKeys = (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>);

/// Zero-oracle handshake rejection sentinel (caller MUST close silently with no response bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandshakeAuthError;

/// Builds the 80-byte zero-signature client handshake packet and returns `(wire_80b, c2s_key, s2c_key)`.
pub fn build_client_handshake(
    server_pub_bytes: &[u8; 32],
    sid: &[u8; 8],
) -> io::Result<ClientHandshake> {
    build_client_handshake_at(server_pub_bytes, sid, unix_secs_now())
}

pub fn build_client_handshake_at(
    server_pub_bytes: &[u8; 32],
    sid: &[u8; 8],
    timestamp_sec: u64,
) -> io::Result<ClientHandshake> {
    let mut eph_raw = Zeroizing::new([0u8; 32]);
    fill_csprng(&mut *eph_raw)?;
    let eph_secret = StaticSecret::from(*eph_raw);
    let eph_pub = PublicKey::from(&eph_secret).to_bytes();

    let srv_pub = PublicKey::from(*server_pub_bytes);
    let shared_secret = eph_secret.diffie_hellman(&srv_pub);
    let shared = Zeroizing::new(*shared_secret.as_bytes());
    if shared.iter().all(|&b| b == 0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "low-order server X25519 public key",
        ));
    }

    let hs_key = derive_handshake_key(&shared, &eph_pub);
    let mut pt = [0u8; 32];
    pt[0..8].copy_from_slice(&timestamp_sec.to_be_bytes());
    pt[8..16].copy_from_slice(sid);
    fill_csprng(&mut pt[16..32])?;

    let cipher = ChaCha20Poly1305::new(Key::from_slice(&*hs_key));
    let nonce = Nonce::from_slice(&[0u8; 12]);
    let ct = cipher
        .encrypt(
            nonce,
            Payload {
                msg: &pt,
                aad: &eph_pub,
            },
        )
        .map_err(|_| io::Error::other("AEAD handshake seal failed"))?;
    if ct.len() != 48 {
        return Err(io::Error::other("unexpected auth_box length"));
    }

    let mut auth_tag = [0u8; 16];
    auth_tag.copy_from_slice(&ct[32..48]);
    let (c2s_key, s2c_key) = derive_session_keys(&shared, &eph_pub, &auth_tag);

    let mut wire = [0u8; HANDSHAKE_LEN];
    wire[..32].copy_from_slice(&eph_pub);
    wire[32..80].copy_from_slice(&ct);
    Ok((wire, c2s_key, s2c_key))
}

/// Verifies an incoming 80-byte handshake packet on the server.
/// Returns `Ok((c2s_key, s2c_key))` or `Err(HandshakeAuthError)` (caller MUST close silently with zero oracle).
pub fn verify_server_handshake(
    wire: &[u8; HANDSHAKE_LEN],
    server_priv_bytes: &[u8; 32],
    expected_sid: &[u8; 8],
    replay_cache: &Mutex<ReplayCache>,
) -> Result<SessionKeys, HandshakeAuthError> {
    let mut eph_pub = [0u8; 32];
    eph_pub.copy_from_slice(&wire[..32]);
    let auth_box = &wire[32..80];

    let srv_secret = StaticSecret::from(*server_priv_bytes);
    let cli_pub = PublicKey::from(eph_pub);
    let shared_secret = srv_secret.diffie_hellman(&cli_pub);
    let shared = Zeroizing::new(*shared_secret.as_bytes());
    if shared.iter().all(|&b| b == 0) {
        return Err(HandshakeAuthError);
    }

    let hs_key = derive_handshake_key(&shared, &eph_pub);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&*hs_key));
    let nonce = Nonce::from_slice(&[0u8; 12]);
    let pt = cipher
        .decrypt(
            nonce,
            Payload {
                msg: auth_box,
                aad: &eph_pub,
            },
        )
        .map_err(|_| HandshakeAuthError)?;
    if pt.len() != 32 {
        return Err(HandshakeAuthError);
    }

    let ts = u64::from_be_bytes([pt[0], pt[1], pt[2], pt[3], pt[4], pt[5], pt[6], pt[7]]);
    let now = unix_secs_now();
    if now.abs_diff(ts) > MAX_TIMESTAMP_SKEW_SECS {
        return Err(HandshakeAuthError);
    }
    if !ct_eq(&pt[8..16], expected_sid) {
        return Err(HandshakeAuthError);
    }

    {
        let mut cache = replay_cache.lock().unwrap_or_else(|e| e.into_inner());
        if !cache.check_and_insert(eph_pub) {
            return Err(HandshakeAuthError);
        }
    }

    let mut auth_tag = [0u8; 16];
    auth_tag.copy_from_slice(&auth_box[32..48]);
    Ok(derive_session_keys(&shared, &eph_pub, &auth_tag))
}

/// Commercial subscription tier for Freedom Cloud managed multi-user tunneling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubscriptionTier {
    Free,
    /// Freedom Pro: 99.99 TRY / €1.99 monthly — 4 concurrent devices, standard high-speed QoS.
    Pro,
    /// Freedom Max: 179.99 TRY / €3.49 monthly — 6 concurrent devices, adaptive DPI padding,
    /// multi-port failover, cryptographic SID rotation, priority stream/UDP quotas.
    Max,
}

impl SubscriptionTier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Free => "free",
            Self::Pro => "pro",
            Self::Max => "max",
        }
    }

    pub fn from_str_lossy(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "max" | "freedom_max" | "freedom_max_monthly" => Self::Max,
            "pro" | "freedom_pro" | "freedom_pro_monthly" => Self::Pro,
            _ => Self::Free,
        }
    }

    pub fn max_devices(self) -> u32 {
        match self {
            Self::Free => 0,
            Self::Pro => 4,
            Self::Max => 6,
        }
    }

    pub fn max_streams(self) -> usize {
        match self {
            Self::Free => 0,
            Self::Pro => 512,
            Self::Max => 1024,
        }
    }

    pub fn max_udp_flows(self) -> usize {
        match self {
            Self::Free => 0,
            Self::Pro => 256,
            Self::Max => 512,
        }
    }

    pub fn adaptive_padding(self) -> bool {
        matches!(self, Self::Max)
    }
}

/// Per-user active tunnel entitlement bound to a unique 8-byte `sid`.
/// Zero-log architecture: tracks ONLY entitlement limits and expiry, never destinations or DNS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SidEntitlement {
    pub user_id: i64,
    pub sid: [u8; 8],
    pub tier: SubscriptionTier,
    /// Unix epoch seconds when access expires (`0` = static/non-expiring owner SID).
    pub expires_at_unix: u64,
    pub max_devices: u32,
    pub max_streams: usize,
    pub max_udp_flows: usize,
    pub adaptive_padding: bool,
}

impl SidEntitlement {
    pub fn for_tier(
        user_id: i64,
        sid: [u8; 8],
        tier: SubscriptionTier,
        expires_at_unix: u64,
    ) -> Self {
        Self {
            user_id,
            sid,
            tier,
            expires_at_unix,
            max_devices: tier.max_devices(),
            max_streams: tier.max_streams(),
            max_udp_flows: tier.max_udp_flows(),
            adaptive_padding: tier.adaptive_padding(),
        }
    }

    pub fn is_valid_at(&self, now_unix: u64) -> bool {
        self.max_devices > 0 && (self.expires_at_unix == 0 || now_unix < self.expires_at_unix)
    }
}

struct ActiveSessionSlot {
    id: u64,
    stop: Arc<AtomicBool>,
    sock: Mutex<Option<TcpStream>>,
}

#[derive(Default)]
struct MultiSidState {
    entitlements: HashMap<[u8; 8], SidEntitlement>,
    active_slots: HashMap<[u8; 8], std::collections::VecDeque<ActiveSessionSlot>>,
    next_slot_id: u64,
}

/// Thread-safe multi-user SID entitlement & active-device counter shared between
/// the Control Plane API and the `FreedomServer` data plane (100–500+ concurrent users).
/// Uses FIFO eviction when `max_devices` is reached so reconnecting clients never self-lockout.
#[derive(Default)]
pub struct MultiSidRegistry {
    state: RwLock<MultiSidState>,
}

impl std::fmt::Debug for MultiSidRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MultiSidRegistry").finish()
    }
}

impl MultiSidRegistry {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn upsert(&self, ent: SidEntitlement) {
        let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
        st.entitlements.insert(ent.sid, ent);
    }

    pub fn remove_sid(&self, sid: &[u8; 8]) {
        let evicted = {
            let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
            st.entitlements.remove(sid);
            st.active_slots.remove(sid)
        };
        if let Some(slots) = evicted {
            for slot in slots {
                slot.stop.store(true, Ordering::Relaxed);
                if let Some(sock) = slot.sock.lock().unwrap_or_else(|e| e.into_inner()).take() {
                    let _ = sock.shutdown(Shutdown::Both);
                }
            }
        }
    }

    pub fn active_devices_for(&self, sid: &[u8; 8]) -> u32 {
        let st = self.state.read().unwrap_or_else(|e| e.into_inner());
        st.active_slots.get(sid).map_or(0, |q| q.len() as u32)
    }

    pub fn is_still_authorized(&self, sid: &[u8; 8]) -> bool {
        let now = unix_secs_now();
        let st = self.state.read().unwrap_or_else(|e| e.into_inner());
        st.entitlements.get(sid).is_some_and(|e| e.is_valid_at(now))
    }

    pub fn total_active_devices(&self) -> u32 {
        let st = self.state.read().unwrap_or_else(|e| e.into_inner());
        st.active_slots.values().map(|q| q.len() as u32).sum()
    }

    pub fn acquire(self: &Arc<Self>, sid: &[u8; 8]) -> Option<SidSessionGuard> {
        let now = unix_secs_now();
        let (ent, slot_id, stop_flag, evicted) = {
            let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
            let ent = *st.entitlements.get(sid)?;
            if !ent.is_valid_at(now) {
                return None;
            }
            st.next_slot_id = st.next_slot_id.wrapping_add(1).max(1);
            let slot_id = st.next_slot_id;
            let stop_flag = Arc::new(AtomicBool::new(false));
            let slots = st.active_slots.entry(*sid).or_default();
            let mut evicted = Vec::new();
            while slots.len() >= ent.max_devices as usize {
                if let Some(old) = slots.pop_front() {
                    evicted.push(old);
                } else {
                    break;
                }
            }
            slots.push_back(ActiveSessionSlot {
                id: slot_id,
                stop: Arc::clone(&stop_flag),
                sock: Mutex::new(None),
            });
            (ent, slot_id, stop_flag, evicted)
        };
        for old in evicted {
            old.stop.store(true, Ordering::Relaxed);
            if let Some(sock) = old.sock.lock().unwrap_or_else(|e| e.into_inner()).take() {
                let _ = sock.shutdown(Shutdown::Both);
            }
        }
        Some(SidSessionGuard {
            registry: Arc::clone(self),
            entitlement: ent,
            slot_id,
            stop_flag,
        })
    }
}

/// RAII device-slot guard automatically releasing the user's concurrent device slot on disconnect.
#[derive(Debug)]
pub struct SidSessionGuard {
    registry: Arc<MultiSidRegistry>,
    pub entitlement: SidEntitlement,
    slot_id: u64,
    pub stop_flag: Arc<AtomicBool>,
}

impl SidSessionGuard {
    pub fn bind_socket(&self, sock: TcpStream) {
        let st = self.registry.state.read().unwrap_or_else(|e| e.into_inner());
        if let Some(slots) = st.active_slots.get(&self.entitlement.sid)
            && let Some(slot) = slots.iter().find(|s| s.id == self.slot_id)
        {
            *slot.sock.lock().unwrap_or_else(|e| e.into_inner()) = Some(sock);
        }
    }
}

impl Drop for SidSessionGuard {
    fn drop(&mut self) {
        let mut st = self
            .registry
            .state
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(slots) = st.active_slots.get_mut(&self.entitlement.sid) {
            if let Some(pos) = slots.iter().position(|s| s.id == self.slot_id) {
                slots.remove(pos);
            }
            if slots.is_empty() {
                st.active_slots.remove(&self.entitlement.sid);
            }
        }
    }
}

/// Multi-user zero-oracle handshake verifier supporting 100+ concurrent subscribers with per-tier
/// device limits, expiry enforcement, and instant revocation.
pub fn verify_server_handshake_multi(
    wire: &[u8; HANDSHAKE_LEN],
    server_priv_bytes: &[u8; 32],
    fallback_static_sid: &[u8; 8],
    registry: Option<&Arc<MultiSidRegistry>>,
    replay_cache: &Mutex<ReplayCache>,
) -> Result<(SessionKeys, Option<SidSessionGuard>), HandshakeAuthError> {
    let mut eph_pub = [0u8; 32];
    eph_pub.copy_from_slice(&wire[..32]);
    let auth_box = &wire[32..80];

    let srv_secret = StaticSecret::from(*server_priv_bytes);
    let cli_pub = PublicKey::from(eph_pub);
    let shared_secret = srv_secret.diffie_hellman(&cli_pub);
    let shared = Zeroizing::new(*shared_secret.as_bytes());
    if shared.iter().all(|&b| b == 0) {
        return Err(HandshakeAuthError);
    }

    let hs_key = derive_handshake_key(&shared, &eph_pub);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&*hs_key));
    let nonce = Nonce::from_slice(&[0u8; 12]);
    let pt = cipher
        .decrypt(
            nonce,
            Payload {
                msg: auth_box,
                aad: &eph_pub,
            },
        )
        .map_err(|_| HandshakeAuthError)?;
    if pt.len() != 32 {
        return Err(HandshakeAuthError);
    }

    let ts = u64::from_be_bytes([pt[0], pt[1], pt[2], pt[3], pt[4], pt[5], pt[6], pt[7]]);
    let now = unix_secs_now();
    if now.abs_diff(ts) > MAX_TIMESTAMP_SKEW_SECS {
        return Err(HandshakeAuthError);
    }

    let mut presented_sid = [0u8; 8];
    presented_sid.copy_from_slice(&pt[8..16]);

    // Check replay cache before acquiring device slots
    {
        let mut cache = replay_cache.lock().unwrap_or_else(|e| e.into_inner());
        if !cache.check_and_insert(eph_pub) {
            return Err(HandshakeAuthError);
        }
    }

    let guard = if ct_eq(&presented_sid, fallback_static_sid) {
        None
    } else if let Some(reg) = registry {
        Some(reg.acquire(&presented_sid).ok_or(HandshakeAuthError)?)
    } else {
        return Err(HandshakeAuthError);
    };

    let mut auth_tag = [0u8; 16];
    auth_tag.copy_from_slice(&auth_box[32..48]);
    Ok((derive_session_keys(&shared, &eph_pub, &auth_tag), guard))
}

/// Length-encrypted directional AEAD cipher half (`ChaCha20-Poly1305` with monotonic 96-bit nonces).
pub struct AeadHalf {
    key: [u8; 32],
    seq: u64,
}

impl fmt::Debug for AeadHalf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AeadHalf")
            .field("key", &"[REDACTED]")
            .field("seq", &self.seq)
            .finish()
    }
}

impl Drop for AeadHalf {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl AeadHalf {
    pub fn new(key: Zeroizing<[u8; 32]>) -> Self {
        Self { key: *key, seq: 0 }
    }

    pub fn write_frame<W: Write>(&mut self, w: &mut W, payload: &[u8]) -> io::Result<usize> {
        if payload.len() > MAX_FRAME_PAYLOAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "mux frame exceeds MAX_FRAME_PAYLOAD",
            ));
        }
        let len_u16 = payload.len() as u16;
        let n_len = nonce_from_seq(self.seq);
        let n_pay = nonce_from_seq(self.seq.wrapping_add(1));
        self.seq = self.seq.wrapping_add(2);

        let cipher = ChaCha20Poly1305::new(Key::from_slice(&self.key));
        let enc_len = cipher
            .encrypt(Nonce::from_slice(&n_len), len_u16.to_be_bytes().as_slice())
            .map_err(|_| io::Error::other("AEAD len seal failed"))?;
        let enc_pay = cipher
            .encrypt(Nonce::from_slice(&n_pay), payload)
            .map_err(|_| io::Error::other("AEAD payload seal failed"))?;

        let mut wire = Vec::with_capacity(enc_len.len() + enc_pay.len());
        wire.extend_from_slice(&enc_len);
        wire.extend_from_slice(&enc_pay);
        w.write_all(&wire)?;
        w.flush()?;
        Ok(wire.len())
    }

    pub fn read_frame<R: Read>(&mut self, r: &mut R) -> io::Result<Option<Vec<u8>>> {
        let mut len_hdr = [0u8; 18];
        let mut got = 0usize;
        while got < 18 {
            let n = r.read(&mut len_hdr[got..])?;
            if n == 0 {
                if got == 0 {
                    return Ok(None);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated AEAD length header",
                ));
            }
            got += n;
        }
        let n_len = nonce_from_seq(self.seq);
        let n_pay = nonce_from_seq(self.seq.wrapping_add(1));
        self.seq = self.seq.wrapping_add(2);

        let cipher = ChaCha20Poly1305::new(Key::from_slice(&self.key));
        let len_pt = cipher
            .decrypt(Nonce::from_slice(&n_len), len_hdr.as_slice())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "AEAD len auth failed"))?;
        if len_pt.len() != 2 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid length plaintext",
            ));
        }
        let pay_len = usize::from(u16::from_be_bytes([len_pt[0], len_pt[1]]));
        if pay_len > MAX_FRAME_PAYLOAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "frame exceeds MAX_FRAME_PAYLOAD",
            ));
        }
        let mut pay_buf = vec![0u8; pay_len + 16];
        r.read_exact(&mut pay_buf)?;
        let pt = cipher
            .decrypt(Nonce::from_slice(&n_pay), pay_buf.as_slice())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "AEAD payload auth failed"))?;
        Ok(Some(pt))
    }
}

// ==================================================================================
// MULTIPLEX INNER FRAMES (TCP + UDP + DNS + PADDING)
// ==================================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MuxAddr {
    V4(Ipv4Addr),
    Domain(String),
    V6(Ipv6Addr),
}

impl MuxAddr {
    fn encode(&self, out: &mut Vec<u8>) -> io::Result<()> {
        match self {
            Self::V4(v4) => {
                out.push(ATYP_IPV4);
                out.extend_from_slice(&v4.octets());
            }
            Self::V6(v6) => {
                out.push(ATYP_IPV6);
                out.extend_from_slice(&v6.octets());
            }
            Self::Domain(d) => {
                let b = d.as_bytes();
                if b.is_empty() || b.len() > 255 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "domain length out of range",
                    ));
                }
                out.push(ATYP_DOMAIN);
                out.push(b.len() as u8);
                out.extend_from_slice(b);
            }
        }
        Ok(())
    }

    fn decode(buf: &[u8]) -> Option<(Self, usize)> {
        let atyp = *buf.first()?;
        match atyp {
            ATYP_IPV4 if buf.len() >= 5 => {
                Some((Self::V4(Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4])), 5))
            }
            ATYP_IPV6 if buf.len() >= 17 => {
                let mut oct = [0u8; 16];
                oct.copy_from_slice(&buf[1..17]);
                Some((Self::V6(Ipv6Addr::from(oct)), 17))
            }
            ATYP_DOMAIN if buf.len() >= 2 => {
                let len = usize::from(buf[1]);
                if len == 0 || buf.len() < 2 + len {
                    return None;
                }
                let s = std::str::from_utf8(&buf[2..2 + len]).ok()?.to_owned();
                Some((Self::Domain(s), 2 + len))
            }
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MuxFrame {
    TcpOpen {
        stream_id: u32,
        addr: MuxAddr,
        port: u16,
    },
    TcpData {
        stream_id: u32,
        data: Vec<u8>,
    },
    TcpClose {
        stream_id: u32,
        reason: u8,
    },
    UdpDatagram {
        flow_id: u32,
        dst_addr: MuxAddr,
        dst_port: u16,
        payload: Vec<u8>,
    },
    DnsQuery {
        req_id: u16,
        wire: Vec<u8>,
    },
    DnsReply {
        req_id: u16,
        wire: Vec<u8>,
    },
    Padding(Vec<u8>),
    TcpOpenAck {
        stream_id: u32,
        ok: bool,
    },
}

impl MuxFrame {
    pub fn encode(&self) -> io::Result<Vec<u8>> {
        let mut out = Vec::with_capacity(64);
        match self {
            Self::TcpOpen {
                stream_id,
                addr,
                port,
            } => {
                out.push(FRAME_TCP_OPEN);
                out.extend_from_slice(&stream_id.to_be_bytes());
                addr.encode(&mut out)?;
                out.extend_from_slice(&port.to_be_bytes());
            }
            Self::TcpData { stream_id, data } => {
                out.push(FRAME_TCP_DATA);
                out.extend_from_slice(&stream_id.to_be_bytes());
                out.extend_from_slice(data);
            }
            Self::TcpClose { stream_id, reason } => {
                out.push(FRAME_TCP_CLOSE);
                out.extend_from_slice(&stream_id.to_be_bytes());
                out.push(*reason);
            }
            Self::UdpDatagram {
                flow_id,
                dst_addr,
                dst_port,
                payload,
            } => {
                out.push(FRAME_UDP_DATAGRAM);
                out.extend_from_slice(&flow_id.to_be_bytes());
                dst_addr.encode(&mut out)?;
                out.extend_from_slice(&dst_port.to_be_bytes());
                out.extend_from_slice(payload);
            }
            Self::DnsQuery { req_id, wire } => {
                out.push(FRAME_DNS_QUERY);
                out.extend_from_slice(&req_id.to_be_bytes());
                out.extend_from_slice(wire);
            }
            Self::DnsReply { req_id, wire } => {
                out.push(FRAME_DNS_REPLY);
                out.extend_from_slice(&req_id.to_be_bytes());
                out.extend_from_slice(wire);
            }
            Self::Padding(p) => {
                out.push(FRAME_PADDING);
                out.extend_from_slice(p);
            }
            Self::TcpOpenAck { stream_id, ok } => {
                out.push(FRAME_TCP_OPEN_ACK);
                out.extend_from_slice(&stream_id.to_be_bytes());
                out.push(u8::from(*ok));
            }
        }
        Ok(out)
    }

    pub fn decode(buf: &[u8]) -> Option<Self> {
        let kind = *buf.first()?;
        let body = &buf[1..];
        match kind {
            FRAME_TCP_OPEN if body.len() >= 7 => {
                let stream_id = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
                let (addr, consumed) = MuxAddr::decode(&body[4..])?;
                let port_off = 4 + consumed;
                if body.len() < port_off + 2 {
                    return None;
                }
                let port = u16::from_be_bytes([body[port_off], body[port_off + 1]]);
                Some(Self::TcpOpen {
                    stream_id,
                    addr,
                    port,
                })
            }
            FRAME_TCP_DATA if body.len() >= 4 => {
                let stream_id = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
                Some(Self::TcpData {
                    stream_id,
                    data: body[4..].to_vec(),
                })
            }
            FRAME_TCP_CLOSE if body.len() >= 5 => {
                let stream_id = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
                Some(Self::TcpClose {
                    stream_id,
                    reason: body[4],
                })
            }
            FRAME_UDP_DATAGRAM if body.len() >= 7 => {
                let flow_id = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
                let (dst_addr, consumed) = MuxAddr::decode(&body[4..])?;
                let port_off = 4 + consumed;
                if body.len() < port_off + 2 {
                    return None;
                }
                let dst_port = u16::from_be_bytes([body[port_off], body[port_off + 1]]);
                Some(Self::UdpDatagram {
                    flow_id,
                    dst_addr,
                    dst_port,
                    payload: body[port_off + 2..].to_vec(),
                })
            }
            FRAME_DNS_QUERY if body.len() >= 2 => {
                let req_id = u16::from_be_bytes([body[0], body[1]]);
                Some(Self::DnsQuery {
                    req_id,
                    wire: body[2..].to_vec(),
                })
            }
            FRAME_DNS_REPLY if body.len() >= 2 => {
                let req_id = u16::from_be_bytes([body[0], body[1]]);
                Some(Self::DnsReply {
                    req_id,
                    wire: body[2..].to_vec(),
                })
            }
            FRAME_PADDING => Some(Self::Padding(body.to_vec())),
            FRAME_TCP_OPEN_ACK if body.len() >= 5 => {
                let stream_id = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
                Some(Self::TcpOpenAck {
                    stream_id,
                    ok: body[4] != 0,
                })
            }
            _ => None,
        }
    }
}

// ==================================================================================
// VPS SERVER (`FreedomServer` — SSRF + REPLAY + RATE-LIMIT + TCP/UDP/DNS MULTIPLEX)
// ==================================================================================

#[derive(Clone)]
pub struct FreedomServerConfig {
    pub bind_addr: String,
    /// Optional secondary high ports (e.g. `0.0.0.0:9930`) for Freedom Max multi-port failover.
    pub extra_bind_addrs: Vec<String>,
    /// Optional Rust Trojan-Stealth TLS 1.3 camouflage listeners (e.g. `0.0.0.0:9928`).
    /// Presents a genuine TLS 1.3 handshake to DPI and returns a realistic web decoy on invalid probes.
    pub trojan_bind_addrs: Vec<String>,
    pub private_key: Zeroizing<[u8; 32]>,
    pub sid: [u8; 8],
    /// Optional shared multi-user SID registry (Freedom Pro 4-device / Freedom Max 6-device).
    pub multi_sid: Option<Arc<MultiSidRegistry>>,
    pub upstream_dns: Vec<SocketAddr>,
    pub max_sessions: usize,
    pub max_streams_per_session: usize,
    pub max_udp_flows_per_session: usize,
    pub max_conns_per_ip_per_min: usize,
    /// Production MUST be `false` (strict SSRF protection). Only unit tests set `true`.
    pub allow_loopback_for_tests: bool,
}

impl fmt::Debug for FreedomServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FreedomServerConfig")
            .field("bind_addr", &self.bind_addr)
            .field("extra_bind_addrs", &self.extra_bind_addrs)
            .field("trojan_bind_addrs", &self.trojan_bind_addrs)
            .field("private_key", &"[REDACTED]")
            .field("sid_prefix", &hex_encode(&self.sid[..2]))
            .field("multi_sid_enabled", &self.multi_sid.is_some())
            .field("upstream_dns", &self.upstream_dns)
            .field("max_sessions", &self.max_sessions)
            .field("max_streams_per_session", &self.max_streams_per_session)
            .field("allow_loopback_for_tests", &self.allow_loopback_for_tests)
            .finish()
    }
}

impl FreedomServerConfig {
    pub fn production(bind_addr: String, private_key: Zeroizing<[u8; 32]>, sid: [u8; 8]) -> Self {
        Self {
            bind_addr,
            extra_bind_addrs: Vec::new(),
            trojan_bind_addrs: Vec::new(),
            private_key,
            sid,
            multi_sid: None,
            upstream_dns: vec![
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53),
            ],
            max_sessions: 1024,
            max_streams_per_session: 512,
            max_udp_flows_per_session: 256,
            max_conns_per_ip_per_min: 120,
            allow_loopback_for_tests: false,
        }
    }
}

/// Builds a wire-valid RFC 8446 TLS 1.3 ClientHello record carrying the 80-byte
/// `freedom://` X25519+AEAD handshake inside `random` (32B), `legacy_session_id` (32B),
/// and X25519 `key_share` (16B + 16B CSPRNG padding), with a real SNI extension.
pub fn build_trojan_stealth_client_hello(hs: &[u8; HANDSHAKE_LEN], sni: &str) -> Vec<u8> {
    let sni_bytes = sni.trim().as_bytes();
    let sni_host = if sni_bytes.is_empty() || sni_bytes.len() > 253 {
        b"freedom.eaquel.blahaj.tr".as_slice()
    } else {
        sni_bytes
    };

    let mut exts = Vec::with_capacity(128 + sni_host.len());
    // 1. server_name (0x0000)
    let sni_entry_len = 1 + 2 + sni_host.len();
    let sni_list_len = sni_entry_len;
    let sni_ext_len = 2 + sni_list_len;
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&(sni_ext_len as u16).to_be_bytes());
    exts.extend_from_slice(&(sni_list_len as u16).to_be_bytes());
    exts.push(0x00); // host_name
    exts.extend_from_slice(&(sni_host.len() as u16).to_be_bytes());
    exts.extend_from_slice(sni_host);

    // 2. supported_versions (0x002b): TLS 1.3 (0x0304), TLS 1.2 (0x0303)
    exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03]);

    // 3. supported_groups (0x000a): x25519 (0x001d), secp256r1 (0x0017)
    exts.extend_from_slice(&[0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x17]);

    // 4. key_share (0x0033): X25519 (32 bytes = hs[64..80] || 16B CSPRNG)
    let mut pad16 = [0u8; 16];
    let _ = fill_csprng(&mut pad16);
    exts.extend_from_slice(&[0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20]);
    exts.extend_from_slice(&hs[64..80]);
    exts.extend_from_slice(&pad16);

    // ClientHello body
    let mut body = Vec::with_capacity(96 + exts.len());
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS 1.2
    body.extend_from_slice(&hs[0..32]); // random = ephemeral X25519 pubkey
    body.push(32); // legacy_session_id len = 32
    body.extend_from_slice(&hs[32..64]); // legacy_session_id = AEAD ciphertext[0..32]
    // Modern Chrome-like cipher suites
    let suites: [u8; 10] = [
        0x13, 0x01, // TLS_AES_128_GCM_SHA256
        0x13, 0x02, // TLS_AES_256_GCM_SHA384
        0x13, 0x03, // TLS_CHACHA20_POLY1305_SHA256
        0xc0, 0x2b, // ECDHE_ECDSA_AES_128_GCM
        0xc0, 0x2f, // ECDHE_RSA_AES_128_GCM
    ];
    body.extend_from_slice(&(suites.len() as u16).to_be_bytes());
    body.extend_from_slice(&suites);
    body.extend_from_slice(&[0x01, 0x00]); // compression_methods = [null]
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    // Handshake header (type 0x01 ClientHello + 24-bit len)
    let hs_len = body.len();
    let mut record = Vec::with_capacity(5 + 4 + hs_len);
    record.extend_from_slice(&[0x16, 0x03, 0x01]); // TLS Record: Handshake, legacy TLS 1.0
    record.extend_from_slice(&((4 + hs_len) as u16).to_be_bytes());
    record.push(0x01); // ClientHello
    record.push(((hs_len >> 16) & 0xff) as u8);
    record.push(((hs_len >> 8) & 0xff) as u8);
    record.push((hs_len & 0xff) as u8);
    record.extend_from_slice(&body);
    record
}

/// Extracts the 80-byte `freedom://` handshake from a Trojan-Stealth TLS 1.3 ClientHello body
/// (the payload immediately following the 5-byte TLS record header).
pub fn extract_trojan_stealth_handshake(payload: &[u8]) -> Option<[u8; HANDSHAKE_LEN]> {
    // 4-byte Handshake header + 2-byte version + 32-byte random + 1-byte sid_len + 32-byte sid
    if payload.len() < 4 + 2 + 32 + 1 + 32 + 2 {
        return None;
    }
    if payload[0] != 0x01 {
        return None;
    }
    let hs_len =
        ((payload[1] as usize) << 16) | ((payload[2] as usize) << 8) | (payload[3] as usize);
    if 4 + hs_len > payload.len() {
        return None;
    }
    let ch = &payload[4..4 + hs_len];
    if ch.len() < 2 + 32 + 1 {
        return None;
    }
    let mut pos = 2; // skip legacy_version
    let random = &ch[pos..pos + 32];
    pos += 32;
    let sid_len = usize::from(ch[pos]);
    pos += 1;
    if sid_len != 32 || pos + 32 > ch.len() {
        return None;
    }
    let sid_bytes = &ch[pos..pos + 32];
    pos += 32;
    if pos + 2 > ch.len() {
        return None;
    }
    let suites_len = u16::from_be_bytes([ch[pos], ch[pos + 1]]) as usize;
    pos += 2 + suites_len;
    if pos + 1 > ch.len() {
        return None;
    }
    let comp_len = usize::from(ch[pos]);
    pos += 1 + comp_len;
    if pos + 2 > ch.len() {
        return None;
    }
    let exts_len = u16::from_be_bytes([ch[pos], ch[pos + 1]]) as usize;
    pos += 2;
    if pos + exts_len > ch.len() {
        return None;
    }
    let mut epos = pos;
    let eend = pos + exts_len;
    let mut tail16: Option<&[u8]> = None;
    while epos + 4 <= eend {
        let etype = u16::from_be_bytes([ch[epos], ch[epos + 1]]);
        let elen = u16::from_be_bytes([ch[epos + 2], ch[epos + 3]]) as usize;
        epos += 4;
        if epos + elen > eend {
            return None;
        }
        if etype == 0x0033 && elen >= 2 + 2 + 2 + 16 {
            // key_share: 2B list_len + 2B group(0x001d) + 2B key_len(32) + 32B key
            let ks = &ch[epos..epos + elen];
            let klen = u16::from_be_bytes([ks[4], ks[5]]) as usize;
            if klen >= 16 && ks.len() >= 6 + 16 {
                tail16 = Some(&ks[6..22]);
                break;
            }
        }
        epos += elen;
    }
    let tail = tail16?;
    let mut out = [0u8; HANDSHAKE_LEN];
    out[0..32].copy_from_slice(random);
    out[32..64].copy_from_slice(sid_bytes);
    out[64..80].copy_from_slice(tail);
    Some(out)
}

/// Builds a wire-valid TLS 1.3 ServerHello + ChangeCipherSpec response for Trojan-Stealth.
fn build_trojan_stealth_server_hello(echo_session_id: &[u8; 32]) -> Vec<u8> {
    let mut srv_rand = [0u8; 32];
    let mut srv_ks = [0u8; 32];
    let _ = fill_csprng(&mut srv_rand);
    let _ = fill_csprng(&mut srv_ks);

    let mut exts = Vec::with_capacity(48);
    // supported_versions (0x002b): TLS 1.3 (0x0304)
    exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
    // key_share (0x0033): X25519 (0x001d) + 32B key
    exts.extend_from_slice(&[0x00, 0x33, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20]);
    exts.extend_from_slice(&srv_ks);

    let mut body = Vec::with_capacity(80 + exts.len());
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version
    body.extend_from_slice(&srv_rand);
    body.push(32);
    body.extend_from_slice(echo_session_id);
    body.extend_from_slice(&[0x13, 0x03, 0x00]); // TLS_CHACHA20_POLY1305_SHA256 + null comp
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let hs_len = body.len();
    let mut out = Vec::with_capacity(5 + 4 + hs_len + 6);
    out.extend_from_slice(&[0x16, 0x03, 0x03]);
    out.extend_from_slice(&((4 + hs_len) as u16).to_be_bytes());
    out.push(0x02); // ServerHello
    out.push(((hs_len >> 16) & 0xff) as u8);
    out.push(((hs_len >> 8) & 0xff) as u8);
    out.push((hs_len & 0xff) as u8);
    out.extend_from_slice(&body);
    // ChangeCipherSpec record (standard TLS 1.3 middlebox compatibility)
    out.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
    out
}

/// Decoy response returned on port 9928 when an unauthorized scanner/DPI prober connects.
fn write_trojan_decoy_response(stream: &mut TcpStream, is_tls_probe: bool) {
    if is_tls_probe {
        // Standard TLS 1.2/1.3 Fatal Alert: handshake_failure (40)
        let _ = stream.write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]);
    } else {
        let html = "<!doctype html><html><head><title>400 Bad Request</title></head>\
                    <body><center><h1>400 The plain HTTP request was sent to HTTPS port</h1></center>\
                    <hr><center>nginx</center></body></html>";
        let resp = format!(
            "HTTP/1.1 400 Bad Request\r\nServer: nginx\r\nContent-Type: text/html\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{}",
            html.len(),
            html
        );
        let _ = stream.write_all(resp.as_bytes());
    }
    let _ = stream.flush();
}

#[derive(Debug, Default)]
struct IpRateLimiter {
    hits: HashMap<IpAddr, VecDeque<Instant>>,
}

impl IpRateLimiter {
    fn allow(&mut self, ip: IpAddr, max_per_min: usize) -> bool {
        if max_per_min == 0 {
            return true;
        }
        let now = Instant::now();
        let window = Duration::from_secs(60);
        if self.hits.len() > 2048 {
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

#[derive(Debug, Default)]
pub struct FreedomServerStats {
    pub accepted_conns: AtomicU64,
    pub active_sessions: AtomicU64,
    pub rejected_auth: AtomicU64,
    pub rejected_rate_limit: AtomicU64,
    pub blocked_ssrf: AtomicU64,
    pub tcp_streams_opened: AtomicU64,
    pub udp_datagrams_relayed: AtomicU64,
    pub dns_queries_resolved: AtomicU64,
    pub trojan_stealth_sessions: AtomicU64,
    pub trojan_decoy_served: AtomicU64,
}

#[derive(Debug)]
pub struct FreedomServer {
    local_addr: SocketAddr,
    extra_addrs: Vec<SocketAddr>,
    trojan_addrs: Vec<SocketAddr>,
    stop: Arc<AtomicBool>,
    stats: Arc<FreedomServerStats>,
    handles: Vec<JoinHandle<()>>,
}

impl FreedomServer {
    pub fn start(cfg: FreedomServerConfig) -> io::Result<Self> {
        let primary = TcpListener::bind(&cfg.bind_addr)?;
        primary.set_nonblocking(true)?;
        let local_addr = primary.local_addr()?;

        let mut listeners: Vec<(TcpListener, bool)> = vec![(primary, false)];
        let mut extra_addrs = Vec::new();
        for addr in &cfg.extra_bind_addrs {
            if let Ok(l) = TcpListener::bind(addr) {
                let _ = l.set_nonblocking(true);
                if let Ok(sa) = l.local_addr() {
                    extra_addrs.push(sa);
                }
                listeners.push((l, false));
            }
        }
        let mut trojan_addrs = Vec::new();
        for addr in &cfg.trojan_bind_addrs {
            if let Ok(l) = TcpListener::bind(addr) {
                let _ = l.set_nonblocking(true);
                if let Ok(sa) = l.local_addr() {
                    trojan_addrs.push(sa);
                }
                listeners.push((l, true));
            }
        }

        let stop = Arc::new(AtomicBool::new(false));
        let stats = Arc::new(FreedomServerStats::default());
        let replay = Arc::new(Mutex::new(ReplayCache::new()));
        let rate_limiter = Arc::new(Mutex::new(IpRateLimiter::default()));
        let cfg_arc = Arc::new(cfg);

        let mut handles = Vec::with_capacity(listeners.len());
        for (idx, (listener, is_trojan)) in listeners.into_iter().enumerate() {
            let stop_c = Arc::clone(&stop);
            let stats_c = Arc::clone(&stats);
            let replay_c = Arc::clone(&replay);
            let rl_c = Arc::clone(&rate_limiter);
            let cfg_c = Arc::clone(&cfg_arc);
            let handle = thread::Builder::new()
                .name(format!(
                    "freedom-srv-{}-{idx}",
                    if is_trojan { "trojan" } else { "aead" }
                ))
                .spawn(move || {
                    while !stop_c.load(Ordering::Relaxed) {
                        match listener.accept() {
                            Ok((stream, peer)) => {
                                stats_c.accepted_conns.fetch_add(1, Ordering::Relaxed);
                                let allowed = {
                                    let mut rl = rl_c.lock().unwrap_or_else(|e| e.into_inner());
                                    rl.allow(peer.ip(), cfg_c.max_conns_per_ip_per_min)
                                };
                                if !allowed {
                                    stats_c.rejected_rate_limit.fetch_add(1, Ordering::Relaxed);
                                    drop(stream);
                                    continue;
                                }
                                if stats_c.active_sessions.load(Ordering::Relaxed) as usize
                                    >= cfg_c.max_sessions
                                {
                                    drop(stream);
                                    continue;
                                }
                                let c = Arc::clone(&cfg_c);
                                let rep = Arc::clone(&replay_c);
                                let st = Arc::clone(&stats_c);
                                let stp = Arc::clone(&stop_c);
                                let _ = thread::Builder::new()
                                    .name("freedom-srv-sess".to_owned())
                                    .stack_size(256 * 1024)
                                    .spawn(move || {
                                        serve_client_session(stream, c, rep, st, stp, is_trojan);
                                    });
                            }
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                                thread::sleep(Duration::from_millis(6));
                            }
                            Err(_) => break,
                        }
                    }
                })?;
            handles.push(handle);
        }
        Ok(Self {
            local_addr,
            extra_addrs,
            trojan_addrs,
            stop,
            stats,
            handles,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn extra_addrs(&self) -> &[SocketAddr] {
        &self.extra_addrs
    }

    pub fn trojan_addrs(&self) -> &[SocketAddr] {
        &self.trojan_addrs
    }

    pub fn stats(&self) -> &Arc<FreedomServerStats> {
        &self.stats
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        for h in self.handles.drain(..) {
            let _ = h.join();
        }
    }
}

impl Drop for FreedomServer {
    fn drop(&mut self) {
        self.stop();
    }
}

struct ServerTx {
    writer: TcpStream,
    tx: AeadHalf,
}

impl ServerTx {
    fn send_frame(&mut self, frame: &MuxFrame) -> io::Result<()> {
        let raw = frame.encode()?;
        self.tx.write_frame(&mut self.writer, &raw)?;
        Ok(())
    }
}

fn resolve_checked_target(
    addr: &MuxAddr,
    port: u16,
    allow_loopback: bool,
    stats: &FreedomServerStats,
) -> Option<SocketAddr> {
    if port == 0 {
        return None;
    }
    match addr {
        MuxAddr::V4(v4) => {
            let ip = IpAddr::V4(*v4);
            if !allow_loopback && is_forbidden_ssrf_ip(ip) {
                stats.blocked_ssrf.fetch_add(1, Ordering::Relaxed);
                return None;
            }
            Some(SocketAddr::new(ip, port))
        }
        MuxAddr::V6(v6) => {
            let ip = IpAddr::V6(*v6);
            if !allow_loopback && is_forbidden_ssrf_ip(ip) {
                stats.blocked_ssrf.fetch_add(1, Ordering::Relaxed);
                return None;
            }
            Some(SocketAddr::new(ip, port))
        }
        MuxAddr::Domain(host) => {
            if !allow_loopback && is_forbidden_ssrf_domain(host) {
                stats.blocked_ssrf.fetch_add(1, Ordering::Relaxed);
                return None;
            }
            let addrs: Vec<SocketAddr> = (host.as_str(), port).to_socket_addrs().ok()?.collect();
            if addrs.is_empty() {
                return None;
            }
            let mut preferred: Option<SocketAddr> = None;
            for sa in addrs {
                if !allow_loopback && is_forbidden_ssrf_ip(sa.ip()) {
                    stats.blocked_ssrf.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                if sa.is_ipv4() {
                    return Some(sa);
                }
                if preferred.is_none() {
                    preferred = Some(sa);
                }
            }
            preferred
        }
    }
}

fn query_upstream_dns(upstream: &[SocketAddr], wire: &[u8]) -> Option<Vec<u8>> {
    if wire.len() < 12 || wire.len() > 4096 {
        return None;
    }
    for &srv in upstream {
        let bind = if srv.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
        let Ok(sock) = UdpSocket::bind(bind) else {
            continue;
        };
        let _ = sock.set_read_timeout(Some(Duration::from_millis(2000)));
        let _ = sock.set_write_timeout(Some(Duration::from_millis(1000)));
        if sock.send_to(wire, srv).is_err() {
            continue;
        }
        let mut buf = [0u8; 4096];
        if let Ok((n, from)) = sock.recv_from(&mut buf)
            && from == srv
            && n >= 12
            && buf[0] == wire[0]
            && buf[1] == wire[1]
        {
            return Some(buf[..n].to_vec());
        }
    }
    None
}

fn serve_client_session(
    mut stream: TcpStream,
    cfg: Arc<FreedomServerConfig>,
    replay: Arc<Mutex<ReplayCache>>,
    stats: Arc<FreedomServerStats>,
    global_stop: Arc<AtomicBool>,
    is_trojan: bool,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT));
    let _ = stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT));

    let hs_wire = if is_trojan {
        let mut hdr = [0u8; 5];
        if stream.read_exact(&mut hdr).is_err() {
            stats.rejected_auth.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let looks_tls = hdr[0] == 0x16 && hdr[1] == 0x03;
        if !looks_tls {
            stats.trojan_decoy_served.fetch_add(1, Ordering::Relaxed);
            write_trojan_decoy_response(&mut stream, false);
            return;
        }
        let rec_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        if !(80..=4096).contains(&rec_len) {
            stats.trojan_decoy_served.fetch_add(1, Ordering::Relaxed);
            write_trojan_decoy_response(&mut stream, true);
            return;
        }
        let mut payload = vec![0u8; rec_len];
        if stream.read_exact(&mut payload).is_err() {
            stats.rejected_auth.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let Some(extracted) = extract_trojan_stealth_handshake(&payload) else {
            stats.trojan_decoy_served.fetch_add(1, Ordering::Relaxed);
            write_trojan_decoy_response(&mut stream, true);
            return;
        };
        extracted
    } else {
        let mut raw = [0u8; HANDSHAKE_LEN];
        if stream.read_exact(&mut raw).is_err() {
            stats.rejected_auth.fetch_add(1, Ordering::Relaxed);
            return;
        }
        raw
    };

    let Ok(((c2s_key, s2c_key), sid_guard)) = verify_server_handshake_multi(
        &hs_wire,
        &cfg.private_key,
        &cfg.sid,
        cfg.multi_sid.as_ref(),
        &replay,
    ) else {
        stats.rejected_auth.fetch_add(1, Ordering::Relaxed);
        if is_trojan {
            stats.trojan_decoy_served.fetch_add(1, Ordering::Relaxed);
            write_trojan_decoy_response(&mut stream, true);
        }
        return;
    };

    if is_trojan {
        let mut echo_sid = [0u8; 32];
        echo_sid.copy_from_slice(&hs_wire[32..64]);
        let sh = build_trojan_stealth_server_hello(&echo_sid);
        if stream.write_all(&sh).is_err() || stream.flush().is_err() {
            return;
        }
        stats.trojan_stealth_sessions.fetch_add(1, Ordering::Relaxed);
    }

    let session_max_streams = sid_guard
        .as_ref()
        .map_or(cfg.max_streams_per_session, |g| g.entitlement.max_streams);
    let session_max_udp_flows = sid_guard
        .as_ref()
        .map_or(cfg.max_udp_flows_per_session, |g| {
            g.entitlement.max_udp_flows
        });
    let session_adaptive_padding = sid_guard
        .as_ref()
        .is_some_and(|g| g.entitlement.adaptive_padding);

    stats.active_sessions.fetch_add(1, Ordering::Relaxed);
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(45)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    if let Some(ref g) = sid_guard
        && let Ok(evict_sock) = stream.try_clone()
    {
        g.bind_socket(evict_sock);
    }

    let Ok(writer_sock) = stream.try_clone() else {
        stats.active_sessions.fetch_sub(1, Ordering::Relaxed);
        return;
    };
    let mut rx = AeadHalf::new(c2s_key);
    let tx_shared = Arc::new(Mutex::new(ServerTx {
        writer: writer_sock,
        tx: AeadHalf::new(s2c_key),
    }));

    // Send encrypted server ACK + Vision-style random padding (16..48 B, or 48..176 B for Freedom Max)
    let mut pad_len_b = [0u8; 1];
    let _ = fill_csprng(&mut pad_len_b);
    let pad_sz = if session_adaptive_padding {
        48 + usize::from(pad_len_b[0] % 128)
    } else {
        16 + usize::from(pad_len_b[0] % 32)
    };
    let mut pad = vec![0u8; pad_sz];
    let _ = fill_csprng(&mut pad);
    if tx_shared
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .send_frame(&MuxFrame::Padding(pad))
        .is_err()
    {
        stats.active_sessions.fetch_sub(1, Ordering::Relaxed);
        return;
    }

    let sess_stop = sid_guard.as_ref().map_or_else(|| Arc::new(AtomicBool::new(false)), |g| Arc::clone(&g.stop_flag));
    let tcp_streams: Arc<Mutex<HashMap<u32, TcpStream>>> = Arc::new(Mutex::new(HashMap::new()));
    let udp_flows: Arc<Mutex<HashMap<u32, Arc<UdpSocket>>>> = Arc::new(Mutex::new(HashMap::new()));
    let mut frame_counter: u64 = 0;

    while !global_stop.load(Ordering::Relaxed) && !sess_stop.load(Ordering::Relaxed) {
        let raw = match rx.read_frame(&mut stream) {
            Ok(Some(f)) => f,
            Ok(None) => break,
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                // Live revocation / expiry check for multi-user subscribers
                if let (Some(reg), Some(g)) = (&cfg.multi_sid, &sid_guard)
                    && !reg.is_still_authorized(&g.entitlement.sid)
                {
                    break;
                }
                // Send keepalive padding; if dead, exit loop.
                let ka_len = if session_adaptive_padding { 32 } else { 8 };
                if tx_shared
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .send_frame(&MuxFrame::Padding(vec![0u8; ka_len]))
                    .is_err()
                {
                    break;
                }
                continue;
            }
            Err(_) => break,
        };
        let Some(frame) = MuxFrame::decode(&raw) else {
            break;
        };
        frame_counter = frame_counter.wrapping_add(1);
        // Freedom Max traffic-analysis resistance: emit periodic random-size padding frames
        if session_adaptive_padding && frame_counter.is_multiple_of(16) {
            let mut rb = [0u8; 1];
            let _ = fill_csprng(&mut rb);
            let mut noise = vec![0u8; 32 + usize::from(rb[0] % 160)];
            let _ = fill_csprng(&mut noise);
            let _ = tx_shared
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .send_frame(&MuxFrame::Padding(noise));
        }
        match frame {
            MuxFrame::Padding(_) => {}
            MuxFrame::TcpOpen {
                stream_id,
                addr,
                port,
            } => {
                let current_count = tcp_streams.lock().unwrap_or_else(|e| e.into_inner()).len();
                if current_count >= session_max_streams {
                    let _ = tx_shared
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .send_frame(&MuxFrame::TcpOpenAck {
                            stream_id,
                            ok: false,
                        });
                    continue;
                }
                let tx_c = Arc::clone(&tx_shared);
                let streams_c = Arc::clone(&tcp_streams);
                let stop_c = Arc::clone(&sess_stop);
                let cfg_c = Arc::clone(&cfg);
                let stats_c = Arc::clone(&stats);
                let _ = thread::Builder::new()
                    .name("freedom-srv-tcp".to_owned())
                    .spawn(move || {
                        let Some(target) = resolve_checked_target(
                            &addr,
                            port,
                            cfg_c.allow_loopback_for_tests,
                            &stats_c,
                        ) else {
                            let _ = tx_c.lock().unwrap_or_else(|e| e.into_inner()).send_frame(
                                &MuxFrame::TcpOpenAck {
                                    stream_id,
                                    ok: false,
                                },
                            );
                            return;
                        };
                        let Ok(mut up) =
                            TcpStream::connect_timeout(&target, Duration::from_secs(8))
                        else {
                            let _ = tx_c.lock().unwrap_or_else(|e| e.into_inner()).send_frame(
                                &MuxFrame::TcpOpenAck {
                                    stream_id,
                                    ok: false,
                                },
                            );
                            return;
                        };
                        let _ = up.set_nodelay(true);
                        let _ = up.set_read_timeout(Some(Duration::from_secs(90)));
                        let _ = up.set_write_timeout(Some(Duration::from_secs(30)));
                        let Ok(up_write) = up.try_clone() else {
                            return;
                        };
                        streams_c
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .insert(stream_id, up_write);
                        stats_c.tcp_streams_opened.fetch_add(1, Ordering::Relaxed);
                        if tx_c
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .send_frame(&MuxFrame::TcpOpenAck {
                                stream_id,
                                ok: true,
                            })
                            .is_err()
                        {
                            streams_c
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .remove(&stream_id);
                            return;
                        }
                        let mut buf = [0u8; 32_768];
                        while !stop_c.load(Ordering::Relaxed) {
                            match up.read(&mut buf) {
                                Ok(0) => break,
                                Ok(n) => {
                                    let f = MuxFrame::TcpData {
                                        stream_id,
                                        data: buf[..n].to_vec(),
                                    };
                                    if tx_c
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .send_frame(&f)
                                        .is_err()
                                    {
                                        break;
                                    }
                                }
                                Err(e)
                                    if e.kind() == io::ErrorKind::WouldBlock
                                        || e.kind() == io::ErrorKind::TimedOut =>
                                {
                                    continue;
                                }
                                Err(_) => break,
                            }
                        }
                        streams_c
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(&stream_id);
                        let _ = tx_c.lock().unwrap_or_else(|e| e.into_inner()).send_frame(
                            &MuxFrame::TcpClose {
                                stream_id,
                                reason: 0,
                            },
                        );
                    });
            }
            MuxFrame::TcpData { stream_id, data } => {
                let target_sock = tcp_streams
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&stream_id)
                    .and_then(|s| s.try_clone().ok());
                if let Some(mut s) = target_sock
                    && (s.write_all(&data).is_err() || s.flush().is_err())
                {
                    tcp_streams
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&stream_id);
                    let _ = tx_shared
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .send_frame(&MuxFrame::TcpClose {
                            stream_id,
                            reason: 1,
                        });
                }
            }
            MuxFrame::TcpClose { stream_id, .. } => {
                if let Some(s) = tcp_streams
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&stream_id)
                {
                    let _ = s.shutdown(Shutdown::Both);
                }
            }
            MuxFrame::UdpDatagram {
                flow_id,
                dst_addr,
                dst_port,
                payload,
            } => {
                let Some(target) = resolve_checked_target(
                    &dst_addr,
                    dst_port,
                    cfg.allow_loopback_for_tests,
                    &stats,
                ) else {
                    continue;
                };
                let sock = {
                    let mut map = udp_flows.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(existing) = map.get(&flow_id) {
                        Arc::clone(existing)
                    } else {
                        if map.len() >= session_max_udp_flows {
                            continue;
                        }
                        let bind = if target.is_ipv4() {
                            "0.0.0.0:0"
                        } else {
                            "[::]:0"
                        };
                        let Ok(raw_udp) = UdpSocket::bind(bind) else {
                            continue;
                        };
                        let _ = raw_udp.set_read_timeout(Some(Duration::from_secs(60)));
                        let arc_udp = Arc::new(raw_udp);
                        map.insert(flow_id, Arc::clone(&arc_udp));
                        let rx_udp = Arc::clone(&arc_udp);
                        let tx_c = Arc::clone(&tx_shared);
                        let flows_c = Arc::clone(&udp_flows);
                        let stop_c = Arc::clone(&sess_stop);
                        let stats_c = Arc::clone(&stats);
                        let _ = thread::Builder::new()
                            .name("freedom-srv-udp".to_owned())
                            .spawn(move || {
                                let mut buf = [0u8; 8192];
                                while !stop_c.load(Ordering::Relaxed) {
                                    match rx_udp.recv_from(&mut buf) {
                                        Ok((n, src)) => {
                                            let src_addr = match src.ip() {
                                                IpAddr::V4(v4) => MuxAddr::V4(v4),
                                                IpAddr::V6(v6) => MuxAddr::V6(v6),
                                            };
                                            let f = MuxFrame::UdpDatagram {
                                                flow_id,
                                                dst_addr: src_addr,
                                                dst_port: src.port(),
                                                payload: buf[..n].to_vec(),
                                            };
                                            stats_c
                                                .udp_datagrams_relayed
                                                .fetch_add(1, Ordering::Relaxed);
                                            if tx_c
                                                .lock()
                                                .unwrap_or_else(|e| e.into_inner())
                                                .send_frame(&f)
                                                .is_err()
                                            {
                                                break;
                                            }
                                        }
                                        Err(_) => break,
                                    }
                                }
                                flows_c
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .remove(&flow_id);
                            });
                        arc_udp
                    }
                };
                if sock.send_to(&payload, target).is_ok() {
                    stats.udp_datagrams_relayed.fetch_add(1, Ordering::Relaxed);
                }
            }
            MuxFrame::DnsQuery { req_id, wire } => {
                let tx_c = Arc::clone(&tx_shared);
                let up_dns = cfg.upstream_dns.clone();
                let stats_c = Arc::clone(&stats);
                let _ = thread::Builder::new()
                    .name("freedom-srv-dns".to_owned())
                    .spawn(move || {
                        if let Some(reply) = query_upstream_dns(&up_dns, &wire) {
                            stats_c.dns_queries_resolved.fetch_add(1, Ordering::Relaxed);
                            let _ = tx_c.lock().unwrap_or_else(|e| e.into_inner()).send_frame(
                                &MuxFrame::DnsReply {
                                    req_id,
                                    wire: reply,
                                },
                            );
                        }
                    });
            }
            MuxFrame::DnsReply { .. } | MuxFrame::TcpOpenAck { .. } => {}
        }
    }

    sess_stop.store(true, Ordering::Relaxed);
    for (_, s) in tcp_streams
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .drain()
    {
        let _ = s.shutdown(Shutdown::Both);
    }
    udp_flows.lock().unwrap_or_else(|e| e.into_inner()).clear();
    stats.active_sessions.fetch_sub(1, Ordering::Relaxed);
}

// ==================================================================================
// CLIENT MULTIPLEXER (`FreedomMuxClient`) — SINGLE PERSISTENT TCP/9929 SESSION
// ==================================================================================

pub type CustomDialer = Arc<dyn Fn(SocketAddr) -> io::Result<TcpStream> + Send + Sync>;

struct ActiveMuxWriter {
    sock: TcpStream,
    tx: AeadHalf,
}

#[derive(Default)]
struct MuxClientState {
    writer: Option<ActiveMuxWriter>,
    tcp_acks: HashMap<u32, mpsc::Sender<bool>>,
    tcp_rx: HashMap<u32, mpsc::Sender<Option<Vec<u8>>>>,
    udp_rx: HashMap<u32, mpsc::Sender<(MuxAddr, u16, Vec<u8>)>>,
    dns_waiters: HashMap<u16, mpsc::Sender<Vec<u8>>>,
}

pub struct FreedomMuxClient {
    uri: FreedomUri,
    dialer: Option<CustomDialer>,
    stop: Arc<AtomicBool>,
    connected: Arc<AtomicBool>,
    fail_closed: Arc<AtomicBool>,
    rtt_ms: Arc<AtomicU64>,
    bytes_tx: Arc<AtomicU64>,
    bytes_rx: Arc<AtomicU64>,
    next_stream_id: AtomicU32,
    next_dns_id: AtomicU16,
    state: Arc<Mutex<MuxClientState>>,
    conn_notify: Arc<(Mutex<u64>, Condvar)>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl fmt::Debug for FreedomMuxClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FreedomMuxClient")
            .field("uri", &self.uri)
            .field("connected", &self.connected.load(Ordering::Relaxed))
            .field("fail_closed", &self.fail_closed.load(Ordering::Relaxed))
            .field("rtt_ms", &self.rtt_ms.load(Ordering::Relaxed))
            .finish()
    }
}

impl FreedomMuxClient {
    pub fn start(uri: FreedomUri, dialer: Option<CustomDialer>) -> Arc<Self> {
        let client = Arc::new(Self {
            uri,
            dialer,
            stop: Arc::new(AtomicBool::new(false)),
            connected: Arc::new(AtomicBool::new(false)),
            fail_closed: Arc::new(AtomicBool::new(false)),
            rtt_ms: Arc::new(AtomicU64::new(0)),
            bytes_tx: Arc::new(AtomicU64::new(0)),
            bytes_rx: Arc::new(AtomicU64::new(0)),
            next_stream_id: AtomicU32::new(1),
            next_dns_id: AtomicU16::new(1),
            state: Arc::new(Mutex::new(MuxClientState::default())),
            conn_notify: Arc::new((Mutex::new(0), Condvar::new())),
            worker: Mutex::new(None),
        });
        let c = Arc::clone(&client);
        let handle = thread::Builder::new()
            .name("freedom-mux-cli".to_owned())
            .spawn(move || c.connection_loop())
            .ok();
        *client.worker.lock().unwrap_or_else(|e| e.into_inner()) = handle;
        client
    }

    pub fn uri(&self) -> &FreedomUri {
        &self.uri
    }

    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::Relaxed)
    }

    pub fn is_fail_closed(&self) -> bool {
        self.fail_closed.load(Ordering::Relaxed)
    }

    pub fn rtt_ms(&self) -> u64 {
        self.rtt_ms.load(Ordering::Relaxed)
    }

    pub fn bytes_tx(&self) -> u64 {
        self.bytes_tx.load(Ordering::Relaxed)
    }

    pub fn bytes_rx(&self) -> u64 {
        self.bytes_rx.load(Ordering::Relaxed)
    }

    pub fn wait_connected(&self, timeout: Duration) -> bool {
        if self.is_connected() {
            return true;
        }
        let deadline = Instant::now() + timeout;
        let (lock, cv) = &*self.conn_notify;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        while !self.is_connected() && !self.stop.load(Ordering::Relaxed) {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let (g, _) = cv
                .wait_timeout(guard, deadline - now)
                .unwrap_or_else(|e| e.into_inner());
            guard = g;
        }
        self.is_connected()
    }

    fn resolve_server_addr(&self) -> io::Result<SocketAddr> {
        if let Ok(ip) = self.uri.host.parse::<IpAddr>() {
            // Zero local DNS lookup when IP literal!
            return Ok(SocketAddr::new(ip, self.uri.port));
        }
        (self.uri.host.as_str(), self.uri.port)
            .to_socket_addrs()?
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "relay host not resolved"))
    }

    fn dial_raw(&self) -> io::Result<TcpStream> {
        let addr = self.resolve_server_addr()?;
        let s = if let Some(ref d) = self.dialer {
            d(addr)?
        } else {
            TcpStream::connect_timeout(&addr, Duration::from_secs(5))?
        };
        let _ = s.set_nonblocking(false);
        let _ = s.set_nodelay(true);
        Ok(s)
    }

    fn send_frame(&self, frame: &MuxFrame) -> io::Result<()> {
        let raw = frame.encode()?;
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(ref mut w) = st.writer else {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "freedom:// relay disconnected",
            ));
        };
        let written = w.tx.write_frame(&mut w.sock, &raw)?;
        self.bytes_tx.fetch_add(written as u64, Ordering::Relaxed);
        Ok(())
    }

    fn teardown_session(&self) {
        self.connected.store(false, Ordering::Relaxed);
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(w) = st.writer.take() {
            let _ = w.sock.shutdown(Shutdown::Both);
        }
        for (_, tx) in st.tcp_acks.drain() {
            let _ = tx.send(false);
        }
        for (_, tx) in st.tcp_rx.drain() {
            let _ = tx.send(None);
        }
        st.dns_waiters.clear();
    }

    fn connection_loop(&self) {
        let mut backoff_ms = 250u64;
        while !self.stop.load(Ordering::Relaxed) {
            let t0 = Instant::now();
            let conn_res: io::Result<(TcpStream, AeadHalf, AeadHalf)> = (|| {
                let mut sock = self.dial_raw()?;
                let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = sock.set_write_timeout(Some(Duration::from_secs(5)));
                let (hs, c2s, s2c) =
                    build_client_handshake(&self.uri.server_pubkey, &self.uri.sid)?;
                if self.uri.stealth_tls {
                    let sni = self
                        .uri
                        .sni
                        .as_deref()
                        .unwrap_or("freedom.eaquel.blahaj.tr");
                    let ch = build_trojan_stealth_client_hello(&hs, sni);
                    sock.write_all(&ch)?;
                    sock.flush()?;
                    // Consume ServerHello TLS record + ChangeCipherSpec record
                    for _ in 0..2 {
                        let mut hdr = [0u8; 5];
                        sock.read_exact(&mut hdr)?;
                        let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
                        if len > 4096 {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "trojan-tls server hello oversized",
                            ));
                        }
                        let mut discard = vec![0u8; len];
                        sock.read_exact(&mut discard)?;
                    }
                } else {
                    sock.write_all(&hs)?;
                    sock.flush()?;
                }
                let mut tx = AeadHalf::new(c2s);
                let mut rx = AeadHalf::new(s2c);
                // Vision-style random initial padding frame
                let mut r_b = [0u8; 1];
                let _ = fill_csprng(&mut r_b);
                let mut pad = vec![0u8; 32 + usize::from(r_b[0] % 96)];
                let _ = fill_csprng(&mut pad);
                let pad_raw = MuxFrame::Padding(pad).encode()?;
                let _ = tx.write_frame(&mut sock, &pad_raw)?;
                // Verify server encrypted ACK frame
                let ack = rx.read_frame(&mut sock)?.ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "server rejected freedom:// handshake",
                    )
                })?;
                if MuxFrame::decode(&ack).is_none() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid server ack frame",
                    ));
                }
                Ok((sock, tx, rx))
            })();

            match conn_res {
                Ok((mut read_sock, tx, mut rx)) => {
                    let hs_ms = (t0.elapsed().as_millis() as u64).max(1);
                    self.rtt_ms.store(hs_ms, Ordering::Relaxed);
                    let _ = read_sock.set_read_timeout(Some(Duration::from_secs(15)));
                    let _ = read_sock.set_write_timeout(Some(Duration::from_secs(15)));
                    let Ok(write_sock) = read_sock.try_clone() else {
                        continue;
                    };
                    {
                        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                        st.writer = Some(ActiveMuxWriter {
                            sock: write_sock,
                            tx,
                        });
                    }
                    self.connected.store(true, Ordering::Relaxed);
                    self.fail_closed.store(false, Ordering::Relaxed);
                    backoff_ms = 250;
                    {
                        let (lock, cv) = &*self.conn_notify;
                        let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
                        *g = g.wrapping_add(1);
                        cv.notify_all();
                    }

                    while !self.stop.load(Ordering::Relaxed) {
                        match rx.read_frame(&mut read_sock) {
                            Ok(Some(raw)) => {
                                self.bytes_rx.fetch_add(raw.len() as u64, Ordering::Relaxed);
                                let Some(frame) = MuxFrame::decode(&raw) else {
                                    break;
                                };
                                self.dispatch_server_frame(frame);
                            }
                            Ok(None) => break,
                            Err(e)
                                if e.kind() == io::ErrorKind::WouldBlock
                                    || e.kind() == io::ErrorKind::TimedOut =>
                            {
                                if self.send_frame(&MuxFrame::Padding(vec![0u8; 8])).is_err() {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    self.teardown_session();
                    if !self.stop.load(Ordering::Relaxed) {
                        self.fail_closed.store(true, Ordering::Relaxed);
                    }
                }
                Err(_) => {
                    self.connected.store(false, Ordering::Relaxed);
                    self.fail_closed.store(true, Ordering::Relaxed);
                }
            }

            let sleep_until = Instant::now() + Duration::from_millis(backoff_ms);
            backoff_ms = (backoff_ms * 2).min(4_000);
            while !self.stop.load(Ordering::Relaxed) && Instant::now() < sleep_until {
                thread::sleep(Duration::from_millis(25));
            }
        }
        self.teardown_session();
    }

    fn dispatch_server_frame(&self, frame: MuxFrame) {
        match frame {
            MuxFrame::TcpOpenAck { stream_id, ok } => {
                let tx = self
                    .state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .tcp_acks
                    .remove(&stream_id);
                if let Some(ch) = tx {
                    let _ = ch.send(ok);
                }
            }
            MuxFrame::TcpData { stream_id, data } => {
                let tx = self
                    .state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .tcp_rx
                    .get(&stream_id)
                    .cloned();
                if let Some(ch) = tx {
                    let _ = ch.send(Some(data));
                }
            }
            MuxFrame::TcpClose { stream_id, .. } => {
                let tx = self
                    .state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .tcp_rx
                    .remove(&stream_id);
                if let Some(ch) = tx {
                    let _ = ch.send(None);
                }
            }
            MuxFrame::UdpDatagram {
                flow_id,
                dst_addr,
                dst_port,
                payload,
            } => {
                let tx = self
                    .state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .udp_rx
                    .get(&flow_id)
                    .cloned();
                if let Some(ch) = tx {
                    let _ = ch.send((dst_addr, dst_port, payload));
                }
            }
            MuxFrame::DnsReply { req_id, wire } => {
                let tx = self
                    .state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .dns_waiters
                    .remove(&req_id);
                if let Some(ch) = tx {
                    let _ = ch.send(wire);
                }
            }
            MuxFrame::Padding(_) | MuxFrame::TcpOpen { .. } | MuxFrame::DnsQuery { .. } => {}
        }
    }

    pub fn open_tcp(
        self: &Arc<Self>,
        addr: MuxAddr,
        port: u16,
        timeout: Duration,
    ) -> io::Result<FreedomMuxTcpStream> {
        if !self.wait_connected(timeout.min(Duration::from_secs(3))) {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "freedom:// relay not connected",
            ));
        }
        let stream_id = self.next_stream_id.fetch_add(1, Ordering::Relaxed);
        let (ack_tx, ack_rx) = mpsc::channel();
        let (data_tx, data_rx) = mpsc::channel();
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.tcp_acks.insert(stream_id, ack_tx);
            st.tcp_rx.insert(stream_id, data_tx);
        }
        if let Err(e) = self.send_frame(&MuxFrame::TcpOpen {
            stream_id,
            addr,
            port,
        }) {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.tcp_acks.remove(&stream_id);
            st.tcp_rx.remove(&stream_id);
            return Err(e);
        }
        match ack_rx.recv_timeout(timeout) {
            Ok(true) => Ok(FreedomMuxTcpStream {
                client: Arc::clone(self),
                stream_id,
                rx: data_rx,
                buf: Vec::new(),
                pos: 0,
                closed: false,
            }),
            Ok(false) => {
                self.state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .tcp_rx
                    .remove(&stream_id);
                Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "freedom:// target refused or blocked by SSRF policy",
                ))
            }
            Err(_) => {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                st.tcp_acks.remove(&stream_id);
                st.tcp_rx.remove(&stream_id);
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "freedom:// TCP open timed out",
                ))
            }
        }
    }

    pub fn register_udp_flow(&self, flow_id: u32) -> mpsc::Receiver<(MuxAddr, u16, Vec<u8>)> {
        let (tx, rx) = mpsc::channel();
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .udp_rx
            .insert(flow_id, tx);
        rx
    }

    pub fn unregister_udp_flow(&self, flow_id: u32) {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .udp_rx
            .remove(&flow_id);
    }

    pub fn send_udp(
        &self,
        flow_id: u32,
        dst_addr: MuxAddr,
        dst_port: u16,
        payload: Vec<u8>,
    ) -> io::Result<()> {
        self.send_frame(&MuxFrame::UdpDatagram {
            flow_id,
            dst_addr,
            dst_port,
            payload,
        })
    }

    pub fn query_dns(&self, dns_wire: &[u8], timeout: Duration) -> io::Result<Vec<u8>> {
        if !self.wait_connected(timeout.min(Duration::from_secs(2))) {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "freedom:// relay not connected for DNS",
            ));
        }
        let req_id = self.next_dns_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel();
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .dns_waiters
            .insert(req_id, tx);
        if let Err(e) = self.send_frame(&MuxFrame::DnsQuery {
            req_id,
            wire: dns_wire.to_vec(),
        }) {
            self.state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .dns_waiters
                .remove(&req_id);
            return Err(e);
        }
        match rx.recv_timeout(timeout) {
            Ok(reply) => Ok(reply),
            Err(_) => {
                self.state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .dns_waiters
                    .remove(&req_id);
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "freedom:// remote DNS timed out",
                ))
            }
        }
    }

    pub fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
        self.teardown_session();
        let (lock, cv) = &*self.conn_notify;
        let _g = lock.lock().unwrap_or_else(|e| e.into_inner());
        cv.notify_all();
        if let Some(h) = self.worker.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = h.join();
        }
    }
}

/// Multiplexed TCP stream inside a persistent `FreedomMuxClient` session.
pub struct FreedomMuxTcpStream {
    client: Arc<FreedomMuxClient>,
    stream_id: u32,
    rx: mpsc::Receiver<Option<Vec<u8>>>,
    buf: Vec<u8>,
    pos: usize,
    closed: bool,
}

impl fmt::Debug for FreedomMuxTcpStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FreedomMuxTcpStream")
            .field("stream_id", &self.stream_id)
            .field("closed", &self.closed)
            .finish()
    }
}

impl FreedomMuxTcpStream {
    pub fn stream_id(&self) -> u32 {
        self.stream_id
    }

    pub fn write_chunk(&self, data: &[u8]) -> io::Result<()> {
        for chunk in data.chunks(32_768) {
            self.client.send_frame(&MuxFrame::TcpData {
                stream_id: self.stream_id,
                data: chunk.to_vec(),
            })?;
        }
        Ok(())
    }

    pub fn clone_writer(&self) -> FreedomMuxTcpWriter {
        FreedomMuxTcpWriter {
            client: Arc::clone(&self.client),
            stream_id: self.stream_id,
        }
    }
}

#[derive(Clone, Debug)]
pub struct FreedomMuxTcpWriter {
    client: Arc<FreedomMuxClient>,
    stream_id: u32,
}

impl FreedomMuxTcpWriter {
    pub fn write_all_chunks(&self, data: &[u8]) -> io::Result<()> {
        for chunk in data.chunks(32_768) {
            self.client.send_frame(&MuxFrame::TcpData {
                stream_id: self.stream_id,
                data: chunk.to_vec(),
            })?;
        }
        Ok(())
    }

    pub fn close_stream(&self) {
        let _ = self.client.send_frame(&MuxFrame::TcpClose {
            stream_id: self.stream_id,
            reason: 0,
        });
    }
}

impl Read for FreedomMuxTcpStream {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.closed {
            return Ok(0);
        }
        while self.pos >= self.buf.len() {
            match self.rx.recv() {
                Ok(Some(chunk)) if chunk.is_empty() => continue,
                Ok(Some(chunk)) => {
                    self.buf = chunk;
                    self.pos = 0;
                }
                Ok(None) | Err(_) => {
                    self.closed = true;
                    return Ok(0);
                }
            }
        }
        let take = (self.buf.len() - self.pos).min(out.len());
        out[..take].copy_from_slice(&self.buf[self.pos..self.pos + take]);
        self.pos += take;
        Ok(take)
    }
}

impl Write for FreedomMuxTcpStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write_chunk(buf)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for FreedomMuxTcpStream {
    fn drop(&mut self) {
        self.client
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .tcp_rx
            .remove(&self.stream_id);
        let _ = self.client.send_frame(&MuxFrame::TcpClose {
            stream_id: self.stream_id,
            reason: 0,
        });
    }
}

// ==================================================================================
// LOCAL HTTP + SOCKS5 (TCP & UDP ASSOCIATE) BRIDGE OVER ONE `FreedomMuxClient`
// ==================================================================================

/// Loopback proxy bridge (`127.0.0.1:<port>`) accepting both HTTP CONNECT / HTTP proxy AND
/// SOCKS5 (TCP `CMD=0x01` + UDP ASSOCIATE `CMD=0x03`), multiplexing every connection through ONE
/// persistent `FreedomMuxClient` (`freedom://` over TCP/9929).
pub struct FreedomLocalBridge {
    local_addr: SocketAddr,
    mux: Arc<FreedomMuxClient>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl fmt::Debug for FreedomLocalBridge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FreedomLocalBridge")
            .field("local_addr", &self.local_addr)
            .field("mux", &self.mux)
            .finish()
    }
}

impl FreedomLocalBridge {
    pub fn start(bind_port: u16, mux: Arc<FreedomMuxClient>) -> io::Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", bind_port))?;
        listener.set_nonblocking(true)?;
        let local_addr = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let flow_c = Arc::new(AtomicU32::new(1));

        let stop_c = Arc::clone(&stop);
        let mux_c = Arc::clone(&mux);
        let handle = thread::Builder::new()
            .name("freedom-local-bridge".to_owned())
            .spawn(move || {
                while !stop_c.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((sock, _)) => {
                            let m = Arc::clone(&mux_c);
                            let f = Arc::clone(&flow_c);
                            let s = Arc::clone(&stop_c);
                            let _ = thread::Builder::new()
                                .name("freedom-bridge-conn".to_owned())
                                .spawn(move || {
                                    handle_bridge_client(sock, m, f, s);
                                });
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(6));
                        }
                        // Keep serving after a failed accept: Windows' proxy setting points here.
                        Err(_) => thread::sleep(Duration::from_millis(20)),
                    }
                }
            })?;
        Ok(Self {
            local_addr,
            mux,
            stop,
            handle: Some(handle),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn mux(&self) -> &Arc<FreedomMuxClient> {
        &self.mux
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for FreedomLocalBridge {
    fn drop(&mut self) {
        self.stop();
    }
}

fn handle_bridge_client(
    mut sock: TcpStream,
    mux: Arc<FreedomMuxClient>,
    next_udp_flow: Arc<AtomicU32>,
    stop: Arc<AtomicBool>,
) {
    let _ = sock.set_nonblocking(false);
    let _ = sock.set_nodelay(true);
    let _ = sock.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = sock.set_write_timeout(Some(Duration::from_secs(30)));

    let mut first = [0u8; 1];
    if sock.read_exact(&mut first).is_err() {
        return;
    }
    if first[0] == 0x05 {
        handle_socks5_bridge(sock, mux, next_udp_flow, stop);
    } else {
        handle_http_bridge(sock, first[0], mux);
    }
}

fn handle_socks5_bridge(
    mut sock: TcpStream,
    mux: Arc<FreedomMuxClient>,
    next_udp_flow: Arc<AtomicU32>,
    stop: Arc<AtomicBool>,
) {
    let mut n_methods = [0u8; 1];
    if sock.read_exact(&mut n_methods).is_err() {
        return;
    }
    let mut methods = vec![0u8; usize::from(n_methods[0])];
    if sock.read_exact(&mut methods).is_err() {
        return;
    }
    if sock.write_all(&[0x05, 0x00]).is_err() {
        return;
    }

    let mut hdr = [0u8; 4];
    if sock.read_exact(&mut hdr).is_err() || hdr[0] != 0x05 {
        return;
    }
    let cmd = hdr[1];
    let dst_addr = match hdr[3] {
        0x01 => {
            let mut b = [0u8; 4];
            if sock.read_exact(&mut b).is_err() {
                return;
            }
            MuxAddr::V4(Ipv4Addr::from(b))
        }
        0x04 => {
            let mut b = [0u8; 16];
            if sock.read_exact(&mut b).is_err() {
                return;
            }
            MuxAddr::V6(Ipv6Addr::from(b))
        }
        0x03 => {
            let mut lb = [0u8; 1];
            if sock.read_exact(&mut lb).is_err() {
                return;
            }
            let mut db = vec![0u8; usize::from(lb[0])];
            if sock.read_exact(&mut db).is_err() {
                return;
            }
            let Ok(s) = String::from_utf8(db) else {
                return;
            };
            MuxAddr::Domain(s)
        }
        _ => return,
    };
    let mut pb = [0u8; 2];
    if sock.read_exact(&mut pb).is_err() {
        return;
    }
    let dst_port = u16::from_be_bytes(pb);

    if cmd == 0x03 {
        // SOCKS5 UDP ASSOCIATE -> multiplex UDP datagrams over persistent freedom:// TCP/9929!
        let Ok(local_udp) = UdpSocket::bind("127.0.0.1:0") else {
            let _ = sock.write_all(&[0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
            return;
        };
        let Ok(udp_addr) = local_udp.local_addr() else {
            return;
        };
        let up = udp_addr.port().to_be_bytes();
        if sock
            .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, up[0], up[1]])
            .is_err()
        {
            return;
        }
        let flow_id = next_udp_flow.fetch_add(1, Ordering::Relaxed);
        let rx = mux.register_udp_flow(flow_id);
        let _ = local_udp.set_read_timeout(Some(Duration::from_millis(250)));
        let udp_closed = Arc::new(AtomicBool::new(false));
        let client_udp: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));

        let udp_tx_sock = match local_udp.try_clone() {
            Ok(s) => s,
            Err(_) => {
                mux.unregister_udp_flow(flow_id);
                return;
            }
        };
        let cli_udp_c = Arc::clone(&client_udp);
        let closed_c = Arc::clone(&udp_closed);
        let stop_c = Arc::clone(&stop);
        let rx_thread = thread::spawn(move || {
            while !closed_c.load(Ordering::Relaxed) && !stop_c.load(Ordering::Relaxed) {
                match rx.recv_timeout(Duration::from_millis(200)) {
                    Ok((src_addr, src_port, payload)) => {
                        let dst = *cli_udp_c.lock().unwrap_or_else(|e| e.into_inner());
                        if let Some(target) = dst {
                            let mut pkt = Vec::with_capacity(24 + payload.len());
                            pkt.extend_from_slice(&[0x00, 0x00, 0x00]);
                            if src_addr.encode(&mut pkt).is_ok() {
                                pkt.extend_from_slice(&src_port.to_be_bytes());
                                pkt.extend_from_slice(&payload);
                                let _ = udp_tx_sock.send_to(&pkt, target);
                            }
                        }
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => continue,
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }
        });

        let mux_u = Arc::clone(&mux);
        let cli_udp_u = Arc::clone(&client_udp);
        let closed_u = Arc::clone(&udp_closed);
        let stop_u = Arc::clone(&stop);
        let tx_thread = thread::spawn(move || {
            let mut buf = [0u8; 8192];
            while !closed_u.load(Ordering::Relaxed) && !stop_u.load(Ordering::Relaxed) {
                match local_udp.recv_from(&mut buf) {
                    Ok((n, src)) if src.ip().is_loopback() && n >= 10 => {
                        if buf[0] != 0 || buf[1] != 0 || buf[2] != 0 {
                            continue;
                        }
                        if let Some((addr, consumed)) = MuxAddr::decode(&buf[3..n]) {
                            let p_off = 3 + consumed;
                            if p_off + 2 <= n {
                                let port = u16::from_be_bytes([buf[p_off], buf[p_off + 1]]);
                                *cli_udp_u.lock().unwrap_or_else(|e| e.into_inner()) = Some(src);
                                let _ =
                                    mux_u.send_udp(flow_id, addr, port, buf[p_off + 2..n].to_vec());
                            }
                        }
                    }
                    Ok(_) => continue,
                    Err(e)
                        if e.kind() == io::ErrorKind::WouldBlock
                            || e.kind() == io::ErrorKind::TimedOut =>
                    {
                        continue;
                    }
                    Err(_) => break,
                }
            }
        });

        // Hold UDP association open until TCP control socket closes
        let _ = sock.set_read_timeout(Some(Duration::from_millis(500)));
        let mut sink = [0u8; 64];
        while !stop.load(Ordering::Relaxed) {
            match sock.read(&mut sink) {
                Ok(0) => break,
                Ok(_) => continue,
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut =>
                {
                    continue;
                }
                Err(_) => break,
            }
        }
        udp_closed.store(true, Ordering::Relaxed);
        mux.unregister_udp_flow(flow_id);
        let _ = tx_thread.join();
        let _ = rx_thread.join();
        return;
    }

    if cmd != 0x01 {
        let _ = sock.write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
        return;
    }

    let Ok(mux_stream) = mux.open_tcp(dst_addr, dst_port, Duration::from_secs(10)) else {
        let _ = sock.write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
        return;
    };
    if sock
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .is_err()
    {
        return;
    }
    splice_tcp_and_mux(sock, mux_stream);
}

fn handle_http_bridge(mut sock: TcpStream, first_byte: u8, mux: Arc<FreedomMuxClient>) {
    let mut hdr = Vec::with_capacity(512);
    hdr.push(first_byte);
    let mut b = [0u8; 1];
    while hdr.len() < 8192 {
        if sock.read_exact(&mut b).is_err() {
            return;
        }
        hdr.push(b[0]);
        if hdr.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let text = String::from_utf8_lossy(&hdr);
    let Some(req_line) = text.lines().next() else {
        return;
    };
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 3 {
        return;
    }
    let method = parts[0];
    let target = parts[1];
    let version = parts[2];

    if method.eq_ignore_ascii_case("CONNECT") {
        let Some((host, port)) = parse_host_port(target, 443) else {
            let _ = sock.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n");
            return;
        };
        let addr = match host.parse::<IpAddr>() {
            Ok(IpAddr::V4(v4)) => MuxAddr::V4(v4),
            Ok(IpAddr::V6(v6)) => MuxAddr::V6(v6),
            Err(_) => MuxAddr::Domain(host),
        };
        let Ok(mux_stream) = mux.open_tcp(addr, port, Duration::from_secs(10)) else {
            let _ = sock.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
            return;
        };
        if sock
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .is_err()
        {
            return;
        }
        splice_tcp_and_mux(sock, mux_stream);
    } else {
        // Plain HTTP proxy request (`GET http://host[:port]/path HTTP/1.1`)
        let (host, port, rel_path) = if let Some(rest) = target
            .strip_prefix("http://")
            .or_else(|| target.strip_prefix("HTTP://"))
        {
            let (auth, path) = match rest.find('/') {
                Some(idx) => (&rest[..idx], &rest[idx..]),
                None => (rest, "/"),
            };
            let Some((h, p)) = parse_host_port(auth, 80) else {
                return;
            };
            (h, p, path.to_owned())
        } else {
            let Some(host_val) = text.lines().skip(1).find_map(|l| {
                if l.to_ascii_lowercase().starts_with("host:") {
                    l.split_once(':').map(|(_, v)| v.trim())
                } else {
                    None
                }
            }) else {
                return;
            };
            let Some((h, p)) = parse_host_port(host_val, 80) else {
                return;
            };
            (h, p, target.to_owned())
        };
        let addr = match host.parse::<IpAddr>() {
            Ok(IpAddr::V4(v4)) => MuxAddr::V4(v4),
            Ok(IpAddr::V6(v6)) => MuxAddr::V6(v6),
            Err(_) => MuxAddr::Domain(host),
        };
        let Ok(mux_stream) = mux.open_tcp(addr, port, Duration::from_secs(10)) else {
            let _ = sock.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
            return;
        };
        let mut rebuilt = format!("{method} {rel_path} {version}\r\n");
        for line in text.lines().skip(1) {
            if line.is_empty() {
                break;
            }
            let lower = line.to_ascii_lowercase();
            if lower.starts_with("proxy-connection:") || lower.starts_with("proxy-authorization:") {
                continue;
            }
            rebuilt.push_str(line);
            rebuilt.push_str("\r\n");
        }
        rebuilt.push_str("\r\n");
        if mux_stream.write_chunk(rebuilt.as_bytes()).is_err() {
            return;
        }
        splice_tcp_and_mux(sock, mux_stream);
    }
}

fn splice_tcp_and_mux(mut sock: TcpStream, mut mux_stream: FreedomMuxTcpStream) {
    let _ = sock.set_nodelay(true);
    let _ = sock.set_read_timeout(Some(Duration::from_secs(90)));
    let _ = sock.set_write_timeout(Some(Duration::from_secs(30)));
    let Ok(mut sock_write) = sock.try_clone() else {
        return;
    };
    let mux_writer = mux_stream.clone_writer();

    let c2m = thread::spawn(move || {
        let mut buf = [0u8; 32_768];
        while let Ok(n) = sock.read(&mut buf) {
            if n == 0 {
                break;
            }
            if mux_writer.write_all_chunks(&buf[..n]).is_err() {
                break;
            }
        }
        mux_writer.close_stream();
    });

    let mut buf = [0u8; 16_384];
    while let Ok(n) = mux_stream.read(&mut buf) {
        if n == 0 {
            break;
        }
        if sock_write.write_all(&buf[..n]).is_err() || sock_write.flush().is_err() {
            break;
        }
    }
    let _ = sock_write.shutdown(Shutdown::Both);
    let _ = c2m.join();
}

#[cfg(test)]
mod trojan_stealth_tests {
    use super::*;

    #[test]
    fn trojan_stealth_tls13_tunnel_and_decoy_fallback_e2e() {
        let (priv_k, pub_k) = generate_keypair().expect("keypair");
        let sid = generate_sid().expect("sid");

        // Echo TCP target
        let echo = TcpListener::bind("127.0.0.1:0").expect("echo bind");
        let echo_port = echo.local_addr().unwrap().port();
        thread::spawn(move || {
            if let Ok((mut s, _)) = echo.accept() {
                let mut b = [0u8; 256];
                if let Ok(n) = s.read(&mut b) {
                    let _ = s.write_all(&b[..n]);
                }
            }
        });

        let mut cfg = FreedomServerConfig::production("127.0.0.1:0".to_owned(), priv_k, sid);
        cfg.trojan_bind_addrs = vec!["127.0.0.1:0".to_owned()];
        cfg.allow_loopback_for_tests = true;
        let mut srv = FreedomServer::start(cfg).expect("server start");
        let trojan_port = srv.trojan_addrs()[0].port();

        // 1. Unauthorized HTTP prober on Trojan port gets realistic nginx 400 decoy
        {
            let mut probe =
                TcpStream::connect(("127.0.0.1", trojan_port)).expect("probe connect");
            probe
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            probe
                .write_all(b"GET / HTTP/1.1\r\nHost: freedom.eaquel.blahaj.tr\r\n\r\n")
                .unwrap();
            let mut resp = [0u8; 256];
            let n = probe.read(&mut resp).unwrap_or(0);
            let txt = String::from_utf8_lossy(&resp[..n]);
            assert!(
                txt.contains("HTTP/1.1 400") && txt.contains("nginx"),
                "expected nginx decoy response, got: {txt}"
            );
        }

        // 2. Authorized freedom+tls:// client tunnels cleanly through Trojan-Stealth TLS 1.3
        let uri_str = format!(
            "freedom+tls://{}@127.0.0.1:{}?sid={}&sni=freedom.eaquel.blahaj.tr",
            hex_encode(&pub_k),
            trojan_port,
            hex_encode(&sid)
        );
        let parsed = FreedomUri::parse(&uri_str).expect("parse freedom+tls");
        assert!(parsed.stealth_tls);
        assert_eq!(parsed.sni.as_deref(), Some("freedom.eaquel.blahaj.tr"));
        assert_eq!(parsed.to_uri(), uri_str);

        let mux = FreedomMuxClient::start(parsed, None);
        let mut stream = mux
            .open_tcp(
                MuxAddr::V4(Ipv4Addr::LOCALHOST),
                echo_port,
                Duration::from_secs(5),
            )
            .expect("open tcp via trojan-stealth");
        stream.write_chunk(b"hello-trojan-stealth-2026").unwrap();
        let mut got = [0u8; 64];
        let n = stream.read(&mut got).unwrap();
        assert_eq!(&got[..n], b"hello-trojan-stealth-2026");

        assert!(srv.stats().trojan_stealth_sessions.load(Ordering::Relaxed) >= 1);
        assert!(srv.stats().trojan_decoy_served.load(Ordering::Relaxed) >= 1);
        mux.stop();
        srv.stop();
    }
}

