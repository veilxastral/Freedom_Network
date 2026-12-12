//! Cryptographic authentication, Google Sign-In RS256 JWKS verification, Google Play Developer API
//! subscription verification for `freedom-server`.

use argon2::password_hash::SaltString;
use argon2::{Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64_URL;
use freedom::freedom_proto::SubscriptionTier;
use hmac::{Hmac, Mac};
use rsa::pkcs1v15::{Signature, SigningKey, VerifyingKey};
use rsa::pkcs8::DecodePrivateKey;
use rsa::signature::{RandomizedSigner, SignatureEncoding, Verifier};
use rsa::{BigUint, RsaPrivateKey, RsaPublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

type HmacSha256 = Hmac<Sha256>;

// ==================================================================================
// PASSWORD HASHING (ARGON2ID OWASP 2026) & CSPRNG OTP / TOKEN HELPERS
// ==================================================================================

fn argon2_instance() -> Argon2<'static> {
    // OWASP 2026 interactive login params: 32 MiB memory, 3 iterations, 1 lane (fast yet ASIC/GPU-hard)
    let params = Params::new(32 * 1024, 3, 1, Some(32)).expect("valid argon2id params");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

pub fn hash_password(password: &str) -> Result<String, String> {
    if password.len() < 8 || password.len() > 128 {
        return Err("Parola 8 ile 128 karakter arasında olmalıdır".to_owned());
    }
    let mut salt_bytes = [0u8; 16];
    getrandom::fill(&mut salt_bytes).map_err(|e| format!("CSPRNG error: {e}"))?;
    let salt = SaltString::encode_b64(&salt_bytes).map_err(|e| e.to_string())?;
    argon2_instance()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| format!("Parola özetleme hatası: {e}"))
}

pub fn verify_password(password: &str, phc_hash: &str) -> bool {
    if phc_hash.is_empty() {
        return false;
    }
    let Ok(parsed) = PasswordHash::new(phc_hash) else {
        return false;
    };
    argon2_instance()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

pub fn sha256_hex(input: &[u8]) -> String {
    let digest = Sha256::digest(input);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

pub fn generate_random_token_b64() -> Result<String, String> {
    let mut raw = [0u8; 32];
    getrandom::fill(&mut raw).map_err(|e| format!("CSPRNG error: {e}"))?;
    Ok(B64_URL.encode(raw))
}

// ==================================================================================
// HMAC-SHA256 SIGNED ACCESS JWT (15-MINUTE SHORT-LIVED)
// ==================================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessClaims {
    pub sub: i64,
    pub email: String,
    pub tier: String,
    pub iat: u64,
    pub exp: u64,
    /// Tag of the sign-in session (refresh-token family). Empty on tokens from before v2.
    #[serde(default)]
    pub fam: String,
}

pub fn issue_access_jwt(secret: &[u8; 32], claims: &AccessClaims) -> Result<String, String> {
    let header_b64 = B64_URL.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
    let payload_json = serde_json::to_vec(claims).map_err(|e| e.to_string())?;
    let payload_b64 = B64_URL.encode(payload_json);
    let signing_input = format!("{header_b64}.{payload_b64}");
    let mut mac = <HmacSha256 as Mac>::new_from_slice(secret).expect("HMAC key");
    mac.update(signing_input.as_bytes());
    let sig_b64 = B64_URL.encode(mac.finalize().into_bytes());
    Ok(format!("{signing_input}.{sig_b64}"))
}

pub fn verify_access_jwt(secret: &[u8; 32], token: &str, now_unix: u64) -> Option<AccessClaims> {
    let mut parts = token.split('.');
    let h = parts.next()?;
    let p = parts.next()?;
    let s = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let signing_input = format!("{h}.{p}");
    let sig_bytes = B64_URL.decode(s).ok()?;
    let mut mac = <HmacSha256 as Mac>::new_from_slice(secret).ok()?;
    mac.update(signing_input.as_bytes());
    mac.verify_slice(&sig_bytes).ok()?;
    let payload_bytes = B64_URL.decode(p).ok()?;
    let claims: AccessClaims = serde_json::from_slice(&payload_bytes).ok()?;
    if claims.exp <= now_unix {
        return None;
    }
    Some(claims)
}

// ==================================================================================
// GOOGLE SIGN-IN ID TOKEN RS256 JWKS VERIFIER (ZERO OPENSSL)
// ==================================================================================

#[derive(Debug, Deserialize)]
struct GoogleJwks {
    keys: Vec<GoogleJwk>,
}

#[derive(Debug, Deserialize)]
struct GoogleJwk {
    kid: String,
    n: String,
    e: String,
}

#[derive(Debug, Deserialize)]
struct JwtHeader {
    alg: String,
    kid: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct GoogleIdClaims {
    pub sub: String,
    pub email: String,
    pub email_verified: Option<bool>,
    pub aud: String,
    pub iss: String,
    pub exp: u64,
}

#[derive(Debug, Default)]
pub struct GoogleJwksCache {
    keys: HashMap<String, RsaPublicKey>,
    fetched_at: Option<Instant>,
}

impl GoogleJwksCache {
    pub fn verify_id_token(
        cache: &Mutex<Self>,
        id_token: &str,
        allowed_client_ids: &[String],
        now_unix: u64,
    ) -> Result<GoogleIdClaims, String> {
        if allowed_client_ids.is_empty() {
            return Err(
                "Sunucuda google_client_ids yapılandırılmamış (/etc/freedom/server.toml)"
                    .to_owned(),
            );
        }
        let mut parts = id_token.split('.');
        let h_b64 = parts.next().ok_or("Geçersiz Google ID Token")?;
        let p_b64 = parts.next().ok_or("Geçersiz Google ID Token")?;
        let s_b64 = parts.next().ok_or("Geçersiz Google ID Token")?;
        if parts.next().is_some() {
            return Err("Geçersiz Google ID Token biçimi".to_owned());
        }
        let hdr: JwtHeader =
            serde_json::from_slice(&B64_URL.decode(h_b64).map_err(|_| "JWT header çözülemedi")?)
                .map_err(|_| "JWT header JSON hatası")?;
        if hdr.alg != "RS256" {
            return Err("Desteklenmeyen JWT algoritması".to_owned());
        }
        let kid = hdr.kid.ok_or("Google JWT kid eksik")?;

        let pubkey = Self::get_key(cache, &kid)?;
        let sig_bytes = B64_URL.decode(s_b64).map_err(|_| "JWT imza çözülemedi")?;
        let sig = Signature::try_from(sig_bytes.as_slice()).map_err(|_| "JWT RS256 imza boyutu")?;
        let vk = VerifyingKey::<Sha256>::new(pubkey);
        let signing_input = format!("{h_b64}.{p_b64}");
        vk.verify(signing_input.as_bytes(), &sig)
            .map_err(|_| "Google ID Token RS256 imzası doğrulanamadı")?;

        let claims: GoogleIdClaims = serde_json::from_slice(
            &B64_URL
                .decode(p_b64)
                .map_err(|_| "JWT payload çözülemedi")?,
        )
        .map_err(|_| "JWT payload JSON hatası")?;

        if claims.iss != "https://accounts.google.com" && claims.iss != "accounts.google.com" {
            return Err("Geçersiz Google token yayıncısı (iss)".to_owned());
        }
        if claims.exp <= now_unix {
            return Err("Google ID Token süresi dolmuş".to_owned());
        }
        if claims.email_verified != Some(true) {
            return Err("Google hesabının e-postası doğrulanmamış".to_owned());
        }
        if !allowed_client_ids.iter().any(|cid| cid.trim() == claims.aud) {
            // Client IDs are public values; naming the one Google used makes the fix obvious
            // (add it to google_client_ids in /etc/freedom/server.toml).
            return Err(format!(
                "Google ID Token hedef istemci kimliği (aud) eşleşmiyor: uygulama {} gönderdi, sunucu bunu google_client_ids listesinde bulamadı",
                claims.aud
            ));
        }
        Ok(claims)
    }

    fn get_key(cache: &Mutex<Self>, kid: &str) -> Result<RsaPublicKey, String> {
        {
            let guard = cache.lock().unwrap_or_else(|e| e.into_inner());
            let fresh = guard
                .fetched_at
                .is_some_and(|t| t.elapsed() < Duration::from_secs(3600));
            if fresh && let Some(k) = guard.keys.get(kid) {
                return Ok(k.clone());
            }
        }
        let resp: GoogleJwks = ureq::get("https://www.googleapis.com/oauth2/v3/certs")
            .timeout(Duration::from_secs(6))
            .call()
            .map_err(|e| format!("Google JWKS alınamadı: {e}"))?
            .into_json()
            .map_err(|e| format!("Google JWKS JSON hatası: {e}"))?;

        let mut map = HashMap::new();
        for k in resp.keys {
            if let (Ok(nb), Ok(eb)) = (B64_URL.decode(&k.n), B64_URL.decode(&k.e)) {
                let n = BigUint::from_bytes_be(&nb);
                let e = BigUint::from_bytes_be(&eb);
                if let Ok(pk) = RsaPublicKey::new(n, e) {
                    map.insert(k.kid, pk);
                }
            }
        }
        let found = map.get(kid).cloned();
        let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        guard.keys = map;
        guard.fetched_at = Some(Instant::now());
        found.ok_or_else(|| "Google JWKS anahtarı bulunamadı".to_owned())
    }
}

// ==================================================================================
// GOOGLE PLAY DEVELOPER API (SUBSCRIPTIONSV2) VERIFIER
// ==================================================================================

#[derive(Debug, Clone, Deserialize)]
pub struct GoogleServiceAccount {
    pub client_email: String,
    pub private_key: String,
}

#[derive(Debug, Clone)]
pub struct VerifiedPlaySubscription {
    pub tier: SubscriptionTier,
    pub expires_at_unix: u64,
    pub active: bool,
}

#[derive(Debug, Deserialize)]
struct OAuthTokenResponse {
    access_token: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PlaySubV2Resp {
    subscription_state: Option<String>,
    line_items: Option<Vec<PlaySubLineItem>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PlaySubLineItem {
    product_id: Option<String>,
    expiry_time: Option<String>,
}

/// OAuth access token for the Google service account at `service_account_path` with `scope`.
fn google_service_access_token(service_account_path: &str, scope: &str, now_unix: u64) -> Result<String, String> {
    if service_account_path.trim().is_empty() {
        return Err(
            "Google Play Service Account JSON yapılandırılmamış (play_service_account_path)"
                .to_owned(),
        );
    }
    let sa_text = std::fs::read_to_string(service_account_path)
        .map_err(|e| format!("Service account okunamadı: {e}"))?;
    let sa: GoogleServiceAccount =
        serde_json::from_str(&sa_text).map_err(|e| format!("Service account JSON hatası: {e}"))?;

    let priv_key = RsaPrivateKey::from_pkcs8_pem(&sa.private_key)
        .map_err(|e| format!("Service account RSA PKCS8 hatası: {e}"))?;

    // RS256 OAuth2 JWT assertion for the requested scope.
    let hdr = B64_URL.encode(br#"{"alg":"RS256","typ":"JWT"}"#);
    let claims = serde_json::json!({
        "iss": sa.client_email,
        "scope": scope,
        "aud": "https://oauth2.googleapis.com/token",
        "iat": now_unix,
        "exp": now_unix + 300,
    });
    let payload = B64_URL.encode(claims.to_string().as_bytes());
    let signing_input = format!("{hdr}.{payload}");

    let signing_key = SigningKey::<Sha256>::new(priv_key);
    let mut rng = GetrandomRng;
    let sig = signing_key.sign_with_rng(&mut rng, signing_input.as_bytes());
    let assertion = format!("{signing_input}.{}", B64_URL.encode(sig.to_bytes()));

    let tok: OAuthTokenResponse = ureq::post("https://oauth2.googleapis.com/token")
        .timeout(Duration::from_secs(8))
        .send_form(&[
            ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
            ("assertion", &assertion),
        ])
        .map_err(|e| format!("Google OAuth token hatası: {e}"))?
        .into_json()
        .map_err(|e| format!("Google OAuth JSON hatası: {e}"))?;
    Ok(tok.access_token)
}

pub fn verify_google_play_subscription(
    service_account_path: &str,
    package_name: &str,
    purchase_token: &str,
    now_unix: u64,
) -> Result<VerifiedPlaySubscription, String> {
    let access_token = google_service_access_token(
        service_account_path,
        "https://www.googleapis.com/auth/androidpublisher",
        now_unix,
    )?;

    let url = format!(
        "https://androidpublisher.googleapis.com/androidpublisher/v3/applications/{package_name}/purchases/subscriptionsv2/tokens/{purchase_token}"
    );
    let sub: PlaySubV2Resp = ureq::get(&url)
        .set("Authorization", &format!("Bearer {access_token}"))
        .timeout(Duration::from_secs(8))
        .call()
        .map_err(|e| format!("Google Play abonelik doğrulama hatası: {e}"))?
        .into_json()
        .map_err(|e| format!("Google Play JSON hatası: {e}"))?;

    let state = sub.subscription_state.as_deref().unwrap_or("");
    let active = matches!(
        state,
        "SUBSCRIPTION_STATE_ACTIVE" | "SUBSCRIPTION_STATE_IN_GRACE_PERIOD"
    );
    let item = sub.line_items.and_then(|mut v| v.pop());
    let product_id = item
        .as_ref()
        .and_then(|i| i.product_id.as_deref())
        .unwrap_or("");
    let tier = if active {
        SubscriptionTier::from_str_lossy(product_id)
    } else {
        SubscriptionTier::Free
    };
    let expires_at_unix = item
        .as_ref()
        .and_then(|i| i.expiry_time.as_deref())
        .and_then(parse_rfc3339_unix)
        .unwrap_or(now_unix + 30 * 86400);

    Ok(VerifiedPlaySubscription {
        tier,
        expires_at_unix,
        active: active && tier != SubscriptionTier::Free,
    })
}

/// Minimal `rand_core` bridge backed strictly by OS CSPRNG (`getrandom 0.3`) for RSA signing.
struct GetrandomRng;

impl rsa::rand_core::RngCore for GetrandomRng {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }

    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        getrandom::fill(dest).expect("OS CSPRNG available");
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rsa::rand_core::Error> {
        getrandom::fill(dest).map_err(|_| {
            rsa::rand_core::Error::from(std::num::NonZeroU32::new(1).expect("non-zero"))
        })
    }
}

impl rsa::rand_core::CryptoRng for GetrandomRng {}

/// Parses standard Google RFC-3339 UTC timestamps (`2026-12-27T20:15:30.123Z`) to Unix seconds.
pub fn parse_rfc3339_unix(ts: &str) -> Option<u64> {
    let clean = ts.trim().trim_end_matches('Z');
    let (date, time_full) = clean.split_once('T')?;
    let time = time_full.split('.').next()?;
    let mut d = date.split('-');
    let year: i64 = d.next()?.parse().ok()?;
    let month: i64 = d.next()?.parse().ok()?;
    let day: i64 = d.next()?.parse().ok()?;
    let mut t = time.split(':');
    let hour: i64 = t.next()?.parse().ok()?;
    let min: i64 = t.next()?.parse().ok()?;
    let sec: i64 = t.next()?.parse().ok()?;
    // Howard Hinnant civil-from-days inverse algorithm
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let secs = days * 86_400 + hour * 3_600 + min * 60 + sec;
    u64::try_from(secs).ok()
}

// ── Device-bound sessions ────────────────────────────────────────────────────────────────────
//
// The Android app keeps a P-256 key in its Keystore and sends the public half (X.509
// SubjectPublicKeyInfo, base64) at sign-in. Refreshes are signed with the private half, so a
// copied refresh token cannot be used from another device.

/// DER prefix of a P-256 SubjectPublicKeyInfo; the 65-byte uncompressed point follows it.
const P256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

/// How far a device's clock may be from the server's when it signs a refresh.
pub const DEVICE_PROOF_MAX_SKEW_SECS: u64 = 600;

/// Checks a base64 P-256 public key sent by the app and returns it in the stored form
/// (standard base64 of the 65-byte uncompressed point).
pub fn normalize_device_key(spki_b64: &str) -> Result<String, String> {
    use base64::engine::general_purpose::STANDARD;
    let der = STANDARD
        .decode(spki_b64.trim())
        .map_err(|_| "Cihaz anahtarı okunamadı".to_owned())?;
    let point = match der.len() {
        91 if der[..26] == P256_SPKI_PREFIX => &der[26..],
        65 => &der[..],
        _ => return Err("Cihaz anahtarı desteklenmiyor".to_owned()),
    };
    if point[0] != 0x04 {
        return Err("Cihaz anahtarı desteklenmiyor".to_owned());
    }
    Ok(STANDARD.encode(point))
}

/// The exact text the app signs for a refresh.
pub fn device_refresh_message(refresh_token: &str, ts: u64) -> String {
    format!("freedom-refresh-v1\n{refresh_token}\n{ts}")
}

/// Verifies a refresh signature (DER ECDSA over SHA-256) made with `stored_key`.
pub fn verify_device_proof(stored_key: &str, refresh_token: &str, ts: u64, proof_b64: &str, now: u64) -> bool {
    use base64::engine::general_purpose::STANDARD;
    use ring::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
    if ts.abs_diff(now) > DEVICE_PROOF_MAX_SKEW_SECS {
        return false;
    }
    let (Ok(point), Ok(sig)) = (STANDARD.decode(stored_key), STANDARD.decode(proof_b64.trim())) else {
        return false;
    };
    let msg = device_refresh_message(refresh_token, ts);
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, point)
        .verify(msg.as_bytes(), &sig)
        .is_ok()
}

#[cfg(test)]
mod device_key_tests {
    use super::*;
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};

    fn phone_key() -> (EcdsaKeyPair, String) {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).expect("key");
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).expect("pair");
        let mut spki = P256_SPKI_PREFIX.to_vec();
        spki.extend_from_slice(pair.public_key().as_ref());
        (pair, STANDARD.encode(spki))
    }

    fn sign(pair: &EcdsaKeyPair, token: &str, ts: u64) -> String {
        let sig = pair
            .sign(&SystemRandom::new(), device_refresh_message(token, ts).as_bytes())
            .expect("sign");
        STANDARD.encode(sig.as_ref())
    }

    #[test]
    fn refresh_signed_by_the_phone_passes_and_others_fail() {
        let (pair, spki) = phone_key();
        let stored = normalize_device_key(&spki).expect("spki");
        let now = 1_800_000_000;
        let proof = sign(&pair, "refresh-a", now);
        assert!(verify_device_proof(&stored, "refresh-a", now, &proof, now));
        // Another token, another time, a stale signature or another phone's key all fail.
        assert!(!verify_device_proof(&stored, "refresh-b", now, &proof, now));
        assert!(!verify_device_proof(&stored, "refresh-a", now + 1, &proof, now));
        assert!(!verify_device_proof(&stored, "refresh-a", now, &proof, now + DEVICE_PROOF_MAX_SKEW_SECS + 1));
        let (_, other_spki) = phone_key();
        let other = normalize_device_key(&other_spki).expect("other");
        assert!(!verify_device_proof(&other, "refresh-a", now, &proof, now));
        assert!(!verify_device_proof(&stored, "refresh-a", now, "not base64", now));
    }

    #[test]
    fn device_key_forms() {
        let (_, spki) = phone_key();
        assert!(normalize_device_key(&spki).is_ok());
        assert!(normalize_device_key("").is_err());
        assert!(normalize_device_key(&STANDARD.encode([1u8; 40])).is_err());
    }
}

// ── Google Play Integrity ────────────────────────────────────────────────────────────────────

/// How a Play Integrity statement read at sign-in turned out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntegrityVerdict {
    /// Real app from Play, on a genuine device, made for this sign-in and recent.
    pub passed: bool,
    /// Short reasons for a failure, for the server log.
    pub problems: Vec<String>,
}

/// Request hash the app binds into its statement: SHA-256 (hex) of the device key it sends.
pub fn integrity_request_hash(device_key_spki_b64: &str) -> String {
    sha256_hex(format!("freedom-signin-v1\n{}", device_key_spki_b64.trim()).as_bytes())
}

/// Judges a decoded Play Integrity payload (`tokenPayloadExternal`).
pub fn judge_integrity_payload(
    payload: &serde_json::Value,
    package_name: &str,
    expected_hash: &str,
    now_unix: u64,
) -> IntegrityVerdict {
    let mut problems = Vec::new();
    let req = &payload["requestDetails"];
    if req["requestPackageName"].as_str() != Some(package_name) {
        problems.push("başka paket".to_owned());
    }
    if req["requestHash"].as_str() != Some(expected_hash) {
        problems.push("bu girişe ait değil".to_owned());
    }
    let ts_ms = req["timestampMillis"]
        .as_str()
        .and_then(|t| t.parse::<u64>().ok())
        .or_else(|| req["timestampMillis"].as_u64())
        .unwrap_or(0);
    if (ts_ms / 1000).abs_diff(now_unix) > 600 {
        problems.push("eski".to_owned());
    }
    if payload["appIntegrity"]["appRecognitionVerdict"].as_str() != Some("PLAY_RECOGNIZED") {
        problems.push("uygulama Play'den değil veya değiştirilmiş".to_owned());
    }
    let device_ok = payload["deviceIntegrity"]["deviceRecognitionVerdict"]
        .as_array()
        .is_some_and(|v| v.iter().any(|x| x.as_str() == Some("MEETS_DEVICE_INTEGRITY")));
    if !device_ok {
        problems.push("cihaz doğrulanmadı".to_owned());
    }
    IntegrityVerdict { passed: problems.is_empty(), problems }
}

/// Asks Google to decode the app's Play Integrity token and judges it.
pub fn verify_play_integrity(
    service_account_path: &str,
    package_name: &str,
    token: &str,
    device_key_spki_b64: &str,
    now_unix: u64,
) -> Result<IntegrityVerdict, String> {
    let access_token = google_service_access_token(
        service_account_path,
        "https://www.googleapis.com/auth/playintegrity",
        now_unix,
    )?;
    let url = format!("https://playintegrity.googleapis.com/v1/{package_name}:decodeIntegrityToken");
    let resp: serde_json::Value = ureq::post(&url)
        .set("Authorization", &format!("Bearer {access_token}"))
        .timeout(Duration::from_secs(8))
        .send_json(serde_json::json!({ "integrity_token": token.trim() }))
        .map_err(|e| format!("Play Integrity hatası: {e}"))?
        .into_json()
        .map_err(|e| format!("Play Integrity JSON hatası: {e}"))?;
    Ok(judge_integrity_payload(
        &resp["tokenPayloadExternal"],
        package_name,
        &integrity_request_hash(device_key_spki_b64),
        now_unix,
    ))
}

#[cfg(test)]
mod integrity_tests {
    use super::*;

    fn payload(hash: &str, ts_ms: u64, app: &str, device: &[&str]) -> serde_json::Value {
        serde_json::json!({
            "requestDetails": {
                "requestPackageName": "com.freedom.network",
                "requestHash": hash,
                "timestampMillis": ts_ms.to_string(),
            },
            "appIntegrity": { "appRecognitionVerdict": app },
            "deviceIntegrity": { "deviceRecognitionVerdict": device },
        })
    }

    #[test]
    fn integrity_payload_is_judged_strictly() {
        let now = 1_800_000_000;
        let hash = integrity_request_hash("KEY");
        let good = payload(&hash, now * 1000, "PLAY_RECOGNIZED", &["MEETS_DEVICE_INTEGRITY"]);
        assert!(judge_integrity_payload(&good, "com.freedom.network", &hash, now).passed);
        let other_key = integrity_request_hash("OTHER");
        assert!(!judge_integrity_payload(&good, "com.freedom.network", &other_key, now).passed);
        let repacked = payload(&hash, now * 1000, "UNRECOGNIZED_VERSION", &["MEETS_DEVICE_INTEGRITY"]);
        assert!(!judge_integrity_payload(&repacked, "com.freedom.network", &hash, now).passed);
        let emulator = payload(&hash, now * 1000, "PLAY_RECOGNIZED", &[]);
        assert!(!judge_integrity_payload(&emulator, "com.freedom.network", &hash, now).passed);
        let old = payload(&hash, (now - 3600) * 1000, "PLAY_RECOGNIZED", &["MEETS_DEVICE_INTEGRITY"]);
        assert!(!judge_integrity_payload(&old, "com.freedom.network", &hash, now).passed);
    }
}
