//! Passkeys (WebAuthn) for signing in.
//!
//! Only what the app needs: ES256 keys, attestation "none" (the server never asks the
//! authenticator who made it), discoverable credentials and user verification required.
//! The app talks to Android's Credential Manager, which hands back the standard
//! registration and authentication JSON; this module checks those against the challenge
//! the server issued, the relying party id (the server's domain) and the allowed origins
//! (the domain itself and `android:apk-key-hash:` of each signing certificate).

use std::collections::HashMap;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64U;
use sha2::{Digest, Sha256};

/// COSE algorithm id of ES256 (ECDSA P-256 with SHA-256).
pub const ALG_ES256: i64 = -7;
/// How long an issued challenge may be answered.
pub const CHALLENGE_TTL_SECS: u64 = 300;
/// Open challenges kept at most; beyond this new ones are refused until old ones expire.
const MAX_OPEN_CHALLENGES: usize = 4096;
/// Passkeys one account may hold.
pub const MAX_PASSKEYS_PER_USER: usize = 10;

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_AT: u8 = 0x40;

// ---------------------------------------------------------------------------------------
// Minimal CBOR (RFC 8949): definite lengths only, which is all WebAuthn uses.
// ---------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub enum Cbor {
    Int(i128),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Cbor>),
    Map(Vec<(Cbor, Cbor)>),
    Bool(bool),
    Null,
}

impl Cbor {
    pub fn get(&self, key: &Cbor) -> Option<&Cbor> {
        match self {
            Cbor::Map(pairs) => pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    pub fn get_int(&self, key: i128) -> Option<&Cbor> {
        self.get(&Cbor::Int(key))
    }
    pub fn get_text(&self, key: &str) -> Option<&Cbor> {
        self.get(&Cbor::Text(key.to_owned()))
    }
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Cbor::Bytes(b) => Some(b),
            _ => None,
        }
    }
    pub fn as_int(&self) -> Option<i128> {
        match self {
            Cbor::Int(n) => Some(*n),
            _ => None,
        }
    }
}

/// Decodes one CBOR item at the start of `buf`; returns it and the bytes it used.
pub fn cbor_decode(buf: &[u8]) -> Result<(Cbor, usize), String> {
    let mut pos = 0usize;
    let item = decode_item(buf, &mut pos, 0)?;
    Ok((item, pos))
}

fn take<'a>(buf: &'a [u8], pos: &mut usize, n: usize) -> Result<&'a [u8], String> {
    let end = pos.checked_add(n).ok_or("CBOR: uzunluk taşması")?;
    let s = buf.get(*pos..end).ok_or("CBOR: veri eksik")?;
    *pos = end;
    Ok(s)
}

fn decode_item(buf: &[u8], pos: &mut usize, depth: u32) -> Result<Cbor, String> {
    if depth > 16 {
        return Err("CBOR: çok derin".to_owned());
    }
    let head = *take(buf, pos, 1)?.first().ok_or("CBOR: veri eksik")?;
    let major = head >> 5;
    let info = head & 0x1f;
    if major == 7 {
        return match info {
            20 => Ok(Cbor::Bool(false)),
            21 => Ok(Cbor::Bool(true)),
            22 | 23 => Ok(Cbor::Null),
            _ => Err("CBOR: desteklenmeyen basit değer".to_owned()),
        };
    }
    let arg: u64 = match info {
        0..=23 => u64::from(info),
        24 => u64::from(take(buf, pos, 1)?[0]),
        25 => {
            let b = take(buf, pos, 2)?;
            u64::from(u16::from_be_bytes([b[0], b[1]]))
        }
        26 => {
            let b = take(buf, pos, 4)?;
            u64::from(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
        }
        27 => {
            let b = take(buf, pos, 8)?;
            u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
        }
        _ => return Err("CBOR: belirsiz uzunluk desteklenmiyor".to_owned()),
    };
    let remaining = buf.len().saturating_sub(*pos) as u64;
    match major {
        0 => Ok(Cbor::Int(i128::from(arg))),
        1 => Ok(Cbor::Int(-1 - i128::from(arg))),
        2 | 3 => {
            if arg > remaining {
                return Err("CBOR: veri eksik".to_owned());
            }
            let bytes = take(buf, pos, arg as usize)?.to_vec();
            if major == 2 {
                Ok(Cbor::Bytes(bytes))
            } else {
                String::from_utf8(bytes).map(Cbor::Text).map_err(|_| "CBOR: geçersiz metin".to_owned())
            }
        }
        4 => {
            if arg > remaining {
                return Err("CBOR: veri eksik".to_owned());
            }
            let mut items = Vec::with_capacity(arg as usize);
            for _ in 0..arg {
                items.push(decode_item(buf, pos, depth + 1)?);
            }
            Ok(Cbor::Array(items))
        }
        5 => {
            if arg.saturating_mul(2) > remaining {
                return Err("CBOR: veri eksik".to_owned());
            }
            let mut pairs = Vec::with_capacity(arg as usize);
            for _ in 0..arg {
                let k = decode_item(buf, pos, depth + 1)?;
                let v = decode_item(buf, pos, depth + 1)?;
                pairs.push((k, v));
            }
            Ok(Cbor::Map(pairs))
        }
        // Tags carry no meaning here; the tagged item is what counts.
        6 => decode_item(buf, pos, depth + 1),
        _ => Err("CBOR: bilinmeyen tür".to_owned()),
    }
}

// ---------------------------------------------------------------------------------------
// Relying party, origins
// ---------------------------------------------------------------------------------------

/// Who the server is to the authenticator.
#[derive(Debug, Clone)]
pub struct RelyingParty {
    pub id: String,
    pub origins: Vec<String>,
}

impl RelyingParty {
    /// The domain's own https origin plus one Android origin per signing certificate.
    pub fn new(domain: &str, android_cert_sha256: &[String]) -> Self {
        let mut origins = vec![format!("https://{domain}")];
        origins.extend(android_cert_sha256.iter().filter_map(|fp| android_origin(fp)));
        Self { id: domain.to_owned(), origins }
    }
}

/// Parses a certificate SHA-256 written as `AA:BB:…` or plain hex.
pub fn parse_fingerprint(fp: &str) -> Option<[u8; 32]> {
    let hex: String = fp.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if hex.len() != 64 || fp.chars().any(|c| !(c.is_ascii_hexdigit() || c == ':' || c == ' ')) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

/// `AA:BB:…` in upper case, the form Digital Asset Links expects.
pub fn fingerprint_colon(fp: &[u8; 32]) -> String {
    fp.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":")
}

/// The origin Android reports for an app signed with this certificate.
pub fn android_origin(fp: &str) -> Option<String> {
    parse_fingerprint(fp).map(|b| format!("android:apk-key-hash:{}", B64U.encode(b)))
}

/// base64url with or without padding (Credential Manager sends it without).
pub fn b64u_decode(s: &str) -> Option<Vec<u8>> {
    B64U.decode(s.trim().trim_end_matches('=')).ok()
}

pub fn b64u_encode(b: &[u8]) -> String {
    B64U.encode(b)
}

// ---------------------------------------------------------------------------------------
// Client data, authenticator data
// ---------------------------------------------------------------------------------------

struct ClientData {
    raw: Vec<u8>,
    challenge: String,
}

fn read_client_data(b64: &str, rp: &RelyingParty, kind: &str) -> Result<ClientData, String> {
    let raw = b64u_decode(b64).ok_or("clientDataJSON okunamadı")?;
    let v: serde_json::Value = serde_json::from_slice(&raw).map_err(|_| "clientDataJSON okunamadı")?;
    if v.get("type").and_then(|t| t.as_str()) != Some(kind) {
        return Err("Geçiş anahtarı yanıtının türü yanlış".to_owned());
    }
    let origin = v.get("origin").and_then(|o| o.as_str()).unwrap_or_default();
    if !rp.origins.iter().any(|o| o == origin) {
        return Err(format!("Bu uygulama sürümü geçiş anahtarı için tanınmıyor ({origin})"));
    }
    if v.get("crossOrigin").and_then(|c| c.as_bool()) == Some(true) {
        return Err("Geçiş anahtarı başka bir siteden geldi".to_owned());
    }
    let challenge = v
        .get("challenge")
        .and_then(|c| c.as_str())
        .unwrap_or_default()
        .trim_end_matches('=')
        .to_owned();
    if challenge.is_empty() {
        return Err("Geçiş anahtarı yanıtında doğrulama kodu yok".to_owned());
    }
    Ok(ClientData { raw, challenge })
}

/// The challenge a client data blob answers, read without any other check, so the caller
/// can find which request it belongs to.
pub fn client_data_challenge(b64: &str) -> Option<String> {
    let raw = b64u_decode(b64)?;
    let v: serde_json::Value = serde_json::from_slice(&raw).ok()?;
    Some(v.get("challenge")?.as_str()?.trim_end_matches('=').to_owned())
}

struct AuthData {
    sign_count: u32,
    /// Credential id and COSE public key, present at registration.
    attested: Option<(Vec<u8>, Cbor)>,
}

fn read_auth_data(raw: &[u8], rp: &RelyingParty) -> Result<AuthData, String> {
    if raw.len() < 37 {
        return Err("Kimlik doğrulayıcı verisi kısa".to_owned());
    }
    let rp_hash: [u8; 32] = Sha256::digest(rp.id.as_bytes()).into();
    if raw[..32] != rp_hash {
        return Err("Geçiş anahtarı başka bir alan adı için".to_owned());
    }
    let flags = raw[32];
    if flags & FLAG_UP == 0 {
        return Err("Geçiş anahtarı kullanıcı onayı olmadan kullanıldı".to_owned());
    }
    if flags & FLAG_UV == 0 {
        return Err("Geçiş anahtarı ekran kilidi doğrulaması olmadan kullanıldı".to_owned());
    }
    let sign_count = u32::from_be_bytes([raw[33], raw[34], raw[35], raw[36]]);
    let attested = if flags & FLAG_AT != 0 {
        let rest = &raw[37..];
        if rest.len() < 18 {
            return Err("Geçiş anahtarı verisi eksik".to_owned());
        }
        let id_len = usize::from(u16::from_be_bytes([rest[16], rest[17]]));
        if id_len == 0 || id_len > 1023 || rest.len() < 18 + id_len {
            return Err("Geçiş anahtarı kimliği geçersiz".to_owned());
        }
        let cred_id = rest[18..18 + id_len].to_vec();
        let (key, _) = cbor_decode(&rest[18 + id_len..])?;
        Some((cred_id, key))
    } else {
        None
    };
    Ok(AuthData { sign_count, attested })
}

/// Uncompressed P-256 point (0x04 ‖ x ‖ y) from an ES256 COSE key.
fn es256_point(cose: &Cbor) -> Result<Vec<u8>, String> {
    let kty = cose.get_int(1).and_then(Cbor::as_int);
    let alg = cose.get_int(3).and_then(Cbor::as_int);
    let crv = cose.get_int(-1).and_then(Cbor::as_int);
    if kty != Some(2) || alg != Some(i128::from(ALG_ES256)) || crv != Some(1) {
        return Err("Bu tür geçiş anahtarı desteklenmiyor (yalnızca ES256)".to_owned());
    }
    let x = cose.get_int(-2).and_then(Cbor::as_bytes).ok_or("Anahtar eksik")?;
    let y = cose.get_int(-3).and_then(Cbor::as_bytes).ok_or("Anahtar eksik")?;
    if x.len() != 32 || y.len() != 32 {
        return Err("Anahtar uzunluğu yanlış".to_owned());
    }
    let mut out = Vec::with_capacity(65);
    out.push(0x04);
    out.extend_from_slice(x);
    out.extend_from_slice(y);
    Ok(out)
}

// ---------------------------------------------------------------------------------------
// Ceremonies
// ---------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub struct NewCredential {
    pub id: Vec<u8>,
    /// Uncompressed P-256 point.
    pub public_key: Vec<u8>,
    pub sign_count: u32,
}

/// Checks a registration response (`response.clientDataJSON`, `response.attestationObject`).
pub fn verify_registration(
    rp: &RelyingParty,
    expected_challenge: &str,
    client_data_b64: &str,
    attestation_b64: &str,
) -> Result<NewCredential, String> {
    let cd = read_client_data(client_data_b64, rp, "webauthn.create")?;
    if cd.challenge != expected_challenge.trim_end_matches('=') {
        return Err("Doğrulama kodu eşleşmiyor".to_owned());
    }
    let att_raw = b64u_decode(attestation_b64).ok_or("attestationObject okunamadı")?;
    let (att, _) = cbor_decode(&att_raw)?;
    let auth_raw = att.get_text("authData").and_then(Cbor::as_bytes).ok_or("authData yok")?;
    let ad = read_auth_data(auth_raw, rp)?;
    let (id, cose) = ad.attested.ok_or("Yeni anahtar verisi yok")?;
    let public_key = es256_point(&cose)?;
    Ok(NewCredential { id, public_key, sign_count: ad.sign_count })
}

/// Checks a sign-in response against the stored public key; returns the new sign count.
pub fn verify_assertion(
    rp: &RelyingParty,
    expected_challenge: &str,
    client_data_b64: &str,
    auth_data_b64: &str,
    signature_b64: &str,
    public_key: &[u8],
) -> Result<u32, String> {
    let cd = read_client_data(client_data_b64, rp, "webauthn.get")?;
    if cd.challenge != expected_challenge.trim_end_matches('=') {
        return Err("Doğrulama kodu eşleşmiyor".to_owned());
    }
    let auth_raw = b64u_decode(auth_data_b64).ok_or("authenticatorData okunamadı")?;
    let ad = read_auth_data(&auth_raw, rp)?;
    let sig = b64u_decode(signature_b64).ok_or("İmza okunamadı")?;
    let mut msg = auth_raw.clone();
    msg.extend_from_slice(&Sha256::digest(&cd.raw));
    ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_ASN1, public_key)
        .verify(&msg, &sig)
        .map_err(|_| "Geçiş anahtarı imzası doğrulanamadı".to_owned())?;
    Ok(ad.sign_count)
}

// ---------------------------------------------------------------------------------------
// Open challenges
// ---------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    /// Adding a passkey to this account.
    Register(i64),
    Login,
}

#[derive(Debug, Default)]
pub struct ChallengeBook {
    open: HashMap<String, (Purpose, u64)>,
}

impl ChallengeBook {
    /// Remembers a new challenge; `None` when too many are open.
    pub fn issue(&mut self, purpose: Purpose, now: u64) -> Option<String> {
        self.open.retain(|_, (_, exp)| *exp > now);
        if self.open.len() >= MAX_OPEN_CHALLENGES {
            return None;
        }
        let mut raw = [0u8; 32];
        getrandom::fill(&mut raw).ok()?;
        let c = B64U.encode(raw);
        self.open.insert(c.clone(), (purpose, now + CHALLENGE_TTL_SECS));
        Some(c)
    }

    /// Uses up a challenge; each one answers at most one response.
    pub fn take(&mut self, challenge: &str, now: u64) -> Option<Purpose> {
        let (p, exp) = self.open.remove(challenge)?;
        (exp > now).then_some(p)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};

    const DOMAIN: &str = "freedom.example.tr";
    const FP: &str = "85:F4:C2:5C:FC:32:D7:60:29:96:72:6D:6E:6A:EC:8A:2C:61:14:BD:6E:CC:DA:B1:DD:7F:6C:2A:C6:27:3F:70";

    fn enc_head(out: &mut Vec<u8>, major: u8, n: u64) {
        if n < 24 {
            out.push((major << 5) | n as u8);
        } else if n < 256 {
            out.push((major << 5) | 24);
            out.push(n as u8);
        } else {
            out.push((major << 5) | 25);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
    }
    fn enc_int(out: &mut Vec<u8>, n: i64) {
        if n >= 0 {
            enc_head(out, 0, n as u64);
        } else {
            enc_head(out, 1, (-1 - n) as u64);
        }
    }
    fn enc_bytes(out: &mut Vec<u8>, b: &[u8]) {
        enc_head(out, 2, b.len() as u64);
        out.extend_from_slice(b);
    }
    fn enc_text(out: &mut Vec<u8>, s: &str) {
        enc_head(out, 3, s.len() as u64);
        out.extend_from_slice(s.as_bytes());
    }

    fn rp() -> RelyingParty {
        RelyingParty::new(DOMAIN, &[FP.to_owned()])
    }

    fn client_data(kind: &str, challenge: &str, origin: &str) -> String {
        let j = serde_json::json!({ "type": kind, "challenge": challenge, "origin": origin });
        B64U.encode(j.to_string())
    }

    fn auth_data(flags: u8, count: u32, attested: Option<(&[u8], &[u8])>) -> Vec<u8> {
        let mut out = Sha256::digest(DOMAIN.as_bytes()).to_vec();
        out.push(flags);
        out.extend_from_slice(&count.to_be_bytes());
        if let Some((id, point)) = attested {
            out.extend_from_slice(&[0u8; 16]);
            out.extend_from_slice(&(id.len() as u16).to_be_bytes());
            out.extend_from_slice(id);
            let mut k = Vec::new();
            enc_head(&mut k, 5, 5);
            enc_int(&mut k, 1);
            enc_int(&mut k, 2);
            enc_int(&mut k, 3);
            enc_int(&mut k, -7);
            enc_int(&mut k, -1);
            enc_int(&mut k, 1);
            enc_int(&mut k, -2);
            enc_bytes(&mut k, &point[1..33]);
            enc_int(&mut k, -3);
            enc_bytes(&mut k, &point[33..65]);
            out.extend_from_slice(&k);
        }
        out
    }

    fn attestation(auth: &[u8]) -> String {
        let mut a = Vec::new();
        enc_head(&mut a, 5, 3);
        enc_text(&mut a, "fmt");
        enc_text(&mut a, "none");
        enc_text(&mut a, "attStmt");
        enc_head(&mut a, 5, 0);
        enc_text(&mut a, "authData");
        enc_bytes(&mut a, auth);
        B64U.encode(a)
    }

    fn key() -> EcdsaKeyPair {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap()
    }

    fn sign(k: &EcdsaKeyPair, auth: &[u8], cd_b64: &str) -> String {
        let mut msg = auth.to_vec();
        msg.extend_from_slice(&Sha256::digest(b64u_decode(cd_b64).unwrap()));
        B64U.encode(k.sign(&SystemRandom::new(), &msg).unwrap().as_ref())
    }

    #[test]
    fn android_origin_matches_certificate() {
        let o = android_origin(FP).unwrap();
        assert!(o.starts_with("android:apk-key-hash:"));
        assert_eq!(b64u_decode(&o["android:apk-key-hash:".len()..]).unwrap().len(), 32);
        assert!(android_origin("zz").is_none());
        assert_eq!(fingerprint_colon(&parse_fingerprint(FP).unwrap()), FP);
    }

    #[test]
    fn register_then_sign_in() {
        let rp = rp();
        let k = key();
        let point = k.public_key().as_ref().to_vec();
        let origin = android_origin(FP).unwrap();
        let cred_id = [7u8; 20];

        let cd = client_data("webauthn.create", "abc", &origin);
        let auth = auth_data(FLAG_UP | FLAG_UV | FLAG_AT, 0, Some((&cred_id, &point)));
        let c = verify_registration(&rp, "abc", &cd, &attestation(&auth)).unwrap();
        assert_eq!(c.id, cred_id);
        assert_eq!(c.public_key, point);

        let cd = client_data("webauthn.get", "xyz", &origin);
        let auth = auth_data(FLAG_UP | FLAG_UV, 5, None);
        let sig = sign(&k, &auth, &cd);
        let n = verify_assertion(&rp, "xyz", &cd, &B64U.encode(&auth), &sig, &c.public_key).unwrap();
        assert_eq!(n, 5);

        // Same response for another challenge, a changed signature, another key.
        assert!(verify_assertion(&rp, "other", &cd, &B64U.encode(&auth), &sig, &c.public_key).is_err());
        let mut bad = b64u_decode(&sig).unwrap();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(verify_assertion(&rp, "xyz", &cd, &B64U.encode(&auth), &B64U.encode(bad), &c.public_key).is_err());
        let other = key();
        assert!(
            verify_assertion(&rp, "xyz", &cd, &B64U.encode(&auth), &sig, other.public_key().as_ref()).is_err()
        );
    }

    #[test]
    fn refuses_wrong_origin_type_domain_and_missing_verification() {
        let rp = rp();
        let k = key();
        let point = k.public_key().as_ref().to_vec();
        let origin = android_origin(FP).unwrap();
        let good_auth = auth_data(FLAG_UP | FLAG_UV | FLAG_AT, 0, Some((&[1, 2, 3], &point)));

        let cd = client_data("webauthn.create", "c", "https://evil.example");
        assert!(verify_registration(&rp, "c", &cd, &attestation(&good_auth)).is_err());
        let cd = client_data("webauthn.get", "c", &origin);
        assert!(verify_registration(&rp, "c", &cd, &attestation(&good_auth)).is_err());

        let cd = client_data("webauthn.create", "c", &origin);
        let no_uv = auth_data(FLAG_UP | FLAG_AT, 0, Some((&[1, 2, 3], &point)));
        assert!(verify_registration(&rp, "c", &cd, &attestation(&no_uv)).is_err());

        let mut other_domain = good_auth.clone();
        other_domain[0] ^= 0xff;
        assert!(verify_registration(&rp, "c", &cd, &attestation(&other_domain)).is_err());

        let web = RelyingParty::new(DOMAIN, &[]);
        assert_eq!(web.origins, vec![format!("https://{DOMAIN}")]);
    }

    #[test]
    fn challenges_are_single_use_and_expire() {
        let mut book = ChallengeBook::default();
        let c = book.issue(Purpose::Register(9), 100).unwrap();
        assert_eq!(book.take(&c, 101), Some(Purpose::Register(9)));
        assert_eq!(book.take(&c, 101), None);
        let c = book.issue(Purpose::Login, 100).unwrap();
        assert_eq!(book.take(&c, 100 + CHALLENGE_TTL_SECS), None);
    }

    #[test]
    fn cbor_rejects_truncated_and_oversized_input() {
        assert!(cbor_decode(&[0x5a, 0xff, 0xff, 0xff, 0xff]).is_err());
        assert!(cbor_decode(&[0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]).is_err());
        assert!(cbor_decode(&[0x5f]).is_err());
        assert_eq!(cbor_decode(&[0x20]).unwrap().0, Cbor::Int(-1));
    }
}
