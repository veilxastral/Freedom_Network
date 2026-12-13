//! Sign-in on a computer with a phone ("Telefonla giriş").
//!
//! The computer asks for a short code and shows it. The person opens the app on a phone that is
//! already signed in, types the code, sees which computer asked, and approves it. The computer
//! polls with a secret it alone holds and receives its own session once the phone approved.
//!
//! Codes live only in memory, last five minutes, and work once. Wrong codes are counted per
//! approving account so a signed-in device cannot walk the code space.

use crate::security::{generate_random_token_b64, sha256_hex};
use std::collections::HashMap;
use std::sync::Mutex;

pub const LINK_TTL_SECS: u64 = 300;
const MAX_PENDING: usize = 5000;
const MAX_FAILS: u32 = 10;
const FAIL_WINDOW_SECS: u64 = 600;
/// No 0/O, 1/I/L: a code read off a screen is typed without mix-ups.
const ALPHABET: &[u8] = b"ABCDEFGHJKMNPQRSTUVWXYZ23456789";

#[derive(Debug, Clone)]
struct Pending {
    poll_hash: String,
    device_name: String,
    /// The computer's public key, so its session is bound to it from the start ("" = none).
    device_key: String,
    created_at: u64,
    /// Set when a phone approved: (user id, whether the approving session may administer).
    approved: Option<(i64, bool)>,
}

#[derive(Debug, Default)]
pub struct LinkBook {
    pending: Mutex<HashMap<String, Pending>>,
    fails: Mutex<HashMap<i64, (u32, u64)>>,
}

/// What the polling computer learns.
#[derive(Debug, PartialEq, Eq)]
pub enum PollState {
    Waiting,
    /// Approved by this user; `admin` is true when the approving session was an admin session.
    Approved { user_id: i64, admin: bool, device_name: String, device_key: String },
    Gone,
}

pub fn normalize_code(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

fn pretty(code: &str) -> String {
    if code.len() == 8 {
        format!("{}-{}", &code[..4], &code[4..])
    } else {
        code.to_owned()
    }
}

fn clean_name(raw: &str) -> String {
    let v: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .take(60)
        .collect::<String>()
        .trim()
        .to_owned();
    if v.is_empty() { "Windows bilgisayar".to_owned() } else { v }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

impl LinkBook {
    fn sweep(map: &mut HashMap<String, Pending>, now: u64) {
        map.retain(|_, p| now.saturating_sub(p.created_at) < LINK_TTL_SECS);
    }

    /// Opens a request. Returns (code shown on screen as XXXX-XXXX, secret poll token).
    #[cfg(test)]
    pub fn start(&self, device_name: &str, now: u64) -> Result<(String, String), String> {
        self.start_with_key(device_name, "", now)
    }

    pub fn start_with_key(&self, device_name: &str, device_key: &str, now: u64) -> Result<(String, String), String> {
        let poll = generate_random_token_b64()?;
        let mut map = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        Self::sweep(&mut map, now);
        if map.len() >= MAX_PENDING {
            return Err("Sunucu meşgul, biraz sonra tekrar dene".to_owned());
        }
        for _ in 0..8 {
            let mut raw = [0u8; 8];
            getrandom::fill(&mut raw).map_err(|e| format!("CSPRNG error: {e}"))?;
            let code: String = raw
                .iter()
                .map(|b| ALPHABET[(*b as usize) % ALPHABET.len()] as char)
                .collect();
            if map.contains_key(&code) {
                continue;
            }
            map.insert(
                code.clone(),
                Pending {
                    poll_hash: sha256_hex(poll.as_bytes()),
                    device_name: clean_name(device_name),
                    device_key: device_key.trim().to_owned(),
                    created_at: now,
                    approved: None,
                },
            );
            return Ok((pretty(&code), poll));
        }
        Err("Kod üretilemedi, tekrar dene".to_owned())
    }

    fn locked_out(&self, user_id: i64, now: u64) -> bool {
        let fails = self.fails.lock().unwrap_or_else(|e| e.into_inner());
        matches!(fails.get(&user_id), Some(&(n, since)) if n >= MAX_FAILS && now.saturating_sub(since) < FAIL_WINDOW_SECS)
    }

    fn note_fail(&self, user_id: i64, now: u64) {
        let mut fails = self.fails.lock().unwrap_or_else(|e| e.into_inner());
        if fails.len() > 10_000 {
            fails.retain(|_, (_, since)| now.saturating_sub(*since) < FAIL_WINDOW_SECS);
        }
        let e = fails.entry(user_id).or_insert((0, now));
        if now.saturating_sub(e.1) >= FAIL_WINDOW_SECS {
            *e = (0, now);
        }
        e.0 += 1;
    }

    /// Looks a code up for the approving phone. With `confirm` the request is approved.
    /// Returns the name the computer gave and how many seconds are left.
    pub fn approve(
        &self,
        code: &str,
        user_id: i64,
        admin: bool,
        confirm: bool,
        now: u64,
    ) -> Result<(String, u64), String> {
        if self.locked_out(user_id, now) {
            return Err("Çok fazla hatalı kod denendi. 10 dakika sonra tekrar dene.".to_owned());
        }
        let code = normalize_code(code);
        let mut map = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        Self::sweep(&mut map, now);
        let Some(p) = map.get_mut(&code) else {
            drop(map);
            self.note_fail(user_id, now);
            return Err("Kod bulunamadı ya da süresi doldu".to_owned());
        };
        if p.approved.is_some() {
            return Err("Bu kod zaten kullanıldı".to_owned());
        }
        let left = LINK_TTL_SECS.saturating_sub(now.saturating_sub(p.created_at));
        if confirm {
            p.approved = Some((user_id, admin));
        }
        Ok((p.device_name.clone(), left))
    }

    /// The computer's poll. An approved request is handed out once and then forgotten.
    pub fn poll(&self, poll_token: &str, now: u64) -> PollState {
        let hash = sha256_hex(poll_token.trim().as_bytes());
        let mut map = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        Self::sweep(&mut map, now);
        let Some(code) = map
            .iter()
            .find(|(_, p)| ct_eq(p.poll_hash.as_bytes(), hash.as_bytes()))
            .map(|(c, _)| c.clone())
        else {
            return PollState::Gone;
        };
        match map.get(&code).and_then(|p| p.approved) {
            None => PollState::Waiting,
            Some((user_id, admin)) => {
                let p = map.remove(&code).expect("present");
                PollState::Approved { user_id, admin, device_name: p.device_name, device_key: p.device_key }
            }
        }
    }

    /// The computer gave up (closed the dialog): the code stops working at once.
    pub fn cancel(&self, poll_token: &str) {
        let hash = sha256_hex(poll_token.trim().as_bytes());
        let mut map = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, p| p.poll_hash != hash);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approve_then_poll_once() {
        let book = LinkBook::default();
        let (code, poll) = book.start("Masaüstü", 1000).unwrap();
        assert_eq!(code.len(), 9);
        assert_eq!(book.poll(&poll, 1001), PollState::Waiting);
        let (name, left) = book.approve(&code.to_lowercase(), 7, false, false, 1002).unwrap();
        assert_eq!(name, "Masaüstü");
        assert!(left <= LINK_TTL_SECS);
        assert_eq!(book.poll(&poll, 1003), PollState::Waiting);
        book.approve(&code, 7, true, true, 1004).unwrap();
        assert_eq!(
            book.poll(&poll, 1005),
            PollState::Approved { user_id: 7, admin: true, device_name: "Masaüstü".to_owned(), device_key: String::new() }
        );
        assert_eq!(book.poll(&poll, 1006), PollState::Gone);
    }

    #[test]
    fn codes_expire_and_wrong_codes_lock_out() {
        let book = LinkBook::default();
        let (code, poll) = book.start("PC", 1000).unwrap();
        assert!(book.approve(&code, 1, false, true, 1000 + LINK_TTL_SECS + 1).is_err());
        assert_eq!(book.poll(&poll, 1000 + LINK_TTL_SECS + 2), PollState::Gone);
        for _ in 0..MAX_FAILS {
            assert!(book.approve("ZZZZ-ZZZZ", 2, false, false, 5000).is_err());
        }
        let (code2, _) = book.start("PC", 5000).unwrap();
        assert!(book.approve(&code2, 2, false, false, 5001).is_err());
        assert!(book.approve(&code2, 3, false, false, 5001).is_ok());
    }

    #[test]
    fn cancel_ends_a_request() {
        let book = LinkBook::default();
        let (code, poll) = book.start("PC", 10).unwrap();
        book.cancel(&poll);
        assert!(book.approve(&code, 1, false, true, 11).is_err());
    }
}
