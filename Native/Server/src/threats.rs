//! Threat protection list for the apps' DNS filter.
//!
//! Once a day the server downloads public malware, botnet and phishing host lists, merges
//! them into one sorted host-per-line list, gzips it and serves it at
//! `GET /v1/threats/domains` with an ETag, so apps only download it when it changed.
//!
//! Sources, all free for commercial use:
//! - URLhaus host file (abuse.ch, CC0): hosts that serve malware.
//! - ThreatFox host file (abuse.ch, CC0): botnet command servers and malware hosts.
//! - Phishing.Database active domains (MIT): phishing sites.
//!
//! Every source keeps its last good copy on disk, so one source being down never shrinks
//! the list. Hosts of large shared services (Google Drive, GitHub, Discord's CDN …) are never
//! put on the list, because the apps match whole hosts and would otherwise cut off the
//! service for everyone when one file on it is bad.

use flate2::Compression;
use flate2::write::GzEncoder;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{OnceLock, RwLock};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const DIR: &str = "/var/lib/freedom/threats";
const REFRESH_EVERY: Duration = Duration::from_secs(24 * 3600);
const RETRY_AFTER: Duration = Duration::from_secs(3600);
const MAX_SOURCE_BYTES: u64 = 64 * 1024 * 1024;

/// (file name, URL) of each source.
pub const SOURCES: &[(&str, &str)] = &[
    ("urlhaus.txt", "https://urlhaus.abuse.ch/downloads/hostfile/"),
    ("threatfox.txt", "https://threatfox.abuse.ch/downloads/hostfile/"),
    (
        "phishing-database.txt",
        "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-ACTIVE.txt",
    ),
];

/// Hosts that are never listed: shared services where one bad file must not block everyone.
const NEVER_LIST: &[&str] = &[
    "google.com", "www.google.com", "drive.google.com", "docs.google.com", "sites.google.com",
    "forms.gle", "storage.googleapis.com", "firebasestorage.googleapis.com", "googleusercontent.com",
    "github.com", "raw.githubusercontent.com", "objects.githubusercontent.com", "gist.github.com",
    "gitlab.com", "bitbucket.org", "dropbox.com", "www.dropbox.com", "dl.dropboxusercontent.com",
    "onedrive.live.com", "1drv.ms", "sharepoint.com", "microsoft.com", "live.com", "outlook.com",
    "apple.com", "icloud.com", "amazonaws.com", "s3.amazonaws.com", "cloudfront.net",
    "discord.com", "discordapp.com", "cdn.discordapp.com", "media.discordapp.net", "t.me",
    "telegram.org", "whatsapp.com", "facebook.com", "instagram.com", "twitter.com", "x.com",
    "youtube.com", "youtu.be", "bit.ly", "tinyurl.com", "mediafire.com", "www.mediafire.com",
    "mega.nz", "pastebin.com", "wetransfer.com", "cloudflare.com", "pages.dev", "workers.dev",
    "web.app", "firebaseapp.com", "github.io", "vercel.app", "netlify.app", "blogspot.com",
    "wordpress.com", "wixsite.com", "weebly.com", "eaquel.blahaj.tr", "freedom.eaquel.blahaj.tr",
];

/// The list as served: gzip body and its ETag.
#[derive(Clone)]
pub struct Served {
    pub gz: Vec<u8>,
    pub etag: String,
    pub hosts: usize,
    pub updated_unix: u64,
}

fn current() -> &'static RwLock<Option<Served>> {
    static CUR: OnceLock<RwLock<Option<Served>>> = OnceLock::new();
    CUR.get_or_init(|| RwLock::new(None))
}

/// The list to serve, if one was built.
pub fn served() -> Option<Served> {
    current().read().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
}

/// Lower-cases and checks a host from a list line. Accepts plain hosts and hosts-file lines.
pub fn host_from_line(line: &str) -> Option<String> {
    let line = line.split('#').next()?.trim();
    if line.is_empty() {
        return None;
    }
    let host = line.split_whitespace().last()?;
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.len() < 4 || host.len() > 253 || !host.contains('.') {
        return None;
    }
    if host.parse::<std::net::IpAddr>().is_ok() || host == "localhost" || host.ends_with(".local") {
        return None;
    }
    let labels_ok = host.split('.').all(|l| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    });
    if !labels_ok {
        return None;
    }
    if NEVER_LIST.contains(&host.as_str()) {
        return None;
    }
    Some(host)
}

/// Merges source texts into the sorted, de-duplicated host list.
pub fn merge(texts: &[String]) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for t in texts {
        for line in t.lines() {
            if let Some(h) = host_from_line(line) {
                out.insert(h);
            }
        }
    }
    out
}

/// Builds the served form (gzip + ETag) of a host list.
pub fn build(hosts: &BTreeSet<String>, updated_unix: u64) -> Served {
    let mut text = String::with_capacity(hosts.len() * 24);
    text.push_str("# Freedom Network threat protection list. Sources: URLhaus (CC0), ThreatFox (CC0), Phishing.Database (MIT).\n");
    for h in hosts {
        text.push_str(h);
        text.push('\n');
    }
    let mut enc = GzEncoder::new(Vec::with_capacity(text.len() / 4), Compression::best());
    let _ = enc.write_all(text.as_bytes());
    let gz = enc.finish().unwrap_or_default();
    let digest = Sha256::digest(text.as_bytes());
    let etag = format!("\"{}\"", digest.iter().take(12).map(|b| format!("{b:02x}")).collect::<String>());
    Served { gz, etag, hosts: hosts.len(), updated_unix }
}

fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn fetch(agent: &ureq::Agent, url: &str) -> Result<String, String> {
    let resp = agent.get(url).call().map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    resp.into_reader()
        .take(MAX_SOURCE_BYTES)
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    String::from_utf8(buf).map_err(|_| "not UTF-8".to_owned())
}

/// Downloads every source (keeping the last good copy of any that fails), merges them and
/// swaps in the new list. Returns the number of hosts, or None when nothing usable exists.
pub fn refresh(dir: &Path) -> Option<usize> {
    let _ = std::fs::create_dir_all(dir);
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(20))
        .timeout(Duration::from_secs(180))
        .user_agent("freedom-server threat-list")
        .build();
    let mut texts = Vec::new();
    for (file, url) in SOURCES {
        let path = dir.join(file);
        match fetch(&agent, url) {
            Ok(t) if t.lines().filter_map(host_from_line).take(10).count() >= 10 => {
                let tmp = dir.join(format!("{file}.tmp"));
                if std::fs::write(&tmp, &t).is_ok() {
                    let _ = std::fs::rename(&tmp, &path);
                }
                texts.push(t);
            }
            Ok(_) => {
                eprintln!("[tehdit] {file}: liste boş ya da bozuk geldi, eski kopya kullanılıyor");
                if let Ok(t) = std::fs::read_to_string(&path) {
                    texts.push(t);
                }
            }
            Err(e) => {
                eprintln!("[tehdit] {file} indirilemedi ({e}), eski kopya kullanılıyor");
                if let Ok(t) = std::fs::read_to_string(&path) {
                    texts.push(t);
                }
            }
        }
    }
    install(dir, &texts)
}

/// Builds from already-saved copies only (used at start-up before the first download).
pub fn load_saved(dir: &Path) -> Option<usize> {
    let texts: Vec<String> = SOURCES
        .iter()
        .filter_map(|(file, _)| std::fs::read_to_string(dir.join(file)).ok())
        .collect();
    install(dir, &texts)
}

fn install(_dir: &Path, texts: &[String]) -> Option<usize> {
    let hosts = merge(texts);
    if hosts.is_empty() {
        return None;
    }
    let served = build(&hosts, now_unix());
    let n = served.hosts;
    *current().write().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(served);
    Some(n)
}

/// Starts the daily refresh thread.
pub fn spawn() {
    let dir = PathBuf::from(DIR);
    let _ = thread::Builder::new().name("freedom-threats".to_owned()).spawn(move || {
        if let Some(n) = load_saved(&dir) {
            println!("[tehdit] kayıtlı liste yüklendi: {n} adres");
        }
        loop {
            let wait = match refresh(&dir) {
                Some(n) => {
                    println!("[tehdit] liste güncellendi: {n} adres");
                    REFRESH_EVERY
                }
                None => {
                    eprintln!("[tehdit] liste oluşturulamadı, bir saat sonra yeniden denenecek");
                    RETRY_AFTER
                }
            };
            thread::sleep(wait);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn parses_hosts_files_and_plain_lists() {
        assert_eq!(host_from_line("127.0.0.1\tBad.Example.COM").as_deref(), Some("bad.example.com"));
        assert_eq!(host_from_line("0.0.0.0 evil.test # note").as_deref(), Some("evil.test"));
        assert_eq!(host_from_line("phish-login.net.").as_deref(), Some("phish-login.net"));
        assert_eq!(host_from_line("# comment"), None);
        assert_eq!(host_from_line("1.2.3.4"), None);
        assert_eq!(host_from_line("127.0.0.1 localhost"), None);
        assert_eq!(host_from_line("drive.google.com"), None);
        assert_eq!(host_from_line("not a host!"), None);
        assert_eq!(host_from_line("-bad-.com"), None);
    }

    #[test]
    fn merges_dedupes_and_gzips() {
        let a = "# URLhaus\n127.0.0.1\tone.bad.com\n127.0.0.1\ttwo.bad.com\n".to_owned();
        let b = "one.bad.com\nthree.bad.org\ncdn.discordapp.com\n".to_owned();
        let hosts = merge(&[a, b]);
        assert_eq!(hosts.len(), 3);
        let s = build(&hosts, 1);
        assert_eq!(s.hosts, 3);
        assert!(s.etag.starts_with('"') && s.etag.len() == 26);
        let mut text = String::new();
        flate2::read::GzDecoder::new(&s.gz[..]).read_to_string(&mut text).unwrap();
        assert!(text.contains("\none.bad.com\nthree.bad.org\ntwo.bad.com\n"));
        assert!(!text.contains("discordapp"));
        // Same input, same ETag.
        assert_eq!(build(&hosts, 2).etag, s.etag);
    }
}
