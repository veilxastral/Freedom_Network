//! Network diagnostics that the apps send after they test a network.
//!
//! A report holds network facts only: which ports and transports got through, whether DNS
//! answers differ from encrypted DNS, whether HTTPS is opened by a middlebox (and the name of
//! the certificate issuer it shows), whether UDP works, and how the connection ended. It holds
//! no address, no browsing data and no account details; the server keeps the last
//! [`MAX_REPORTS`] in memory for the admin panel and forgets them on restart.

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const MAX_REPORTS: usize = 400;
const MAX_PER_HOUR: usize = 20;

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct PortCheck {
    pub port: u16,
    pub ok: bool,
    pub ms: u32,
    pub err: String,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct RouteCheck {
    pub name: String,
    pub port: u16,
    pub kept: bool,
    pub reason: String,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct DiagReport {
    pub v: u32,
    pub platform: String,
    pub app: String,
    pub os: String,
    pub net: String,
    pub proxy: String,
    pub dns_system_ok: bool,
    pub dns_doh_ok: bool,
    pub dns_poisoned: bool,
    pub tcp: Vec<PortCheck>,
    pub tls_reached: bool,
    pub tls_intercepted: bool,
    pub tls_issuer: String,
    pub tls_ms: u32,
    pub tls_err: String,
    pub reality_sni_ok: Option<bool>,
    /// The port answered but the TLS handshake died after the ClientHello (a name filter).
    pub hello_blocked: bool,
    pub udp_ok: Option<bool>,
    /// Well-known names whose HTTPS came back with the site's own certificate on this network.
    pub sni_clean: Vec<String>,
    /// Well-known names whose HTTPS a middlebox re-signed on this network.
    pub sni_inspected: Vec<String>,
    pub routes: Vec<RouteCheck>,
    pub connected: bool,
    pub route: String,
    pub error: String,
    pub connect_ms: u32,
    #[serde(skip_deserializing)]
    pub id: u64,
    #[serde(skip_deserializing)]
    pub received_at: i64,
    #[serde(skip_deserializing)]
    pub own: bool,
}

fn clip(s: &str, max: usize) -> String {
    s.chars()
        .filter(|c| !c.is_control())
        .take(max)
        .collect::<String>()
        .trim()
        .to_owned()
}

impl DiagReport {
    /// Bounds every field so a report can't grow the server's memory or carry markup.
    pub fn sanitize(&mut self) {
        self.platform = clip(&self.platform, 16).to_ascii_lowercase();
        self.app = clip(&self.app, 24);
        self.os = clip(&self.os, 48);
        self.net = clip(&self.net, 16);
        self.proxy = clip(&self.proxy, 16);
        self.tls_issuer = clip(&self.tls_issuer, 80);
        self.tls_err = clip(&self.tls_err, 160);
        self.route = clip(&self.route, 48);
        self.error = clip(&self.error, 200);
        self.tcp.truncate(12);
        for p in &mut self.tcp {
            p.err = clip(&p.err, 80);
            p.ms = p.ms.min(60_000);
        }
        self.routes.truncate(16);
        for r in &mut self.routes {
            r.name = clip(&r.name, 32);
            r.reason = clip(&r.reason, 64);
        }
        for list in [&mut self.sni_clean, &mut self.sni_inspected] {
            list.truncate(16);
            for n in list.iter_mut() {
                *n = clip(n, 80).to_ascii_lowercase();
            }
            list.retain(|n| !n.is_empty());
        }
        self.tls_ms = self.tls_ms.min(60_000);
        self.connect_ms = self.connect_ms.min(300_000);
    }
}

#[derive(Default)]
struct Inner {
    reports: VecDeque<DiagReport>,
    next_id: u64,
    hits: HashMap<IpAddr, VecDeque<Instant>>,
}

#[derive(Default)]
pub struct DiagBook {
    inner: Mutex<Inner>,
}

impl DiagBook {
    /// Stores one report; false when this address already sent too many this hour.
    pub fn push(&self, ip: IpAddr, mut report: DiagReport, now_unix: i64, own: bool) -> bool {
        report.sanitize();
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let hour = Duration::from_secs(3600);
        if g.hits.len() > 4096 {
            g.hits
                .retain(|_, q| q.back().is_some_and(|t| now.saturating_duration_since(*t) < hour));
        }
        let q = g.hits.entry(ip).or_default();
        while q.front().is_some_and(|t| now.saturating_duration_since(*t) >= hour) {
            q.pop_front();
        }
        if q.len() >= MAX_PER_HOUR {
            return false;
        }
        q.push_back(now);
        g.next_id += 1;
        report.id = g.next_id;
        report.received_at = now_unix;
        report.own = own;
        g.reports.push_front(report);
        g.reports.truncate(MAX_REPORTS);
        true
    }

    /// Newest first, with a short summary of what the reports have in common.
    pub fn snapshot(&self, limit: usize) -> serde_json::Value {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let all = &g.reports;
        let n = all.len();
        let pct = |c: usize| if n == 0 { 0 } else { (c * 100 + n / 2) / n };
        let connected = all.iter().filter(|r| r.connected).count();
        let intercepted = all.iter().filter(|r| r.tls_intercepted).count();
        let poisoned = all.iter().filter(|r| r.dns_poisoned).count();
        let udp_blocked = all.iter().filter(|r| r.udp_ok == Some(false)).count();
        let hello_blocked = all.iter().filter(|r| r.hello_blocked).count();
        let mut routes: HashMap<&str, usize> = HashMap::new();
        let mut errors: HashMap<&str, usize> = HashMap::new();
        let mut clean: HashMap<&str, usize> = HashMap::new();
        let mut inspected: HashMap<&str, usize> = HashMap::new();
        for r in all {
            for n in &r.sni_clean {
                *clean.entry(n.as_str()).or_default() += 1;
            }
            for n in &r.sni_inspected {
                *inspected.entry(n.as_str()).or_default() += 1;
            }
            if r.connected && !r.route.is_empty() {
                *routes.entry(r.route.as_str()).or_default() += 1;
            }
            if !r.connected && !r.error.is_empty() {
                *errors.entry(r.error.as_str()).or_default() += 1;
            }
        }
        let top = |m: HashMap<&str, usize>| {
            let mut v: Vec<_> = m.into_iter().collect();
            v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
            v.into_iter()
                .take(5)
                .map(|(k, c)| serde_json::json!({ "name": k, "count": c }))
                .collect::<Vec<_>>()
        };
        serde_json::json!({
            "summary": {
                "count": n,
                "connected_pct": pct(connected),
                "intercepted_pct": pct(intercepted),
                "dns_poisoned_pct": pct(poisoned),
                "udp_blocked_pct": pct(udp_blocked),
                "hello_blocked_pct": pct(hello_blocked),
                "top_routes": top(routes),
                "top_errors": top(errors),
                "top_sni_clean": top(clean),
                "top_sni_inspected": top(inspected),
            },
            "reports": all.iter().take(limit.clamp(1, MAX_REPORTS)).collect::<Vec<_>>(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip() -> IpAddr {
        "203.0.113.7".parse().unwrap()
    }

    #[test]
    fn reports_are_bounded_and_rate_limited() {
        let book = DiagBook::default();
        let mut r = DiagReport {
            platform: "WINDOWS".into(),
            error: "x".repeat(900),
            tls_issuer: "Evil\u{0007}<b>".into(),
            tcp: vec![PortCheck::default(); 40],
            ..Default::default()
        };
        r.connected = false;
        assert!(book.push(ip(), r.clone(), 1, true));
        let snap = book.snapshot(10);
        let first = &snap["reports"][0];
        assert_eq!(first["platform"], "windows");
        assert_eq!(first["error"].as_str().unwrap().len(), 200);
        assert_eq!(first["tls_issuer"], "Evil<b>");
        assert_eq!(first["tcp"].as_array().unwrap().len(), 12);
        assert_eq!(first["own"], true);
        for _ in 1..MAX_PER_HOUR {
            assert!(book.push(ip(), r.clone(), 1, false));
        }
        assert!(!book.push(ip(), r, 1, false));
        assert_eq!(snap["summary"]["count"], 1);
    }

    #[test]
    fn summary_counts_routes_and_errors() {
        let book = DiagBook::default();
        let ok = DiagReport { connected: true, route: "Kalkan WS 8443".into(), tls_intercepted: true, ..Default::default() };
        let bad = DiagReport { connected: false, error: "TLS reset".into(), udp_ok: Some(false), ..Default::default() };
        book.push(ip(), ok, 1, false);
        book.push("198.51.100.1".parse().unwrap(), bad, 2, false);
        let s = book.snapshot(50);
        assert_eq!(s["summary"]["count"], 2);
        assert_eq!(s["summary"]["connected_pct"], 50);
        assert_eq!(s["summary"]["intercepted_pct"], 50);
        assert_eq!(s["summary"]["udp_blocked_pct"], 50);
        assert_eq!(s["summary"]["top_routes"][0]["name"], "Kalkan WS 8443");
        assert_eq!(s["summary"]["top_errors"][0]["name"], "TLS reset");
        assert_eq!(s["reports"][0]["received_at"], 2);
    }

    #[test]
    fn uninspected_names_are_bounded_and_summed() {
        let book = DiagBook::default();
        let r = DiagReport {
            sni_clean: vec!["GitHub.com".into(), "".into(), "x".repeat(200)],
            sni_inspected: vec!["www.google.com".into(); 30],
            ..Default::default()
        };
        book.push(ip(), r.clone(), 1, false);
        book.push("198.51.100.2".parse().unwrap(), r, 2, false);
        let s = book.snapshot(5);
        let first = &s["reports"][0];
        assert_eq!(first["sni_clean"][0], "github.com");
        assert_eq!(first["sni_clean"].as_array().unwrap().len(), 2);
        assert_eq!(first["sni_clean"][1].as_str().unwrap().len(), 80);
        assert_eq!(first["sni_inspected"].as_array().unwrap().len(), 16);
        assert_eq!(s["summary"]["top_sni_clean"][0]["name"], "github.com");
        assert_eq!(s["summary"]["top_sni_inspected"][0]["count"], 32);
    }
}
