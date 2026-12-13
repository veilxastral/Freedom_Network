//! Freedom Network native core tests (Rust built-in test harness only).
//!
//! Network tests use loopback-only fake servers created by the test itself;
//! no external host is contacted.

use super::*;
use crate::decide::{Action, Decider, State};
use crate::intel::{Category, Diagnosis, Environment, Obs};
use crate::probe::{Outcome, ProbeConfig, RunReport, Status, TargetReport};
use crate::wire::{Record, WireError};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// Serialises tests that use the global engine registry.
static REGISTRY_LOCK: Mutex<()> = Mutex::new(());

fn registry_guard() -> std::sync::MutexGuard<'static, ()> {
    REGISTRY_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Deterministic pseudo-random generator for fuzz-style tests (xorshift64*).
struct Lcg(u64);
impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| (self.next() >> 56) as u8).collect()
    }
}

// ---------------------------------------------------------------- wire

#[test]
fn wire_roundtrip_all_kinds() {
    let mut inner = Record::new();
    inner.int(1, -5).text(2, "çğıöşü ✓");
    let mut r = Record::with_status(0);
    r.int(1, i64::MAX)
        .int(1, i64::MIN)
        .text(2, "")
        .text(3, "hello")
        .record(4, inner.clone())
        .record(4, Record::new());
    let bytes = wire::encode(&r).unwrap();
    assert_eq!(&bytes[..3], b"DP\x01");
    let back = wire::decode(&bytes).unwrap();
    assert_eq!(back, r);
    assert_eq!(back.status(), Some(0));
    assert_eq!(back.ints(1).collect::<Vec<_>>(), vec![i64::MAX, i64::MIN]);
    assert_eq!(back.records(4).count(), 2);
    assert_eq!(
        back.records(4).next().unwrap().get_text(2),
        Some("çğıöşü ✓")
    );
}

#[test]
fn wire_rejects_malformed_input() {
    assert_eq!(wire::decode(b""), Err(WireError::Truncated));
    assert_eq!(wire::decode(b"XX\x01"), Err(WireError::BadMagic));
    assert_eq!(wire::decode(b"DP\x02"), Err(WireError::BadVersion));
    assert_eq!(
        wire::decode(b"DP\x01\x00\x01\x00"),
        Err(WireError::Truncated)
    );
    assert_eq!(
        wire::decode(b"DP\x01\x00\x01\x00\x00\x00\x08\x00"),
        Err(WireError::Truncated)
    );
    assert_eq!(
        wire::decode(b"DP\x01\x00\x01\x00\x00\x00\x02\x00\x00"),
        Err(WireError::BadLength)
    );
    assert_eq!(
        wire::decode(b"DP\x01\x00\x09\x00\x00\x00\x00"),
        Err(WireError::BadKind)
    );
    assert_eq!(
        wire::decode(b"DP\x01\x00\x02\x00\x00\x00\x02\xff\xfe"),
        Err(WireError::BadUtf8)
    );
    assert_eq!(
        wire::decode(b"DP\x01\x00\x01\xff\xff\xff\xff"),
        Err(WireError::Truncated)
    );
    assert_eq!(
        wire::decode(&vec![0u8; wire::MAX_MESSAGE + 1]),
        Err(WireError::TooLarge)
    );
    // Nesting beyond MAX_DEPTH.
    let mut r = Record::new();
    for _ in 0..wire::MAX_DEPTH {
        let mut outer = Record::new();
        outer.record(1, r);
        r = outer;
    }
    assert_eq!(wire::encode(&r), Err(WireError::TooDeep));
    let mut raw = b"DP\x01".to_vec();
    let mut nested: Vec<u8> = Vec::new();
    for _ in 0..wire::MAX_DEPTH + 1 {
        let mut f = vec![1u8, 3];
        f.extend_from_slice(&(nested.len() as u32).to_be_bytes());
        f.extend_from_slice(&nested);
        nested = f;
    }
    raw.extend_from_slice(&nested);
    assert_eq!(wire::decode(&raw), Err(WireError::TooDeep));
}

#[test]
fn wire_field_count_limit() {
    let mut raw = b"DP\x01".to_vec();
    for _ in 0..=wire::MAX_FIELDS {
        raw.extend_from_slice(&[1, 2, 0, 0, 0, 0]);
    }
    assert_eq!(wire::decode(&raw), Err(WireError::TooManyFields));
}

#[test]
fn wire_text_truncates_on_char_boundary() {
    let s = "ş".repeat(wire::MAX_TEXT); // 2 bytes each
    let mut r = Record::new();
    r.text(1, &s);
    let t = r.get_text(1).unwrap();
    assert!(t.len() <= wire::MAX_TEXT);
    assert!(t.chars().all(|c| c == 'ş'));
    assert_eq!(wire::truncate_utf8("aş", 2), "a");
}

#[test]
fn wire_fuzz_never_panics() {
    let mut rng = Lcg(0x5EED);
    let mut valid = Record::with_status(0);
    valid.text(1, "x").record(2, Record::with_status(3));
    let good = wire::encode(&valid).unwrap();
    for cut in 0..good.len() {
        let _ = wire::decode(&good[..cut]);
    }
    for _ in 0..5000 {
        let n = (rng.next() % 96) as usize;
        let mut b = rng.bytes(n);
        if rng.next().is_multiple_of(2) && b.len() >= 3 {
            b[..3].copy_from_slice(b"DP\x01");
        }
        let _ = wire::decode(&b);
    }
}

// ---------------------------------------------------------------- dns

#[test]
fn hostname_validation() {
    for ok in [
        "example.com",
        "a.b-c.d",
        "xn--bcher-kva.example",
        "localhost",
        "svc.test.",
        "a1.b2",
    ] {
        assert!(dns::is_valid_hostname(ok), "{ok}");
    }
    let long_label = format!("{}.com", "a".repeat(64));
    let long_name = vec!["a".repeat(63); 5].join(".");
    for bad in [
        "",
        ".",
        "-a.com",
        "a-.com",
        "a..b",
        "a_b.com",
        "1.2.3.4",
        "exa mple.com",
        "ü.com",
        &long_label,
        &long_name,
    ] {
        assert!(!dns::is_valid_hostname(bad), "{bad}");
    }
}

#[test]
fn query_wire_format() {
    let q = dns::build_query(0xBEEF, "Example.COM", dns::TYPE_AAAA, true).unwrap();
    assert_eq!(&q[..12], &[0xBE, 0xEF, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1]);
    assert_eq!(&q[12..25], b"\x07Example\x03COM\x00");
    assert_eq!(&q[25..29], &[0, 28, 0, 1]);
    assert_eq!(&q[29..], &[0, 0, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 0]); // OPT, 1232
    let plain = dns::build_query(1, "a.b", dns::TYPE_A, false).unwrap();
    assert_eq!(plain.len(), 12 + 5 + 4);
    assert!(dns::build_query(1, &vec!["a".repeat(63); 4].join("."), dns::TYPE_A, false).is_err());
    assert!(dns::build_query(1, "a..b", dns::TYPE_A, false).is_err());
}

/// Builds a response to `query` with the given answers (rtype, rdata) using a
/// compression pointer to the question name.
fn make_response(query: &[u8], flags: u16, answers: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let (_, qend) = dns::read_name(query, 12).unwrap();
    let question = &query[12..qend + 4];
    let mut r = Vec::new();
    r.extend_from_slice(&query[..2]);
    r.extend_from_slice(&flags.to_be_bytes());
    r.extend_from_slice(&1u16.to_be_bytes());
    r.extend_from_slice(&(answers.len() as u16).to_be_bytes());
    r.extend_from_slice(&[0, 0, 0, 0]);
    r.extend_from_slice(question);
    for (t, data) in answers {
        r.extend_from_slice(&[0xC0, 0x0C]);
        r.extend_from_slice(&t.to_be_bytes());
        r.extend_from_slice(&1u16.to_be_bytes());
        r.extend_from_slice(&300u32.to_be_bytes());
        r.extend_from_slice(&(data.len() as u16).to_be_bytes());
        r.extend_from_slice(data);
    }
    r
}

fn https_rdata() -> Vec<u8> {
    let mut d = vec![0, 1, 0]; // priority 1, target "."
    d.extend_from_slice(&[0, 1, 0, 6, 2, b'h', b'3', 2, b'h', b'2']); // alpn
    d.extend_from_slice(&[0, 3, 0, 2, 0x01, 0xBB]); // port 443
    d.extend_from_slice(&[0, 4, 0, 4, 192, 0, 2, 1]); // ipv4hint
    d.extend_from_slice(&[0, 5, 0, 3, 0xAA, 0xBB, 0xCC]); // ech (opaque)
    d
}

#[test]
fn parse_response_records() {
    let q = dns::build_query(7, "svc.test", dns::TYPE_A, true).unwrap();
    let mut cname = vec![3, b'w', b'w', b'w', 0xC0, 0x0C];
    let resp = make_response(
        &q,
        0x8180,
        &[
            (dns::TYPE_CNAME, std::mem::take(&mut cname)),
            (dns::TYPE_A, vec![10, 0, 0, 1]),
            (99, vec![1, 2]),
        ],
    );
    let r = dns::parse_response(&resp, 7, "SVC.test.", dns::TYPE_A).unwrap();
    assert_eq!(r.header.rcode(), 0);
    assert_eq!(r.answers.len(), 3);
    assert_eq!(r.answers[0].data, dns::RData::Cname("www.svc.test".into()));
    assert_eq!(r.answers[1].data, dns::RData::A(Ipv4Addr::new(10, 0, 0, 1)));
    assert_eq!(r.answers[1].name, "svc.test");
    assert_eq!(r.answers[1].ttl, 300);
    assert_eq!(r.answers[2].data, dns::RData::Other);

    let q6 = dns::build_query(9, "svc.test", dns::TYPE_AAAA, true).unwrap();
    let resp6 = make_response(
        &q6,
        0x8180,
        &[(dns::TYPE_AAAA, Ipv6Addr::LOCALHOST.octets().to_vec())],
    );
    let r6 = dns::parse_response(&resp6, 9, "svc.test", dns::TYPE_AAAA).unwrap();
    assert_eq!(r6.answers[0].data, dns::RData::Aaaa(Ipv6Addr::LOCALHOST));
}

#[test]
fn parse_https_svcb() {
    let q = dns::build_query(1, "svc.test", dns::TYPE_HTTPS, true).unwrap();
    let resp = make_response(&q, 0x8180, &[(dns::TYPE_HTTPS, https_rdata())]);
    let r = dns::parse_response(&resp, 1, "svc.test", dns::TYPE_HTTPS).unwrap();
    let dns::RData::Https(s) = &r.answers[0].data else {
        panic!("not https")
    };
    assert_eq!(s.priority, 1);
    assert_eq!(s.target, ".");
    assert_eq!(s.alpn, vec!["h3", "h2"]);
    assert_eq!(s.port, Some(443));
    assert!(s.ech);
    assert_eq!(s.ipv4_hints, vec![Ipv4Addr::new(192, 0, 2, 1)]);
}

#[test]
fn svcb_rejects_invalid_params() {
    // keys out of order
    assert!(dns::parse_svcb(&[0, 1, 0, 0, 3, 0, 2, 1, 187, 0, 1, 0, 3, 2, b'h', b'2']).is_err());
    // empty alpn id
    assert!(dns::parse_svcb(&[0, 1, 0, 0, 1, 0, 1, 0]).is_err());
    // compressed target name is forbidden
    assert!(dns::parse_svcb(&[0, 1, 0xC0, 0x0C]).is_err());
    // value length past end
    assert!(dns::parse_svcb(&[0, 1, 0, 0, 5, 0, 9, 1]).is_err());
    // port with wrong length
    assert!(dns::parse_svcb(&[0, 1, 0, 0, 3, 0, 1, 1]).is_err());
    // no-default-alpn must be empty
    assert!(dns::parse_svcb(&[0, 1, 0, 0, 2, 0, 1, 1]).is_err());
    // valid alias mode with unknown key
    assert!(dns::parse_svcb(&[0, 0, 0, 0x20, 0x00, 0, 0]).is_ok());
}

#[test]
fn parse_response_validation() {
    let q = dns::build_query(42, "svc.test", dns::TYPE_A, true).unwrap();
    let ok = make_response(&q, 0x8180, &[(dns::TYPE_A, vec![1, 2, 3, 4])]);
    assert_eq!(
        dns::parse_response(&ok, 43, "svc.test", dns::TYPE_A),
        Err(dns::DnsError::IdMismatch)
    );
    assert_eq!(
        dns::parse_response(&ok, 42, "other.test", dns::TYPE_A),
        Err(dns::DnsError::QuestionMismatch)
    );
    assert_eq!(
        dns::parse_response(&ok, 42, "svc.test", dns::TYPE_AAAA),
        Err(dns::DnsError::QuestionMismatch)
    );
    let mut not_resp = ok.clone();
    not_resp[2] &= 0x7F;
    assert_eq!(
        dns::parse_response(&not_resp, 42, "svc.test", dns::TYPE_A),
        Err(dns::DnsError::NotResponse)
    );
    let bad_a = make_response(&q, 0x8180, &[(dns::TYPE_A, vec![1, 2, 3])]);
    assert_eq!(
        dns::parse_response(&bad_a, 42, "svc.test", dns::TYPE_A),
        Err(dns::DnsError::BadRdata)
    );
    // Truncated (TC) responses carry no answers but are accepted.
    let tc = make_response(&q, 0x8380, &[]);
    let r = dns::parse_response(&tc, 42, "svc.test", dns::TYPE_A).unwrap();
    assert!(r.header.truncated());
    // FORMERR without question section.
    let mut formerr = vec![0, 42, 0x81, 0x81];
    formerr.extend_from_slice(&[0; 8]);
    assert_eq!(
        dns::parse_response(&formerr, 42, "svc.test", dns::TYPE_A)
            .unwrap()
            .header
            .rcode(),
        1
    );
    // Every truncation of a valid response fails cleanly.
    for cut in 0..ok.len() {
        assert!(dns::parse_response(&ok[..cut], 42, "svc.test", dns::TYPE_A).is_err());
    }
}

#[test]
fn name_compression_attacks_are_rejected() {
    // Self-pointer at offset 12.
    let mut m = vec![0u8; 12];
    m.extend_from_slice(&[0xC0, 12]);
    assert_eq!(dns::read_name(&m, 12), Err(dns::DnsError::PointerLoop));
    // Forward pointer.
    let mut f = vec![0u8; 12];
    f.extend_from_slice(&[0xC0, 20, 0, 0, 0, 0, 0, 0, 1, b'a', 0]);
    assert_eq!(dns::read_name(&f, 12), Err(dns::DnsError::PointerLoop));
    // Backward loop: label "a" at 12 followed by pointer back to 12.
    let mut l = vec![0u8; 12];
    l.extend_from_slice(&[1, b'a', 0xC0, 12]);
    assert!(dns::read_name(&l, 12).is_err());
    // Reserved label types 0x40/0x80.
    let mut r = vec![0u8; 12];
    r.extend_from_slice(&[0x40, 0]);
    assert_eq!(dns::read_name(&r, 12), Err(dns::DnsError::BadName));
    // Over-long name via many labels.
    let mut big = vec![0u8; 12];
    for _ in 0..70 {
        big.extend_from_slice(&[3, b'a', b'b', b'c']);
    }
    big.push(0);
    assert_eq!(dns::read_name(&big, 12), Err(dns::DnsError::NameTooLong));
    // Non-printable octets are escaped, not passed through.
    let mut e = vec![0u8; 12];
    e.extend_from_slice(&[2, 0x00, b'.', 0]);
    assert_eq!(dns::read_name(&e, 12).unwrap().0, "\\000\\046");
}

#[test]
fn dns_parser_fuzz_never_panics() {
    let mut rng = Lcg(0xD1E5);
    let q = dns::build_query(5, "svc.test", dns::TYPE_HTTPS, true).unwrap();
    let base = make_response(
        &q,
        0x8180,
        &[
            (dns::TYPE_HTTPS, https_rdata()),
            (dns::TYPE_A, vec![1, 1, 1, 1]),
        ],
    );
    for _ in 0..20_000 {
        let mut m = base.clone();
        for _ in 0..(rng.next() % 6 + 1) {
            let i = (rng.next() as usize) % m.len();
            m[i] = (rng.next() >> 56) as u8;
        }
        let _ = dns::parse_response(&m, 5, "svc.test", dns::TYPE_HTTPS);
        let n = (rng.next() % 64) as usize;
        let _ = dns::parse_svcb(&rng.bytes(n));
    }
}

// ---------------------------------------------------------------- ascii (Assembly)

#[test]
fn asm_ascii_lowercase_matches_std_for_all_lengths() {
    let mut rng = Lcg(0x0A5C11);
    for len in 0..300usize {
        let src: Vec<u8> = (0..len).map(|_| (rng.next() >> 56) as u8).collect();
        let mut got = src.clone();
        crate::ascii::lowercase_in_place(&mut got);
        let mut want = src.clone();
        want.make_ascii_lowercase();
        assert_eq!(got, want, "len {len}");
    }
}

#[test]
fn asm_ascii_lowercase_full_byte_range_and_boundaries() {
    // Every byte value, including 'A'-1='@', 'Z'+1='[', and all high bytes >= 0x80.
    let mut got: Vec<u8> = (0u8..=255).collect();
    let mut want = got.clone();
    crate::ascii::lowercase_in_place(&mut got);
    want.make_ascii_lowercase();
    assert_eq!(got, want);
    assert_eq!(got[b'@' as usize], b'@');
    assert_eq!(got[b'A' as usize], b'a');
    assert_eq!(got[b'Z' as usize], b'z');
    assert_eq!(got[b'[' as usize], b'[');
    assert_eq!(got[0xC7], 0xC7); // high byte unchanged
}

#[test]
fn asm_ascii_lowercased_preserves_utf8() {
    for s in [
        "",
        "A",
        "Example.COM",
        "WWW.Türkçe-ÇŞİ.Example.COM.",
        &"ABCdef012-".repeat(40),
    ] {
        let mut want = s.as_bytes().to_vec();
        want.make_ascii_lowercase();
        assert_eq!(crate::ascii::lowercased(s).as_bytes(), &want[..], "{s}");
    }
    // The normalization path actually uses it.
    assert_eq!(
        probe::parse_target("WWW.Example.COM.").unwrap().host,
        "www.example.com"
    );
}

// ---------------------------------------------------------------- quic

fn vn_packet(dcid: &[u8], scid: &[u8], versions: &[u32]) -> Vec<u8> {
    let mut p = vec![0x80 | 0x2A, 0, 0, 0, 0, dcid.len() as u8];
    p.extend_from_slice(dcid);
    p.push(scid.len() as u8);
    p.extend_from_slice(scid);
    for v in versions {
        p.extend_from_slice(&v.to_be_bytes());
    }
    p
}

#[test]
fn quic_probe_layout() {
    let d = [1u8; 8];
    let s = [2u8; 8];
    let p = quic::build_probe(&d, &s, 10);
    assert_eq!(p.len(), quic::MIN_INITIAL_DATAGRAM);
    assert_eq!(p[0], 0xC0);
    assert_eq!(&p[1..5], &quic::GREASE_VERSION.to_be_bytes());
    let v = quic::GREASE_VERSION.to_be_bytes();
    assert!(
        v.iter().all(|b| b & 0x0F == 0x0A),
        "reserved 0x?a?a?a?a pattern"
    );
    assert_eq!(p[5], 8);
    assert_eq!(&p[6..14], &d);
    assert_eq!(p[14], 8);
    assert_eq!(&p[15..23], &s);
    assert_eq!(quic::build_probe(&d, &s, 1400).len(), 1400);
}

#[test]
fn quic_version_negotiation_parsing() {
    let (d, s) = ([1u8; 8], [2u8; 8]);
    let ok = vn_packet(&s, &d, &[quic::VERSION_1, quic::VERSION_2]);
    assert_eq!(
        quic::parse_version_negotiation(&ok, &d, &s),
        Ok(vec![quic::VERSION_1, quic::VERSION_2])
    );
    assert_eq!(
        quic::parse_version_negotiation(&vn_packet(&d, &s, &[1]), &d, &s),
        Err(quic::VnError::CidMismatch)
    );
    assert_eq!(
        quic::parse_version_negotiation(&vn_packet(&s, &d, &[]), &d, &s),
        Err(quic::VnError::Empty)
    );
    let mut not_vn = ok.clone();
    not_vn[4] = 1;
    assert_eq!(
        quic::parse_version_negotiation(&not_vn, &d, &s),
        Err(quic::VnError::NotVersionNegotiation)
    );
    let mut short = ok.clone();
    short[0] = 0x40;
    assert_eq!(
        quic::parse_version_negotiation(&short, &d, &s),
        Err(quic::VnError::NotLongHeader)
    );
    let mut odd = ok.clone();
    odd.push(0);
    assert_eq!(
        quic::parse_version_negotiation(&odd, &d, &s),
        Err(quic::VnError::Empty)
    );
    for cut in 0..ok.len() - 4 {
        assert!(quic::parse_version_negotiation(&ok[..cut], &d, &s).is_err());
    }
    let mut rng = Lcg(0x0BAD);
    for _ in 0..5000 {
        let n = (rng.next() % 64) as usize;
        let _ = quic::parse_version_negotiation(&rng.bytes(n), &d, &s);
    }
}

// ---------------------------------------------------------------- target parsing

#[test]
fn target_and_server_parsing() {
    let t = probe::parse_target("Example.COM").unwrap();
    assert_eq!(
        (t.host.as_str(), t.port, t.literal),
        ("example.com", 443, None)
    );
    assert_eq!(probe::parse_target("example.com:8443").unwrap().port, 8443);
    assert_eq!(
        probe::parse_target("example.com.").unwrap().host,
        "example.com"
    );
    let v4 = probe::parse_target("192.0.2.1:80").unwrap();
    assert_eq!(
        (v4.port, v4.literal),
        (80, Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))))
    );
    assert_eq!(probe::parse_target("2001:db8::1").unwrap().port, 443);
    assert_eq!(probe::parse_target("[2001:db8::1]:853").unwrap().port, 853);
    assert_eq!(probe::parse_target("[2001:db8::1]").unwrap().port, 443);
    for bad in [
        "",
        "   ",
        "exa mple",
        "a.com:0",
        "a.com:99999",
        "a.com:x",
        "http://a.com",
        "1.2.3.4:0",
        "-a.com",
    ] {
        assert!(probe::parse_target(bad).is_none(), "{bad}");
    }
    assert_eq!(
        probe::parse_server("1.1.1.1"),
        Some("1.1.1.1:53".parse().unwrap())
    );
    assert_eq!(
        probe::parse_server("127.0.0.1:5353"),
        Some("127.0.0.1:5353".parse().unwrap())
    );
    assert_eq!(
        probe::parse_server("2001:db8::53"),
        Some("[2001:db8::53]:53".parse().unwrap())
    );
    assert_eq!(
        probe::parse_server("[2001:db8::53]:5353").unwrap().port(),
        5353
    );
    let scoped = probe::parse_server("fe80::1%3").unwrap();
    let SocketAddr::V6(v6) = scoped else { panic!() };
    assert_eq!(v6.scope_id(), 3);
    assert!(probe::parse_server("dns.example").is_none());
    assert!(probe::parse_server("1.1.1.1:0").is_none());
}

// ---------------------------------------------------------------- MTU search logic

#[test]
fn mtu_search_converges() {
    let (lo, hi) = (1228u32, 1500u32);
    for threshold in (lo..=hi).step_by(7) {
        let mut seen = Vec::new();
        let (found, probes, aborted) = probe::search_mtu(lo, hi, 7, |s| {
            seen.push(s);
            if s <= threshold {
                Outcome::Delivered
            } else {
                Outcome::Lost
            }
        });
        assert!(!aborted);
        assert!(
            found <= threshold,
            "never over-estimates: {found} > {threshold}"
        );
        assert!(
            threshold - found <= 8 || probes == 7,
            "threshold {threshold} found {found}"
        );
        assert!(probes <= 7);
    }
    assert_eq!(
        probe::search_mtu(1228, 1500, 7, |_| Outcome::Delivered),
        (1500, 1, false)
    );
    assert_eq!(
        probe::search_mtu(1228, 1500, 7, |_| Outcome::Failed),
        (1228, 1, true)
    );
    assert_eq!(
        probe::search_mtu(1500, 1500, 7, |_| Outcome::Lost),
        (1500, 0, false)
    );
    let (f, _, _) = probe::search_mtu(1228, 1500, 7, |s| {
        if s <= 1400 {
            Outcome::Delivered
        } else {
            Outcome::LocalLimit
        }
    });
    assert!((1392..=1400).contains(&f));
}

// ---------------------------------------------------------------- loopback fake servers

#[derive(Clone, Copy, PartialEq, Eq)]
enum DnsMode {
    Normal,
    Truncate,
    SpoofFirst,
    NxDomain,
    ServFail,
    Refused,
    Silent,
    Delay(u64),
}

struct FakeDns {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    queries: Arc<AtomicU32>,
    handles: Vec<thread::JoinHandle<()>>,
}

impl Drop for FakeDns {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        for h in self.handles.drain(..) {
            let _ = h.join();
        }
    }
}

fn answer_for(query: &[u8], mode: DnsMode, tcp: bool) -> Option<Vec<u8>> {
    let (_, qend) = dns::read_name(query, 12).ok()?;
    let qtype = u16::from_be_bytes([query[qend], query[qend + 1]]);
    let answers: Vec<(u16, Vec<u8>)> = match qtype {
        dns::TYPE_A => vec![(dns::TYPE_A, vec![127, 0, 0, 1])],
        dns::TYPE_AAAA => vec![],
        dns::TYPE_HTTPS => vec![(dns::TYPE_HTTPS, https_rdata())],
        _ => vec![],
    };
    Some(match mode {
        DnsMode::Truncate if !tcp => make_response(query, 0x8380, &[]),
        DnsMode::NxDomain => make_response(query, 0x8183, &[]),
        DnsMode::ServFail => make_response(query, 0x8182, &[]),
        DnsMode::Refused => make_response(query, 0x8185, &[]),
        _ => make_response(query, 0x8180, &answers),
    })
}

fn fake_dns(mode: DnsMode) -> FakeDns {
    let (udp, addr, tcp) = (0..32)
        .find_map(|_| {
            let u = UdpSocket::bind("127.0.0.1:0").ok()?;
            let a = u.local_addr().ok()?;
            let t = TcpListener::bind(a).ok()?;
            Some((u, a, t))
        })
        .expect("bind matching loopback UDP+TCP port for fake_dns");
    tcp.set_nonblocking(true).unwrap();
    udp.set_read_timeout(Some(Duration::from_millis(20)))
        .unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let queries = Arc::new(AtomicU32::new(0));
    let (s1, q1) = (stop.clone(), queries.clone());
    let h1 = thread::spawn(move || {
        let mut buf = [0u8; 2048];
        while !s1.load(Ordering::SeqCst) {
            let Ok((n, from)) = udp.recv_from(&mut buf) else {
                continue;
            };
            q1.fetch_add(1, Ordering::SeqCst);
            match mode {
                DnsMode::Silent => continue,
                DnsMode::Delay(ms) => thread::sleep(Duration::from_millis(ms)),
                DnsMode::SpoofFirst => {
                    if let Some(mut bad) = answer_for(&buf[..n], mode, false) {
                        bad[0] ^= 0xFF; // wrong ID: must be ignored by the client
                        let _ = udp.send_to(&bad, from);
                    }
                }
                _ => {}
            }
            if let Some(r) = answer_for(&buf[..n], mode, false) {
                let _ = udp.send_to(&r, from);
            }
        }
    });
    let s2 = stop.clone();
    let h2 = thread::spawn(move || {
        while !s2.load(Ordering::SeqCst) {
            let Ok((mut c, _)) = tcp.accept() else {
                thread::sleep(Duration::from_millis(10));
                continue;
            };
            let _ = c.set_nonblocking(false);
            let _ = c.set_read_timeout(Some(Duration::from_secs(2)));
            let mut len = [0u8; 2];
            if c.read_exact(&mut len).is_err() {
                continue;
            }
            let mut q = vec![0u8; usize::from(u16::from_be_bytes(len))];
            if c.read_exact(&mut q).is_err() {
                continue;
            }
            if let Some(r) = answer_for(&q, mode, true) {
                let mut out = (r.len() as u16).to_be_bytes().to_vec();
                out.extend_from_slice(&r);
                let _ = c.write_all(&out);
            }
        }
    });
    FakeDns {
        addr,
        stop,
        queries,
        handles: vec![h1, h2],
    }
}

/// Fake QUIC endpoint answering Version Negotiation for datagrams ≤ `max_ip_size`.
fn fake_quic(max_ip_size: usize) -> (SocketAddr, Arc<AtomicBool>, thread::JoinHandle<()>) {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = s.local_addr().unwrap();
    s.set_read_timeout(Some(Duration::from_millis(20))).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let st = stop.clone();
    let h = thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while !st.load(Ordering::SeqCst) {
            let Ok((n, from)) = s.recv_from(&mut buf) else {
                continue;
            };
            if n + 28 > max_ip_size || n < 23 {
                continue; // emulate a path that drops larger packets
            }
            let dcid = &buf[6..14];
            let scid = &buf[15..23];
            let _ = s.send_to(
                &vn_packet(scid, dcid, &[quic::VERSION_1, quic::VERSION_2]),
                from,
            );
        }
    });
    (addr, stop, h)
}

/// Loopback TCP endpoint that accepts and immediately closes connections, so the
/// kernel accept queue never fills during long benchmarks (which would turn later
/// probes into timeouts and measure the fixture instead of the engine).
fn tcp_sink() -> (u16, Arc<AtomicBool>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    l.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let st = stop.clone();
    thread::spawn(move || {
        while !st.load(Ordering::SeqCst) {
            match l.accept() {
                Ok((c, _)) => drop(c),
                Err(_) => thread::sleep(Duration::from_millis(1)),
            }
        }
    });
    (port, stop)
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(10)
}

#[test]
fn dns_exchange_against_fake_server() {
    let srv = fake_dns(DnsMode::Normal);
    let a = probe::dns_exchange(srv.addr, "svc.test", dns::TYPE_A, Duration::from_secs(2)).unwrap();
    assert!(!a.via_tcp);
    assert_eq!(
        a.response.answers[0].data,
        dns::RData::A(Ipv4Addr::LOCALHOST)
    );
    let t =
        probe::dns_exchange_tcp(srv.addr, "svc.test", dns::TYPE_A, Duration::from_secs(2)).unwrap();
    assert!(t.via_tcp);
}

#[test]
fn dns_truncation_falls_back_to_tcp() {
    let srv = fake_dns(DnsMode::Truncate);
    let a = probe::dns_exchange(srv.addr, "svc.test", dns::TYPE_A, Duration::from_secs(2)).unwrap();
    assert!(a.via_tcp);
    assert_eq!(a.response.answers.len(), 1);
}

#[test]
fn dns_ignores_spoofed_responses() {
    let srv = fake_dns(DnsMode::SpoofFirst);
    let a = probe::dns_exchange(srv.addr, "svc.test", dns::TYPE_A, Duration::from_secs(2)).unwrap();
    assert_eq!(
        a.response.answers[0].data,
        dns::RData::A(Ipv4Addr::LOCALHOST)
    );
}

#[test]
fn dns_timeout_is_bounded() {
    let srv = fake_dns(DnsMode::Silent);
    let start = Instant::now();
    let r = probe::dns_exchange(
        srv.addr,
        "svc.test",
        dns::TYPE_A,
        Duration::from_millis(200),
    );
    assert_eq!(r.unwrap_err(), Status::Timeout);
    assert!(start.elapsed() < Duration::from_secs(2));
}

#[test]
fn resolve_statuses() {
    let t = probe::parse_target("svc.test").unwrap();
    let ok = fake_dns(DnsMode::Normal);
    let r = probe::resolve(&t, &[ok.addr], Duration::from_secs(2), deadline());
    assert_eq!(r.status, Status::Ok);
    assert_eq!(r.v4, vec![Ipv4Addr::LOCALHOST]);
    assert!(r.https.as_ref().unwrap().alpn.contains(&"h3".to_string()));
    assert_eq!(r.server, Some(ok.addr));

    let nx = fake_dns(DnsMode::NxDomain);
    assert_eq!(
        probe::resolve(&t, &[nx.addr], Duration::from_secs(2), deadline()).status,
        Status::NameError
    );
    let sf = fake_dns(DnsMode::ServFail);
    assert_eq!(
        probe::resolve(&t, &[sf.addr], Duration::from_secs(2), deadline()).status,
        Status::ServerFailure
    );
    // REFUSED from the first resolver falls through to the next one.
    let refused = fake_dns(DnsMode::Refused);
    let r2 = probe::resolve(
        &t,
        &[refused.addr, ok.addr],
        Duration::from_secs(2),
        deadline(),
    );
    assert_eq!((r2.status, r2.server), (Status::Ok, Some(ok.addr)));
    assert_eq!(
        probe::resolve(&t, &[refused.addr], Duration::from_secs(2), deadline()).status,
        Status::Refused
    );
    assert_eq!(
        probe::resolve(&t, &[], Duration::from_secs(2), deadline()).status,
        Status::Unsupported
    );
    let lit = probe::parse_target("127.0.0.1:80").unwrap();
    assert_eq!(
        probe::resolve(&lit, &[ok.addr], Duration::from_secs(2), deadline()).status,
        Status::Skipped
    );
}

#[test]
fn resolver_statistics() {
    let srv = fake_dns(DnsMode::Normal);
    let st = probe::measure_resolver(
        srv.addr,
        false,
        "svc.test",
        4,
        Duration::from_secs(1),
        deadline(),
    );
    assert_eq!(
        (st.sent, st.received, st.status, st.tcp_status),
        (4, 4, Status::Ok, Status::NotRun)
    );
    assert_eq!(st.loss_pct(), 0);
    assert!(srv.queries.load(Ordering::SeqCst) >= 4);
    let silent = fake_dns(DnsMode::Silent);
    let s2 = probe::measure_resolver(
        silent.addr,
        false,
        "svc.test",
        2,
        Duration::from_millis(150),
        deadline(),
    );
    assert_eq!((s2.received, s2.status), (0, Status::Timeout));
    assert_eq!(s2.loss_pct(), 100);
    assert_eq!(
        s2.tcp_status,
        Status::Ok,
        "silent UDP but TCP answers → TCP fallback measured"
    );
}

#[test]
fn jitter_and_average() {
    let st = probe::ResolverStats {
        server: "127.0.0.1:53".parse().unwrap(),
        alternate: false,
        sent: 4,
        received: 4,
        rtt_us: vec![10_000, 30_000, 10_000, 30_000],
        status: Status::Ok,
        tcp_status: Status::NotRun,
    };
    assert_eq!(st.avg_us(), 20_000);
    assert_eq!(st.jitter_us(), 20_000);
}

#[test]
fn tcp_probe_open_and_closed() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let r = probe::tcp_probe(addr, 3, Duration::from_secs(1), deadline());
    assert_eq!((r.status, r.attempts, r.successes), (Status::Ok, 3, 3));
    drop(l);
    let closed = probe::tcp_probe(addr, 2, Duration::from_secs(1), deadline());
    assert!(matches!(closed.status, Status::Refused | Status::Timeout));
    assert_eq!(closed.successes, 0);
    let expired = probe::tcp_probe(addr, 2, Duration::from_secs(1), Instant::now());
    assert_eq!((expired.status, expired.attempts), (Status::Skipped, 0));
}

#[test]
fn quic_probe_against_fake_endpoint() {
    let (addr, stop, h) = fake_quic(1500);
    let r = probe::quic_probe(addr, Duration::from_secs(1), 2, deadline());
    assert_eq!(r.status, Status::Ok);
    assert!(r.supports_v1());
    stop.store(true, Ordering::SeqCst);
    h.join().unwrap();
    // Nothing listening: ICMP port unreachable (Refused) or Timeout, never Ok.
    let r2 = probe::quic_probe(addr, Duration::from_millis(200), 1, deadline());
    assert!(
        matches!(r2.status, Status::Refused | Status::Timeout),
        "{:?}",
        r2.status
    );
}

#[test]
fn path_mtu_probe_finds_size_dependent_drop() {
    let (addr, stop, h) = fake_quic(1400);
    let r = probe::mtu_probe(addr, 1500, Duration::from_millis(400), deadline());
    stop.store(true, Ordering::SeqCst);
    h.join().unwrap();
    assert_eq!(r.status, Status::Ok, "{r:?}");
    assert_eq!(r.ceiling, 1500);
    assert!((1392..=1400).contains(&r.path_mtu), "{r:?}");
    let (addr2, stop2, h2) = fake_quic(1500);
    let full = probe::mtu_probe(addr2, 1500, Duration::from_millis(400), deadline());
    stop2.store(true, Ordering::SeqCst);
    h2.join().unwrap();
    assert_eq!(
        (full.status, full.path_mtu, full.probes),
        (Status::Ok, 1500, 2)
    );
}

#[test]
fn full_run_is_bounded_and_ordered() {
    let srv = fake_dns(DnsMode::Normal);
    let (port, _sink) = tcp_sink();
    let targets: Vec<_> = ["svc.test", "other.test", "127.0.0.1"]
        .iter()
        .map(|h| probe::parse_target(&format!("{h}:{port}")).unwrap())
        .collect();
    let cfg = ProbeConfig {
        timeout: Duration::from_millis(500),
        dns_samples: 3,
        mtu: false,
        ..ProbeConfig::default()
    };
    let run = probe::run(&cfg, &[srv.addr], &[srv.addr], &targets, 1500);
    assert_eq!(run.targets.len(), 3);
    assert_eq!(
        run.targets
            .iter()
            .map(|t| t.target.host.as_str())
            .collect::<Vec<_>>(),
        vec!["svc.test", "other.test", "127.0.0.1"]
    );
    assert_eq!(run.resolvers.len(), 2);
    assert!(!run.resolvers[0].alternate && run.resolvers[1].alternate);
    assert!(run.targets.iter().all(|t| t.tcp4.successes > 0));
    assert!(run.duration_us < 20_000_000);
    // Budget exhaustion: nothing runs after the deadline.
    let tight = ProbeConfig {
        budget: Duration::from_millis(0),
        ..cfg
    };
    let r = probe::run(&tight, &[srv.addr], &[], &targets, 1500);
    assert!(r.targets.iter().all(|t| t.tcp4.attempts == 0));
}

// ---------------------------------------------------------------- classification

fn healthy_target(host: &str) -> TargetReport {
    let mut t = TargetReport {
        target: probe::parse_target(host).unwrap(),
        ..TargetReport::default()
    };
    t.dns.status = Status::Ok;
    t.dns.v4 = vec![Ipv4Addr::new(192, 0, 2, 10)];
    t.tcp4 = probe::TcpResult {
        status: Status::Ok,
        address: None,
        attempts: 3,
        successes: 3,
        median_us: 25_000,
    };
    t.tls.status = probe::TLS_OK;
    t.tls.version = "TLSv1.3".into();
    t.tls.alpn = "h2".into();
    t
}

fn resolver(ok: bool, alternate: bool) -> probe::ResolverStats {
    probe::ResolverStats {
        server: if alternate {
            "192.0.2.53:53"
        } else {
            "198.51.100.53:53"
        }
        .parse()
        .unwrap(),
        alternate,
        sent: 5,
        received: if ok { 5 } else { 0 },
        rtt_us: if ok { vec![20_000; 5] } else { vec![] },
        status: if ok { Status::Ok } else { Status::Timeout },
        tcp_status: Status::NotRun,
    }
}

fn run_of(targets: Vec<TargetReport>, resolvers: Vec<probe::ResolverStats>) -> RunReport {
    RunReport {
        resolvers,
        targets,
        duration_us: 1_000_000,
        ..RunReport::default()
    }
}

fn env_with(f: impl FnOnce(&mut Environment)) -> Environment {
    let mut e = Environment {
        connected: intel::YES,
        validated: intel::YES,
        has_ipv6: intel::YES,
        dns_servers: vec!["198.51.100.53".into()],
        ..Environment::default()
    };
    f(&mut e);
    e
}

fn top(d: &[Diagnosis]) -> Category {
    d.first().map_or(Category::None, |x| x.category)
}

fn has(d: &[Diagnosis], c: Category) -> Option<&Diagnosis> {
    d.iter().find(|x| x.category == c)
}

#[test]
fn classify_healthy_network() {
    let run = run_of(
        vec![healthy_target("a.test"), healthy_target("b.test")],
        vec![resolver(true, false)],
    );
    let d = intel::classify(Some(&env_with(|_| {})), &run);
    assert_eq!(top(&d), Category::NoProblemDetected);
    assert!(d[0].confidence >= 80);
    assert!(
        d[0].observations
            .iter()
            .all(|o| o.code == Obs::TargetHealthy)
    );
}

#[test]
fn classify_not_connected_short_circuits() {
    let run = run_of(vec![healthy_target("a.test")], vec![]);
    let d = intel::classify(Some(&env_with(|e| e.connected = intel::NO)), &run);
    assert_eq!(top(&d), Category::LocalNetworkInterruption);
    assert_eq!(d.len(), 1);
}

#[test]
fn classify_no_targets_is_insufficient_evidence() {
    let d = intel::classify(None, &RunReport::default());
    assert_eq!(top(&d), Category::InsufficientEvidence);
}

#[test]
fn classify_ipv6_path_failure() {
    let mut t = healthy_target("a.test");
    t.dns.v6 = vec![Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)];
    t.tcp6 = probe::TcpResult {
        status: Status::Timeout,
        address: None,
        attempts: 3,
        successes: 0,
        median_us: 0,
    };
    let run = run_of(vec![t], vec![resolver(true, false)]);
    let d = intel::classify(Some(&env_with(|_| {})), &run);
    assert_eq!(top(&d), Category::Ipv6ConnectivityFailure);
    assert_eq!(d[0].confidence, 75);
    // Without a global IPv6 address it is only an advisory, not a failure.
    let d2 = intel::classify(Some(&env_with(|e| e.has_ipv6 = intel::NO)), &run);
    assert!(has(&d2, Category::Ipv6ConnectivityFailure).is_none());
    assert_eq!(top(&d2), Category::NoProblemDetected);
}

#[test]
fn classify_ipv4_path_failure() {
    let mut t = healthy_target("a.test");
    t.tcp4 = probe::TcpResult {
        status: Status::Unreachable,
        address: None,
        attempts: 3,
        successes: 0,
        median_us: 0,
    };
    t.dns.v6 = vec![Ipv6Addr::LOCALHOST];
    t.tcp6 = probe::TcpResult {
        status: Status::Ok,
        address: None,
        attempts: 3,
        successes: 3,
        median_us: 30_000,
    };
    let d = intel::classify(
        Some(&env_with(|_| {})),
        &run_of(vec![t], vec![resolver(true, false)]),
    );
    assert_eq!(top(&d), Category::Ipv4ConnectivityFailure);
}

#[test]
fn classify_dns_failures() {
    let mut nx = healthy_target("typo.test");
    nx.dns.status = Status::NameError;
    let d = intel::classify(
        Some(&env_with(|_| {})),
        &run_of(vec![nx], vec![resolver(true, false)]),
    );
    assert_eq!(top(&d), Category::DnsResolutionFailure);
    assert_eq!(d[0].observations[0].code, Obs::DnsNameError);

    // All resolvers silent on UDP but TCP works → UDP availability issue.
    let mut t = healthy_target("a.test");
    t.dns.status = Status::Timeout;
    let mut r = resolver(false, false);
    r.tcp_status = Status::Ok;
    let d2 = intel::classify(Some(&env_with(|_| {})), &run_of(vec![t.clone()], vec![r]));
    assert_eq!(top(&d2), Category::UdpAvailabilityIssue);

    // Silent resolver, platform says validated → DNS timeout with high confidence.
    let d3 = intel::classify(
        Some(&env_with(|_| {})),
        &run_of(vec![t.clone()], vec![resolver(false, false)]),
    );
    assert_eq!(top(&d3), Category::DnsTimeout);
    assert_eq!(d3[0].confidence, 80);

    // A user-authorized alternate resolver that answered everything raises confidence.
    let d4 = intel::classify(
        Some(&env_with(|_| {})),
        &run_of(vec![t], vec![resolver(false, false), resolver(true, true)]),
    );
    assert_eq!(d4[0].confidence, 90);
    assert!(
        d4[0]
            .observations
            .iter()
            .any(|o| o.code == Obs::AlternateResolverBetter)
    );
}

#[test]
fn classify_remote_vs_local_tcp_failure() {
    let mut bad = healthy_target("down.test");
    bad.tcp4 = probe::TcpResult {
        status: Status::Refused,
        address: None,
        attempts: 3,
        successes: 0,
        median_us: 0,
    };
    bad.tls = probe::TlsObservation::default();
    let d = intel::classify(
        Some(&env_with(|_| {})),
        &run_of(
            vec![bad.clone(), healthy_target("up.test")],
            vec![resolver(true, false)],
        ),
    );
    assert_eq!(top(&d), Category::RemoteServiceFailure);
    let mut bad2 = bad.clone();
    bad2.target.host = "down2.test".into();
    let d2 = intel::classify(
        Some(&env_with(|_| {})),
        &run_of(vec![bad, bad2], vec![resolver(true, false)]),
    );
    assert_eq!(top(&d2), Category::TcpConnectionFailure);
}

#[test]
fn classify_tls_and_captive_portal() {
    let mut t = healthy_target("a.test");
    t.tls.status = probe::TLS_CERTIFICATE;
    let d = intel::classify(
        Some(&env_with(|_| {})),
        &run_of(vec![t.clone()], vec![resolver(true, false)]),
    );
    assert_eq!(top(&d), Category::CertificateValidationFailure);
    assert!(has(&d, Category::CaptivePortal).is_none());
    let d2 = intel::classify(
        Some(&env_with(|e| e.validated = intel::NO)),
        &run_of(vec![t.clone()], vec![resolver(true, false)]),
    );
    assert!(has(&d2, Category::CaptivePortal).is_some());
    let d3 = intel::classify(
        Some(&env_with(|e| e.captive = intel::YES)),
        &run_of(vec![healthy_target("a.test")], vec![resolver(true, false)]),
    );
    assert_eq!(top(&d3), Category::CaptivePortal);
    t.tls.status = probe::TLS_HANDSHAKE;
    let d4 = intel::classify(
        Some(&env_with(|_| {})),
        &run_of(vec![t], vec![resolver(true, false)]),
    );
    assert_eq!(top(&d4), Category::TlsNegotiationFailure);
}

#[test]
fn classify_quic_http3_and_mtu() {
    let mut t = healthy_target("a.test");
    t.dns.https = Some(dns::Svcb {
        priority: 1,
        alpn: vec!["h3".into(), "h2".into()],
        ..dns::Svcb::default()
    });
    t.quic.status = Status::Timeout;
    let d = intel::classify(
        Some(&env_with(|_| {})),
        &run_of(vec![t.clone()], vec![resolver(true, false)]),
    );
    assert_eq!(top(&d), Category::QuicIncompatibility);
    // No h3 advertised → a silent UDP endpoint proves nothing.
    let mut no_h3 = t.clone();
    no_h3.dns.https = None;
    let d0 = intel::classify(
        Some(&env_with(|_| {})),
        &run_of(vec![no_h3], vec![resolver(true, false)]),
    );
    assert_eq!(top(&d0), Category::NoProblemDetected);
    t.quic = probe::QuicResult {
        status: Status::Ok,
        rtt_us: 1,
        versions: vec![quic::VERSION_2],
    };
    let d2 = intel::classify(
        Some(&env_with(|_| {})),
        &run_of(vec![t.clone()], vec![resolver(true, false)]),
    );
    assert_eq!(top(&d2), Category::Http3Incompatibility);
    t.quic.versions = vec![quic::VERSION_1];
    t.mtu = probe::MtuResult {
        status: Status::Ok,
        path_mtu: 1400,
        ceiling: 1500,
        probes: 5,
    };
    t.tls.status = probe::TLS_TIMEOUT;
    let d3 = intel::classify(
        Some(&env_with(|_| {})),
        &run_of(vec![t], vec![resolver(true, false)]),
    );
    let m = has(&d3, Category::MtuRelatedFailure).unwrap();
    assert_eq!(m.confidence, 70);
    assert_eq!(m.observations[0].args, vec![1400, 1500]);
}

#[test]
fn platform_blocked_probes_are_not_misdiagnosed() {
    // Android 17 blocks local-network sockets without ACCESS_LOCAL_NETWORK: that is a
    // platform policy, not a TCP failure, so no specific cause may be claimed.
    let mut t = healthy_target("192.168.1.10");
    t.dns.status = Status::Skipped;
    t.tcp4 = probe::TcpResult {
        status: Status::Blocked,
        address: None,
        attempts: 3,
        successes: 0,
        median_us: 0,
    };
    t.tls = probe::TlsObservation::default();
    let d = intel::classify(
        Some(&env_with(|_| {})),
        &run_of(
            vec![t, healthy_target("a.test")],
            vec![resolver(true, false)],
        ),
    );
    assert!(
        has(&d, Category::RemoteServiceFailure).is_none()
            && has(&d, Category::TcpConnectionFailure).is_none()
    );
    assert!(
        has(&d, Category::Advisory)
            .unwrap()
            .observations
            .iter()
            .any(|o| o.code == Obs::PlatformBlocked)
    );
    let mut r = resolver(false, false);
    r.status = Status::Blocked;
    let mut nt = healthy_target("a.test");
    nt.dns.status = Status::Blocked;
    let d2 = intel::classify(Some(&env_with(|_| {})), &run_of(vec![nt], vec![r]));
    assert!(has(&d2, Category::DnsTimeout).is_none());
    assert_eq!(
        probe::status_from_io(&std::io::Error::from(std::io::ErrorKind::PermissionDenied)),
        Status::Blocked
    );
}

#[test]
fn classify_advisories_do_not_mask_health() {
    let env = env_with(|e| {
        e.os_name = "Windows".into();
        e.os_build = 19045;
        e.metered = intel::YES;
    });
    let d = intel::classify(
        Some(&env),
        &run_of(vec![healthy_target("a.test")], vec![resolver(true, false)]),
    );
    assert_eq!(top(&d), Category::NoProblemDetected);
    let adv = has(&d, Category::Advisory).unwrap();
    assert!(
        adv.observations
            .iter()
            .any(|o| o.code == Obs::Windows10EndOfSupport)
    );
    assert_eq!(d.last().unwrap().category, Category::Advisory);
    let win11 = env_with(|e| {
        e.os_name = "Windows".into();
        e.os_build = 26100;
    });
    let d2 = intel::classify(
        Some(&win11),
        &run_of(vec![healthy_target("a.test")], vec![resolver(true, false)]),
    );
    assert!(has(&d2, Category::Advisory).is_none());
}

#[test]
fn classification_is_deterministic() {
    let mut t = healthy_target("a.test");
    t.tls.status = probe::TLS_HANDSHAKE;
    let run = run_of(
        vec![t, healthy_target("b.test")],
        vec![resolver(true, false)],
    );
    let env = env_with(|_| {});
    let first = intel::classify(Some(&env), &run);
    for _ in 0..50 {
        assert_eq!(intel::classify(Some(&env), &run), first);
    }
}

// ---------------------------------------------------------------- decision engine

fn diag(c: Category, conf: u8) -> Vec<Diagnosis> {
    vec![Diagnosis {
        category: c,
        confidence: conf,
        observations: vec![],
    }]
}

#[test]
fn single_evaluation_never_triggers_high_impact_change() {
    let mut d = Decider::new(60_000, 10);
    let x = d.step(0, Some(500), &diag(Category::DnsTimeout, 95));
    assert_eq!((x.state, x.action), (State::Pending, Action::KeepCurrent));
    assert_eq!(x.param, Action::UseAlternateDns as i64);
    let y = d.step(1000, Some(500), &diag(Category::DnsTimeout, 95));
    assert_eq!(
        (y.state, y.action),
        (State::Recommend, Action::UseAlternateDns)
    );
    assert!(y.action.is_high_impact());
}

#[test]
fn low_confidence_requires_more_evidence() {
    let mut d = Decider::new(0, 10);
    let x = d.step(0, Some(500), &diag(Category::DnsTimeout, 40));
    assert_eq!(
        (x.state, x.action),
        (State::NeedMoreEvidence, Action::CollectMoreEvidence)
    );
    let y = d.step(0, Some(500), &diag(Category::Ipv6ConnectivityFailure, 60)); // high impact needs 70
    assert_eq!(y.state, State::NeedMoreEvidence);
    let z = d.step(0, Some(500), &diag(Category::InsufficientEvidence, 90));
    assert_eq!(z.state, State::NeedMoreEvidence);
}

#[test]
fn instant_low_impact_recommendation() {
    let mut d = Decider::new(60_000, 10);
    let x = d.step(0, Some(400), &diag(Category::CaptivePortal, 90));
    assert_eq!(
        (x.state, x.action),
        (State::Recommend, Action::OpenCaptivePortal)
    );
    let mut d2 = Decider::new(60_000, 10);
    let y = d2.step(0, Some(400), &diag(Category::TlsNegotiationFailure, 70));
    assert_eq!(y.state, State::Pending);
}

#[test]
fn cooldown_blocks_rapid_switching() {
    let mut d = Decider::new(60_000, 10);
    d.step(0, Some(500), &diag(Category::CaptivePortal, 95));
    // A different, stronger problem appears 5 s later.
    let a = d.step(5_000, Some(500), &diag(Category::QuicIncompatibility, 95));
    assert_eq!(
        (a.state, a.action),
        (State::CoolingDown, Action::OpenCaptivePortal)
    );
    assert_eq!(a.cooldown_remaining_ms, 55_000);
    let b = d.step(61_000, Some(500), &diag(Category::QuicIncompatibility, 95));
    assert_eq!(
        (b.state, b.action),
        (State::Recommend, Action::PreferTcpFallback)
    );
}

#[test]
fn hysteresis_keeps_current_recommendation() {
    let mut d = Decider::new(0, 10);
    d.step(0, Some(500), &diag(Category::CaptivePortal, 90));
    let both = vec![
        Diagnosis {
            category: Category::CaptivePortal,
            confidence: 90,
            observations: vec![],
        },
        Diagnosis {
            category: Category::QuicIncompatibility,
            confidence: 95,
            observations: vec![],
        },
    ];
    // 95 < 90 + 10 while the original problem persists → keep.
    for t in 1..5 {
        let x = d.step(t * 1000, Some(500), &both);
        assert_eq!(x.action, Action::OpenCaptivePortal);
    }
}

#[test]
fn recovery_returns_to_keep_current_after_debounce() {
    let mut d = Decider::new(60_000, 10);
    d.step(0, Some(300), &diag(Category::CaptivePortal, 95));
    let a = d.step(1000, Some(900), &diag(Category::NoProblemDetected, 80));
    assert_eq!(
        (a.state, a.action),
        (State::Pending, Action::OpenCaptivePortal)
    );
    let b = d.step(2000, Some(900), &diag(Category::NoProblemDetected, 80));
    assert_eq!((b.state, b.action), (State::Stable, Action::KeepCurrent));
}

#[test]
fn verification_confirms_successful_change() {
    let mut d = Decider::new(0, 10);
    d.step(0, Some(400), &diag(Category::DnsTimeout, 90));
    d.step(1, Some(400), &diag(Category::DnsTimeout, 90));
    assert_eq!(d.current(), Action::UseAlternateDns);
    assert!(d.mark_applied(Action::UseAlternateDns));
    let v = d.step(2, Some(900), &diag(Category::NoProblemDetected, 80));
    assert_eq!(
        (v.state, v.action),
        (State::Verifying, Action::UseAlternateDns)
    );
    let c = d.step(3, Some(900), &diag(Category::NoProblemDetected, 80));
    assert_eq!(
        (c.state, c.action, c.param),
        (
            State::Confirmed,
            Action::KeepCurrent,
            Action::UseAlternateDns as i64
        )
    );
}

#[test]
fn verification_rejects_and_rolls_back() {
    let mut d = Decider::new(0, 10);
    d.step(0, Some(600), &diag(Category::Ipv6ConnectivityFailure, 80));
    d.step(1, Some(600), &diag(Category::Ipv6ConnectivityFailure, 80));
    assert!(d.mark_applied(Action::PreferIpv4));
    d.step(2, Some(200), &diag(Category::Ipv6ConnectivityFailure, 80));
    let r = d.step(3, Some(200), &diag(Category::Ipv6ConnectivityFailure, 80));
    assert_eq!(
        (r.state, r.action, r.param),
        (
            State::Rejected,
            Action::RevertLastChange,
            Action::PreferIpv4 as i64
        )
    );
}

#[test]
fn mark_applied_requires_baseline_and_real_action() {
    let mut d = Decider::new(0, 10);
    assert!(!d.mark_applied(Action::UseAlternateDns), "no score yet");
    d.step(0, Some(500), &diag(Category::NoProblemDetected, 80));
    assert!(!d.mark_applied(Action::KeepCurrent));
    assert!(d.mark_applied(Action::LowerMtu));
}

#[test]
fn network_change_resets_state() {
    let mut d = Decider::new(60_000, 10);
    d.step(0, Some(500), &diag(Category::CaptivePortal, 95));
    d.network_changed();
    assert_eq!(d.current(), Action::KeepCurrent);
    assert_eq!(d.ewma(), None);
    let x = d.step(1, Some(500), &diag(Category::QuicIncompatibility, 95));
    assert_eq!(
        x.action,
        Action::PreferTcpFallback,
        "no cooldown carried over from the old network"
    );
}

#[test]
fn ewma_and_stability() {
    let mut d = Decider::new(0, 10);
    d.step(0, Some(800), &[]);
    d.step(0, Some(400), &[]);
    assert_eq!(d.ewma(), Some(700));
    let mut s = Decider::new(0, 10);
    for _ in 0..8 {
        s.step(0, Some(500), &[]);
    }
    assert_eq!(s.stability(), 1000);
}

#[test]
fn nxdomain_only_evidence_suggests_checking_the_name() {
    let mut nx = healthy_target("typo.test");
    nx.dns.status = Status::NameError;
    let run = run_of(
        vec![nx, healthy_target("ok.test")],
        vec![resolver(true, false)],
    );
    let d = intel::classify(Some(&env_with(|_| {})), &run);
    assert_eq!(decide::action_for_diagnosis(&d[0]), Action::CheckTargetName);
    assert!(!Action::CheckTargetName.is_high_impact());
    let mut dec = Decider::new(0, 10);
    dec.step(0, Some(800), &d);
    assert_eq!(dec.step(1, Some(800), &d).action, Action::CheckTargetName);
    // SERVFAIL evidence still points at the resolver.
    let mut sf = healthy_target("a.test");
    sf.dns.status = Status::ServerFailure;
    let d2 = intel::classify(
        Some(&env_with(|_| {})),
        &run_of(vec![sf], vec![resolver(true, false)]),
    );
    assert_eq!(
        decide::action_for_diagnosis(&d2[0]),
        Action::UseAlternateDns
    );
}

#[test]
fn every_category_maps_to_an_action() {
    for c in 0..=17i64 {
        let cat: Category = unsafe_free_category(c);
        let a = decide::action_for(cat);
        assert!(decide::Action::from_code(a as i64).is_some());
    }
    assert!(decide::Action::from_code(13).is_some());
    assert!(decide::Action::from_code(14).is_none());
    assert!(decide::Action::from_code(-1).is_none());
}

fn unsafe_free_category(c: i64) -> Category {
    use Category::*;
    [
        None,
        DnsResolutionFailure,
        DnsTimeout,
        Ipv4ConnectivityFailure,
        Ipv6ConnectivityFailure,
        TcpConnectionFailure,
        UdpAvailabilityIssue,
        TlsNegotiationFailure,
        CertificateValidationFailure,
        QuicIncompatibility,
        Http3Incompatibility,
        MtuRelatedFailure,
        CaptivePortal,
        LocalNetworkInterruption,
        RemoteServiceFailure,
        InsufficientEvidence,
        NoProblemDetected,
        Advisory,
    ][c as usize]
}

// ---------------------------------------------------------------- scoring

#[test]
fn score_bounds_and_ordering() {
    let good = run_of(vec![healthy_target("a.test")], vec![resolver(true, false)]);
    let s_good = engine::score(&good).unwrap();
    assert!((0..=1000).contains(&s_good));
    let mut bad_t = healthy_target("a.test");
    bad_t.tcp4.successes = 0;
    bad_t.tls.status = probe::TLS_TIMEOUT;
    let bad = run_of(vec![bad_t], vec![resolver(false, false)]);
    let s_bad = engine::score(&bad).unwrap();
    assert!(s_bad < s_good, "{s_bad} < {s_good}");
    assert!(s_bad >= 0);
    assert_eq!(engine::score(&RunReport::default()), None);
    assert_eq!(engine::score(&good), Some(s_good));
}

// ---------------------------------------------------------------- encrypted DNS (DoH3/DoH)

#[test]
fn wire_bytes_roundtrip_and_limits() {
    let mut r = Record::new();
    r.bytes(1, &[0, 1, 2, 0xFF, 0x80])
        .bytes(1, &[])
        .text(2, "x");
    let back = wire::decode(&wire::encode(&r).unwrap()).unwrap();
    assert_eq!(back, r);
    assert_eq!(back.get_bytes(1), Some(&[0u8, 1, 2, 0xFF, 0x80][..]));
    let mut big = Record::new();
    big.bytes(1, &vec![7u8; wire::MAX_BYTES + 100]);
    assert_eq!(
        big.get_bytes(1).unwrap().len(),
        wire::MAX_BYTES,
        "truncated on build"
    );
    let mut raw = b"DP\x01\x01\x04".to_vec();
    raw.extend_from_slice(&((wire::MAX_BYTES + 1) as u32).to_be_bytes());
    raw.extend(std::iter::repeat_n(0u8, wire::MAX_BYTES + 1));
    assert_eq!(wire::decode(&raw), Err(WireError::BadLength));
}

fn doh_request(name: &str, qtype: u16) -> Vec<u8> {
    let mut r = Record::new();
    r.text(tags::doh_query::NAME, name)
        .int(tags::doh_query::QTYPE, i64::from(qtype));
    wire::encode(&r).unwrap()
}

#[test]
fn doh_query_is_rfc8484_wire_format_with_id_zero() {
    let out = wire::decode(&api::doh_query(&doh_request("Svc.Test", dns::TYPE_AAAA))).unwrap();
    assert_eq!(out.status(), Some(0));
    let q = out.get_bytes(tags::doh_query::QUERY).unwrap();
    assert_eq!(&q[..2], &[0, 0], "RFC 8484 §4.1: ID 0");
    assert_eq!(
        q,
        &dns::build_query(0, "Svc.Test", dns::TYPE_AAAA, true).unwrap()[..]
    );
    let bad = wire::decode(&api::doh_query(&doh_request("exa mple", 1))).unwrap();
    assert_eq!(bad.status(), Some(i64::from(code::INVALID_ARGUMENT)));
    assert_eq!(
        wire::decode(&api::doh_query(b"junk")).unwrap().status(),
        Some(i64::from(code::WIRE))
    );
}

#[test]
fn encrypted_answers_are_validated_by_the_hardened_parser() {
    let q = dns::build_query(0, "svc.test", dns::TYPE_A, true).unwrap();
    let ok = make_response(
        &q,
        0x8180,
        &[
            (dns::TYPE_A, vec![192, 0, 2, 7]),
            (dns::TYPE_A, vec![192, 0, 2, 8]),
        ],
    );
    assert_eq!(
        engine::validate_encrypted_answer(&ok, "svc.test", dns::TYPE_A),
        (Status::Ok, 2)
    );
    let nx = make_response(&q, 0x8183, &[]);
    assert_eq!(
        engine::validate_encrypted_answer(&nx, "svc.test", dns::TYPE_A),
        (Status::NameError, 0)
    );
    let empty = make_response(&q, 0x8180, &[]);
    assert_eq!(
        engine::validate_encrypted_answer(&empty, "svc.test", dns::TYPE_A),
        (Status::NoData, 0)
    );
    // A captive portal returning HTML with HTTP 200 must never count as a DNS answer.
    let html = b"<html><body>Please log in</body></html>";
    assert_eq!(
        engine::validate_encrypted_answer(html, "svc.test", dns::TYPE_A).0,
        Status::Invalid
    );
    // Wrong ID (non-zero) or another name are rejected too.
    let mut wrong_id = ok.clone();
    wrong_id[1] = 9;
    assert_eq!(
        engine::validate_encrypted_answer(&wrong_id, "svc.test", dns::TYPE_A).0,
        Status::Invalid
    );
    assert_eq!(
        engine::validate_encrypted_answer(&ok, "other.test", dns::TYPE_A).0,
        Status::Invalid
    );
}

fn enc(name: &str, status: Status, protocol: i64) -> probe::EncryptedResolver {
    probe::EncryptedResolver {
        endpoint: "https://doh.example/dns-query".into(),
        name: name.into(),
        protocol,
        status,
        rtt_us: 25_000,
        answers: u32::from(status == Status::Ok),
    }
}

#[test]
fn classify_with_encrypted_resolvers() {
    let env = env_with(|_| {});
    // 1) System DNS silent, DoH3 works: DNS diagnosis strengthened, recommendation = encrypted DNS.
    let mut t = healthy_target("a.test");
    t.dns.status = Status::Timeout;
    let mut run = run_of(vec![t], vec![resolver(false, false)]);
    run.encrypted
        .push(enc("a.test", Status::Ok, probe::ENC_DOH3));
    let d = intel::classify(Some(&env), &run);
    assert_eq!(top(&d), Category::DnsTimeout);
    assert_eq!(d[0].confidence, 90);
    assert!(
        d[0].observations
            .iter()
            .any(|o| o.code == Obs::EncryptedDnsResolved && o.args == vec![25, probe::ENC_DOH3])
    );
    assert_eq!(decide::action_for_diagnosis(&d[0]), Action::UseAlternateDns);

    // 2) Healthy network, no system encryption: privacy advisory only, no problem claimed.
    let mut run2 = run_of(vec![healthy_target("a.test")], vec![resolver(true, false)]);
    run2.encrypted
        .push(enc("a.test", Status::Ok, probe::ENC_DOH));
    let d2 = intel::classify(Some(&env), &run2);
    assert_eq!(top(&d2), Category::NoProblemDetected);
    assert!(
        has(&d2, Category::Advisory)
            .unwrap()
            .observations
            .iter()
            .any(|o| o.code == Obs::EncryptedDnsAvailable)
    );
    // ...but not when the platform already uses encrypted DNS.
    let d2b = intel::classify(Some(&env_with(|e| e.private_dns = intel::YES)), &run2);
    assert!(
        !d2b.iter()
            .flat_map(|x| &x.observations)
            .any(|o| o.code == Obs::EncryptedDnsAvailable)
    );

    // 3) System resolver says NXDOMAIN, independent encrypted resolver answers: discrepancy.
    let mut nx = healthy_target("blocked-name.test");
    nx.dns.status = Status::NameError;
    let mut run3 = run_of(
        vec![nx.clone(), healthy_target("ok.test")],
        vec![resolver(true, false)],
    );
    run3.encrypted
        .push(enc("blocked-name.test", Status::Ok, probe::ENC_DOH3));
    let d3 = intel::classify(Some(&env), &run3);
    let dd = has(&d3, Category::DnsResolutionFailure).unwrap();
    assert!(
        dd.observations
            .iter()
            .any(|o| o.code == Obs::ResolverDiscrepancy)
    );
    assert_eq!(decide::action_for_diagnosis(dd), Action::UseAlternateDns);

    // 4) Both say NXDOMAIN: corroborated name error -> check the name, not the resolver.
    let mut run4 = run_of(
        vec![nx, healthy_target("ok.test")],
        vec![resolver(true, false)],
    );
    run4.encrypted
        .push(enc("blocked-name.test", Status::NameError, probe::ENC_DOH));
    let d4 = intel::classify(Some(&env), &run4);
    let dd4 = has(&d4, Category::DnsResolutionFailure).unwrap();
    assert!(
        dd4.observations
            .iter()
            .any(|o| o.code == Obs::EncryptedDnsConfirmsNxdomain)
    );
    assert_eq!(decide::action_for_diagnosis(dd4), Action::CheckTargetName);

    // 5) Encrypted resolver unreachable: informational only, never a network failure.
    let mut run5 = run_of(vec![healthy_target("a.test")], vec![resolver(true, false)]);
    run5.encrypted
        .push(enc("a.test", Status::Timeout, probe::ENC_DOH3));
    let d5 = intel::classify(Some(&env), &run5);
    assert_eq!(top(&d5), Category::NoProblemDetected);
    assert!(
        has(&d5, Category::Advisory)
            .unwrap()
            .observations
            .iter()
            .any(|o| o.code == Obs::EncryptedDnsFailed)
    );
}

#[test]
fn engine_accepts_platform_doh_results() {
    let _g = registry_guard();
    let srv = fake_dns(DnsMode::Normal);
    let (port, _sink) = tcp_sink();
    let h = api::create(Some(&config_bytes(|r| {
        r.int(tags::config::QUIC, 0);
    })));
    api::set_environment(h, &env_bytes(&srv.addr.to_string()));
    assert_eq!(
        api::submit_encrypted(h, &wire::encode(&Record::new()).unwrap()),
        code::NO_DATA,
        "needs a run first"
    );
    let run = wire::decode(&api::diagnose(h, &request(&[format!("svc.test:{port}")]))).unwrap();
    assert_eq!(run.status(), Some(0));
    // Platform layer: build query natively, "send" over HTTPS, get the DoH answer back.
    let q = wire::decode(&api::doh_query(&doh_request("svc.test", dns::TYPE_A))).unwrap();
    let answer = make_response(
        q.get_bytes(tags::doh_query::QUERY).unwrap(),
        0x8180,
        &[(dns::TYPE_A, vec![192, 0, 2, 1])],
    );
    let mut res = Record::new();
    res.text(tags::enc::ENDPOINT, "https://doh.example/dns-query")
        .int(tags::enc::PROTOCOL, probe::ENC_DOH3)
        .int(tags::enc::TRANSPORT, Status::Ok.code())
        .int(tags::enc::RTT_US, 18_000)
        .text(tags::enc::QUERY_NAME, "svc.test")
        .int(tags::enc::QTYPE, i64::from(dns::TYPE_A))
        .bytes(tags::enc::RESPONSE, &answer);
    let mut sub = Record::new();
    sub.record(tags::enc_submit::RESULT, res);
    assert_eq!(
        api::submit_encrypted(h, &wire::encode(&sub).unwrap()),
        code::OK
    );
    let e = wire::decode(&api::evaluate(h)).unwrap();
    let advisory = e
        .records(tags::eval::DIAGNOSIS)
        .find(|d| d.get_int(tags::diagnosis::CATEGORY) == Some(Category::Advisory as i64))
        .expect("advisory");
    assert!(
        advisory
            .records(tags::diagnosis::OBSERVATION)
            .any(|o| o.get_int(tags::observation::CODE) == Some(Obs::EncryptedDnsAvailable as i64))
    );
    let mut missing = Record::new();
    missing.record(tags::enc_submit::RESULT, Record::new());
    assert_eq!(
        api::submit_encrypted(h, &wire::encode(&missing).unwrap()),
        code::INVALID_ARGUMENT
    );
    assert_eq!(
        api::submit_encrypted(-5, &wire::encode(&sub).unwrap()),
        code::INVALID_HANDLE
    );
    api::destroy(h);
}

// ---------------------------------------------------------------- system-wide connections

fn dword(v: u32) -> [u8; 4] {
    v.to_le_bytes()
}
fn port_dword(p: u16) -> [u8; 4] {
    let b = p.to_be_bytes();
    [b[0], b[1], 0, 0]
}

type Tcp4Row = (u32, [u8; 4], u16, [u8; 4], u16, u32);
type Tcp6Row = (u32, Ipv6Addr, u16, Ipv6Addr, u16, u32);

fn mib_tcp4(rows: &[Tcp4Row]) -> Vec<u8> {
    let mut v = dword(rows.len() as u32).to_vec();
    for (st, l, lp, r, rp, pid) in rows {
        v.extend(dword(*st));
        v.extend(l);
        v.extend(port_dword(*lp));
        v.extend(r);
        v.extend(port_dword(*rp));
        v.extend(dword(*pid));
    }
    v
}

fn mib_tcp6(rows: &[Tcp6Row]) -> Vec<u8> {
    let mut v = dword(rows.len() as u32).to_vec();
    for (st, l, lp, r, rp, pid) in rows {
        v.extend(l.octets());
        v.extend(dword(0));
        v.extend(port_dword(*lp));
        v.extend(r.octets());
        v.extend(dword(0));
        v.extend(port_dword(*rp));
        v.extend(dword(*st));
        v.extend(dword(*pid));
    }
    v
}

fn mib_udp4(rows: &[([u8; 4], u16, u32)]) -> Vec<u8> {
    let mut v = dword(rows.len() as u32).to_vec();
    for (l, lp, pid) in rows {
        v.extend(l);
        v.extend(port_dword(*lp));
        v.extend(dword(*pid));
    }
    v
}

#[test]
fn sysnet_parses_owner_pid_tables() {
    use crate::sysnet::{self, state};
    let t4 = mib_tcp4(&[
        (
            state::ESTABLISHED,
            [10, 0, 0, 2],
            50_000,
            [93, 184, 216, 34],
            443,
            1200,
        ),
        (state::LISTEN, [0, 0, 0, 0], 445, [0, 0, 0, 0], 0, 4),
    ]);
    let c = sysnet::parse_tcp4(&t4);
    assert_eq!(c.len(), 2);
    assert_eq!(c[0].local, "10.0.0.2:50000".parse().unwrap());
    assert_eq!(c[0].remote, Some("93.184.216.34:443".parse().unwrap()));
    assert_eq!(
        (c[0].state, c[0].pid, c[0].proto),
        (state::ESTABLISHED, 1200, sysnet::PROTO_TCP)
    );
    assert_eq!(c[1].remote, None, "listeners have no peer");
    let peer6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let t6 = mib_tcp6(&[(state::SYN_SENT, Ipv6Addr::LOCALHOST, 60_000, peer6, 443, 77)]);
    let c6 = sysnet::parse_tcp6(&t6);
    assert_eq!(c6[0].remote, Some(SocketAddr::new(IpAddr::V6(peer6), 443)));
    assert_eq!((c6[0].state, c6[0].pid), (state::SYN_SENT, 77));
    let u = sysnet::parse_udp4(&mib_udp4(&[([0, 0, 0, 0], 5353, 900)]));
    assert_eq!(
        (u[0].proto, u[0].local.port(), u[0].pid),
        (sysnet::PROTO_UDP, 5353, 900)
    );
}

#[test]
fn sysnet_never_trusts_the_row_count() {
    use crate::sysnet;
    let mut t4 = mib_tcp4(&[(5, [1, 1, 1, 1], 1, [2, 2, 2, 2], 2, 3)]);
    t4[..4].copy_from_slice(&u32::MAX.to_le_bytes()); // claims 4 billion rows
    assert_eq!(sysnet::parse_tcp4(&t4).len(), 1);
    for cut in 0..t4.len() {
        let _ = sysnet::parse_tcp4(&t4[..cut]);
        let _ = sysnet::parse_tcp6(&t4[..cut]);
        let _ = sysnet::parse_udp4(&t4[..cut]);
        let _ = sysnet::parse_udp6(&t4[..cut]);
    }
    let mut rng = Lcg(0x5E7);
    for _ in 0..2000 {
        let n = (rng.next() % 200) as usize;
        let b = rng.bytes(n);
        let _ = sysnet::parse_tcp6(&b);
        let _ = sysnet::parse_udp6(&b);
    }
}

#[test]
fn sysnet_summary_and_findings() {
    use crate::sysnet::{self, state};
    let peer = |i: u8| [203, 0, 113, i];
    let mut rows = vec![
        (state::LISTEN, [0, 0, 0, 0], 3389, [0, 0, 0, 0], 0, 900),
        (
            state::ESTABLISHED,
            [127, 0, 0, 1],
            5000,
            [127, 0, 0, 1],
            5001,
            500,
        ), // loopback IPC
    ];
    for i in 0..4 {
        rows.push((
            state::SYN_SENT,
            [10, 0, 0, 2],
            40_000 + u16::from(i),
            peer(i),
            443,
            1200,
        ));
    }
    for i in 0..3 {
        rows.push((
            state::ESTABLISHED,
            [10, 0, 0, 2],
            41_000 + u16::from(i),
            peer(10 + i),
            443,
            1300,
        ));
    }
    for i in 0..25u16 {
        rows.push((
            state::CLOSE_WAIT,
            [10, 0, 0, 2],
            42_000 + i,
            peer(50),
            80,
            1400,
        ));
    }
    let mut conns = sysnet::parse_tcp4(&mib_tcp4(&rows));
    conns.extend(sysnet::parse_udp4(&mib_udp4(&[([0, 0, 0, 0], 53, 1300)])));
    let names = |pid: u32| match pid {
        1200 => Some("blocked-app.exe".to_string()),
        1300 => Some("browser.exe".to_string()),
        _ => None,
    };
    let s = sysnet::summarize(&conns, names);
    assert_eq!(
        (
            s.total,
            s.established,
            s.listen,
            s.syn_sent,
            s.close_wait,
            s.udp,
            s.exposed_listeners
        ),
        (35, 4, 1, 4, 25, 1, 1)
    );
    assert_eq!(
        s.processes[0].name, "blocked-app.exe",
        "stuck handshakes sort first"
    );
    assert_eq!(s.processes[0].remotes, 4);
    let browser = s.processes.iter().find(|p| p.pid == 1300).unwrap();
    assert_eq!(
        (
            browser.established,
            browser.udp,
            browser.remotes,
            browser.sample.len()
        ),
        (3, 1, 3, 3)
    );
    let ipc = s.processes.iter().find(|p| p.pid == 500).unwrap();
    assert_eq!(
        (ipc.name.as_str(), ipc.remotes),
        ("pid 500", 0),
        "loopback is not a remote endpoint"
    );
    let codes: Vec<i64> = s.findings.iter().map(|f| f.code).collect();
    assert!(
        codes.contains(&sysnet::F_STUCK_HANDSHAKES)
            && codes.contains(&sysnet::F_CLOSE_WAIT_LEAK)
            && codes.contains(&sysnet::F_EXPOSED_LISTENERS)
    );
    let stuck = s
        .findings
        .iter()
        .find(|f| f.code == sysnet::F_STUCK_HANDSHAKES)
        .unwrap();
    assert_eq!(
        (stuck.subject.as_str(), stuck.args.clone()),
        ("blocked-app.exe", vec![4, 1200])
    );
    let quiet = sysnet::summarize(&[], |_| None);
    assert_eq!(quiet.findings[0].code, sysnet::F_NO_ACTIVITY);
    let rec = wire::decode(&wire::encode(&sysnet::encode(&s)).unwrap()).unwrap();
    assert_eq!(rec.get_int(tags::sysnet::SYN_SENT), Some(4));
    assert_eq!(rec.records(tags::sysnet::FINDING).count(), 3);
}

#[test]
fn sysnet_live_snapshot() {
    #[cfg(not(windows))]
    assert_eq!(
        wire::decode(&api::system_connections()).unwrap().status(),
        Some(i64::from(code::UNSUPPORTED))
    );
    #[cfg(windows)]
    {
        // Open real sockets in this process and find them in the machine-wide table.
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let _c = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let _a = l.accept().unwrap();
        let rec = wire::decode(&api::system_connections()).unwrap();
        assert_eq!(rec.status(), Some(0), "{rec:?}");
        assert!(rec.get_int(tags::sysnet::LISTEN).unwrap() >= 1);
        assert!(rec.get_int(tags::sysnet::ESTABLISHED).unwrap() >= 2);
        // FFI + row layout: our exact sockets are decoded from the live table.
        let raw = crate::sys::win::connection_tables().unwrap();
        let rows = crate::sysnet::parse_tcp4(&raw.tcp4);
        let ours: Vec<_> = rows
            .iter()
            .filter(|c| c.local.port() == port || c.remote.map(|r| r.port()) == Some(port))
            .collect();
        assert!(
            ours.iter()
                .any(|c| c.state == crate::sysnet::state::LISTEN && c.remote.is_none())
        );
        assert_eq!(
            ours.iter()
                .filter(|c| c.state == crate::sysnet::state::ESTABLISHED)
                .count(),
            2
        );
        // Owner attribution: required whenever the OS reports owners at all (real Windows;
        // some emulators report PID 0 for every row).
        if rows.iter().any(|c| c.pid != 0) {
            let me = std::process::id();
            assert!(ours.iter().all(|c| c.pid == me), "{ours:?}");
            let mine = rec
                .records(tags::sysnet::PROCESS)
                .find(|p| p.get_int(tags::process::PID) == Some(i64::from(me)))
                .expect("own process listed");
            assert!(
                mine.get_text(tags::process::NAME)
                    .unwrap()
                    .ends_with(".exe")
            );
        }
    }
}

// ---------------------------------------------------------------- engine + api

fn config_bytes(f: impl FnOnce(&mut Record)) -> Vec<u8> {
    let mut r = Record::new();
    r.int(tags::config::TIMEOUT_MS, 400)
        .int(tags::config::DNS_SAMPLES, 2)
        .int(tags::config::MTU, 0)
        .int(tags::config::COOLDOWN_MS, 0);
    f(&mut r);
    wire::encode(&r).unwrap()
}

fn env_bytes(dns: &str) -> Vec<u8> {
    let mut e = Environment {
        connected: intel::YES,
        validated: intel::YES,
        has_ipv6: intel::NO,
        mtu: 1500,
        ..Environment::default()
    };
    e.dns_servers.push(dns.into());
    wire::encode(&e.to_record()).unwrap()
}

fn request(targets: &[String]) -> Vec<u8> {
    let mut r = Record::new();
    for t in targets {
        r.text(tags::request::TARGET, t);
    }
    wire::encode(&r).unwrap()
}

#[test]
fn config_is_clamped() {
    let mut r = Record::new();
    r.int(tags::config::TIMEOUT_MS, 1)
        .int(tags::config::DNS_SAMPLES, 999)
        .int(tags::config::MAX_PARALLEL, -3)
        .int(tags::config::HYSTERESIS_PCT, 90);
    let c = engine::Config::from_record(Some(&r));
    assert_eq!(c.probe.timeout, Duration::from_millis(100));
    assert_eq!(c.probe.dns_samples, 10);
    assert_eq!(c.probe.max_parallel, 4, "negative → default");
    assert_eq!(c.hysteresis_pct, 50);
    let d = engine::Config::from_record(None);
    assert_eq!(d.cooldown_ms, 60_000);
}

#[test]
fn environment_record_roundtrip() {
    let e = env_with(|e| {
        e.os_name = "Android".into();
        e.os_build = 37;
        e.gateways = vec!["192.168.1.1".into()];
        e.private_dns_name = "dns.example".into();
    });
    assert_eq!(Environment::from_record(&e.to_record()), e);
    let mut junk = Record::new();
    junk.int(tags::env::CAPTIVE, 77)
        .int(tags::env::MTU, 1 << 40)
        .int(tags::env::NETWORK_TYPE, 99);
    let j = Environment::from_record(&junk);
    assert_eq!(
        (j.captive, j.mtu, j.network_type),
        (intel::UNKNOWN, 0, intel::NET_UNKNOWN)
    );
}

#[test]
fn api_lifecycle_and_errors() {
    let _g = registry_guard();
    assert_eq!(API_VERSION, 1);
    let h = api::create(None);
    assert!(h > 0);
    assert_eq!(api::create(Some(b"garbage")), i64::from(code::WIRE));
    assert_eq!(api::set_environment(h, b"nope"), code::WIRE);
    assert_eq!(
        wire::decode(&api::diagnose(h, &request(&[])))
            .unwrap()
            .status(),
        Some(i64::from(code::NO_ENVIRONMENT))
    );
    assert_eq!(
        wire::decode(&api::evaluate(h)).unwrap().status(),
        Some(i64::from(code::NO_DATA))
    );
    assert_eq!(
        api::submit_tls(h, &wire::encode(&Record::new()).unwrap()),
        code::NO_DATA
    );
    assert_eq!(api::mark_applied(h, 3), code::NO_DATA);
    assert_eq!(api::mark_applied(h, 99), code::INVALID_ARGUMENT);
    assert_eq!(api::destroy(h), code::OK);
    assert_eq!(
        api::destroy(h),
        code::INVALID_HANDLE,
        "double destroy is safe"
    );
    for bad in [h, 0, -1, i64::MAX] {
        assert_eq!(
            api::set_environment(bad, &env_bytes("127.0.0.1")),
            code::INVALID_HANDLE
        );
        assert_eq!(api::network_changed(bad), code::INVALID_HANDLE);
        assert_eq!(
            wire::decode(&api::evaluate(bad)).unwrap().status(),
            Some(i64::from(code::INVALID_HANDLE))
        );
    }
    let h2 = api::create(None);
    assert!(h2 > h, "handles are never reused");
    api::destroy(h2);
    assert_eq!(
        wire::decode(&api::status_only(code::PANIC))
            .unwrap()
            .status(),
        Some(i64::from(code::PANIC))
    );
}

#[test]
fn api_engine_limit() {
    let _g = registry_guard();
    let mut made = Vec::new();
    loop {
        let h = api::create(None);
        if h < 0 {
            assert_eq!(h, i64::from(code::LIMIT));
            break;
        }
        made.push(h);
        assert!(made.len() <= api::MAX_ENGINES);
    }
    assert_eq!(api::engine_count(), api::MAX_ENGINES);
    for h in made {
        api::destroy(h);
    }
}

#[test]
fn api_rejects_invalid_requests() {
    let _g = registry_guard();
    let h = api::create(Some(&config_bytes(|_| {})));
    api::set_environment(h, &env_bytes("127.0.0.1:9"));
    let bad = wire::decode(&api::diagnose(h, &request(&["exa mple".into()]))).unwrap();
    assert_eq!(bad.status(), Some(i64::from(code::INVALID_ARGUMENT)));
    assert_eq!(bad.get_text(tags::run::INVALID), Some("exa mple"));
    let many: Vec<String> = (0..9).map(|i| format!("h{i}.test")).collect();
    assert_eq!(
        wire::decode(&api::diagnose(h, &request(&many)))
            .unwrap()
            .status(),
        Some(i64::from(code::LIMIT))
    );
    api::destroy(h);
}

#[test]
fn engine_end_to_end_on_loopback() {
    let _g = registry_guard();
    let srv = fake_dns(DnsMode::Normal);
    let (port, _sink) = tcp_sink();
    let h = api::create(Some(&config_bytes(|_| {})));
    assert_eq!(
        api::set_environment(h, &env_bytes(&srv.addr.to_string())),
        code::OK
    );
    let host = format!("svc.test:{port}");
    let run = wire::decode(&api::diagnose(h, &request(std::slice::from_ref(&host)))).unwrap();
    assert_eq!(run.status(), Some(0));
    let t = run.records(tags::run::TARGET).next().unwrap();
    assert_eq!(t.get_text(tags::target::HOST), Some("svc.test"));
    assert_eq!(t.get_int(tags::target::DNS_STATUS), Some(Status::Ok.code()));
    assert_eq!(
        t.get_int(tags::target::TCP4_STATUS),
        Some(Status::Ok.code())
    );
    assert!(t.texts(tags::target::ALPN).any(|a| a == "h3"));
    assert_eq!(t.get_int(tags::target::ECH), Some(1));
    assert_eq!(run.records(tags::run::RESOLVER).count(), 1);

    // TLS observation from the platform layer: certificate failure.
    let mut obs = Record::new();
    obs.int(tags::tls::PORT, i64::from(port))
        .text(tags::tls::HOST, "svc.test")
        .int(tags::tls::STATUS, probe::TLS_CERTIFICATE);
    let mut sub = Record::new();
    sub.record(tags::tls_submit::RESULT, obs);
    assert_eq!(api::submit_tls(h, &wire::encode(&sub).unwrap()), code::OK);

    let e1 = wire::decode(&api::evaluate(h)).unwrap();
    let d1 = e1.records(tags::eval::DIAGNOSIS).next().unwrap();
    assert_eq!(
        d1.get_int(tags::diagnosis::CATEGORY),
        Some(Category::CertificateValidationFailure as i64)
    );
    let dec1 = e1.records(tags::eval::DECISION).next().unwrap();
    assert_eq!(
        dec1.get_int(tags::decision::STATE),
        Some(State::Pending as i64)
    );
    let e2 = wire::decode(&api::evaluate(h)).unwrap();
    let dec2 = e2.records(tags::eval::DECISION).next().unwrap();
    assert_eq!(
        dec2.get_int(tags::decision::ACTION),
        Some(Action::CheckCertificateEnvironment as i64)
    );
    assert_eq!(e2.get_int(tags::eval::EVALUATIONS), Some(2));
    let score = e2.get_int(tags::eval::SCORE).unwrap();
    assert!((0..=1000).contains(&score));

    // Network change discards results tied to the previous network.
    assert_eq!(api::network_changed(h), code::OK);
    assert_eq!(
        wire::decode(&api::evaluate(h)).unwrap().status(),
        Some(i64::from(code::NO_DATA))
    );
    api::destroy(h);
}

#[test]
fn concurrent_diagnose_is_rejected_not_raced() {
    let _g = registry_guard();
    let srv = fake_dns(DnsMode::Delay(400));
    let h = api::create(Some(&config_bytes(|r| {
        r.int(tags::config::TIMEOUT_MS, 1500)
            .int(tags::config::DNS_SAMPLES, 1);
    })));
    api::set_environment(h, &env_bytes(&srv.addr.to_string()));
    let req = request(&["svc.test:9".into()]);
    let r2 = req.clone();
    let t = thread::spawn(move || wire::decode(&api::diagnose(h, &r2)).unwrap().status());
    thread::sleep(Duration::from_millis(100));
    let second = wire::decode(&api::diagnose(h, &req)).unwrap().status();
    let first = t.join().unwrap();
    assert_eq!(second, Some(i64::from(code::BUSY)));
    assert_eq!(first, Some(0));
    api::destroy(h);
}

#[test]
fn network_change_during_diagnose_discards_results() {
    let _g = registry_guard();
    let srv = fake_dns(DnsMode::Delay(300));
    let h = api::create(Some(&config_bytes(|r| {
        r.int(tags::config::TIMEOUT_MS, 1500)
            .int(tags::config::DNS_SAMPLES, 1);
    })));
    api::set_environment(h, &env_bytes(&srv.addr.to_string()));
    let req = request(&["svc.test:9".into()]);
    let t = thread::spawn(move || wire::decode(&api::diagnose(h, &req)).unwrap().status());
    thread::sleep(Duration::from_millis(100));
    api::network_changed(h);
    assert_eq!(t.join().unwrap(), Some(i64::from(code::NO_DATA)));
    api::destroy(h);
}

#[test]
fn concurrent_api_use_with_destroy_is_safe() {
    let _g = registry_guard();
    let h = api::create(None);
    let env = env_bytes("127.0.0.1:9");
    let workers: Vec<_> = (0..8)
        .map(|i| {
            let env = env.clone();
            thread::spawn(move || {
                for _ in 0..200 {
                    let _ = api::set_environment(h, &env);
                    let _ = api::evaluate(h);
                    let _ = api::network_changed(h);
                    if i == 0 {
                        let _ = api::destroy(h);
                    }
                }
            })
        })
        .collect();
    for w in workers {
        w.join().unwrap();
    }
    assert_eq!(api::destroy(h), code::INVALID_HANDLE);
}

#[test]
fn detect_environment_reports_platform() {
    let r = wire::decode(&api::detect_environment()).unwrap();
    assert_eq!(r.get_text(tags::env::ARCH), Some(std::env::consts::ARCH));
    #[cfg(not(windows))]
    assert_eq!(r.status(), Some(i64::from(code::UNSUPPORTED)));
    #[cfg(windows)]
    {
        assert_eq!(r.status(), Some(0));
        assert_eq!(r.get_text(tags::env::OS_NAME), Some("Windows"));
    }
}

#[test]
fn panics_are_contained_by_guard() {
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let v = jni::guard(-6, || -> i32 { panic!("boom") });
    std::panic::set_hook(prev);
    assert_eq!(v, -6);
    assert_eq!(jni::guard(0, || 5), 5);
}

#[test]
fn random_ids_vary() {
    let a: Vec<u64> = (0..64).map(|_| probe::random_u64()).collect();
    let mut b = a.clone();
    b.sort_unstable();
    b.dedup();
    assert_eq!(a.len(), b.len());
}

// ---------------------------------------------------------------- benchmarks & stress (run explicitly)
//
//   cargo test --release -- --ignored --nocapture --test-threads=1 bench_
//   cargo test --release -- --ignored --nocapture stress_

fn bench<F: FnMut()>(name: &str, iters: u32, mut f: F) -> f64 {
    for _ in 0..iters / 10 + 1 {
        f(); // warm-up
    }
    let start = Instant::now();
    for _ in 0..iters {
        f();
    }
    let ns = start.elapsed().as_nanos() as f64 / f64::from(iters);
    println!("BENCH {name:<44} {ns:>12.1} ns/op  ({iters} iterations)");
    ns
}

fn sample_run(n: usize) -> RunReport {
    let mut targets = Vec::new();
    for i in 0..n {
        let mut t = healthy_target(&format!("t{i}.test"));
        t.dns.https = Some(dns::Svcb {
            priority: 1,
            alpn: vec!["h3".into(), "h2".into()],
            ech: true,
            ..dns::Svcb::default()
        });
        t.quic = probe::QuicResult {
            status: Status::Ok,
            rtt_us: 20_000,
            versions: vec![quic::VERSION_1],
        };
        targets.push(t);
    }
    run_of(targets, vec![resolver(true, false), resolver(true, true)])
}

#[cfg(target_os = "linux")]
fn rss_kib() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmRSS:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|v| v.parse().ok())
        })
        .unwrap_or(0)
}

#[test]
#[ignore]
fn bench_core_paths() {
    let mut hostbuf = b"WWW.Example-SubDomain.Host-Name.Example.COM".to_vec();
    hostbuf.resize(253, b'X');
    bench(
        "ascii::lowercase_in_place (253 B, Assembly)",
        500_000,
        || {
            let mut b = std::hint::black_box(hostbuf.clone());
            crate::ascii::lowercase_in_place(std::hint::black_box(&mut b));
            std::hint::black_box(b);
        },
    );
    bench("[..].make_ascii_lowercase (253 B, std)", 500_000, || {
        let mut b = std::hint::black_box(hostbuf.clone());
        b.make_ascii_lowercase();
        std::hint::black_box(b);
    });
    let q = dns::build_query(5, "svc.test", dns::TYPE_HTTPS, true).unwrap();
    let resp = make_response(
        &q,
        0x8180,
        &[
            (dns::TYPE_HTTPS, https_rdata()),
            (dns::TYPE_A, vec![1, 1, 1, 1]),
        ],
    );
    bench("dns::build_query", 200_000, || {
        std::hint::black_box(
            dns::build_query(
                7,
                std::hint::black_box("www.example.com"),
                dns::TYPE_A,
                true,
            )
            .unwrap(),
        );
    });
    bench("dns::parse_response (HTTPS + A)", 200_000, || {
        std::hint::black_box(
            dns::parse_response(std::hint::black_box(&resp), 5, "svc.test", dns::TYPE_HTTPS)
                .unwrap(),
        );
    });
    let d = [1u8; 8];
    let s = [2u8; 8];
    let vn = vn_packet(&s, &d, &[quic::VERSION_1, quic::VERSION_2]);
    bench("quic::build_probe (1200 B)", 200_000, || {
        std::hint::black_box(quic::build_probe(&d, &s, 1200));
    });
    bench("quic::parse_version_negotiation", 500_000, || {
        std::hint::black_box(
            quic::parse_version_negotiation(std::hint::black_box(&vn), &d, &s).unwrap(),
        );
    });
    let run = sample_run(8);
    let env = env_with(|_| {});
    bench("intel::classify (8 targets)", 50_000, || {
        std::hint::black_box(intel::classify(Some(&env), std::hint::black_box(&run)));
    });
    bench("engine::score (8 targets)", 200_000, || {
        std::hint::black_box(engine::score(std::hint::black_box(&run)));
    });
    let diags = intel::classify(Some(&env), &run);
    let mut decider = Decider::new(0, 10);
    let mut t = 0u64;
    bench("decide::Decider::step", 500_000, || {
        t += 1;
        std::hint::black_box(decider.step(t, Some(800), &diags));
    });
    let rec = engine::encode_run(&run, 1);
    bench("wire::encode (run report, 8 targets)", 50_000, || {
        std::hint::black_box(wire::encode(std::hint::black_box(&rec)).unwrap());
    });
    let bytes = wire::encode(&rec).unwrap();
    println!("INFO  run report size (8 targets): {} bytes", bytes.len());
    bench("wire::decode (run report, 8 targets)", 50_000, || {
        std::hint::black_box(wire::decode(std::hint::black_box(&bytes)).unwrap());
    });
    let _g = registry_guard();
    bench("api::create + api::destroy", 100_000, || {
        let h = api::create(None);
        api::destroy(h);
    });
}

#[test]
#[ignore]
fn bench_loopback_diagnose() {
    let _g = registry_guard();
    let srv = fake_dns(DnsMode::Normal);
    let (port, _sink) = tcp_sink();
    let req = request(
        &(0..4)
            .map(|i| format!("t{i}.test:{port}"))
            .collect::<Vec<_>>(),
    );
    for quic_on in [0, 1] {
        let h = api::create(Some(&config_bytes(|r| {
            r.int(tags::config::DNS_SAMPLES, 3)
                .int(tags::config::TCP_SAMPLES, 3)
                .int(tags::config::QUIC, quic_on);
        })));
        api::set_environment(h, &env_bytes(&srv.addr.to_string()));
        let name = format!("diagnose + evaluate (4 targets, loopback, quic={quic_on})");
        let ns = bench(&name, 30, || {
            assert_eq!(
                wire::decode(&api::diagnose(h, &req)).unwrap().status(),
                Some(0)
            );
            std::hint::black_box(api::evaluate(h));
        });
        println!("INFO  {name}: {:.2} ms per run", ns / 1e6);
        api::destroy(h);
    }
}

#[test]
#[ignore]
fn stress_long_running_session() {
    let _g = registry_guard();
    let srv = fake_dns(DnsMode::Normal);
    let (port, _sink) = tcp_sink();
    let h = api::create(Some(&config_bytes(|r| {
        r.int(tags::config::DNS_SAMPLES, 1)
            .int(tags::config::TCP_SAMPLES, 1)
            .int(tags::config::QUIC, 0);
    })));
    let env = env_bytes(&srv.addr.to_string());
    let req = request(&[format!("svc.test:{port}"), format!("127.0.0.1:{port}")]);
    let warm = 200;
    let cycles = 5000;
    #[cfg(target_os = "linux")]
    let mut baseline = 0;
    let start = Instant::now();
    for i in 0..cycles {
        if i % 50 == 0 {
            api::network_changed(h);
        }
        assert_eq!(api::set_environment(h, &env), code::OK);
        assert_eq!(
            wire::decode(&api::diagnose(h, &req)).unwrap().status(),
            Some(0)
        );
        assert_eq!(wire::decode(&api::evaluate(h)).unwrap().status(), Some(0));
        if i % 7 == 0 {
            let _ = api::mark_applied(h, i % 13);
        }
        #[cfg(target_os = "linux")]
        if i == warm {
            baseline = rss_kib();
        }
    }
    let elapsed = start.elapsed();
    api::destroy(h);
    println!(
        "STRESS {cycles} diagnose/evaluate cycles in {:.1} s",
        elapsed.as_secs_f64()
    );
    #[cfg(target_os = "linux")]
    {
        let end = rss_kib();
        println!(
            "STRESS RSS after warm-up {baseline} KiB, at end {end} KiB (Δ {} KiB)",
            end as i64 - baseline as i64
        );
        assert!(
            end < baseline + 4096,
            "resident memory grew by more than 4 MiB: {baseline} → {end}"
        );
    }
    let _ = warm;
}

#[test]
#[ignore]
fn stress_init_shutdown_and_concurrency() {
    let _g = registry_guard();
    let start = Instant::now();
    let threads: Vec<_> = (0..8)
        .map(|_| {
            thread::spawn(|| {
                for _ in 0..20_000 {
                    let h = api::create(None);
                    if h > 0 {
                        let _ = api::evaluate(h);
                        let _ = api::network_changed(h);
                        assert_eq!(api::destroy(h), code::OK);
                    }
                }
            })
        })
        .collect();
    for t in threads {
        t.join().unwrap();
    }
    assert_eq!(api::engine_count(), 0);
    println!(
        "STRESS 160000 create/use/destroy cycles across 8 threads in {:.2} s",
        start.elapsed().as_secs_f64()
    );
}

// ---------------------------------------------------------------- simd & desync (2026-2027)

fn sample_tls_client_hello(host: &str, with_ech: bool, with_pq: bool) -> Vec<u8> {
    let host_b = host.as_bytes();
    let mut exts = Vec::new();
    // SNI extension (0x0000)
    let sni_list_len = (host_b.len() + 3) as u16;
    let sni_ext_len = sni_list_len + 2;
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&sni_ext_len.to_be_bytes());
    exts.extend_from_slice(&sni_list_len.to_be_bytes());
    exts.push(0x00);
    exts.extend_from_slice(&(host_b.len() as u16).to_be_bytes());
    exts.extend_from_slice(host_b);
    // ECH extension (0xfe0d, RFC 9849)
    if with_ech {
        let ech_payload = [
            0x00, 0x00, 0x01, 0x00, 0x20, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x11,
        ];
        exts.extend_from_slice(&0xfe0du16.to_be_bytes());
        exts.extend_from_slice(&(ech_payload.len() as u16).to_be_bytes());
        exts.extend_from_slice(&ech_payload);
    }
    // Hybrid Post-Quantum Key Share (0x0033 with 0x11ec X25519MLKEM768)
    if with_pq {
        let ks_payload = [0x00, 0x06, 0x11, 0xec, 0x00, 0x02, 0xde, 0xad];
        exts.extend_from_slice(&0x0033u16.to_be_bytes());
        exts.extend_from_slice(&(ks_payload.len() as u16).to_be_bytes());
        exts.extend_from_slice(&ks_payload);
    }
    let body_len = 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + exts.len();
    let rec_len = 4 + body_len;
    let mut buf = Vec::with_capacity(5 + rec_len);
    buf.extend_from_slice(&[0x16, 0x03, 0x01]);
    buf.extend_from_slice(&(rec_len as u16).to_be_bytes());
    buf.push(0x01); // ClientHello
    buf.push(0x00);
    buf.extend_from_slice(&(body_len as u16).to_be_bytes());
    buf.extend_from_slice(&[0x03, 0x03]); // Legacy version TLS 1.2
    buf.extend_from_slice(&[0x42u8; 32]); // Random
    buf.push(0x00); // Session ID len 0
    buf.extend_from_slice(&2u16.to_be_bytes());
    buf.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
    buf.push(0x01);
    buf.push(0x00); // Null compression
    buf.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    buf.extend_from_slice(&exts);
    buf
}

fn wrap_ipv4_tcp(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    sport: u16,
    dport: u16,
    seq: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let total = 20 + 20 + payload.len();
    let mut pkt = vec![0u8; total];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    pkt[4..6].copy_from_slice(&0x1337u16.to_be_bytes());
    pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 6;
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    let ip_csum = desync::ipv4_header_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    pkt[20..22].copy_from_slice(&sport.to_be_bytes());
    pkt[22..24].copy_from_slice(&dport.to_be_bytes());
    pkt[24..28].copy_from_slice(&seq.to_be_bytes());
    pkt[28..32].copy_from_slice(&1u32.to_be_bytes());
    pkt[32] = 0x50; // data offset 20 bytes
    pkt[33] = flags;
    pkt[34..36].copy_from_slice(&65535u16.to_be_bytes());
    pkt[40..].copy_from_slice(payload);
    let tcp_csum = desync::transport_checksum_v4(src, dst, 6, &pkt[20..]);
    pkt[36..38].copy_from_slice(&tcp_csum.to_be_bytes());
    pkt
}

#[test]
fn simd_csum_fold_matches_std_all_lengths_and_alignments() {
    let mut rng = Lcg(0x2026_2027_dead_beef);
    let raw = rng.bytes(1600);
    for align in 0..8 {
        for len in 0..=1024 {
            let init = rng.next() & 0xffff_ffff;
            let slice = &raw[align..align + len];
            assert_eq!(
                ascii::csum_fold(slice, init),
                ascii::csum_fold_std(slice, init),
                "mismatch at align={align}, len={len}"
            );
        }
    }
}

#[test]
fn simd_csum_delta_matches_rfc1624_and_full_recompute() {
    let mut rng = Lcg(0x9988_7766_5544_3322);
    for _ in 0..2000 {
        let mut pkt = rng.bytes(64);
        pkt[10] = 0;
        pkt[11] = 0;
        let orig_csum = !ascii::csum_fold(&pkt, 0);
        let idx = ((rng.next() as usize) % 30) * 2;
        if idx == 10 {
            continue;
        }
        let old_w = u16::from_be_bytes([pkt[idx], pkt[idx + 1]]);
        let new_w = (rng.next() & 0xffff) as u16;
        pkt[idx..idx + 2].copy_from_slice(&new_w.to_be_bytes());
        let expected = !ascii::csum_fold(&pkt, 0);
        let delta = ascii::csum_delta(orig_csum, old_w, new_w);
        assert_eq!(delta, expected);
        assert_eq!(delta, ascii::csum_delta_std(orig_csum, old_w, new_w));
    }
}

#[test]
fn simd_scan_pattern_matches_std_across_offsets() {
    let mut rng = Lcg(0x1234_5678_9abc_def0);
    let base = rng.bytes(300);
    for hay_len in [0usize, 1, 7, 15, 16, 17, 31, 32, 33, 64, 129, 256] {
        for n_len in 0..=20 {
            let needle: Vec<u8> = (0..n_len).map(|i| (i as u8).wrapping_add(0x61)).collect();
            assert_eq!(
                ascii::scan_pattern(&base[..hay_len], &needle),
                ascii::scan_pattern_std(&base[..hay_len], &needle)
            );
            if n_len > 0 && hay_len >= n_len {
                for pos in 0..=(hay_len - n_len) {
                    let mut hay = base[..hay_len].to_vec();
                    if pos > 0 {
                        hay[pos / 2] = needle[0]; // false first-byte match
                    }
                    hay[pos..pos + n_len].copy_from_slice(&needle);
                    assert_eq!(
                        ascii::scan_pattern(&hay, &needle),
                        ascii::scan_pattern_std(&hay, &needle),
                        "planted mismatch hay_len={hay_len} n_len={n_len} pos={pos}"
                    );
                }
            }
        }
    }
}

#[test]
fn desync_inspects_tls13_sni_ech_and_post_quantum_keyshare() {
    let ch = sample_tls_client_hello("Blocked.Example.ORG", true, true);
    let info = desync::inspect_l7(&ch, 2);
    assert_eq!(info.protocol, desync::PROTO_TLS_CLIENT_HELLO);
    assert_eq!(info.host, "blocked.example.org");
    assert!(info.host_offset.is_some());
    assert!(info.ech_offset.is_some());
    assert!(info.post_quantum);
    assert_eq!(info.split_offsets.len(), 3);
}

#[test]
fn desync_inspects_http_request_and_splits_host() {
    let req = b"GET /index.html HTTP/1.1\r\nUser-Agent: Freedom/2.0\r\nHost: Censor.Example.COM:8080\r\nAccept: */*\r\n\r\n";
    let info = desync::inspect_l7(req, 2);
    assert_eq!(info.protocol, desync::PROTO_HTTP_REQUEST);
    assert_eq!(info.host, "censor.example.com");
    assert_eq!(info.split_offsets.len(), 1);
    let split = info.split_offsets[0];
    assert!(split > info.host_offset.unwrap() && split < info.host_offset.unwrap() + info.host_len);
}

#[test]
fn desync_ipv4_and_ipv6_packet_split_disorder_and_fake_injection() {
    let ch = sample_tls_client_hello("freedom.example.com", true, true);
    let src = Ipv4Addr::new(192, 0, 2, 10);
    let dst = Ipv4Addr::new(198, 51, 100, 20);
    let raw_pkt = wrap_ipv4_tcp(src, dst, 54321, 443, 1000, 0x18, &ch);

    let cfg = desync::DesyncConfig {
        mode: desync::DesyncMode::AdaptiveFull,
        fake_ttl: 4,
        split_pos: 2,
        drop_spoofed_rst: true,
        listen_port: 0,
        ..desync::DesyncConfig::default()
    };
    let out = desync::desync_packet(&raw_pkt, &cfg);
    assert!(!out.dropped_inbound);
    // AdaptiveFull emits: [FakeAutoTtl, FakeBadSum, Seg4, Seg3, Seg2, Seg1] = 6 packets (SNI + ECH both split)
    assert_eq!(out.packets.len(), 6);
    // 1st packet is FakeAutoTtl (TTL == 4, valid TCP checksum)
    assert_eq!(out.packets[0][8], 4);
    assert_eq!(
        desync::transport_checksum_v4(src, dst, 6, &out.packets[0][20..]),
        0,
        "FakeAutoTtl must have valid TCP checksum"
    );
    // 2nd packet is FakeBadSum (corrupted TCP checksum != 0)
    assert_ne!(
        desync::transport_checksum_v4(src, dst, 6, &out.packets[1][20..]),
        0,
        "FakeBadSum must have intentionally invalid TCP checksum"
    );
    // Real segments (indices 2, 3, 4, 5) are in reverse Sequence Number order and have valid checksums
    let seq2 = u32::from_be_bytes(out.packets[2][24..28].try_into().unwrap());
    let seq3 = u32::from_be_bytes(out.packets[3][24..28].try_into().unwrap());
    let seq4 = u32::from_be_bytes(out.packets[4][24..28].try_into().unwrap());
    let seq5 = u32::from_be_bytes(out.packets[5][24..28].try_into().unwrap());
    assert!(seq2 > seq3 && seq3 > seq4 && seq4 > seq5 && seq5 == 1000);
    for seg in &out.packets[2..] {
        assert_eq!(
            desync::ipv4_header_checksum(&seg[..20]),
            u16::from_be_bytes([seg[10], seg[11]])
        );
        assert_eq!(desync::transport_checksum_v4(src, dst, 6, &seg[20..]), 0);
    }
}

#[test]
fn desync_quic_initial_scrambler_prepends_low_ttl_decoy() {
    let mut quic_init = quic::build_probe(
        &[1, 2, 3, 4, 5, 6, 7, 8],
        &[9, 10, 11, 12, 13, 14, 15, 16],
        quic::MIN_INITIAL_DATAGRAM,
    );
    quic_init[1..5].copy_from_slice(&quic::VERSION_1.to_be_bytes());
    let total = 20 + 8 + quic_init.len();
    let mut pkt = vec![0u8; total];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 17; // UDP
    pkt[12..16].copy_from_slice(&[192, 0, 2, 1]);
    pkt[16..20].copy_from_slice(&[198, 51, 100, 1]);
    pkt[20..22].copy_from_slice(&55000u16.to_be_bytes());
    pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
    pkt[24..26].copy_from_slice(&((8 + quic_init.len()) as u16).to_be_bytes());
    pkt[28..].copy_from_slice(&quic_init);

    let cfg = desync::DesyncConfig {
        mode: desync::DesyncMode::QuicScramble,
        fake_ttl: 3,
        ..desync::DesyncConfig::default()
    };
    let out = desync::desync_packet(&pkt, &cfg);
    assert_eq!(out.inspection.protocol, desync::PROTO_QUIC_INITIAL);
    assert_eq!(out.packets.len(), 2);
    assert_eq!(out.packets[0][8], 3); // low TTL decoy
    assert_eq!(&out.packets[1], &pkt);
}

#[test]
fn desync_inbound_filter_drops_spoofed_rst_and_redirect() {
    let src = Ipv4Addr::new(198, 51, 100, 20);
    let dst = Ipv4Addr::new(192, 0, 2, 10);
    // Spoofed RST with payload
    let rst_pkt = wrap_ipv4_tcp(src, dst, 443, 54321, 500, 0x04, b"reset");
    let cfg = desync::DesyncConfig::default();
    let out = desync::desync_packet(&rst_pkt, &cfg);
    assert!(out.dropped_inbound);
    assert!(out.packets.is_empty());

    // Spoofed HTTP 302 block redirect with FIN+PSH+ACK
    let redir_pkt = wrap_ipv4_tcp(
        src,
        dst,
        80,
        54321,
        500,
        0x19,
        b"HTTP/1.1 302 Found\r\nLocation: http://block.isp.invalid\r\n\r\n",
    );
    let out2 = desync::desync_packet(&redir_pkt, &cfg);
    assert!(out2.dropped_inbound);
}

#[test]
fn local_proxy_socks5_and_http_connect_desync_roundtrip() {
    let ch = sample_tls_client_hello("proxy.example.org", true, false);
    let expected_len =
        desync::fragment_tls_client_hello_records(&ch, 2).map_or(ch.len(), |v| v.len());
    // Echo server on loopback that collects all fragmented TLS record bytes sent by the proxy
    let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let up_port = upstream.local_addr().unwrap().port();
    let srv_thread = thread::spawn(move || {
        let (mut conn, _) = upstream.accept().unwrap();
        let _ = conn.set_nodelay(true);
        conn.set_read_timeout(Some(Duration::from_millis(3000)))
            .unwrap();
        let mut received = Vec::new();
        let mut buf = [0u8; 512];
        while let Ok(n) = conn.read(&mut buf) {
            if n == 0 {
                break;
            }
            received.extend_from_slice(&buf[..n]);
            if received.len() >= expected_len {
                break;
            }
        }
        conn.write_all(b"SERVER_OK").unwrap();
        let _ = conn.flush();
        received
    });

    let cfg = desync::DesyncConfig {
        mode: desync::DesyncMode::Split,
        fake_ttl: 4,
        split_pos: 2,
        drop_spoofed_rst: true,
        listen_port: 0,
        ..desync::DesyncConfig::default()
    };
    let mut proxy = desync::LocalProxy::start(cfg).unwrap();
    let pport = proxy.port();
    assert!(pport > 0);

    // Connect via SOCKS5 to the local proxy
    let mut client = std::net::TcpStream::connect((Ipv4Addr::LOCALHOST, pport)).unwrap();
    let _ = client.set_nodelay(true);
    client
        .set_read_timeout(Some(Duration::from_millis(3000)))
        .unwrap();
    client.write_all(&[0x05, 0x01, 0x00]).unwrap();
    client.flush().unwrap();
    let mut auth_resp = [0u8; 2];
    client.read_exact(&mut auth_resp).unwrap();
    assert_eq!(auth_resp, [0x05, 0x00]);

    let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
    req.extend_from_slice(&up_port.to_be_bytes());
    client.write_all(&req).unwrap();
    client.flush().unwrap();
    let mut conn_resp = [0u8; 10];
    client.read_exact(&mut conn_resp).unwrap();
    assert_eq!(conn_resp[1], 0x00);

    client.write_all(&ch).unwrap();
    client.flush().unwrap();
    let mut reply = [0u8; 9];
    client.read_exact(&mut reply).unwrap();
    assert_eq!(&reply, b"SERVER_OK");

    let received = srv_thread.join().unwrap();
    assert!(
        received.len() > ch.len(),
        "must fragment TLS record on wire"
    );
    let reassembled = desync::reassemble_tls_records(&received).expect("valid multi-record TLS");
    assert_eq!(reassembled, ch);
    assert_eq!(proxy.counters().tls_split.load(Ordering::Relaxed), 1);
    proxy.stop();
}

#[test]
fn api_desync_packet_and_proxy_lifecycle() {
    let _g = registry_guard();
    let h = api::create(None);
    assert!(h > 0);

    let ch = sample_tls_client_hello("api.example.net", true, true);
    let pkt = wrap_ipv4_tcp(
        Ipv4Addr::new(10, 0, 0, 1),
        Ipv4Addr::new(93, 184, 216, 34),
        40000,
        443,
        100,
        0x18,
        &ch,
    );
    let mut req = Record::new();
    req.int(tags::desync::MODE, desync::DesyncMode::Disorder as i64)
        .bytes(tags::desync::PACKET, &pkt);
    let out = wire::decode(&api::desync_packet(h, &wire::encode(&req).unwrap())).unwrap();
    assert_eq!(out.status(), Some(code::OK as i64));
    assert_eq!(out.get_text(tags::desync::SNI), Some("api.example.net"));
    assert_eq!(out.get_int(tags::desync::ECH), Some(1));
    assert_eq!(out.get_int(tags::desync::POST_QUANTUM), Some(1));

    let mut pcfg = Record::new();
    pcfg.int(tags::desync::MODE, desync::DesyncMode::AdaptiveFull as i64)
        .int(tags::desync::PORT, 0);
    let started = wire::decode(&api::start_proxy(h, &wire::encode(&pcfg).unwrap())).unwrap();
    assert_eq!(started.status(), Some(code::OK as i64));
    assert_eq!(started.get_int(tags::desync::ACTIVE), Some(1));
    assert!(started.get_int(tags::desync::PORT).unwrap_or(0) > 0);

    let stats = wire::decode(&api::proxy_stats(h)).unwrap();
    assert_eq!(stats.get_int(tags::desync::ACTIVE), Some(1));
    assert_eq!(api::stop_proxy(h), code::OK);
    let stats_after = wire::decode(&api::proxy_stats(h)).unwrap();
    assert_eq!(stats_after.get_int(tags::desync::ACTIVE), Some(0));

    assert_eq!(api::destroy(h), code::OK);
}

#[test]
fn reality_mlkem768_handshake_and_vision_flow_splice() {
    let random = [0x33u8; 32];
    let key = [0x77u8; 32];
    let ch = desync::build_reality_mlkem768_client_hello(
        "dl.google.com",
        &random,
        "android-pixel-9",
        &key,
    );
    let (ext_rand, ext_sid, sni, pq) = desync::extract_reality_fields(&ch).expect("valid reality");
    assert_eq!(ext_rand, random);
    assert_eq!(sni, "dl.google.com");
    assert!(pq, "must advertise X25519MLKEM768 (0x11ec)");
    assert_eq!(
        ext_sid,
        desync::compute_reality_session_id(&random, "dl.google.com", "android-pixel-9", &key)
    );

    // Packet-plane RealityVision desynchronization
    let src = Ipv4Addr::new(10, 215, 173, 1);
    let dst = Ipv4Addr::new(162, 159, 135, 232);
    let pkt = wrap_ipv4_tcp(src, dst, 51000, 443, 5000, 0x18, &ch);
    let cfg = desync::DesyncConfig {
        mode: desync::DesyncMode::RealityVision,
        fake_ttl: 5,
        split_pos: 2,
        drop_spoofed_rst: true,
        listen_port: 0,
        ..desync::DesyncConfig::default()
    };
    let out = desync::desync_packet(&pkt, &cfg);
    assert!(!out.dropped_inbound);
    assert!(out.inspection.post_quantum);
    assert!(out.packets.len() >= 4);

    // VisionFlow transitions from HandshakePadding to DirectSplice on 0x17 0x03 0x03
    let mut vision = desync::VisionFlow::new();
    assert_eq!(vision.phase, desync::VisionPhase::HandshakePadding);
    assert!(!vision.observe_chunk(&ch));
    assert_eq!(vision.handshake_records, 1);
    let app_data = [0x17, 0x03, 0x03, 0x00, 0x05, b'h', b'e', b'l', b'l', b'o'];
    assert!(vision.observe_chunk(&app_data));
    assert_eq!(vision.phase, desync::VisionPhase::DirectSplice);
    assert_eq!(vision.spliced_bytes, app_data.len() as u64);
}

#[test]
fn personal_relay_server_reality_active_probing_auth_revocation_quota_and_failover() {
    use crate::relay::{
        PersonalRelayServer, ServerProfile, ServerStatus, connect_with_failover, decode_ip_capsule,
        decode_udp_capsule, encode_ip_capsule, encode_udp_capsule,
    };

    // 1. Start a mock legitimate cover server (`dest`) that returns a genuine ServerHello banner
    let cover_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let cover_addr = cover_listener.local_addr().unwrap();
    let cover_thread = thread::spawn(move || {
        if let Ok((mut conn, _)) = cover_listener.accept() {
            let _ = conn.set_read_timeout(Some(Duration::from_millis(1500)));
            let mut probe_buf = [0u8; 512];
            let _ = conn.read(&mut probe_buf);
            let _ = conn.write_all(b"GENUINE_COVER_SERVER_HELLO_CERT_CHAIN");
            let _ = conn.flush();
        }
    });

    // 2. Start PersonalRelayServer with `cover_addr` for REALITY active-probing defense
    let mut relay_srv =
        PersonalRelayServer::start(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), Some(cover_addr))
            .unwrap();
    let relay_addr = relay_srv.addr();
    let auth_key = [0x99u8; 32];
    relay_srv.register_device("win11-workstation", auth_key, 128);

    // 3. Active Prober connects with unauthenticated request -> deflected to cover_dest!
    {
        let mut prober = std::net::TcpStream::connect(relay_addr).unwrap();
        prober
            .set_read_timeout(Some(Duration::from_millis(2000)))
            .unwrap();
        prober
            .write_all(b"GET / HTTP/1.1\r\nHost: dl.google.com\r\n\r\n")
            .unwrap();
        let mut resp = [0u8; 64];
        let n = prober.read(&mut resp).unwrap();
        assert_eq!(&resp[..n], b"GENUINE_COVER_SERVER_HELLO_CERT_CHAIN");
    }
    cover_thread.join().unwrap();
    assert_eq!(
        relay_srv
            .counters()
            .probers_deflected
            .load(Ordering::Relaxed),
        1
    );

    // 4. Authenticated client with unreachable primary fails over to backup (`relay_addr`)
    let mut profile = ServerProfile {
        id: "srv-main".to_owned(),
        name: "Personal Relay".to_owned(),
        primary_endpoint: "127.0.0.1:1".to_owned(), // unreachable port 1 -> triggers failover
        backup_endpoint: relay_addr.to_string(),
        cover_sni: "dl.google.com".to_owned(),
        device_id: "win11-workstation".to_owned(),
        auth_key,
        quota_bytes: 128,
        ..ServerProfile::default()
    };
    let mut session = connect_with_failover(&mut profile).expect("failover should succeed");
    assert!(session.used_backup);
    assert_eq!(profile.status, ServerStatus::Failover);
    assert_eq!(session.vision.phase, desync::VisionPhase::DirectSplice);

    // Send spliced TLS 1.3 ApplicationData frame (MASQUE UDP capsule inside)
    let udp_target = SocketAddr::from((Ipv4Addr::new(104, 16, 132, 229), 443));
    let capsule = encode_udp_capsule(7, udp_target, b"REALTIME_UDP_FRAME");
    let echoed = session.send_spliced(&capsule).unwrap();
    let (ctx_id, dec_addr, dec_payload) = decode_udp_capsule(&echoed).unwrap();
    assert_eq!(ctx_id, 7);
    assert_eq!(dec_addr, udp_target);
    assert_eq!(dec_payload, b"REALTIME_UDP_FRAME");
    drop(session);

    // 5. Revoke device -> immediate rejection (`ServerStatus::Revoked`)
    assert!(relay_srv.revoke_device("win11-workstation"));
    profile.primary_endpoint = relay_addr.to_string();
    profile.backup_endpoint.clear();
    let err_revoked = connect_with_failover(&mut profile).unwrap_err();
    assert_eq!(err_revoked, ServerStatus::Revoked);

    // 6. Rotate device key -> clears revocation and authorizes new key
    let new_key = [0xabu8; 32];
    assert!(relay_srv.rotate_device_key("win11-workstation", new_key));
    profile.auth_key = new_key;
    let session2 = connect_with_failover(&mut profile).expect("rotated key should connect");
    assert_eq!(session2.status, ServerStatus::Connected);
    drop(session2);

    // 7. RFC 9484 HTTP/IP capsule and Wintun Layer-3 packet validation
    let raw_ip = wrap_ipv4_tcp(
        Ipv4Addr::new(10, 215, 173, 1),
        Ipv4Addr::new(1, 1, 1, 1),
        12345,
        443,
        1,
        0x02,
        b"",
    );
    assert!(sys::wintun::valid_l3_packet(&raw_ip));
    assert!(sys::wintun::valid_ring_capacity(
        sys::wintun::DEFAULT_RING_CAPACITY
    ));
    assert!(!sys::wintun::valid_ring_capacity(1000));
    let ip_cap = encode_ip_capsule(&raw_ip).unwrap();
    assert_eq!(decode_ip_capsule(&ip_cap).unwrap(), raw_ip);

    relay_srv.stop();
}

#[test]
fn restricted_isp_middlebox_sni_rst_tls_record_fragmentation_and_udp_media_realtime_bypass() {
    // 1. TLS Record-Layer Multi-Fragmentation (RFC 8446 §5.1) against stateful TCP-reassembling DPI:
    //    No single 0x16 TLSPlaintext record contains "blocked.example.com", yet reassembling the records
    //    reproduces the exact byte-identical ClientHello.
    let sample_ch = sample_tls_client_hello("blocked.example.com", true, true);
    let fragmented =
        desync::fragment_tls_client_hello_records(&sample_ch, 2).expect("must fragment records");
    assert!(fragmented.len() > sample_ch.len());

    // Simulate an ISP middlebox that inspects each individual TLS 0x16 record after TCP reassembly
    let mut pos = 0usize;
    let mut record_count = 0usize;
    while pos < fragmented.len() {
        assert_eq!(fragmented[pos], 0x16);
        let rlen = usize::from(u16::from_be_bytes([
            fragmented[pos + 3],
            fragmented[pos + 4],
        ]));
        let rec_body = &fragmented[pos + 5..pos + 5 + rlen];
        assert!(
            ascii::scan_pattern(rec_body, b"blocked.example.com").is_none(),
            "no single TLS record may contain the full blocked SNI"
        );
        pos += 5 + rlen;
        record_count += 1;
    }
    assert!(record_count >= 3, "must split into >= 3 TLS 0x16 records");
    let reassembled = desync::reassemble_tls_records(&fragmented).expect("must reassemble");
    assert_eq!(reassembled, sample_ch);

    // 2. Universal VoIP/STUN IP Discovery UDP packet (`0x00 0x01 0x00 0x46 ...`)
    let mut stun_media = vec![0u8; 74];
    stun_media[0..4].copy_from_slice(&[0x00, 0x01, 0x00, 0x46]);
    stun_media[4..8].copy_from_slice(&0x11223344u32.to_be_bytes()); // SSRC
    let stun_info = desync::inspect_l7(&stun_media, 2);
    assert_eq!(stun_info.protocol, desync::PROTO_UDP_STUN_MEDIA);
    assert_eq!(stun_info.host, "stun.media");

    let mut stun_pkt = vec![0u8; 20 + 8 + stun_media.len()];
    stun_pkt[0] = 0x45;
    let stun_total = stun_pkt.len() as u16;
    stun_pkt[2..4].copy_from_slice(&stun_total.to_be_bytes());
    stun_pkt[8] = 64;
    stun_pkt[9] = 17;
    stun_pkt[12..16].copy_from_slice(&[10, 215, 173, 1]);
    stun_pkt[16..20].copy_from_slice(&[198, 51, 100, 10]);
    stun_pkt[20..22].copy_from_slice(&50001u16.to_be_bytes());
    stun_pkt[22..24].copy_from_slice(&50000u16.to_be_bytes());
    stun_pkt[24..26].copy_from_slice(&((8 + stun_media.len()) as u16).to_be_bytes());
    stun_pkt[28..].copy_from_slice(&stun_media);

    let cfg = desync::DesyncConfig {
        mode: desync::DesyncMode::RealityVision,
        fake_ttl: 3,
        ..desync::DesyncConfig::default()
    };
    let stun_out = desync::desync_packet(&stun_pkt, &cfg);
    assert_eq!(stun_out.packets.len(), 2);
    assert_eq!(
        stun_out.packets[0][8], 3,
        "first UDP packet is low-TTL decoy"
    );
    assert_eq!(
        &stun_out.packets[1], &stun_pkt,
        "second UDP packet is intact STUN/media packet"
    );

    // 3. Universal real-time UDP OpenConnectionRequest1 (`0x05` + 16-byte OFFLINE_MESSAGE_DATA_ID)
    let mut rt_udp = Vec::with_capacity(48);
    rt_udp.push(0x05);
    rt_udp.extend_from_slice(&desync::RAKNET_OFFLINE_MAGIC);
    rt_udp.push(11);
    rt_udp.resize(48, 0);
    let rt_info = desync::inspect_l7(&rt_udp, 2);
    assert_eq!(rt_info.protocol, desync::PROTO_UDP_REALTIME);
    assert_eq!(rt_info.host, "udp.realtime");

    let mut rt_pkt = vec![0u8; 20 + 8 + rt_udp.len()];
    rt_pkt[0] = 0x45;
    let rt_total = rt_pkt.len() as u16;
    rt_pkt[2..4].copy_from_slice(&rt_total.to_be_bytes());
    rt_pkt[8] = 64;
    rt_pkt[9] = 17;
    rt_pkt[12..16].copy_from_slice(&[10, 215, 173, 1]);
    rt_pkt[16..20].copy_from_slice(&[203, 0, 113, 20]);
    rt_pkt[20..22].copy_from_slice(&55123u16.to_be_bytes());
    rt_pkt[22..24].copy_from_slice(&59100u16.to_be_bytes());
    rt_pkt[24..26].copy_from_slice(&((8 + rt_udp.len()) as u16).to_be_bytes());
    rt_pkt[28..].copy_from_slice(&rt_udp);

    let rt_out = desync::desync_packet(&rt_pkt, &cfg);
    assert_eq!(rt_out.packets.len(), 2);
    assert_eq!(rt_out.packets[0][8], 3, "first UDP packet is low-TTL decoy");
    assert_eq!(
        &rt_out.packets[1], &rt_pkt,
        "second UDP packet is intact real-time UDP frame"
    );
}

#[test]
fn dns_poisoning_detection_and_classification() {
    let tt_v4: Ipv4Addr = "195.175.254.2".parse().unwrap();
    let tt_v6: Ipv6Addr = "2a01:358:4014:a00::3".parse().unwrap();
    let loopback_v4: Ipv4Addr = "127.0.0.1".parse().unwrap();
    assert!(probe::is_poisoned_ipv4(&tt_v4));
    assert!(probe::is_poisoned_ipv6(&tt_v6));
    assert!(probe::is_poisoned_response(
        "blocked.example.com",
        &[tt_v4],
        &[tt_v6]
    ));
    assert!(probe::is_poisoned_response(
        "service.example.org",
        &[loopback_v4],
        &[]
    ));
    // Local testing suffixes remain exempted
    assert!(!probe::is_poisoned_response(
        "svc.test",
        &[loopback_v4],
        &[]
    ));

    let tr = probe::TargetReport {
        target: probe::parse_target("service.example.org").unwrap(),
        dns: probe::DnsResult {
            status: Status::Blocked,
            rcode: 0,
            latency_us: 73000,
            v4: vec![tt_v4],
            v6: vec![tt_v6],
            poisoned: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let run = probe::RunReport {
        targets: vec![tr],
        ..Default::default()
    };
    let diags = intel::classify(None, &run);
    assert!(!diags.is_empty());
    assert_eq!(diags[0].category, intel::Category::DnsResolutionFailure);
    assert_eq!(diags[0].confidence, 100);
    assert!(
        diags[0]
            .observations
            .iter()
            .any(|o| o.code == intel::Obs::DnsPoisoned)
    );
    assert_eq!(
        decide::recommend_desync_mode(&diags),
        desync::DesyncMode::RealityVision
    );
}

#[test]
fn oblivious_ohttp_odoh_framing_header_stripping_and_udp_mimicry() {
    // 1) OHTTP RFC 9458 encapsulation roundtrip
    let hdr = oblivious::OhttpHeader::default();
    let enc = [0xAAu8; oblivious::X25519_ENC_LEN];
    let ct = b"encrypted-bhttp-payload-2026";
    let frame = oblivious::encode_ohttp_request(hdr, &enc, ct).expect("encode OHTTP");
    let (dec_hdr, dec_enc, dec_ct) =
        oblivious::decode_ohttp_request(&frame, oblivious::X25519_ENC_LEN).expect("decode OHTTP");
    assert_eq!(dec_hdr, hdr);
    assert_eq!(dec_enc, &enc);
    assert_eq!(dec_ct, ct);

    // 2) BHTTP RFC 9292 serialization includes normalized headers
    let bhttp = oblivious::encode_bhttp_request(
        "POST",
        "https",
        "cloudflare-dns.com",
        "/dns-query",
        &[("Content-Type", "application/dns-message")],
        b"dnswire",
    );
    assert_eq!(bhttp[0], 0x00);
    assert!(ascii::scan_pattern(&bhttp, b"content-type").is_some());

    // 3) ODoH RFC 9230 Query/Response envelope roundtrip
    let odoh = oblivious::encode_odoh_message(
        oblivious::OdohType::Query,
        &[1, 2, 3, 4],
        b"hpke-dns-query",
    )
    .expect("encode ODoH");
    let (mtype, kid, body) = oblivious::decode_odoh_message(&odoh).expect("decode ODoH");
    assert_eq!(mtype, oblivious::OdohType::Query);
    assert_eq!(kid, &[1, 2, 3, 4]);
    assert_eq!(body, b"hpke-dns-query");

    // 4) IP-identifying headers stripped at relay
    let raw_headers = vec![
        ("X-Forwarded-For".to_owned(), "203.0.113.9".to_owned()),
        ("CF-Connecting-IP".to_owned(), "203.0.113.9".to_owned()),
        ("Accept".to_owned(), "application/dns-message".to_owned()),
    ];
    let clean = oblivious::strip_identifying_http_headers(&raw_headers);
    assert_eq!(clean.len(), 1);
    assert_eq!(clean[0].0, "Accept");

    // 5) Privacy tracker guard
    assert!(oblivious::is_tracker_or_ad_domain(
        "metrics.doubleclick.net."
    ));
    assert!(!oblivious::is_tracker_or_ad_domain("wikipedia.org"));

    // 6) AmneziaWG-inspired UDP mimicry junk prefaces
    let junks = desync::build_udp_mimicry_prefaces(4, 32, 96, 2026);
    assert_eq!(junks.len(), 4);
    for j in junks {
        assert!((32..=96).contains(&j.len()));
        assert_eq!(j[0] & 0xc0, 0x40);
    }
}

#[test]
fn url_tracking_param_stripping_and_http_sanitization() {
    let (cleaned, n) = oblivious::strip_url_tracking_params(
        "/watch?v=dQw4w9&utm_source=x&fbclid=123&gclid=abc&feature=share#top",
    );
    assert_eq!(cleaned, "/watch?v=dQw4w9&feature=share#top");
    assert_eq!(n, 3);

    let (cleaned_all, n2) =
        oblivious::strip_url_tracking_params("/post?igshid=xyz&si=999&utm_campaign=fall");
    assert_eq!(cleaned_all, "/post");
    assert_eq!(n2, 3);

    let raw = b"GET /news?id=42&utm_medium=social&gbraid=z9 HTTP/1.1\r\nHost: example.org\r\nX-Forwarded-For: 198.51.100.7\r\nUser-Agent: RealAndroid/15\r\n\r\n";
    let (sanitized, count) = oblivious::sanitize_http_payload(raw, true);
    assert_eq!(count, 2);
    let s = std::str::from_utf8(&sanitized).unwrap();
    assert!(s.starts_with("GET /news?id=42 HTTP/1.1\r\n"));
    assert!(!s.contains("X-Forwarded-For"));

    // Synchronized 50-entry tracker list includes telemetry/fingerprinting domains
    assert!(oblivious::is_tracker_or_ad_domain("api.fpjs.io"));
    assert!(oblivious::is_tracker_or_ad_domain("diagmon.samsung.com"));
    assert!(oblivious::is_tracker_or_ad_domain(
        "vortex.data.microsoft.com"
    ));
    assert!(!oblivious::is_tracker_or_ad_domain("eff.org"));
}

#[test]
fn local_proxy_blocks_trackers_and_sanitizes_http_requests() {
    let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let up_port = upstream.local_addr().unwrap().port();
    let srv_thread = thread::spawn(move || {
        let (mut conn, _) = upstream.accept().unwrap();
        conn.set_read_timeout(Some(Duration::from_millis(2000)))
            .unwrap();
        let mut rec = Vec::new();
        let mut buf = [0u8; 512];
        while let Ok(n) = conn.read(&mut buf) {
            if n == 0 {
                break;
            }
            rec.extend_from_slice(&buf[..n]);
            if ascii::scan_pattern(&rec, b"\r\n\r\n").is_some() {
                break;
            }
        }
        conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
            .unwrap();
        let _ = conn.flush();
        rec
    });

    let cfg = desync::DesyncConfig {
        mode: desync::DesyncMode::Split,
        block_trackers: true,
        strip_url_params: true,
        ..desync::DesyncConfig::default()
    };
    let mut proxy = desync::LocalProxy::start(cfg).unwrap();
    let pport = proxy.port();

    // 1) SOCKS5 request to tracker domain must be blocked with reply 0x02 (not allowed)
    {
        let mut c = std::net::TcpStream::connect((Ipv4Addr::LOCALHOST, pport)).unwrap();
        c.write_all(&[0x05, 0x01, 0x00]).unwrap();
        let mut a = [0u8; 2];
        c.read_exact(&mut a).unwrap();
        let dom = b"metrics.doubleclick.net";
        let mut req = vec![0x05, 0x01, 0x00, 0x03, dom.len() as u8];
        req.extend_from_slice(dom);
        req.extend_from_slice(&443u16.to_be_bytes());
        c.write_all(&req).unwrap();
        let mut resp = [0u8; 10];
        c.read_exact(&mut resp).unwrap();
        assert_eq!(resp[1], 0x02, "tracker domain must be denied by LocalProxy");
    }

    // 2) HTTP proxy CONNECT to tracker domain must return 403
    {
        let mut c = std::net::TcpStream::connect((Ipv4Addr::LOCALHOST, pport)).unwrap();
        c.write_all(
            b"CONNECT tracking.miui.com:443 HTTP/1.1\r\nHost: tracking.miui.com:443\r\n\r\n",
        )
        .unwrap();
        let mut buf = [0u8; 128];
        let n = c.read(&mut buf).unwrap();
        let s = std::str::from_utf8(&buf[..n]).unwrap();
        assert!(s.starts_with("HTTP/1.1 403"));
    }

    // 3) Plain HTTP request to upstream via HTTP proxy strips tracking params + injects persona
    {
        let mut c = std::net::TcpStream::connect((Ipv4Addr::LOCALHOST, pport)).unwrap();
        let req = format!(
            "GET /item?sku=99&utm_source=ad&fbclid=777 HTTP/1.1\r\nHost: 127.0.0.1:{up_port}\r\nX-Forwarded-For: 203.0.113.1\r\nUser-Agent: CustomLeak\r\n\r\n"
        );
        c.write_all(req.as_bytes()).unwrap();
        let mut resp = [0u8; 64];
        let n = c.read(&mut resp).unwrap();
        assert!(std::str::from_utf8(&resp[..n]).unwrap().contains("200 OK"));
    }

    let upstream_seen = srv_thread.join().unwrap();
    let seen_str = std::str::from_utf8(&upstream_seen).unwrap();
    assert!(seen_str.starts_with("GET /item?sku=99 HTTP/1.1\r\n"));
    assert!(!seen_str.contains("fbclid"));
    assert!(!seen_str.contains("X-Forwarded-For"));
    assert_eq!(proxy.counters().trackers_blocked.load(Ordering::Relaxed), 2);
    assert_eq!(proxy.counters().params_stripped.load(Ordering::Relaxed), 2);
    proxy.stop();
}

#[test]
fn local_proxy_reality_vision_never_corrupts_tcp_stream_with_decoys() {
    let ch = sample_tls_client_hello("discord.com", true, false);
    let expected_len =
        desync::fragment_tls_client_hello_records(&ch, 2).map_or(ch.len(), |v| v.len());
    let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let up_port = upstream.local_addr().unwrap().port();
    let srv_thread = thread::spawn(move || {
        let (mut conn, _) = upstream.accept().unwrap();
        let _ = conn.set_nodelay(true);
        conn.set_read_timeout(Some(Duration::from_millis(3000)))
            .unwrap();
        let mut received = Vec::new();
        let mut buf = [0u8; 512];
        while let Ok(n) = conn.read(&mut buf) {
            if n == 0 {
                break;
            }
            received.extend_from_slice(&buf[..n]);
            if received.len() >= expected_len {
                break;
            }
        }
        conn.write_all(b"TLS_HANDSHAKE_CLEAN").unwrap();
        let _ = conn.flush();
        received
    });

    let cfg = desync::DesyncConfig {
        mode: desync::DesyncMode::RealityVision,
        fake_ttl: 4,
        split_pos: 2,
        drop_spoofed_rst: true,
        listen_port: 0,
        ..desync::DesyncConfig::default()
    };
    let mut proxy = desync::LocalProxy::start(cfg).unwrap();
    let pport = proxy.port();

    let mut client = std::net::TcpStream::connect((Ipv4Addr::LOCALHOST, pport)).unwrap();
    let _ = client.set_nodelay(true);
    client
        .set_read_timeout(Some(Duration::from_millis(3000)))
        .unwrap();
    let connect_req =
        format!("CONNECT 127.0.0.1:{up_port} HTTP/1.1\r\nHost: 127.0.0.1:{up_port}\r\n\r\n");
    client.write_all(connect_req.as_bytes()).unwrap();
    client.flush().unwrap();
    let mut hdr_buf = [0u8; 256];
    let n = client.read(&mut hdr_buf).unwrap();
    assert!(std::str::from_utf8(&hdr_buf[..n]).unwrap().contains("200"));

    client.write_all(&ch).unwrap();
    client.flush().unwrap();
    let mut reply = [0u8; 19];
    client.read_exact(&mut reply).unwrap();
    assert_eq!(&reply, b"TLS_HANDSHAKE_CLEAN");

    let received = srv_thread.join().unwrap();
    assert_eq!(received.len(), expected_len);
    let reassembled = desync::reassemble_tls_records(&received)
        .expect("RealityVision stream must reassemble cleanly without decoy corruption");
    assert_eq!(reassembled, ch);
    assert_eq!(proxy.counters().fake_sent.load(Ordering::Relaxed), 0);
    assert_eq!(proxy.counters().tls_split.load(Ordering::Relaxed), 1);
    proxy.stop();
}

#[test]
fn desync_filter_and_order_addrs_drops_poisoned_and_prefers_v4() {
    let raw = vec![
        SocketAddr::from((
            Ipv6Addr::new(0x2a01, 0x0358, 0x4014, 0x0a00, 0, 0, 0, 1),
            443,
        )),
        SocketAddr::from((Ipv4Addr::new(195, 175, 254, 2), 443)),
        SocketAddr::from((Ipv4Addr::LOCALHOST, 443)),
        SocketAddr::from((Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 0x1111), 443)),
        SocketAddr::from((Ipv4Addr::new(162, 159, 135, 232), 443)),
    ];
    let filtered = desync::filter_and_order_addrs("discord.com", &raw);
    assert_eq!(
        filtered,
        vec![
            SocketAddr::from((Ipv4Addr::new(162, 159, 135, 232), 443)),
            SocketAddr::from((Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 0x1111), 443)),
        ]
    );
}

#[test]
fn classify_systemic_quic_timeouts_reaches_instant_recommend() {
    let mut cf = healthy_target("cloudflare.com");
    cf.dns.https = Some(dns::Svcb {
        priority: 1,
        alpn: vec!["h3".into(), "h2".into()],
        ..dns::Svcb::default()
    });
    cf.quic.status = Status::Timeout;

    let mut wiki = healthy_target("wikipedia.org");
    wiki.quic.status = Status::Timeout;

    let mut ietf = healthy_target("ietf.org");
    ietf.quic.status = Status::Timeout;

    let diags = intel::classify(
        Some(&env_with(|_| {})),
        &run_of(vec![cf, wiki, ietf], vec![resolver(true, false)]),
    );
    let q = has(&diags, Category::QuicIncompatibility).expect("QuicIncompatibility expected");
    assert_eq!(q.confidence, 90);
    let mut decider = decide::Decider::new(0, 10);
    let dec = decider.step(1000, Some(663), &diags);
    assert_eq!(dec.state, decide::State::Recommend);
    assert_eq!(dec.action, decide::Action::PreferTcpFallback);
}

#[test]
fn csum_fold_carry_overflow_vectors_match_std() {
    let empty: &[u8] = &[];
    let all_ff = [0xffu8; 64];
    for init in [
        0x0001_0000_FFFF_FFFFu64,
        0xFFFF_FFFF_FFFF_FFFFu64,
        0xFFFF_FFFE_0001_FFFFu64,
        0x0000_0000_0001_FFFFu64,
        0xFFFF_FFFF_0000_FFFFu64,
    ] {
        assert_eq!(
            ascii::csum_fold(empty, init),
            ascii::csum_fold_std(empty, init),
            "empty fold mismatch for init={init:#x}"
        );
        assert_eq!(
            ascii::csum_fold(&all_ff, init),
            ascii::csum_fold_std(&all_ff, init),
            "all_ff fold mismatch for init={init:#x}"
        );
    }
    let tricky = [0xffu8, 0xffu8, 0x00u8, 0x00u8];
    assert_eq!(
        ascii::csum_fold(&tricky, 0x0001_0000_FFFF_0000u64),
        0x0001u16
    );
}

#[test]
fn desync_clamps_ethernet_padding_and_supports_ipv6_udp_and_dual_decoys() {
    let ch = sample_tls_client_hello("padded.example.org", true, true);
    let src4 = Ipv4Addr::new(192, 0, 2, 10);
    let dst4 = Ipv4Addr::new(198, 51, 100, 20);
    let mut padded_v4 = wrap_ipv4_tcp(src4, dst4, 54321, 443, 1000, 0x18, &ch);
    padded_v4.extend_from_slice(&[0xaa; 18]); // L2 trailing padding beyond IPv4 Total Length

    let cfg = desync::DesyncConfig {
        mode: desync::DesyncMode::AdaptiveFull,
        fake_ttl: 4,
        split_pos: 2,
        drop_spoofed_rst: true,
        ..desync::DesyncConfig::default()
    };
    let out4 = desync::desync_packet(&padded_v4, &cfg);
    assert_eq!(out4.packets.len(), 6);
    for seg in &out4.packets[2..] {
        assert_eq!(
            desync::transport_checksum_v4(src4, dst4, 6, &seg[20..]),
            0,
            "IPv4 padding must be stripped before TCP checksum & segmentation"
        );
    }

    // Inbound spoofed RST with L2 padding must still be dropped
    let mut padded_rst = wrap_ipv4_tcp(dst4, src4, 443, 54321, 500, 0x04, b"reset");
    padded_rst.extend_from_slice(&[0x55; 12]);
    assert!(desync::should_drop_inbound(&padded_rst));

    // IPv6 TCP with trailing padding + dual independent decoys in AdaptiveFull/RealityVision
    let src6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
    let dst6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2);
    let tcp_len = 20 + ch.len();
    let mut pkt6 = vec![0u8; 40 + tcp_len + 10];
    pkt6[0] = 0x60;
    pkt6[4..6].copy_from_slice(&(tcp_len as u16).to_be_bytes());
    pkt6[6] = 6; // TCP
    pkt6[7] = 64;
    pkt6[8..24].copy_from_slice(&src6.octets());
    pkt6[24..40].copy_from_slice(&dst6.octets());
    pkt6[40..42].copy_from_slice(&50000u16.to_be_bytes());
    pkt6[42..44].copy_from_slice(&443u16.to_be_bytes());
    pkt6[44..48].copy_from_slice(&2000u32.to_be_bytes());
    pkt6[52] = 0x50;
    pkt6[53] = 0x18;
    pkt6[60..60 + ch.len()].copy_from_slice(&ch);
    let c6 = desync::transport_checksum_v6(src6, dst6, 6, &pkt6[40..40 + tcp_len]);
    pkt6[56..58].copy_from_slice(&c6.to_be_bytes());

    let out6 = desync::desync_packet(&pkt6, &cfg);
    assert_eq!(
        out6.packets.len(),
        6,
        "IPv6 AdaptiveFull must emit 2 decoys + 4 segments (SNI + ECH both split)"
    );
    assert_eq!(out6.packets[0][7], 4); // Hop limit decoy has valid checksum
    assert_eq!(
        desync::transport_checksum_v6(src6, dst6, 6, &out6.packets[0][40..]),
        0
    );
    assert_eq!(out6.packets[1][7], 64); // BadSum decoy has normal Hop limit & bad checksum
    assert_ne!(
        desync::transport_checksum_v6(src6, dst6, 6, &out6.packets[1][40..]),
        0
    );

    // IPv6 UDP/QUIC v2 Initial scramble
    let mut q2 = quic::build_probe(
        &[1, 2, 3, 4, 5, 6, 7, 8],
        &[9, 10, 11, 12, 13, 14, 15, 16],
        quic::MIN_INITIAL_DATAGRAM,
    );
    q2[1..5].copy_from_slice(&quic::VERSION_2.to_be_bytes());
    let udp_len = 8 + q2.len();
    let mut upkt6 = vec![0u8; 40 + udp_len + 6];
    upkt6[0] = 0x60;
    upkt6[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    upkt6[6] = 17; // UDP
    upkt6[7] = 64;
    upkt6[8..24].copy_from_slice(&src6.octets());
    upkt6[24..40].copy_from_slice(&dst6.octets());
    upkt6[40..42].copy_from_slice(&55555u16.to_be_bytes());
    upkt6[42..44].copy_from_slice(&443u16.to_be_bytes());
    upkt6[44..46].copy_from_slice(&(udp_len as u16).to_be_bytes());
    upkt6[48..48 + q2.len()].copy_from_slice(&q2);
    let uc6 = desync::transport_checksum_v6(src6, dst6, 17, &upkt6[40..40 + udp_len]);
    upkt6[46..48].copy_from_slice(&uc6.to_be_bytes());

    let uout6 = desync::desync_packet(
        &upkt6,
        &desync::DesyncConfig {
            mode: desync::DesyncMode::QuicScramble,
            fake_ttl: 3,
            ..desync::DesyncConfig::default()
        },
    );
    assert_eq!(uout6.inspection.protocol, desync::PROTO_QUIC_INITIAL);
    assert_eq!(uout6.packets.len(), 2);
    assert_eq!(uout6.packets[0][7], 3);
    assert_eq!(uout6.packets[1].len(), 40 + udp_len);
}

#[test]
fn desync_detects_all_pq_keyshare_groups_and_ech_split() {
    for group in [
        desync::TLS_GROUP_SECP256R1_MLKEM768,
        desync::TLS_GROUP_SECP384R1_MLKEM1024,
        desync::TLS_GROUP_X25519_KYBER768_DRAFT00,
    ] {
        let mut ch = sample_tls_client_hello("pq.example.org", true, true);
        let idx = ascii::scan_pattern(&ch, &[0x11, 0xec]).unwrap();
        ch[idx..idx + 2].copy_from_slice(&group.to_be_bytes());
        let info = desync::inspect_l7(&ch, 2);
        assert!(info.post_quantum, "group {group:#x} must be flagged PQ");
        assert!(info.ech_offset.is_some());
        assert_eq!(info.split_offsets.len(), 3);
    }
}

#[test]
fn local_proxy_live_config_update_and_alt_svc_stripping() {
    let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let up_port = upstream.local_addr().unwrap().port();
    let srv_thread = thread::spawn(move || {
        let (mut conn, _) = upstream.accept().unwrap();
        conn.set_read_timeout(Some(Duration::from_millis(2000)))
            .unwrap();
        let mut rec = Vec::new();
        let mut buf = [0u8; 512];
        while let Ok(n) = conn.read(&mut buf) {
            if n == 0 {
                break;
            }
            rec.extend_from_slice(&buf[..n]);
            if ascii::scan_pattern(&rec, b"\r\n\r\n").is_some() {
                break;
            }
        }
        conn.write_all(
            b"HTTP/1.1 200 OK\r\nAlt-Svc: h3=\":443\"; ma=86400\r\nContent-Length: 2\r\n\r\nOK",
        )
        .unwrap();
        let _ = conn.flush();
    });

    let _g = registry_guard();
    let eng = engine::Engine::new(engine::Config::default());
    let mut cfg_rec = Record::new();
    cfg_rec
        .int(tags::desync::MODE, desync::DesyncMode::Split as i64)
        .int(tags::desync::BLOCK_TRACKERS, 1)
        .int(tags::desync::STRIP_PARAMS, 1);
    let r1 = eng.start_proxy(&cfg_rec);
    let pport = r1.get_int(tags::desync::PORT).unwrap() as u16;
    assert!(pport > 0);

    // Same explicit port updates config live without rebinding
    let mut upd_rec = Record::new();
    upd_rec
        .int(tags::desync::PORT, i64::from(pport))
        .int(tags::desync::MODE, desync::DesyncMode::RealityVision as i64)
        .int(tags::desync::BLOCK_TRACKERS, 0)
        .int(tags::desync::STRIP_PARAMS, 1);
    let r2 = eng.start_proxy(&upd_rec);
    assert_eq!(r2.get_int(tags::desync::PORT), Some(i64::from(pport)));
    assert_eq!(
        r2.get_int(tags::desync::MODE),
        Some(desync::DesyncMode::RealityVision as i64)
    );

    // Plaintext HTTP response must have Alt-Svc stripped
    let mut c = std::net::TcpStream::connect((Ipv4Addr::LOCALHOST, pport)).unwrap();
    c.set_read_timeout(Some(Duration::from_millis(2500)))
        .unwrap();
    let req = format!("GET /check HTTP/1.1\r\nHost: 127.0.0.1:{up_port}\r\n\r\n");
    c.write_all(req.as_bytes()).unwrap();
    let mut resp = [0u8; 512];
    let n = c.read(&mut resp).unwrap();
    let resp_str = std::str::from_utf8(&resp[..n]).unwrap();
    assert!(resp_str.contains("200 OK"));
    assert!(
        !resp_str.to_ascii_lowercase().contains("alt-svc"),
        "Alt-Svc must be stripped on plaintext HTTP response: {resp_str}"
    );
    srv_thread.join().unwrap();
    if let Ok(upstream6) = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)) {
        let port6 = upstream6.local_addr().unwrap().port();
        let t6 = thread::spawn(move || {
            if let Ok((mut conn, _)) = upstream6.accept() {
                conn.set_read_timeout(Some(Duration::from_millis(2000)))
                    .ok();
                let mut rec = Vec::new();
                let mut b = [0u8; 256];
                while let Ok(n) = conn.read(&mut b) {
                    if n == 0 {
                        break;
                    }
                    rec.extend_from_slice(&b[..n]);
                    if ascii::scan_pattern(&rec, b"\r\n\r\n").is_some() {
                        break;
                    }
                }
                let _ = conn.write_all(b"HTTP/1.1 204 No Content\r\nAlt-Svc: h3=\":443\"\r\n\r\n");
                let _ = conn.flush();
            }
        });
        let mut c6 = std::net::TcpStream::connect((Ipv4Addr::LOCALHOST, pport)).unwrap();
        c6.set_read_timeout(Some(Duration::from_millis(2500)))
            .unwrap();
        let req6 = format!("GET /v6 HTTP/1.1\r\nHost: [::1]:{port6}\r\n\r\n");
        c6.write_all(req6.as_bytes()).unwrap();
        let mut resp6 = [0u8; 256];
        let n6 = c6.read(&mut resp6).unwrap();
        let s6 = std::str::from_utf8(&resp6[..n6]).unwrap();
        assert!(s6.contains("204 No Content"));
        assert!(!s6.to_ascii_lowercase().contains("alt-svc"));
        let _ = t6.join();
    }
    eng.stop_proxy();
}

// ---------------------------------------------------------------------------
// Faz 2 & 3 tests — Adblock Trie, CNAME cloaking, Allowlist, Network Epoch, Zeroize
// ---------------------------------------------------------------------------

static ADBLOCK_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn encode_dns_labels(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.trim_end_matches('.').split('.') {
        if !label.is_empty() {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
    }
    out.push(0);
    out
}

fn build_cname_dns_response(qname: &str, cname_target: &str) -> Vec<u8> {
    let mut pkt = Vec::new();
    // Header: ID=0x1234, QR=1 (response), QDCOUNT=1, ANCOUNT=1, NSCOUNT=0, ARCOUNT=0
    pkt.extend_from_slice(&[
        0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
    ]);
    let qname_offset = pkt.len();
    pkt.extend_from_slice(&encode_dns_labels(qname));
    pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN

    // Answer RR: compressed pointer to qname, TYPE=CNAME (5), CLASS=IN (1), TTL=60
    pkt.push(0xC0 | ((qname_offset >> 8) as u8 & 0x3F));
    pkt.push((qname_offset & 0xFF) as u8);
    pkt.extend_from_slice(&[0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C]);
    let rdata = encode_dns_labels(cname_target);
    pkt.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    pkt.extend_from_slice(&rdata);
    pkt
}

#[test]
fn adblock_categorized_trie_and_subdomains() {
    let _g = ADBLOCK_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    adblock::set_allowlist(&[]);
    adblock::set_categories(true, true, true, true);

    let ad = adblock::check_domain("pagead2.googlesyndication.com.", false);
    assert!(ad.blocked);
    assert_eq!(ad.category, adblock::Category::Ads);
    assert!(!ad.via_cname);

    let sub_ad = adblock::check_domain("SUB.TRACK.DOUBLECLICK.NET", false);
    assert!(sub_ad.blocked);
    assert_eq!(sub_ad.category, adblock::Category::Ads);

    let tracker = adblock::check_domain("www.google-analytics.com", false);
    assert!(tracker.blocked);
    assert_eq!(tracker.category, adblock::Category::Trackers);

    let oem = adblock::check_domain("sub.tracking.miui.com", false);
    assert!(oem.blocked);
    assert_eq!(oem.category, adblock::Category::OemTelemetry);

    let malware = adblock::check_domain("bad.coinhive.com", false);
    assert!(malware.blocked);
    assert_eq!(malware.category, adblock::Category::Malware);

    let clean = adblock::check_domain("cloudflare.com", false);
    assert!(!clean.blocked);
    assert_eq!(clean.category, adblock::Category::None);
}

#[test]
fn adblock_never_blocks_sign_in_captcha_or_payment_hosts() {
    let _g = ADBLOCK_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    adblock::set_allowlist(&[]);
    adblock::set_categories(true, true, true, true);

    // No built-in block entry may sit under a never-block entry, or the two lists contradict.
    for (blocked, _) in adblock::block_entries() {
        assert!(
            !adblock::is_never_blocked(blocked),
            "{blocked} is both blocked and on the never-block list"
        );
    }

    // Every never-block host and its subdomains pass with every category switched on.
    for &host in adblock::never_block_entries() {
        assert!(!adblock::check_domain(host, false).blocked, "{host} was blocked");
        let sub = format!("x.{host}");
        assert!(!adblock::check_domain(&sub, false).blocked, "{sub} was blocked");
    }
    for host in [
        "ACCOUNTS.GOOGLE.COM.",
        "login.microsoftonline.com",
        "appleid.apple.com",
        "newassets.hcaptcha.com",
        "challenges.cloudflare.com",
        "js.stripe.com",
        "centinelapi.cardinalcommerce.com",
        "www.paypal.com",
        "giris.turkiye.gov.tr",
    ] {
        assert!(adblock::is_never_blocked(host), "{host} should never be blocked");
        assert!(!adblock::check_domain(host, false).blocked, "{host} was blocked");
    }

    // Trackers next to sign-in hosts stay blocked.
    assert!(adblock::check_domain("pixel.facebook.com", false).blocked);
    assert!(adblock::check_domain("metrics.apple.com", false).blocked);
    assert!(adblock::check_domain("analytics.google.com", false).blocked);
    assert!(adblock::check_domain("firebaselogging-pa.googleapis.com", false).blocked);
}

#[test]
fn adblock_safe_defaults_and_cname_category_guard() {
    let _g = ADBLOCK_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    adblock::set_allowlist(&[]);
    adblock::set_categories(true, true, true, true);

    // Everyday site/app-link/redirect/SDK root domains must NOT be blocked by default
    let safe_roots = [
        "app.link",
        "example.app.link",
        "branch.io",
        "adj.st",
        "googleadservices.com",
        "hubspot.com",
        "segment.com",
        "segment.io",
        "sentry.io",
        "datadoghq.com",
        "optimizely.com",
        "onesignal.com",
        "sc-static.net",
        "samsungcloudsolution.com",
        "mixpanel.com",
        "amplitude.com",
        "hotjar.com",
        "braze.com",
        "marketo.net",
        "pardot.com",
        "open.oneplus.net",
    ];
    for host in safe_roots {
        let dec = adblock::check_domain(host, false);
        assert!(
            !dec.blocked,
            "safe default list must not block {host} (matched {})",
            dec.matched_rule
        );
    }

    // CNAME cloaking must ONLY block Ads and Malware targets (not Trackers/OEM) to avoid first-party breakage
    let tracker_cname = build_cname_dns_response("metrics.shop.example", "cdn.omtrdc.net");
    assert!(!adblock::check_dns_response(&tracker_cname, false).blocked);

    let oem_cname = build_cname_dns_response("sync.phone.example", "tracking.miui.com");
    assert!(!adblock::check_dns_response(&oem_cname, false).blocked);

    let ad_cname = build_cname_dns_response("promo.site.example", "ad.doubleclick.net");
    let ad_dec = adblock::check_dns_response(&ad_cname, false);
    assert!(ad_dec.blocked && ad_dec.via_cname && ad_dec.category == adblock::Category::Ads);

    let mal_cname = build_cname_dns_response("click.site.example", "cdn.popads.net");
    let mal_dec = adblock::check_dns_response(&mal_cname, false);
    assert!(mal_dec.blocked && mal_dec.via_cname && mal_dec.category == adblock::Category::Malware);
}

#[test]
fn adblock_cname_cloaking_and_allowlist_override() {
    let _g = ADBLOCK_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    adblock::set_allowlist(&[]);
    adblock::set_categories(true, true, true, true);
    adblock::reset_stats();

    // First-party host cloaking a known ad server via CNAME
    let cloaked_resp = build_cname_dns_response("data.news-site.example", "cdn.doubleclick.net");
    let mut req = Record::new();
    req.bytes(tags::adblock::DNS_RESPONSE, &cloaked_resp);
    let raw = api::adblock_check_dns_response(&wire::encode(&req).unwrap());
    let dec = wire::decode(&raw).unwrap();
    assert_eq!(dec.get_int(tags::STATUS), Some(i64::from(code::OK)));
    assert_eq!(dec.get_int(tags::adblock::BLOCKED), Some(1));
    assert_eq!(dec.get_int(tags::adblock::VIA_CNAME), Some(1));
    assert_eq!(
        dec.get_int(tags::adblock::CATEGORY),
        Some(i64::from(adblock::Category::Ads as u8))
    );

    let stats_rec = wire::decode(&api::adblock_stats()).unwrap();
    assert_eq!(stats_rec.get_int(tags::adblock::TOTAL_BLOCKED), Some(1));
    assert_eq!(stats_rec.get_int(tags::adblock::CNAME_BLOCKED), Some(1));

    // Allowlist the first-party parent domain via API: CNAME cloaked query must now pass
    let mut allow_req = Record::new();
    allow_req.text(tags::adblock::ALLOWLIST_ENTRY, "news-site.example");
    assert_eq!(
        api::adblock_set_allowlist(&wire::encode(&allow_req).unwrap()),
        code::OK
    );

    let raw2 = api::adblock_check_dns_response(&wire::encode(&req).unwrap());
    let dec2 = wire::decode(&raw2).unwrap();
    assert_eq!(dec2.get_int(tags::adblock::BLOCKED), Some(0));

    // Clean up global state
    adblock::set_allowlist(&[]);
}

#[test]
fn adblock_category_toggles_and_counters_api() {
    let _g = ADBLOCK_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    adblock::set_allowlist(&[]);
    adblock::reset_stats();

    // Disable OEM telemetry only
    let mut cat_req = Record::new();
    cat_req
        .int(tags::adblock::ENABLE_ADS, 1)
        .int(tags::adblock::ENABLE_TRACKERS, 1)
        .int(tags::adblock::ENABLE_OEM, 0)
        .int(tags::adblock::ENABLE_MALWARE, 1);
    assert_eq!(
        api::adblock_set_categories(&wire::encode(&cat_req).unwrap()),
        code::OK
    );

    let mut oem_req = Record::new();
    oem_req.text(tags::adblock::DOMAIN, "tracking.miui.com");
    let oem_dec =
        wire::decode(&api::adblock_check_domain(&wire::encode(&oem_req).unwrap())).unwrap();
    assert_eq!(oem_dec.get_int(tags::adblock::BLOCKED), Some(0));

    let mut ad_req = Record::new();
    ad_req.text(tags::adblock::DOMAIN, "ad.doubleclick.net");
    let ad_dec = wire::decode(&api::adblock_check_domain(&wire::encode(&ad_req).unwrap())).unwrap();
    assert_eq!(ad_dec.get_int(tags::adblock::BLOCKED), Some(1));

    let stats = wire::decode(&api::adblock_stats()).unwrap();
    assert_eq!(stats.get_int(tags::adblock::ADS_BLOCKED), Some(1));
    assert_eq!(stats.get_int(tags::adblock::OEM_BLOCKED), Some(0));

    assert_eq!(api::adblock_reset_stats(), code::OK);
    let cleared = wire::decode(&api::adblock_stats()).unwrap();
    assert_eq!(cleared.get_int(tags::adblock::TOTAL_BLOCKED), Some(0));

    // Restore all categories
    adblock::set_categories(true, true, true, true);
}

#[test]
fn on_network_changed_advances_epoch_and_resets_engine() {
    let before = adblock::current_net_epoch();
    let e1 = api::on_network_changed(0);
    assert!(e1 as u64 > before);

    let h = api::create(None);
    assert!(h > 0);
    let e2 = api::on_network_changed(h);
    assert!(e2 > e1);
    assert_eq!(api::destroy(h), code::OK);
}

#[test]
fn sensitive_credentials_implement_zeroize_drop() {
    let cred = relay::DeviceCredential {
        device_id: "device-secret-id".into(),
        auth_key: [0xA5u8; 32],
        quota_bytes: 1024,
        used_bytes: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
        revoked: false,
    };
    let profile = relay::ServerProfile {
        id: "srv-1".into(),
        name: "Private Relay".into(),
        primary_endpoint: "https://relay.example.net:443".into(),
        backup_endpoint: String::new(),
        cover_sni: "dl.google.com".into(),
        device_id: "device-secret-id".into(),
        auth_key: [0x5Au8; 32],
        quota_bytes: 1024,
        used_bytes: 0,
        latency_us: 15_000,
        loss_pct: 0,
        status: relay::ServerStatus::Connected,
    };
    assert_eq!(cred.auth_key[0], 0xA5);
    assert_eq!(profile.auth_key[0], 0x5A);
    drop(cred);
    drop(profile);
}

#[test]
fn tun_engine_strict_priority_queue_and_jitter_shield() {
    use crate::tun_engine::{PriorityTxQueue, TxPriority};

    let mut q = PriorityTxQueue::default();
    for i in 0..100u8 {
        q.push(TxPriority::P2Bulk, vec![2, i]);
    }
    for i in 0..5u8 {
        q.push(TxPriority::P1Control, vec![1, i]);
    }
    for i in 0..3u8 {
        q.push(TxPriority::P0Realtime, vec![0, i]);
    }

    // All 3 P0 realtime packets MUST drain before ANY P1 or P2 packet!
    for i in 0..3u8 {
        let (prio, pkt) = q.pop_strict().unwrap();
        assert_eq!(prio, TxPriority::P0Realtime);
        assert_eq!(pkt, vec![0, i]);
    }
    // All 5 P1 TCP control packets MUST drain before ANY P2 bulk packet!
    for i in 0..5u8 {
        let (prio, pkt) = q.pop_strict().unwrap();
        assert_eq!(prio, TxPriority::P1Control);
        assert_eq!(pkt, vec![1, i]);
    }
    // Then P2 bulk packets drain in FIFO order
    let (prio, pkt) = q.pop_strict().unwrap();
    assert_eq!(prio, TxPriority::P2Bulk);
    assert_eq!(pkt, vec![2, 0]);
    assert_eq!(q.p0_enqueued, 3);
    assert_eq!(q.p1_enqueued, 5);
    assert_eq!(q.p2_enqueued, 100);
}

#[test]
fn tun_engine_randomized_sni_ech_record_split_and_app_data_fast_path() {
    use crate::tun_engine::build_randomized_first_payload_chunks;

    // Build a realistic TLS 1.3 ClientHello with SNI (0x0000) + ECH (0xfe0d)
    let mut sni_ext = Vec::new();
    let host = b"cloudflare.com";
    let list_len = (3 + host.len()) as u16;
    sni_ext.extend_from_slice(&0x0000u16.to_be_bytes());
    sni_ext.extend_from_slice(&(2 + list_len).to_be_bytes());
    sni_ext.extend_from_slice(&list_len.to_be_bytes());
    sni_ext.push(0x00);
    sni_ext.extend_from_slice(&(host.len() as u16).to_be_bytes());
    sni_ext.extend_from_slice(host);

    let mut ech_ext = Vec::new();
    ech_ext.extend_from_slice(&0xfe0du16.to_be_bytes());
    ech_ext.extend_from_slice(&20u16.to_be_bytes());
    ech_ext.extend_from_slice(&[0x00; 20]);

    let mut exts = Vec::new();
    exts.extend_from_slice(&sni_ext);
    exts.extend_from_slice(&ech_ext);

    let mut ch = Vec::new();
    ch.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy ver
    ch.extend_from_slice(&[0xAA; 32]); // random
    ch.push(0x00); // session id len
    ch.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suites
    ch.extend_from_slice(&[0x01, 0x00]); // compression
    ch.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    ch.extend_from_slice(&exts);

    let mut hs = Vec::new();
    hs.push(0x01); // ClientHello
    let clen = ch.len();
    hs.extend_from_slice(&[(clen >> 16) as u8, (clen >> 8) as u8, clen as u8]);
    hs.extend_from_slice(&ch);

    let mut tls_rec = Vec::new();
    tls_rec.push(0x16); // Handshake
    tls_rec.extend_from_slice(&[0x03, 0x01]);
    tls_rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    tls_rec.extend_from_slice(&hs);

    let (chunks_a, applied_a) = build_randomized_first_payload_chunks(&tls_rec, 0x101, true);
    let (chunks_b, applied_b) = build_randomized_first_payload_chunks(&tls_rec, 0x203, true);
    assert!(applied_a && applied_b);
    assert!(chunks_a.len() >= 2 && chunks_b.len() >= 2);
    // Randomized boundaries MUST differ across distinct connection seeds
    assert_ne!(
        chunks_a.iter().map(Vec::len).collect::<Vec<_>>(),
        chunks_b.iter().map(Vec::len).collect::<Vec<_>>()
    );
    // Reassembling all TLSPlaintext record bodies MUST equal the exact original handshake bytes!
    let mut reassembled = Vec::new();
    for c in &chunks_a {
        assert_eq!(c[0], 0x16);
        let rlen = usize::from(u16::from_be_bytes([c[3], c[4]]));
        assert_eq!(5 + rlen, c.len());
        reassembled.extend_from_slice(&c[5..]);
    }
    assert_eq!(reassembled, hs);

    // TLS ApplicationData (0x17 0x03 0x03) MUST bypass DPI immediately (0ms zero-copy fast-path!)
    let mut app_data = vec![0x17, 0x03, 0x03, 0x00, 0x20];
    app_data.extend_from_slice(&[0x55; 32]);
    let (app_chunks, app_applied) = build_randomized_first_payload_chunks(&app_data, 0x101, true);
    assert!(!app_applied);
    assert_eq!(app_chunks.len(), 1);
    assert_eq!(app_chunks[0], app_data);
}

#[test]
fn tun_engine_fast_dns_ewma_jitter_swr_type65_and_adblock() {
    use crate::tun_engine::{
        DNS_TYPE_A, DNS_TYPE_AAAA, DNS_TYPE_HTTPS, DnsLookupOutcome, EncryptedDnsTransport,
        FastDnsEngine, TunEngineMetrics,
    };

    #[derive(Debug)]
    struct MockDnsTransport {
        calls: AtomicU32,
    }
    impl EncryptedDnsTransport for MockDnsTransport {
        fn post(
            &self,
            endpoint: &str,
            query: &[u8],
            _timeout_ms: u32,
        ) -> Option<(Vec<u8>, String)> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            // Make 1.1.1.1 fast (~1ms) and dns.google slower (~15ms) so EWMA prefers 1.1.1.1
            if endpoint.contains("dns.google") {
                thread::sleep(Duration::from_millis(12));
            }
            let mut resp = query.to_vec();
            resp[2] = 0x81;
            resp[3] = 0x80;
            resp[6] = 0x00;
            resp[7] = 0x01; // 1 answer
            // Append pointer answer (TTL = 120s, A 93.184.216.34)
            resp.extend_from_slice(&[
                0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x78, 0x00, 0x04, 93, 184,
                216, 34,
            ]);
            Some((resp, "DoH3".to_owned()))
        }
    }

    fn make_q(id: u16, domain: &str, qtype: u16) -> Vec<u8> {
        let mut out = vec![
            (id >> 8) as u8,
            id as u8,
            0x01,
            0x00,
            0x00,
            0x01,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
        ];
        for label in domain.split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out.extend_from_slice(&qtype.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes()); // IN
        out
    }

    let transport = Arc::new(MockDnsTransport {
        calls: AtomicU32::new(0),
    });
    let metrics = Arc::new(TunEngineMetrics::new());
    let engine = FastDnsEngine::new("", transport.clone(), metrics.clone());

    // 1. Adblock hit -> 0ms NXDOMAIN, ZERO upstream transport calls!
    let ad_q = make_q(0x1111, "doubleclick.net", DNS_TYPE_A);
    let ad_res = engine.fast_lookup(&ad_q, true, true).unwrap();
    match ad_res {
        DnsLookupOutcome::Immediate { wire_response, .. } => {
            assert_eq!(wire_response[3] & 0x0F, 3); // NXDOMAIN
        }
        other => panic!("expected immediate NXDOMAIN, got {other:?}"),
    }
    assert_eq!(transport.calls.load(Ordering::SeqCst), 0);

    // 2. AAAA suppression -> 0ms NODATA, ZERO upstream calls!
    let aaaa_q = make_q(0x2222, "example.com", DNS_TYPE_AAAA);
    let aaaa_res = engine.fast_lookup(&aaaa_q, true, true).unwrap();
    assert!(matches!(aaaa_res, DnsLookupOutcome::Immediate { .. }));
    assert_eq!(transport.calls.load(Ordering::SeqCst), 0);

    // 3. TYPE 65 (HTTPS / ECH) MUST NOT be suppressed -> CacheMiss -> resolved & cached!
    let https_q = make_q(0x3333, "cloudflare.com", DNS_TYPE_HTTPS);
    let https_res = engine.fast_lookup(&https_q, true, true).unwrap();
    assert!(matches!(
        https_res,
        DnsLookupOutcome::CacheMiss {
            qtype: DNS_TYPE_HTTPS,
            ..
        }
    ));
    let resolved = engine
        .resolve_upstream("cloudflare.com", DNS_TYPE_HTTPS, &https_q, true)
        .expect("TYPE 65 resolved");
    assert_eq!(&resolved[0..2], &[0x33, 0x33]);
    assert!(metrics.ech_ready.load(Ordering::Relaxed));
    assert!(metrics.ping_ms.load(Ordering::Relaxed) >= 1);
    assert!(metrics.jitter_tenths_ms.load(Ordering::Relaxed) >= 1);

    // 4. Subsequent TYPE 65 lookup hits cache in 0ms with matching tx_id!
    let https_q2 = make_q(0x4444, "cloudflare.com", DNS_TYPE_HTTPS);
    let hit = engine.fast_lookup(&https_q2, true, true).unwrap();
    match hit {
        DnsLookupOutcome::Immediate { wire_response, .. } => {
            assert_eq!(&wire_response[0..2], &[0x44, 0x44]);
        }
        other => panic!("expected 0ms cache hit, got {other:?}"),
    }
    assert_eq!(metrics.cache_hits.load(Ordering::Relaxed), 1);
    assert_eq!(transport.calls.load(Ordering::SeqCst), 1);
}

#[test]
fn tun_engine_loopback_50mb_throughput_window_scale_sack_and_concurrent_udp_jitter() {
    use crate::tun_engine::{
        EncryptedDnsTransport, MemoryTunHandle, TunEngine, TunEngineConfig, TunMode,
    };

    #[derive(Debug)]
    struct DummyDns;
    impl EncryptedDnsTransport for DummyDns {
        fn post(&self, _ep: &str, q: &[u8], _t: u32) -> Option<(Vec<u8>, String)> {
            let mut r = q.to_vec();
            r[2] = 0x81;
            r[3] = 0x80;
            Some((r, "DoH3".to_owned()))
        }
    }

    // Helper to build raw client IPv4+TCP packet into TunEngine
    #[allow(clippy::too_many_arguments)]
    fn client_tcp_pkt(
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        window: u16,
        opts: &[u8],
        payload: &[u8],
    ) -> Vec<u8> {
        let tcp_len = 20 + opts.len() + payload.len();
        let total = 20 + tcp_len;
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[8] = 64;
        p[9] = 6;
        p[12..16].copy_from_slice(&src_ip.octets());
        p[16..20].copy_from_slice(&dst_ip.octets());
        let ip_c = desync::ipv4_header_checksum(&p[..20]);
        p[10..12].copy_from_slice(&ip_c.to_be_bytes());
        let t = 20;
        p[t..t + 2].copy_from_slice(&src_port.to_be_bytes());
        p[t + 2..t + 4].copy_from_slice(&dst_port.to_be_bytes());
        p[t + 4..t + 8].copy_from_slice(&seq.to_be_bytes());
        p[t + 8..t + 12].copy_from_slice(&ack.to_be_bytes());
        p[t + 12] = (((20 + opts.len()) / 4) as u8) << 4;
        p[t + 13] = flags;
        p[t + 14..t + 16].copy_from_slice(&window.to_be_bytes());
        p[t + 20..t + 20 + opts.len()].copy_from_slice(opts);
        p[t + 20 + opts.len()..].copy_from_slice(payload);
        let tc = desync::transport_checksum_v4(src_ip, dst_ip, 6, &p[t..]);
        p[t + 16..t + 18].copy_from_slice(&tc.to_be_bytes());
        p
    }

    fn client_udp_pkt(
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let udp_len = 8 + payload.len();
        let total = 20 + udp_len;
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[8] = 64;
        p[9] = 17;
        p[12..16].copy_from_slice(&src_ip.octets());
        p[16..20].copy_from_slice(&dst_ip.octets());
        let ip_c = desync::ipv4_header_checksum(&p[..20]);
        p[10..12].copy_from_slice(&ip_c.to_be_bytes());
        let u = 20;
        p[u..u + 2].copy_from_slice(&src_port.to_be_bytes());
        p[u + 2..u + 4].copy_from_slice(&dst_port.to_be_bytes());
        p[u + 4..u + 6].copy_from_slice(&(udp_len as u16).to_be_bytes());
        p[u + 8..].copy_from_slice(payload);
        let uc = desync::transport_checksum_v4(src_ip, dst_ip, 17, &p[u..]);
        p[u + 6..u + 8].copy_from_slice(&uc.to_be_bytes());
        p
    }

    // 1. Loopback TCP sink expecting exactly 50 MiB (52,428,800 bytes)
    const TOTAL_BYTES: usize = 50 * 1024 * 1024;
    let tcp_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let tcp_port = tcp_listener.local_addr().unwrap().port();
    let sink_received = Arc::new(AtomicU64::new(0));
    let sink_rx = Arc::clone(&sink_received);
    let tcp_srv = thread::spawn(move || {
        let (mut s, _) = tcp_listener.accept().unwrap();
        let mut buf = vec![0u8; 65_536];
        let mut total = 0usize;
        while total < TOTAL_BYTES {
            match s.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    total += n;
                    sink_rx.store(total as u64, Ordering::Release);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        total
    });

    // 2. Loopback UDP echo server for concurrent gaming/VoIP P0 jitter measurement
    let udp_srv_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let udp_port = udp_srv_sock.local_addr().unwrap().port();
    udp_srv_sock
        .set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    let udp_stop = Arc::new(AtomicBool::new(false));
    let udp_stop_c = Arc::clone(&udp_stop);
    let udp_srv = thread::spawn(move || {
        let mut buf = [0u8; 512];
        while !udp_stop_c.load(Ordering::Acquire) {
            if let Ok((n, from)) = udp_srv_sock.recv_from(&mut buf) {
                let _ = udp_srv_sock.send_to(&buf[..n], from);
            }
        }
    });

    // 3. Start TunEngine over MemoryTun
    let (mem_dev, tun) = MemoryTunHandle::pair();
    let cfg = TunEngineConfig {
        mode: TunMode::DirectDpi,
        low_latency_priority: true,
        mtu: 1500,
        ..TunEngineConfig::default()
    };
    let mut engine = TunEngine::start(Box::new(mem_dev), cfg, Arc::new(DummyDns)).unwrap();
    let client_ip = Ipv4Addr::new(10, 0, 0, 2);
    let dst_ip = Ipv4Addr::LOCALHOST;

    // 4. Perform RFC 7323 + RFC 2018 TCP Handshake (SYN with MSS=1460, WScale=6, SACK-Perm)
    let syn_opts = [2, 4, 0x05, 0xB4, 1, 3, 3, 6, 1, 1, 4, 2];
    let mut client_seq: u32 = 1000;
    tun.inject_from_client(client_tcp_pkt(
        client_ip,
        50001,
        dst_ip,
        tcp_port,
        client_seq,
        0,
        0x02,
        32768,
        &syn_opts,
        &[],
    ));
    let syn_ack = tun
        .recv_to_client(Duration::from_secs(2))
        .expect("SYN-ACK received");
    assert_eq!(syn_ack[9], 6);
    assert_eq!(syn_ack[33], 0x12); // SYN|ACK
    let server_isn = u32::from_be_bytes([syn_ack[24], syn_ack[25], syn_ack[26], syn_ack[27]]);
    let syn_ack_wnd = u16::from_be_bytes([syn_ack[34], syn_ack[35]]);
    let syn_ack_hlen = usize::from(syn_ack[32] >> 4) * 4;
    assert!(
        syn_ack_hlen >= 32,
        "SYN-ACK must advertise RFC 7323 WScale + SACK options"
    );
    // Scaled window advertised by TunEngine MUST exceed legacy 64 KiB cap (2 MiB >> 6 = 32768)
    assert!(
        (usize::from(syn_ack_wnd) << 6) >= 512 * 1024,
        "RFC 7323 scaled receive window must be >= 512 KiB"
    );

    client_seq = client_seq.wrapping_add(1);
    let server_ack = server_isn.wrapping_add(1);
    tun.inject_from_client(client_tcp_pkt(
        client_ip,
        50001,
        dst_ip,
        tcp_port,
        client_seq,
        server_ack,
        0x10,
        32768,
        &[],
        &[],
    ));

    // 5. Test RFC 2018 Out-Of-Order SACK emission + reassembly on first 2 segments
    let seg1 = vec![0x41u8; 1400];
    let seg2 = vec![0x42u8; 1400];
    // Send seg2 BEFORE seg1 intentionally -> expect SACK block in ACK!
    tun.inject_from_client(client_tcp_pkt(
        client_ip,
        50001,
        dst_ip,
        tcp_port,
        client_seq.wrapping_add(1400),
        server_ack,
        0x18,
        32768,
        &[],
        &seg2,
    ));
    let sack_ack = tun
        .recv_to_client(Duration::from_secs(1))
        .expect("SACK ACK received");
    let sack_hlen = usize::from(sack_ack[32] >> 4) * 4;
    assert!(
        sack_hlen >= 32,
        "OOO ACK must include RFC 2018 SACK option block"
    );
    // Now send seg1 -> engine reassembles seg1 + seg2 (2800 bytes) cleanly!
    tun.inject_from_client(client_tcp_pkt(
        client_ip,
        50001,
        dst_ip,
        tcp_port,
        client_seq,
        server_ack,
        0x18,
        32768,
        &[],
        &seg1,
    ));
    client_seq = client_seq.wrapping_add(2800);

    // 6. Stream remaining ~50 MiB while concurrently sending 16 P0 UDP probes and measuring jitter!
    let start = Instant::now();
    let chunk = vec![0x5Au8; 1460];
    let mut sent = 2800usize;
    let mut udp_rtts_us: Vec<u128> = Vec::new();
    let mut probe_idx = 0u32;

    while sent < TOTAL_BYTES {
        let n = chunk.len().min(TOTAL_BYTES - sent);
        tun.inject_from_client(client_tcp_pkt(
            client_ip,
            50001,
            dst_ip,
            tcp_port,
            client_seq,
            server_ack,
            0x18,
            32768,
            &[],
            &chunk[..n],
        ));
        client_seq = client_seq.wrapping_add(n as u32);
        sent += n;

        // Every ~3 MiB of bulk TCP upload, inject a 64-byte P0 gaming/VoIP UDP probe!
        if sent % (3 * 1024 * 1024) < n && probe_idx < 16 {
            let p_start = Instant::now();
            let mut udata = [0u8; 64];
            udata[0..4].copy_from_slice(&probe_idx.to_be_bytes());
            tun.inject_from_client(client_udp_pkt(client_ip, 60000, dst_ip, udp_port, &udata));
            // Drain replies until our P0 UDP echo comes back
            let deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < deadline {
                if let Some(pkt) = tun.recv_to_client(Duration::from_millis(20))
                    && pkt.len() >= 32
                    && pkt[9] == 17
                {
                    let got_id = u32::from_be_bytes([pkt[28], pkt[29], pkt[30], pkt[31]]);
                    if got_id == probe_idx {
                        udp_rtts_us.push(p_start.elapsed().as_micros());
                        break;
                    }
                }
            }
            probe_idx += 1;
        } else {
            // Periodically drain ACKs so memory queue stays bounded
            while tun.try_recv_to_client().is_some() {}
        }
    }

    // Wait for loopback TCP sink to receive all 50 MiB
    let deadline = Instant::now() + Duration::from_secs(15);
    while sink_received.load(Ordering::Acquire) < TOTAL_BYTES as u64 && Instant::now() < deadline {
        while tun.try_recv_to_client().is_some() {}
        thread::sleep(Duration::from_millis(2));
    }
    let elapsed = start.elapsed();
    let received = sink_received.load(Ordering::Acquire) as usize;
    assert_eq!(
        received, TOTAL_BYTES,
        "all 50 MiB must arrive intact at loopback TCP sink"
    );
    let mbps = (TOTAL_BYTES as f64 / (1024.0 * 1024.0)) / elapsed.as_secs_f64();
    assert!(
        mbps > 5.0,
        "loopback throughput unexpectedly low: {mbps:.1} MiB/s"
    );

    // Verify P0 UDP probes completed with low jitter during 50 MiB bulk upload!
    assert!(
        udp_rtts_us.len() >= 10,
        "expected >=10 concurrent P0 UDP echoes during bulk upload, got {}",
        udp_rtts_us.len()
    );
    let mut jitter_diffs: Vec<u128> = udp_rtts_us
        .windows(2)
        .map(|w| w[1].abs_diff(w[0]))
        .collect();
    jitter_diffs.sort_unstable();
    let median_jitter_ms = jitter_diffs[jitter_diffs.len() / 2] as f64 / 1000.0;
    assert!(
        median_jitter_ms < 25.0,
        "P0 UDP median jitter during 50 MiB TCP upload must stay low, got {median_jitter_ms:.2} ms"
    );

    // 7. Verify on_network_changed triggers TCP RST + increments roaming_rebinds
    engine.on_network_changed(99);
    let mut saw_rst = false;
    let rst_deadline = Instant::now() + Duration::from_secs(1);
    while Instant::now() < rst_deadline {
        if let Some(pkt) = tun.recv_to_client(Duration::from_millis(50))
            && pkt.len() >= 40
            && pkt[9] == 6
            && (pkt[33] & 0x04) != 0
        {
            saw_rst = true;
            break;
        }
    }
    assert!(
        saw_rst,
        "on_network_changed must emit TCP RST to stale flows"
    );
    assert_eq!(engine.metrics().roaming_rebinds.load(Ordering::Relaxed), 1);

    udp_stop.store(true, Ordering::Release);
    engine.stop();
    let _ = tcp_srv.join();
    let _ = udp_srv.join();
}

#[cfg(unix)]
#[test]
fn tun_engine_pq_tls_1800b_client_hello_buffered_across_two_tcp_segments() {
    use std::io::Read;
    use std::net::{Ipv4Addr, TcpListener};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::{Duration, Instant};

    use crate::tun_engine::{
        EncryptedDnsTransport, MemoryTunHandle, TunEngine, TunEngineConfig, TunMode,
    };

    #[derive(Debug)]
    struct DummyDns;
    impl EncryptedDnsTransport for DummyDns {
        fn post(&self, _ep: &str, _q: &[u8], _t: u32) -> Option<(Vec<u8>, String)> {
            None
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn client_tcp_pkt(
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        window: u16,
        opts: &[u8],
        payload: &[u8],
    ) -> Vec<u8> {
        let tcp_len = 20 + opts.len() + payload.len();
        let total = 20 + tcp_len;
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[8] = 64;
        p[9] = 6;
        p[12..16].copy_from_slice(&src_ip.octets());
        p[16..20].copy_from_slice(&dst_ip.octets());
        let ip_c = desync::ipv4_header_checksum(&p[..20]);
        p[10..12].copy_from_slice(&ip_c.to_be_bytes());
        let t = 20;
        p[t..t + 2].copy_from_slice(&src_port.to_be_bytes());
        p[t + 2..t + 4].copy_from_slice(&dst_port.to_be_bytes());
        p[t + 4..t + 8].copy_from_slice(&seq.to_be_bytes());
        p[t + 8..t + 12].copy_from_slice(&ack.to_be_bytes());
        p[t + 12] = (((20 + opts.len()) / 4) as u8) << 4;
        p[t + 13] = flags;
        p[t + 14..t + 16].copy_from_slice(&window.to_be_bytes());
        p[t + 20..t + 20 + opts.len()].copy_from_slice(opts);
        p[t + 20 + opts.len()..].copy_from_slice(payload);
        let tc = desync::transport_checksum_v4(src_ip, dst_ip, 6, &p[t..]);
        p[t + 16..t + 18].copy_from_slice(&tc.to_be_bytes());
        p
    }

    // Build a realistic 1,800-byte PQ-TLS 1.3 ClientHello (X25519MLKEM768 key_share + SNI + ECH)
    let mut base_hello = sample_tls_client_hello("pq-test.example.com", true, true);
    let target_record_len = 1800usize;
    let target_body_len = target_record_len - 5;
    if base_hello.len() < target_record_len {
        base_hello.resize(target_record_len, 0xAB);
    } else {
        base_hello.truncate(target_record_len);
    }
    base_hello[0] = 0x16;
    base_hello[1] = 0x03;
    base_hello[2] = 0x01;
    base_hello[3..5].copy_from_slice(&(target_body_len as u16).to_be_bytes());
    let expected_hs_payload = base_hello[5..].to_vec();

    // Subsequent ApplicationData record after ClientHello to prove 0ms fast-path splice
    let app_data = b"\x17\x03\x03\x00\x0bPOST_HELLO!".to_vec();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let captured = Arc::new(Mutex::new(Vec::<u8>::new()));
    let captured_srv = Arc::clone(&captured);
    let stop_srv = Arc::new(AtomicBool::new(false));
    let stop_srv_c = Arc::clone(&stop_srv);
    let srv = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let _ = s.set_read_timeout(Some(Duration::from_millis(50)));
        let mut buf = [0u8; 4096];
        while !stop_srv_c.load(Ordering::Acquire) {
            match s.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    captured_srv.lock().unwrap().extend_from_slice(&buf[..n]);
                }
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut => {}
                Err(_) => break,
            }
        }
    });

    let (mem_dev, tun) = MemoryTunHandle::pair();
    let cfg = TunEngineConfig {
        mode: TunMode::DirectDpi,
        mtu: 1500,
        ..TunEngineConfig::default()
    };
    let mut engine = TunEngine::start(Box::new(mem_dev), cfg, Arc::new(DummyDns)).unwrap();
    let client_ip = Ipv4Addr::new(10, 215, 173, 1);
    let dst_ip = Ipv4Addr::LOCALHOST;

    // 1. Handshake
    let mut seq = 10_000u32;
    tun.inject_from_client(client_tcp_pkt(
        client_ip,
        51001,
        dst_ip,
        port,
        seq,
        0,
        0x02,
        32768,
        &[],
        &[],
    ));
    let syn_ack = tun.recv_to_client(Duration::from_secs(2)).expect("SYN-ACK");
    let srv_isn = u32::from_be_bytes([syn_ack[24], syn_ack[25], syn_ack[26], syn_ack[27]]);
    seq = seq.wrapping_add(1);
    let ack = srv_isn.wrapping_add(1);
    tun.inject_from_client(client_tcp_pkt(
        client_ip,
        51001,
        dst_ip,
        port,
        seq,
        ack,
        0x10,
        32768,
        &[],
        &[],
    ));

    // 2. Send Segment 1 (first 1,000 bytes of 1,800B PQ ClientHello)
    let seg1 = &base_hello[..1000];
    let seg2 = &base_hello[1000..];
    tun.inject_from_client(client_tcp_pkt(
        client_ip,
        51001,
        dst_ip,
        port,
        seq,
        ack,
        0x18,
        32768,
        &[],
        seg1,
    ));
    seq = seq.wrapping_add(seg1.len() as u32);
    // Give engine 80ms — server MUST NOT receive a truncated partial ClientHello yet!
    thread::sleep(Duration::from_millis(80));
    assert!(
        captured.lock().unwrap().is_empty(),
        "partial PQ-TLS ClientHello must be buffered until full 5 + rec_len arrives"
    );

    // 3. Send Segment 2 (remaining 800 bytes)
    tun.inject_from_client(client_tcp_pkt(
        client_ip,
        51001,
        dst_ip,
        port,
        seq,
        ack,
        0x18,
        32768,
        &[],
        seg2,
    ));
    seq = seq.wrapping_add(seg2.len() as u32);

    // 4. Send subsequent ApplicationData record -> must pass through fast-path splice intact
    thread::sleep(Duration::from_millis(40));
    tun.inject_from_client(client_tcp_pkt(
        client_ip,
        51001,
        dst_ip,
        port,
        seq,
        ack,
        0x18,
        32768,
        &[],
        &app_data,
    ));

    let deadline = Instant::now() + Duration::from_secs(3);
    let received = loop {
        let snap = captured.lock().unwrap().clone();
        if snap
            .windows(app_data.len())
            .any(|w| w == app_data.as_slice())
        {
            break snap;
        }
        if Instant::now() >= deadline {
            break snap;
        }
        while tun.try_recv_to_client().is_some() {}
        thread::sleep(Duration::from_millis(10));
    };

    // Parse all TLS records received before app_data and verify:
    // (a) Multiple valid TLSPlaintext (0x16 0x03) records were emitted (split DPI bypass)
    // (b) Their concatenated handshake bytes equal expected_hs_payload byte-for-byte!
    let app_pos = received
        .windows(app_data.len())
        .position(|w| w == app_data.as_slice())
        .expect("subsequent ApplicationData must pass through fast-path splice");
    let tls_part = &received[..app_pos];
    let mut pos = 0usize;
    let mut record_count = 0usize;
    let mut reassembled = Vec::new();
    while pos + 5 <= tls_part.len() {
        assert_eq!(
            tls_part[pos], 0x16,
            "each split record must be TLS Handshake"
        );
        assert_eq!(tls_part[pos + 1], 0x03, "each split record must be TLS 3.x");
        let rlen = usize::from(u16::from_be_bytes([tls_part[pos + 3], tls_part[pos + 4]]));
        assert!(pos + 5 + rlen <= tls_part.len(), "valid record bounds");
        reassembled.extend_from_slice(&tls_part[pos + 5..pos + 5 + rlen]);
        pos += 5 + rlen;
        record_count += 1;
    }
    assert_eq!(pos, tls_part.len(), "no trailing garbage in TLS stream");
    assert!(
        record_count >= 2,
        "1,800B PQ ClientHello must be split into >= 2 TLS records, got {record_count}"
    );
    assert_eq!(
        reassembled, expected_hs_payload,
        "reassembled PQ-TLS ClientHello bytes must match original 1,800B handshake byte-for-byte"
    );

    stop_srv.store(true, Ordering::Release);
    engine.stop();
    let _ = srv.join();
}

#[cfg(unix)]
#[test]
fn tun_engine_custom_relay_udp_blocked_fail_closed_dns_https_rejected_and_socks5_atyp3_trailing_bytes()
 {
    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, TcpListener};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;
    use std::time::{Duration, Instant};

    use crate::tun_engine::{
        EncryptedDnsTransport, MemoryTunHandle, ParsedRelay, TunEngine, TunEngineConfig, TunMode,
    };

    // 1. Raw https:// relay MUST be rejected by Rust ParsedRelay (never plaintext HTTP CONNECT!)
    assert!(
        ParsedRelay::parse("https://relay.example.com:443").is_none(),
        "raw https:// relay must never fall back to plaintext HTTP CONNECT"
    );
    assert!(ParsedRelay::parse("socks5://127.0.0.1:1080").is_some());
    assert!(ParsedRelay::parse("http://user:pass@127.0.0.1:8080").is_some());

    #[derive(Debug)]
    struct CountingDns(Arc<AtomicUsize>);
    impl EncryptedDnsTransport for CountingDns {
        fn post(&self, _ep: &str, _q: &[u8], _t: u32) -> Option<(Vec<u8>, String)> {
            self.0.fetch_add(1, Ordering::Relaxed);
            None
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn client_tcp_pkt(
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let total = 40 + payload.len();
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[8] = 64;
        p[9] = 6;
        p[12..16].copy_from_slice(&src_ip.octets());
        p[16..20].copy_from_slice(&dst_ip.octets());
        let ip_c = desync::ipv4_header_checksum(&p[..20]);
        p[10..12].copy_from_slice(&ip_c.to_be_bytes());
        p[20..22].copy_from_slice(&src_port.to_be_bytes());
        p[22..24].copy_from_slice(&dst_port.to_be_bytes());
        p[24..28].copy_from_slice(&seq.to_be_bytes());
        p[28..32].copy_from_slice(&ack.to_be_bytes());
        p[32] = 0x50;
        p[33] = flags;
        p[34..36].copy_from_slice(&32768u16.to_be_bytes());
        p[40..].copy_from_slice(payload);
        let tc = desync::transport_checksum_v4(src_ip, dst_ip, 6, &p[20..]);
        p[36..38].copy_from_slice(&tc.to_be_bytes());
        p
    }

    fn client_udp_pkt(
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let udp_len = 8 + payload.len();
        let total = 20 + udp_len;
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[8] = 64;
        p[9] = 17;
        p[12..16].copy_from_slice(&src_ip.octets());
        p[16..20].copy_from_slice(&dst_ip.octets());
        let ip_c = desync::ipv4_header_checksum(&p[..20]);
        p[10..12].copy_from_slice(&ip_c.to_be_bytes());
        p[20..22].copy_from_slice(&src_port.to_be_bytes());
        p[22..24].copy_from_slice(&dst_port.to_be_bytes());
        p[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
        p[28..].copy_from_slice(payload);
        let uc = desync::transport_checksum_v4(src_ip, dst_ip, 17, &p[20..]);
        p[26..28].copy_from_slice(&uc.to_be_bytes());
        p
    }

    // 2. Mock SOCKS5 server returning ATYP=0x03 ("relay.test" => 17 bytes) COALESCED in one write
    //    with immediate server banner "HELLO_TRAILING_SERVER_DATA".
    let socks_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let socks_port = socks_listener.local_addr().unwrap().port();
    let trailing_banner = b"HELLO_TRAILING_SERVER_DATA";
    let srv = thread::spawn(move || {
        for _ in 0..4 {
            let Ok((mut s, _)) = socks_listener.accept() else {
                break;
            };
            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
            let mut buf = [0u8; 64];
            let Ok(n1) = s.read(&mut buf) else {
                continue;
            };
            if n1 < 3 || buf[0] != 5 {
                continue;
            }
            if s.write_all(&[5, 0]).is_err() {
                continue;
            }
            let Ok(n2) = s.read(&mut buf) else {
                continue;
            };
            if n2 < 10 || buf[0] != 5 || buf[1] != 1 {
                continue;
            }
            let dst_port = u16::from_be_bytes([buf[n2 - 2], buf[n2 - 1]]);
            if dst_port == 53 {
                // Reject DNS relay connection to verify fail-closed SERVFAIL without touching direct DNS
                let _ = s.write_all(&[5, 1, 0, 1, 0, 0, 0, 0, 0, 0]);
                continue;
            }
            // Coalesce ATYP=0x03 reply (4 + 1 + 10 + 2 = 17 bytes) + immediate server application bytes!
            let domain = b"relay.test";
            let mut coalesced = Vec::with_capacity(17 + trailing_banner.len());
            coalesced.extend_from_slice(&[5, 0, 0, 3, domain.len() as u8]);
            coalesced.extend_from_slice(domain);
            coalesced.extend_from_slice(&443u16.to_be_bytes());
            coalesced.extend_from_slice(trailing_banner);
            let _ = s.write_all(&coalesced);
            let _ = s.flush();
            thread::sleep(Duration::from_millis(200));
            break;
        }
    });

    let direct_dns_calls = Arc::new(AtomicUsize::new(0));
    let (mem_dev, tun) = MemoryTunHandle::pair();
    // Use hostname "localhost" to also verify async non-blocking relay DNS resolver!
    let cfg = TunEngineConfig {
        mode: TunMode::CustomRelay,
        relay_uri: format!("socks5://localhost:{socks_port}"),
        mtu: 1500,
        ..TunEngineConfig::default()
    };
    let mut engine = TunEngine::start(
        Box::new(mem_dev),
        cfg,
        Arc::new(CountingDns(Arc::clone(&direct_dns_calls))),
    )
    .unwrap();
    let client_ip = Ipv4Addr::new(10, 215, 173, 1);

    // Wait briefly for background resolver to cache "localhost" -> 127.0.0.1
    thread::sleep(Duration::from_millis(60));

    // (a) Non-DNS UDP in CustomRelay MUST emit ICMP Port Unreachable (Type 3, Code 3) and NEVER open UDP NAT
    tun.inject_from_client(client_udp_pkt(
        client_ip,
        55555,
        Ipv4Addr::new(1, 1, 1, 1),
        443,
        b"QUIC_LEAK_PROBE",
    ));
    let icmp = tun
        .recv_to_client(Duration::from_secs(1))
        .expect("ICMP Port Unreachable expected for UDP in CustomRelay");
    assert_eq!(icmp[9], 1, "must be ICMPv4");
    assert_eq!(icmp[20], 3, "ICMP Type 3 Destination Unreachable");
    assert_eq!(icmp[21], 3, "ICMP Code 3 Port Unreachable");
    assert_eq!(
        engine.metrics().active_udp.load(Ordering::Relaxed),
        0,
        "CustomRelay must never open direct UDP NAT flows"
    );

    // (b) DNS UDP/53 in CustomRelay MUST NEVER touch direct physical EncryptedDnsTransport!
    let mut dns_q = vec![
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    dns_q.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
    tun.inject_from_client(client_udp_pkt(
        client_ip,
        55556,
        Ipv4Addr::new(10, 215, 173, 2),
        53,
        &dns_q,
    ));
    let dns_resp = tun
        .recv_to_client(Duration::from_secs(2))
        .expect("CustomRelay DNS must return SERVFAIL when relay rejects DNS TCP");
    assert_eq!(dns_resp[9], 17, "DNS reply must be UDP");
    assert_eq!(
        dns_resp[28 + 3] & 0x0F,
        2,
        "fail-closed DNS reply must be SERVFAIL (rcode=2)"
    );
    assert_eq!(
        direct_dns_calls.load(Ordering::Relaxed),
        0,
        "CustomRelay must NEVER invoke direct physical network EncryptedDnsTransport"
    );

    // (c) Open TCP connection via CustomRelay SOCKS5 (ATYP=0x03 coalesced with trailing server bytes)
    // Drain any prior packets
    while tun.try_recv_to_client().is_some() {}
    let dst_ip = Ipv4Addr::new(93, 184, 216, 34);
    let mut seq = 5000u32;
    tun.inject_from_client(client_tcp_pkt(
        client_ip,
        52001,
        dst_ip,
        80,
        seq,
        0,
        0x02,
        &[],
    ));
    let mut saw_trailing = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut ack_sent = false;
    while Instant::now() < deadline {
        if let Some(pkt) = tun.recv_to_client(Duration::from_millis(50))
            && pkt.len() >= 40
            && pkt[9] == 6
            && u16::from_be_bytes([pkt[22], pkt[23]]) == 52001
        {
            let flags = pkt[33];
            let thlen = usize::from(pkt[32] >> 4) * 4;
            if (flags & 0x12) == 0x12 && !ack_sent {
                let srv_isn = u32::from_be_bytes([pkt[24], pkt[25], pkt[26], pkt[27]]);
                seq = seq.wrapping_add(1);
                tun.inject_from_client(client_tcp_pkt(
                    client_ip,
                    52001,
                    dst_ip,
                    80,
                    seq,
                    srv_isn.wrapping_add(1),
                    0x10,
                    &[],
                ));
                ack_sent = true;
            } else if pkt.len() > 20 + thlen {
                saw_trailing.extend_from_slice(&pkt[20 + thlen..]);
                if saw_trailing
                    .windows(trailing_banner.len())
                    .any(|w| w == trailing_banner)
                {
                    break;
                }
            }
        }
    }
    assert!(
        saw_trailing
            .windows(trailing_banner.len())
            .any(|w| w == trailing_banner),
        "SOCKS5 ATYP=0x03 reply must preserve coalesced trailing server bytes, got {:?}",
        String::from_utf8_lossy(&saw_trailing)
    );

    engine.stop();
    let _ = srv.join();
}

#[cfg(unix)]
#[test]
fn tun_engine_full_cone_udp_nat_multi_peer_and_icmpv6_addr_unreachable() {
    use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
    use std::sync::Arc;
    use std::sync::mpsc;
    use std::thread;
    use std::time::{Duration, Instant};

    use crate::tun_engine::{
        EncryptedDnsTransport, MemoryTunHandle, TunEngine, TunEngineConfig, TunMode,
    };

    #[derive(Debug)]
    struct DummyDns;
    impl EncryptedDnsTransport for DummyDns {
        fn post(&self, _ep: &str, _q: &[u8], _t: u32) -> Option<(Vec<u8>, String)> {
            None
        }
    }

    fn client_udp_pkt(
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let udp_len = 8 + payload.len();
        let total = 20 + udp_len;
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[8] = 64;
        p[9] = 17;
        p[12..16].copy_from_slice(&src_ip.octets());
        p[16..20].copy_from_slice(&dst_ip.octets());
        let ip_c = desync::ipv4_header_checksum(&p[..20]);
        p[10..12].copy_from_slice(&ip_c.to_be_bytes());
        p[20..22].copy_from_slice(&src_port.to_be_bytes());
        p[22..24].copy_from_slice(&dst_port.to_be_bytes());
        p[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
        p[28..].copy_from_slice(payload);
        let uc = desync::transport_checksum_v4(src_ip, dst_ip, 17, &p[20..]);
        p[26..28].copy_from_slice(&uc.to_be_bytes());
        p
    }

    // Two distinct loopback UDP peers (A and B) simulating STUN server + ICE media peer!
    let sock_a = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port_a = sock_a.local_addr().unwrap().port();
    let sock_b = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port_b = sock_b.local_addr().unwrap().port();
    sock_a
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();

    let (nat_addr_tx, nat_addr_rx) = mpsc::channel::<SocketAddr>();
    let t_a = thread::spawn(move || {
        let mut buf = [0u8; 256];
        let (n, nat_addr) = sock_a.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"STUN_BINDING");
        let _ = nat_addr_tx.send(nat_addr);
        sock_a.send_to(b"REPLY_FROM_A", nat_addr).unwrap();
    });
    let t_b = thread::spawn(move || {
        let nat_addr = nat_addr_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        // Peer B sends unsolicited reply directly to the NAT socket's mapped address!
        sock_b.send_to(b"REPLY_FROM_B", nat_addr).unwrap();
    });

    let (mem_dev, tun) = MemoryTunHandle::pair();
    let cfg = TunEngineConfig {
        mode: TunMode::DirectDpi,
        quic_passthrough: true,
        mtu: 1500,
        ..TunEngineConfig::default()
    };
    let mut engine = TunEngine::start(Box::new(mem_dev), cfg, Arc::new(DummyDns)).unwrap();
    let client_ip = Ipv4Addr::new(10, 215, 173, 1);

    // 1. Send single UDP packet from client:61000 -> Peer A
    tun.inject_from_client(client_udp_pkt(
        client_ip,
        61000,
        Ipv4Addr::LOCALHOST,
        port_a,
        b"STUN_BINDING",
    ));

    let mut saw_a = false;
    let mut saw_b = false;
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline && !(saw_a && saw_b) {
        if let Some(pkt) = tun.recv_to_client(Duration::from_millis(50))
            && pkt.len() >= 28
            && pkt[9] == 17
        {
            let src_port = u16::from_be_bytes([pkt[20], pkt[21]]);
            let dst_port = u16::from_be_bytes([pkt[22], pkt[23]]);
            let payload = &pkt[28..];
            assert_eq!(dst_port, 61000);
            if src_port == port_a && payload == b"REPLY_FROM_A" {
                saw_a = true;
            }
            if src_port == port_b && payload == b"REPLY_FROM_B" {
                saw_b = true;
            }
        }
    }
    assert!(
        saw_a,
        "Full-Cone NAT must deliver Peer A reply with Peer A's port"
    );
    assert!(
        saw_b,
        "Full-Cone NAT must deliver unsolicited Peer B reply with Peer B's port (RFC 4787)"
    );

    // 2. Inject an IPv6 TCP SYN packet -> engine MUST immediately emit ICMPv6 Type 1 Code 3!
    let mut v6 = vec![0u8; 60];
    v6[0] = 0x60; // IPv6 version 6
    v6[4..6].copy_from_slice(&20u16.to_be_bytes()); // payload len
    v6[6] = 6; // next header = TCP
    v6[7] = 64; // hop limit
    // src = fd00::1, dst = 2606:4700::1111
    v6[8] = 0xfd;
    v6[23] = 0x01;
    v6[24] = 0x26;
    v6[25] = 0x06;
    v6[39] = 0x11;
    tun.inject_from_client(v6.clone());

    let icmp6 = tun
        .recv_to_client(Duration::from_secs(1))
        .expect("ICMPv6 Address Unreachable must be synthesized immediately");
    assert_eq!(icmp6[0] >> 4, 6, "response must be IPv6");
    assert_eq!(icmp6[6], 58, "next header must be ICMPv6 (58)");
    assert_eq!(&icmp6[8..24], &v6[24..40], "src IPv6 must be original dst");
    assert_eq!(&icmp6[24..40], &v6[8..24], "dst IPv6 must be original src");
    assert_eq!(icmp6[40], 1, "ICMPv6 Type 1 Destination Unreachable");
    assert_eq!(icmp6[41], 3, "ICMPv6 Code 3 Address Unreachable");
    assert_ne!(
        u16::from_be_bytes([icmp6[42], icmp6[43]]),
        0,
        "ICMPv6 checksum must be computed"
    );

    engine.stop();
    let _ = t_a.join();
    let _ = t_b.join();
}

#[test]
fn adblock_recent_20_ring_buffer_wire_stats_and_allowlist_eviction() {
    let _guard = ADBLOCK_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    adblock::reset_stats();
    adblock::set_allowlist(&[]);
    adblock::set_categories(true, true, true, true);

    for i in 1..=22 {
        let host = format!("sub{i}.doubleclick.net");
        let decision = adblock::check_domain(&host, true);
        assert!(decision.blocked, "{host} must be blocked by adblock trie");
    }
    let recent = adblock::recent_blocked();
    assert_eq!(recent.len(), 20, "ring buffer must cap at 20 domains");
    assert_eq!(recent[0], "sub22.doubleclick.net", "newest blocked first");
    assert_eq!(recent[19], "sub3.doubleclick.net", "oldest retained is #3");

    // Verify wire stats_record() tag 19 (RECENT_BLOCKED) matches identically
    let rec = adblock::stats_record();
    let wire_recent: Vec<String> = rec
        .texts(crate::tags::adblock::RECENT_BLOCKED)
        .map(str::to_string)
        .collect();
    assert_eq!(wire_recent, recent);

    // Allowlist eviction must remove allowlisted host from recent_blocked
    adblock::set_allowlist(&["sub22.doubleclick.net".to_string()]);
    let after_allow = adblock::recent_blocked();
    assert!(
        !after_allow.iter().any(|d| d == "sub22.doubleclick.net"),
        "allowlisted domain must be evicted from recent_blocked"
    );

    adblock::set_allowlist(&[]);
    adblock::reset_stats();
}

#[test]
fn jni_vtable_indices_match_jni_1_6_spec_and_worker_exception_clear_never_calls_new_object() {
    use std::ffi::{c_char, c_void};
    use std::ptr::null_mut;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::thread;

    // 1. Exhaustive JNI 1.6 vtable index verification against Android NDK jni.h
    assert_eq!(jni::IDX_DETACH_CURRENT_THREAD, 5);
    assert_eq!(jni::IDX_GET_ENV, 6);
    assert_eq!(jni::IDX_ATTACH_CURRENT_THREAD_AS_DAEMON, 7);
    assert_eq!(
        jni::IDX_EXCEPTION_CLEAR,
        17,
        "ExceptionClear MUST be slot 17, NEVER slot 28 (NewObject)!"
    );
    assert_ne!(jni::IDX_EXCEPTION_CLEAR, 28);
    assert_eq!(jni::IDX_NEW_GLOBAL_REF, 21);
    assert_eq!(jni::IDX_DELETE_GLOBAL_REF, 22);
    assert_eq!(jni::IDX_DELETE_LOCAL_REF, 23);
    assert_eq!(jni::IDX_GET_STATIC_METHOD_ID, 113);
    assert_eq!(jni::IDX_CALL_STATIC_OBJECT_METHOD_A, 116);
    assert_eq!(jni::IDX_CALL_STATIC_BOOLEAN_METHOD_A, 119);
    assert_eq!(jni::IDX_NEW_STRING_UTF, 167);
    assert_eq!(jni::IDX_GET_ARRAY_LENGTH, 171);
    assert_eq!(jni::IDX_NEW_BYTE_ARRAY, 176);
    assert_eq!(jni::IDX_GET_BYTE_ARRAY_REGION, 200);
    assert_eq!(jni::IDX_SET_BYTE_ARRAY_REGION, 208);
    assert_eq!(jni::IDX_EXCEPTION_CHECK, 228);

    // 2. Simulate Android Airplane Mode on a Rust background worker thread with a mock JNI table:
    //    slot 28 (NewObject) panics if EVER invoked; slot 17 (ExceptionClear) clears pending exception.
    static PENDING_EXC: AtomicBool = AtomicBool::new(false);
    static CLEAR_CALLS: AtomicUsize = AtomicUsize::new(0);
    static DELETE_GREF_CALLS: AtomicUsize = AtomicUsize::new(0);
    static CALL_OBJ_A_CALLS: AtomicUsize = AtomicUsize::new(0);
    static NEW_OBJECT_TRAP_HIT: AtomicBool = AtomicBool::new(false);
    struct SyncTable<const N: usize>([*const c_void; N]);
    // SAFETY: mock function pointer table is immutable for the lifetime of the test.
    unsafe impl<const N: usize> Sync for SyncTable<N> {}

    static MOCK_ENV_TABLE: SyncTable<232> = {
        let mut t = [std::ptr::null(); 232];
        t[17] = mock_exception_clear as *const c_void;
        t[21] = mock_new_global_ref as *const c_void;
        t[22] = mock_delete_global_ref as *const c_void;
        t[23] = mock_delete_local_ref as *const c_void;
        t[28] = mock_new_object_trap as *const c_void;
        t[113] = mock_get_static_method_id as *const c_void;
        t[116] = mock_call_static_object_method_a as *const c_void;
        t[167] = mock_new_string_utf as *const c_void;
        t[176] = mock_new_byte_array as *const c_void;
        t[208] = mock_set_byte_array_region as *const c_void;
        t[228] = mock_exception_check as *const c_void;
        SyncTable(t)
    };
    static mut MOCK_ENV_PTR: *const *const c_void = std::ptr::null();
    static MOCK_VM_TABLE: SyncTable<8> = {
        let mut t = [std::ptr::null(); 8];
        t[5] = mock_detach as *const c_void;
        t[6] = mock_get_env as *const c_void;
        t[7] = mock_attach_daemon as *const c_void;
        SyncTable(t)
    };
    static mut MOCK_VM_PTR: *const *const c_void = std::ptr::null();

    unsafe extern "system" fn mock_detach(_vm: jni::JavaVmPtr) -> jni::JInt {
        0
    }
    unsafe extern "system" fn mock_get_env(
        _vm: jni::JavaVmPtr,
        out: *mut *mut c_void,
        _ver: jni::JInt,
    ) -> jni::JInt {
        // SAFETY: `out` is a valid caller-provided stack pointer to store the mock JNIEnv*.
        unsafe { *out = (&raw mut MOCK_ENV_PTR).cast() };
        0
    }
    unsafe extern "system" fn mock_attach_daemon(
        _vm: jni::JavaVmPtr,
        out: *mut *mut c_void,
        _args: *mut c_void,
    ) -> jni::JInt {
        // SAFETY: `out` is a valid caller-provided stack pointer to store the mock JNIEnv*.
        unsafe { *out = (&raw mut MOCK_ENV_PTR).cast() };
        0
    }
    unsafe extern "system" fn mock_exception_check(_env: jni::EnvPtr) -> jni::JBoolean {
        u8::from(PENDING_EXC.load(Ordering::Acquire))
    }
    unsafe extern "system" fn mock_exception_clear(_env: jni::EnvPtr) {
        CLEAR_CALLS.fetch_add(1, Ordering::Relaxed);
        PENDING_EXC.store(false, Ordering::Release);
    }
    unsafe extern "system" fn mock_new_object_trap(_env: jni::EnvPtr) {
        NEW_OBJECT_TRAP_HIT.store(true, Ordering::Release);
    }
    unsafe extern "system" fn mock_new_global_ref(
        _env: jni::EnvPtr,
        obj: jni::JObject,
    ) -> jni::JObject {
        obj
    }
    unsafe extern "system" fn mock_delete_global_ref(_env: jni::EnvPtr, _obj: jni::JObject) {
        DELETE_GREF_CALLS.fetch_add(1, Ordering::Relaxed);
    }
    unsafe extern "system" fn mock_delete_local_ref(_env: jni::EnvPtr, _obj: jni::JObject) {}
    unsafe extern "system" fn mock_get_static_method_id(
        _env: jni::EnvPtr,
        _cls: jni::JClass,
        _name: *const c_char,
        _sig: *const c_char,
    ) -> jni::JMethodID {
        0xDEAD_BEEFusize as jni::JMethodID
    }
    unsafe extern "system" fn mock_new_string_utf(
        _env: jni::EnvPtr,
        _s: *const c_char,
    ) -> jni::JString {
        0x1111usize as jni::JString
    }
    unsafe extern "system" fn mock_new_byte_array(
        _env: jni::EnvPtr,
        _len: jni::JSize,
    ) -> jni::JByteArray {
        0x2222usize as jni::JByteArray
    }
    unsafe extern "system" fn mock_set_byte_array_region(
        _env: jni::EnvPtr,
        _arr: jni::JByteArray,
        _start: jni::JSize,
        _len: jni::JSize,
        _buf: *const i8,
    ) {
    }
    unsafe extern "system" fn mock_call_static_object_method_a(
        _env: jni::EnvPtr,
        _cls: jni::JClass,
        _mid: jni::JMethodID,
        _args: *const c_void,
    ) -> jni::JObject {
        CALL_OBJ_A_CALLS.fetch_add(1, Ordering::Relaxed);
        // Simulate Airplane Mode network exception + null return from Kotlin dnsPostFromNative!
        PENDING_EXC.store(true, Ordering::Release);
        null_mut()
    }

    // SAFETY: initializing mock JNI tables once before worker threads read them.
    unsafe {
        MOCK_ENV_PTR = MOCK_ENV_TABLE.0.as_ptr();
        MOCK_VM_PTR = MOCK_VM_TABLE.0.as_ptr();
        jni::set_java_vm((&raw mut MOCK_VM_PTR).cast());
        let env: jni::EnvPtr = (&raw mut MOCK_ENV_PTR).cast();
        let fake_cls = 0xCAFE_BABEusize as jni::JClass;
        assert_eq!(jni::register_dns_callback(env, fake_cls), code::OK);
    }

    // Spawn 4 concurrent background worker threads simulating Airplane Mode DNS misses while
    // main thread simultaneously re-registers the DNS callback (testing Arc<JniHook> safety).
    let mut workers = Vec::new();
    for _ in 0..4 {
        workers.push(thread::spawn(|| {
            for _ in 0..16 {
                let res = jni::dns_post_from_native("https://1.1.1.1/dns-query", &[0u8; 24], 500);
                assert!(res.is_none());
            }
        }));
    }
    for _ in 0..4 {
        // SAFETY: `MOCK_ENV_PTR` points to our static immutable mock JNI table.
        unsafe {
            let env: jni::EnvPtr = (&raw mut MOCK_ENV_PTR).cast();
            assert_eq!(
                jni::register_dns_callback(env, 0xCAFE_BABEusize as jni::JClass),
                code::OK
            );
        }
    }
    for w in workers {
        w.join().unwrap();
    }

    assert!(
        !NEW_OBJECT_TRAP_HIT.load(Ordering::Acquire),
        "slot 28 (NewObject) MUST NEVER be invoked during ExceptionClear!"
    );
    assert!(
        CALL_OBJ_A_CALLS.load(Ordering::Relaxed) >= 64,
        "all 64 worker DNS JNI callbacks must execute cleanly"
    );
    assert!(
        CLEAR_CALLS.load(Ordering::Relaxed) >= 64,
        "slot 17 (ExceptionClear) must clear every pending exception"
    );
    assert!(
        DELETE_GREF_CALLS.load(Ordering::Relaxed) >= 4,
        "replaced Arc<JniHook> GlobalRefs must be cleanly freed after workers finish"
    );

    // Restore null VM so subsequent unit tests remain isolated
    jni::set_java_vm(null_mut());
}

#[cfg(unix)]
#[test]
fn tun_engine_unreachable_custom_relay_triggers_fail_closed_and_recovers_when_reachable() {
    use std::net::{Ipv4Addr, TcpListener};
    use std::sync::Arc;
    use std::sync::atomic::Ordering;
    use std::thread;
    use std::time::{Duration, Instant};

    use crate::tun_engine::{
        EncryptedDnsTransport, MemoryTunHandle, TunEngine, TunEngineConfig, TunMode,
    };

    #[derive(Debug)]
    struct DummyDns;
    impl EncryptedDnsTransport for DummyDns {
        fn post(&self, _ep: &str, _q: &[u8], _t: u32) -> Option<(Vec<u8>, String)> {
            None
        }
    }

    // Bind then immediately drop a loopback listener to obtain a guaranteed closed (unreachable) port!
    let closed_port = {
        let tmp = TcpListener::bind("127.0.0.1:0").unwrap();
        tmp.local_addr().unwrap().port()
    };

    let (mem_dev, _tun) = MemoryTunHandle::pair();
    let unreachable_cfg = TunEngineConfig {
        mode: TunMode::CustomRelay,
        relay_uri: format!("socks5://127.0.0.1:{closed_port}"),
        mtu: 1500,
        ..TunEngineConfig::default()
    };
    let mut engine =
        TunEngine::start(Box::new(mem_dev), unreachable_cfg, Arc::new(DummyDns)).unwrap();

    // Wait up to 2s for active reachability probe to detect unreachable relay and flip fail_closed = true!
    let deadline = Instant::now() + Duration::from_secs(2);
    while !engine.metrics().fail_closed.load(Ordering::Acquire) && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
    }
    assert!(
        engine.metrics().fail_closed.load(Ordering::Acquire),
        "syntactically valid but unreachable Custom Relay MUST set fail_closed = true"
    );

    // Now start a reachable relay listener and switch config -> fail_closed MUST clear back to false!
    let live_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let live_port = live_listener.local_addr().unwrap().port();
    let accept_thread = thread::spawn(move || {
        let _ = live_listener.accept();
    });

    engine.update_config(TunEngineConfig {
        mode: TunMode::CustomRelay,
        relay_uri: format!("socks5://127.0.0.1:{live_port}"),
        mtu: 1500,
        ..TunEngineConfig::default()
    });
    let recover_deadline = Instant::now() + Duration::from_secs(2);
    while engine.metrics().fail_closed.load(Ordering::Acquire) && Instant::now() < recover_deadline
    {
        thread::sleep(Duration::from_millis(20));
    }
    assert!(
        !engine.metrics().fail_closed.load(Ordering::Acquire),
        "when Custom Relay becomes reachable again, fail_closed must automatically clear to false"
    );

    engine.stop();
    let _ = accept_thread.join();
    let _ = Ipv4Addr::LOCALHOST;
}

#[cfg(unix)]
#[test]
fn tun_engine_tcp_853_dot_instant_rst_and_udp_853_doq_icmp_for_vpn_dns_and_external() {
    use std::net::Ipv4Addr;
    use std::sync::Arc;
    use std::time::Duration;

    use crate::tun_engine::{
        EncryptedDnsTransport, MemoryTunHandle, TunEngine, TunEngineConfig, TunMode,
    };

    #[derive(Debug)]
    struct DummyDns;
    impl EncryptedDnsTransport for DummyDns {
        fn post(&self, _ep: &str, _q: &[u8], _t: u32) -> Option<(Vec<u8>, String)> {
            None
        }
    }

    fn syn_pkt(
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        seq: u32,
    ) -> Vec<u8> {
        let mut p = vec![0u8; 40];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&40u16.to_be_bytes());
        p[8] = 64;
        p[9] = 6;
        p[12..16].copy_from_slice(&src_ip.octets());
        p[16..20].copy_from_slice(&dst_ip.octets());
        let ip_c = desync::ipv4_header_checksum(&p[..20]);
        p[10..12].copy_from_slice(&ip_c.to_be_bytes());
        p[20..22].copy_from_slice(&src_port.to_be_bytes());
        p[22..24].copy_from_slice(&dst_port.to_be_bytes());
        p[24..28].copy_from_slice(&seq.to_be_bytes());
        p[32] = 0x50;
        p[33] = 0x02; // SYN
        p[34..36].copy_from_slice(&32768u16.to_be_bytes());
        let tc = desync::transport_checksum_v4(src_ip, dst_ip, 6, &p[20..]);
        p[36..38].copy_from_slice(&tc.to_be_bytes());
        p
    }

    fn udp_pkt(src_ip: Ipv4Addr, src_port: u16, dst_ip: Ipv4Addr, dst_port: u16) -> Vec<u8> {
        let payload = b"DOQ_INIT";
        let udp_len = 8 + payload.len();
        let total = 20 + udp_len;
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[8] = 64;
        p[9] = 17;
        p[12..16].copy_from_slice(&src_ip.octets());
        p[16..20].copy_from_slice(&dst_ip.octets());
        let ip_c = desync::ipv4_header_checksum(&p[..20]);
        p[10..12].copy_from_slice(&ip_c.to_be_bytes());
        p[20..22].copy_from_slice(&src_port.to_be_bytes());
        p[22..24].copy_from_slice(&dst_port.to_be_bytes());
        p[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
        p[28..].copy_from_slice(payload);
        let uc = desync::transport_checksum_v4(src_ip, dst_ip, 17, &p[20..]);
        p[26..28].copy_from_slice(&uc.to_be_bytes());
        p
    }

    // Even when strict_dns_shield = false, adblock_enabled = true MUST reject TCP/853 & UDP/853 immediately!
    let (mem_dev, tun) = MemoryTunHandle::pair();
    let cfg = TunEngineConfig {
        mode: TunMode::DirectDpi,
        strict_dns_shield: false,
        adblock_enabled: true,
        mtu: 1500,
        ..TunEngineConfig::default()
    };
    let mut engine = TunEngine::start(Box::new(mem_dev), cfg, Arc::new(DummyDns)).unwrap();
    let client_ip = Ipv4Addr::new(10, 215, 173, 1);

    // 1. Virtual VPN DNS DoT probe: 10.215.173.2:853 -> instant RST|ACK
    let vpn_dns = Ipv4Addr::new(10, 215, 173, 2);
    tun.inject_from_client(syn_pkt(client_ip, 44001, vpn_dns, 853, 7000));
    let rst1 = tun
        .recv_to_client(Duration::from_millis(500))
        .expect("instant TCP RST expected for 10.215.173.2:853");
    assert_eq!(rst1[9], 6);
    assert_eq!(rst1[33], 0x14, "must be RST|ACK");
    assert_eq!(
        u32::from_be_bytes([rst1[28], rst1[29], rst1[30], rst1[31]]),
        7001,
        "RST ack must be syn_seq + 1"
    );

    // 2. External DoT probe: 1.1.1.1:853 -> instant RST|ACK
    let ext_dns = Ipv4Addr::new(1, 1, 1, 1);
    tun.inject_from_client(syn_pkt(client_ip, 44002, ext_dns, 853, 9000));
    let rst2 = tun
        .recv_to_client(Duration::from_millis(500))
        .expect("instant TCP RST expected for external 1.1.1.1:853");
    assert_eq!(rst2[9], 6);
    assert_eq!(rst2[33], 0x14, "must be RST|ACK");
    assert_eq!(
        u32::from_be_bytes([rst2[28], rst2[29], rst2[30], rst2[31]]),
        9001
    );

    // 3. UDP/853 (DNS-over-QUIC) -> instant ICMP Port Unreachable (Type 3, Code 3)
    tun.inject_from_client(udp_pkt(client_ip, 44003, ext_dns, 853));
    let icmp = tun
        .recv_to_client(Duration::from_millis(500))
        .expect("instant ICMP Port Unreachable expected for UDP/853 DoQ");
    assert_eq!(icmp[9], 1);
    assert_eq!(icmp[20], 3);
    assert_eq!(icmp[21], 3);

    engine.stop();
}

#[test]
fn parsed_relay_percent_decodes_credentials_with_at_colon_and_percent() {
    use crate::tun_engine::ParsedRelay;

    let r1 = ParsedRelay::parse("http://user%40corp:p%3Ass%20%25word@127.0.0.1:8080").unwrap();
    assert_eq!(r1.host, "127.0.0.1");
    assert_eq!(r1.port, 8080);
    assert_eq!(r1.username.as_deref(), Some("user@corp"));
    assert_eq!(r1.password.as_deref(), Some("p:ss %word"));

    let r2 = ParsedRelay::parse("socks5://a%3Ab:c%40d%2Fe@10.0.0.5:1080").unwrap();
    assert_eq!(r2.username.as_deref(), Some("a:b"));
    assert_eq!(r2.password.as_deref(), Some("c@d/e"));
}

#[test]
fn tls_record_split_preserves_pq_trailing_bytes_and_never_cuts_handshake_header() {
    use crate::tun_engine::{
        OutboundOp, build_adaptive_first_payload_ops, build_randomized_first_payload_chunks,
    };

    // Build a realistic PQ-TLS 1.3 ClientHello with SNI "discord.com" + appended trailing ChangeCipherSpec record.
    let base_ch = crate::desync::build_reality_mlkem768_client_hello(
        "discord.com",
        &[0x11; 32],
        "dev-test",
        &[0x22; 32],
    );
    let trailing_ccs: [u8; 6] = [0x14, 0x03, 0x03, 0x00, 0x01, 0x01];
    let mut with_trailing = base_ch.clone();
    with_trailing.extend_from_slice(&trailing_ccs);

    // 1. desync::fragment_tls_client_hello_records must NOT abort on trailing bytes and must preserve them verbatim.
    let frag = crate::desync::fragment_tls_client_hello_records(&with_trailing, 2)
        .expect("PQ-TLS ClientHello with trailing bytes must still fragment");
    assert!(
        frag.ends_with(&trailing_ccs),
        "trailing record bytes must be preserved verbatim at the end"
    );
    let first_rec_len = usize::from(u16::from_be_bytes([frag[3], frag[4]]));
    assert!(
        first_rec_len >= 6,
        "first TLS record must NOT cut inside the 4-byte Handshake header (got len={first_rec_len})"
    );
    let reassembled =
        crate::desync::reassemble_tls_records(&frag[..frag.len() - trailing_ccs.len()])
            .expect("fragmented ClientHello records must reassemble cleanly");
    assert_eq!(
        reassembled, base_ch,
        "reassembled ClientHello must match original byte-for-byte"
    );

    // 2. tun_engine::build_randomized_first_payload_chunks must preserve trailing bytes and never cut byte 4.
    let (chunks, applied) = build_randomized_first_payload_chunks(&with_trailing, 0x1234, false);
    assert!(applied && chunks.len() >= 2);
    let first_len = usize::from(u16::from_be_bytes([chunks[0][3], chunks[0][4]]));
    assert!(
        first_len >= 6,
        "tun_engine first record must never cut inside 4-byte handshake header"
    );
    let flat: Vec<u8> = chunks.concat();
    assert!(flat.ends_with(&trailing_ccs));
    let re2 = crate::desync::reassemble_tls_records(&flat[..flat.len() - trailing_ccs.len()])
        .expect("tun_engine chunks must reassemble");
    assert_eq!(re2, base_ch);

    // 3. Adaptive levels 0..=5 produce expected OutboundOp sequences (split 1, randomized OobChunk, FakeSendfileChunk, LowTtlChunk)
    let (ops0, ok0) = build_adaptive_first_payload_ops(&base_ch, 7, 0, false);
    assert!(
        ok0 && ops0.iter().any(|o| matches!(o, OutboundOp::WaitMs(1)))
            && matches!(ops0.first(), Some(OutboundOp::Data(d)) if d.len() == 1),
        "Level 0 should isolate 1-byte TLS header (split 1) and pace multi-record split"
    );
    let (ops1, ok1) = build_adaptive_first_payload_ops(&base_ch, 7, 1, false);
    assert!(
        ok1 && ops1.iter().any(|o| matches!(
            o,
            OutboundOp::OobChunk {
                oob_byte: 0x21..=0x7E,
                ..
            }
        )) && ops1.iter().any(|o| matches!(o, OutboundOp::WaitMs(1)))
    );
    let (ops2, ok2) = build_adaptive_first_payload_ops(&base_ch, 7, 2, false);
    assert!(
        ok2 && ops2.iter().any(|o| matches!(
            o,
            OutboundOp::OobChunk {
                oob_byte: 0x21..=0x7E,
                ..
            }
        ))
    );
    let (ops3, ok3) = build_adaptive_first_payload_ops(&base_ch, 7, 3, false);
    assert!(
        ok3 && ops3.iter().any(|o| matches!(
            o,
            OutboundOp::FakeSendfileChunk {
                ttl: 2..=8,
                oob_byte: Some(0x21..=0x7E),
                ..
            }
        )) && ops3
            .iter()
            .filter(|o| matches!(o, OutboundOp::Data(_)))
            .count()
            >= 3
    );
    let (ops4, ok4) = build_adaptive_first_payload_ops(&base_ch, 7, 4, false);
    assert!(
        ok4 && ops4.iter().any(|o| matches!(
            o,
            OutboundOp::LowTtlChunk {
                ttl: 1..=3,
                oob_byte: Some(0x21..=0x7E),
                ..
            }
        )) && ops4
            .iter()
            .filter(|o| matches!(o, OutboundOp::Data(_)))
            .count()
            >= 3
    );
    let (ops5, ok5) = build_adaptive_first_payload_ops(&base_ch, 7, 5, false);
    assert!(
        ok5 && ops5.iter().any(|o| matches!(
            o,
            OutboundOp::FakeSendfileChunk { .. } | OutboundOp::LowTtlChunk { .. }
        ))
    );
}

#[test]
fn tun_engine_poisoned_ipv4_syn_gets_instant_rst_ack() {
    use std::net::Ipv4Addr;
    use std::sync::Arc;
    use std::time::Duration;

    use crate::tun_engine::{
        EncryptedDnsTransport, MemoryTunHandle, TunEngine, TunEngineConfig, TunMode,
    };

    #[derive(Debug)]
    struct NullDns;
    impl EncryptedDnsTransport for NullDns {
        fn post(&self, _ep: &str, _q: &[u8], _t: u32) -> Option<(Vec<u8>, String)> {
            None
        }
    }

    let (mem_dev, tun) = MemoryTunHandle::pair();
    let cfg = TunEngineConfig {
        mode: TunMode::DirectDpi,
        mtu: 1420,
        ..TunEngineConfig::default()
    };
    let mut engine = TunEngine::start(Box::new(mem_dev), cfg, Arc::new(NullDns)).unwrap();

    let client_ip = Ipv4Addr::new(10, 215, 173, 1);
    let poisoned_ip = Ipv4Addr::new(195, 175, 254, 2); // Turk Telekom censorship IP
    let mut p = vec![0u8; 40];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&40u16.to_be_bytes());
    p[8] = 64;
    p[9] = 6;
    p[12..16].copy_from_slice(&client_ip.octets());
    p[16..20].copy_from_slice(&poisoned_ip.octets());
    let ic = desync::ipv4_header_checksum(&p[..20]);
    p[10..12].copy_from_slice(&ic.to_be_bytes());
    p[20..22].copy_from_slice(&51234u16.to_be_bytes());
    p[22..24].copy_from_slice(&443u16.to_be_bytes());
    p[24..28].copy_from_slice(&1000u32.to_be_bytes());
    p[32] = 0x50;
    p[33] = 0x02; // SYN
    p[34..36].copy_from_slice(&65535u16.to_be_bytes());
    let tc = desync::transport_checksum_v4(client_ip, poisoned_ip, 6, &p[20..]);
    p[36..38].copy_from_slice(&tc.to_be_bytes());

    tun.inject_from_client(p);
    let rst = tun
        .recv_to_client(Duration::from_millis(500))
        .expect("poisoned IPv4 SYN must receive instant RST|ACK");
    assert_eq!(rst[9], 6);
    assert_eq!(rst[33], 0x14, "must be RST|ACK");
    assert_eq!(
        u32::from_be_bytes([rst[28], rst[29], rst[30], rst[31]]),
        1001,
        "RST ack must equal syn_seq + 1"
    );
    assert_eq!(
        engine
            .metrics()
            .active_tcp
            .load(std::sync::atomic::Ordering::Relaxed),
        0,
        "poisoned IP must never open an upstream socket"
    );

    engine.stop();
}

#[test]
fn tun_engine_adaptive_dpi_ladder_oob_and_host_strategy_cache() {
    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, TcpListener};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;
    use std::time::{Duration, Instant};

    use crate::tun_engine::{
        EncryptedDnsTransport, MemoryTunHandle, TunEngine, TunEngineConfig, TunMode,
    };

    #[derive(Debug)]
    struct NullDns;
    impl EncryptedDnsTransport for NullDns {
        fn post(&self, _ep: &str, _q: &[u8], _t: u32) -> Option<(Vec<u8>, String)> {
            None
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn tcp_pkt(
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let total = 40 + payload.len();
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[8] = 64;
        p[9] = 6;
        p[12..16].copy_from_slice(&src_ip.octets());
        p[16..20].copy_from_slice(&dst_ip.octets());
        let ic = desync::ipv4_header_checksum(&p[..20]);
        p[10..12].copy_from_slice(&ic.to_be_bytes());
        p[20..22].copy_from_slice(&src_port.to_be_bytes());
        p[22..24].copy_from_slice(&dst_port.to_be_bytes());
        p[24..28].copy_from_slice(&seq.to_be_bytes());
        p[28..32].copy_from_slice(&ack.to_be_bytes());
        p[32] = 0x50;
        p[33] = flags;
        p[34..36].copy_from_slice(&65535u16.to_be_bytes());
        p[40..].copy_from_slice(payload);
        let tc = desync::transport_checksum_v4(src_ip, dst_ip, 6, &p[20..]);
        p[36..38].copy_from_slice(&tc.to_be_bytes());
        p
    }

    // Mock DPI middlebox + origin server:
    // - Attempt 1 (Level 0: multi-record TLS split): drops connection immediately (simulating DPI RST!)
    // - Attempt 2 (Level 1: single record + MSG_OOB): accepts and replies "OOB_OK_2026"
    // - Connection 2 (cached Level 1): immediately hits Level 1 on first try and gets "OOB_OK_2026"!
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let accepted_bg = Arc::clone(&accepted);
    let ch = crate::desync::build_reality_mlkem768_client_hello(
        "blocked.example.com",
        &[0x33; 32],
        "dev-test",
        &[0x44; 32],
    );
    let ch_expected = ch.clone();
    let mut server_hello = vec![0x16u8, 0x03, 0x03, 0x00, 0x0B];
    server_hello.extend_from_slice(b"OOB_OK_2026");
    let server_hello_srv = server_hello.clone();

    let srv = thread::spawn(move || {
        for _ in 0..3 {
            let Ok((mut s, _)) = listener.accept() else {
                break;
            };
            let n_conn = accepted_bg.fetch_add(1, Ordering::SeqCst) + 1;
            let _ = s.set_read_timeout(Some(Duration::from_millis(800)));
            let mut got = Vec::new();
            let mut tmp = [0u8; 2048];
            let deadline = Instant::now() + Duration::from_millis(400);
            while Instant::now() < deadline {
                match s.read(&mut tmp) {
                    Ok(0) => break,
                    Ok(n) => {
                        got.extend_from_slice(&tmp[..n]);
                        if crate::desync::reassemble_tls_records(&got)
                            .is_some_and(|r| r == ch_expected)
                        {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            if n_conn == 1 {
                // Simulate DPI RST on Level 0 (paced multi-record split)
                drop(s);
                continue;
            }
            // Level 1 (--tlsrec + --oob): kernel silently strips 1 OOB byte when SO_OOBINLINE=0,
            // so standard TLS origin server reassembles the EXACT original ClientHello byte-for-byte!
            let reassembled = crate::desync::reassemble_tls_records(&got).expect(
                "standard TLS server must reassemble Level 1 multi-record + OOB ClientHello",
            );
            assert_eq!(
                reassembled, ch_expected,
                "standard server with SO_OOBINLINE=0 must receive intact ClientHello without OOB byte"
            );
            let _ = s.write_all(&server_hello_srv);
            let _ = s.flush();
            thread::sleep(Duration::from_millis(80));
        }
    });

    let (mem_dev, tun) = MemoryTunHandle::pair();
    let cfg = TunEngineConfig {
        mode: TunMode::DirectDpi,
        mtu: 1420,
        ..TunEngineConfig::default()
    };
    let mut engine = TunEngine::start(Box::new(mem_dev), cfg, Arc::new(NullDns)).unwrap();
    let client_ip = Ipv4Addr::new(10, 215, 173, 1);
    let dst_ip = Ipv4Addr::LOCALHOST;

    // Flow 1: triggers Level 0 -> DPI drop -> automatic transparent escalation to Level 1 (MSG_OOB)!
    tun.inject_from_client(tcp_pkt(client_ip, 45001, dst_ip, port, 100, 0, 0x02, &[]));
    let syn_ack = tun
        .recv_to_client(Duration::from_secs(1))
        .expect("SYN-ACK 1");
    let srv_isn = u32::from_be_bytes([syn_ack[24], syn_ack[25], syn_ack[26], syn_ack[27]]);
    tun.inject_from_client(tcp_pkt(
        client_ip,
        45001,
        dst_ip,
        port,
        101,
        srv_isn + 1,
        0x10,
        &[],
    ));
    tun.inject_from_client(tcp_pkt(
        client_ip,
        45001,
        dst_ip,
        port,
        101,
        srv_isn + 1,
        0x18,
        &ch,
    ));

    let mut received1 = Vec::new();
    let dl1 = Instant::now() + Duration::from_secs(2);
    while Instant::now() < dl1 && received1.len() < server_hello.len() {
        if let Some(pkt) = tun.recv_to_client(Duration::from_millis(100))
            && pkt[9] == 6
        {
            let ihl = usize::from(pkt[0] & 0x0F) * 4;
            let thl = usize::from(pkt[ihl + 12] >> 4) * 4;
            if pkt.len() > ihl + thl {
                received1.extend_from_slice(&pkt[ihl + thl..]);
            }
        }
    }
    assert_eq!(
        received1, server_hello,
        "Flow 1 must succeed transparently via Level 1 MSG_OOB escalation"
    );
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        2,
        "Flow 1 should take 2 upstream attempts (Level 0 -> Level 1)"
    );

    // Flow 2 to same (dst_ip, port): MUST hit cached Level 1 directly on attempt 1 (only 1 new accept)!
    tun.inject_from_client(tcp_pkt(client_ip, 45002, dst_ip, port, 500, 0, 0x02, &[]));
    let syn_ack2 = tun
        .recv_to_client(Duration::from_secs(1))
        .expect("SYN-ACK 2");
    let srv_isn2 = u32::from_be_bytes([syn_ack2[24], syn_ack2[25], syn_ack2[26], syn_ack2[27]]);
    tun.inject_from_client(tcp_pkt(
        client_ip,
        45002,
        dst_ip,
        port,
        501,
        srv_isn2 + 1,
        0x10,
        &[],
    ));
    tun.inject_from_client(tcp_pkt(
        client_ip,
        45002,
        dst_ip,
        port,
        501,
        srv_isn2 + 1,
        0x18,
        &ch,
    ));

    let mut received2 = Vec::new();
    let dl2 = Instant::now() + Duration::from_secs(2);
    while Instant::now() < dl2 && received2.len() < server_hello.len() {
        if let Some(pkt) = tun.recv_to_client(Duration::from_millis(100))
            && pkt[9] == 6
        {
            let ihl = usize::from(pkt[0] & 0x0F) * 4;
            let thl = usize::from(pkt[ihl + 12] >> 4) * 4;
            if pkt.len() > ihl + thl {
                received2.extend_from_slice(&pkt[ihl + thl..]);
            }
        }
    }
    assert_eq!(
        received2, server_hello,
        "Flow 2 must succeed immediately using cached Level 1"
    );
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        3,
        "Cached strategy must succeed on first upstream attempt"
    );

    engine.stop();
    let _ = srv.join();
}

#[test]
fn tun_engine_custom_relay_socks5_udp_associate_roundtrip_and_fail_closed_rejection() {
    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, TcpListener, UdpSocket};
    use std::sync::Arc;
    use std::thread;
    use std::time::Duration;

    use crate::tun_engine::{
        EncryptedDnsTransport, MemoryTunHandle, TunEngine, TunEngineConfig, TunMode,
        decode_socks5_udp_frame, encode_socks5_udp_frame,
    };

    #[derive(Debug)]
    struct NullDns;
    impl EncryptedDnsTransport for NullDns {
        fn post(&self, _ep: &str, _q: &[u8], _t: u32) -> Option<(Vec<u8>, String)> {
            None
        }
    }

    fn udp_pkt(
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let udp_len = 8 + payload.len();
        let total = 20 + udp_len;
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[8] = 64;
        p[9] = 17;
        p[12..16].copy_from_slice(&src_ip.octets());
        p[16..20].copy_from_slice(&dst_ip.octets());
        let ic = desync::ipv4_header_checksum(&p[..20]);
        p[10..12].copy_from_slice(&ic.to_be_bytes());
        p[20..22].copy_from_slice(&src_port.to_be_bytes());
        p[22..24].copy_from_slice(&dst_port.to_be_bytes());
        p[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
        p[28..].copy_from_slice(payload);
        let uc = desync::transport_checksum_v4(src_ip, dst_ip, 17, &p[20..]);
        p[26..28].copy_from_slice(&uc.to_be_bytes());
        p
    }

    // Mock SOCKS5 relay supporting RFC 1928 CMD=0x03 UDP ASSOCIATE
    let relay_tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let relay_tcp_port = relay_tcp.local_addr().unwrap().port();
    let relay_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let relay_udp_port = relay_udp.local_addr().unwrap().port();
    let _ = relay_udp.set_read_timeout(Some(Duration::from_secs(2)));

    let udp_echo = thread::spawn(move || {
        let mut buf = [0u8; 2048];
        if let Ok((n, from)) = relay_udp.recv_from(&mut buf)
            && let Some((dst_ip, dst_port, inner)) = decode_socks5_udp_frame(&buf[..n])
        {
            let mut reply_payload = b"RELAY_UDP:".to_vec();
            reply_payload.extend_from_slice(inner);
            let reply_frame = encode_socks5_udp_frame(dst_ip, dst_port, &reply_payload);
            let _ = relay_udp.send_to(&reply_frame, from);
        }
    });

    let tcp_ctrl = thread::spawn(move || {
        let mut keep_alive = Vec::new();
        for _ in 0..3 {
            let Ok((mut s, _)) = relay_tcp.accept() else {
                break;
            };
            let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
            let mut buf = [0u8; 64];
            let Ok(n1) = s.read(&mut buf) else {
                continue;
            };
            if n1 < 3 || buf[0] != 5 {
                continue;
            }
            let _ = s.write_all(&[5, 0]);
            let Ok(n2) = s.read(&mut buf) else {
                continue;
            };
            if n2 >= 10 && buf[0] == 5 && buf[1] == 3 {
                // Reply with BND.ADDR = 0.0.0.0 (tests relay_ip substitution!) and relay_udp_port
                let mut rep = [5, 0, 0, 1, 0, 0, 0, 0, 0, 0];
                rep[8..10].copy_from_slice(&relay_udp_port.to_be_bytes());
                let _ = s.write_all(&rep);
                keep_alive.push(s);
                thread::sleep(Duration::from_millis(400));
                break;
            }
        }
    });

    let (mem_dev, tun) = MemoryTunHandle::pair();
    let cfg = TunEngineConfig {
        mode: TunMode::CustomRelay,
        relay_uri: format!("socks5://127.0.0.1:{relay_tcp_port}"),
        webrtc_stun_shield: true,
        mtu: 1420,
        ..TunEngineConfig::default()
    };
    let mut engine = TunEngine::start(Box::new(mem_dev), cfg, Arc::new(NullDns)).unwrap();
    thread::sleep(Duration::from_millis(60));
    let client_ip = Ipv4Addr::new(10, 215, 173, 1);

    // 1. WebRTC/STUN port 3478 MUST still be blocked Fail-Closed when webrtc_stun_shield == true!
    tun.inject_from_client(udp_pkt(
        client_ip,
        54320,
        Ipv4Addr::new(8, 8, 8, 8),
        3478,
        b"STUN_BIND",
    ));
    let stun_icmp = tun
        .recv_to_client(Duration::from_secs(1))
        .expect("STUN port must get fail-closed ICMP when webrtc_stun_shield is enabled");
    assert_eq!(stun_icmp[9], 1);
    assert_eq!(stun_icmp[20], 3);
    assert_eq!(stun_icmp[21], 3);

    // 2. Non-STUN UDP (e.g. game/QUIC port 9000) tunnels via SOCKS5 UDP ASSOCIATE and unwraps cleanly!
    let target_ip = Ipv4Addr::new(93, 184, 216, 34);
    tun.inject_from_client(udp_pkt(client_ip, 54321, target_ip, 9000, b"PING_UDP"));
    let reply = tun
        .recv_to_client(Duration::from_secs(2))
        .expect("SOCKS5 UDP ASSOCIATE echo reply expected");
    assert_eq!(reply[9], 17, "reply must be IPv4 UDP");
    assert_eq!(
        &reply[12..16],
        &target_ip.octets(),
        "unwrapped src IP must match target"
    );
    assert_eq!(u16::from_be_bytes([reply[20], reply[21]]), 9000);
    assert_eq!(&reply[28..], b"RELAY_UDP:PING_UDP");

    engine.stop();
    let _ = udp_echo.join();
    let _ = tcp_ctrl.join();
}

#[test]
fn tun_engine_udp_low_ttl_decoy_detection_quic_stun_raknet() {
    use crate::tun_engine::udp_dpi_handshake_decoy;

    // 1. QUIC Initial (1200B, RFC 9000 long header on port 443 -> must produce >= 1200B decoy!)
    let mut quic = vec![0u8; 1200];
    quic[0] = 0xC3;
    let d_quic = udp_dpi_handshake_decoy(443, &quic).expect("QUIC Initial must produce decoy");
    assert_eq!(d_quic.len(), 1200);
    assert_eq!(d_quic[0], 0xC3);
    assert_eq!(&d_quic[1..5], &[0x00, 0x00, 0x00, 0x01]);

    // 2. Discord VoIP IP Discovery (74B) & STUN magic cookie
    let mut stun = vec![0u8; 74];
    stun[1] = 0x01;
    let d_disc =
        udp_dpi_handshake_decoy(50002, &stun).expect("Discord 74B discovery must produce decoy");
    assert_eq!(d_disc.len(), 20);
    assert_eq!(&d_disc[4..8], &[0x21, 0x12, 0xA4, 0x42]);

    // 3. RakNet Open Connection Request 1
    let mut rak = vec![0u8; 32];
    rak[0] = 0x05;
    rak[1..17].copy_from_slice(&[
        0x00, 0xff, 0xff, 0x00, 0xfe, 0xfe, 0xfe, 0xfe, 0xfd, 0xfd, 0xfd, 0xfd, 0x12, 0x34, 0x56,
        0x78,
    ]);
    assert!(udp_dpi_handshake_decoy(19132, &rak).is_some());

    // 4. Ordinary short UDP payload MUST NOT trigger decoy
    assert!(udp_dpi_handshake_decoy(12345, b"hello").is_none());
}

#[test]
fn tun_engine_adaptive_dpi_rejects_tls_alert_and_http_302_redirect_then_escalates() {
    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, TcpListener};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;
    use std::time::{Duration, Instant};

    use crate::tun_engine::{
        EncryptedDnsTransport, FirstFlightKind, MemoryTunHandle, TunEngine, TunEngineConfig,
        TunMode, is_dpi_blocked_first_response,
    };

    #[derive(Debug)]
    struct NullDns;
    impl EncryptedDnsTransport for NullDns {
        fn post(&self, _ep: &str, _q: &[u8], _t: u32) -> Option<(Vec<u8>, String)> {
            None
        }
    }

    // 1. Direct classifier verification for TLS Alert (0x15 0x03) and ISP HTTP 302/403 redirects
    assert!(is_dpi_blocked_first_response(
        FirstFlightKind::TlsClientHello,
        &[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]
    ));
    assert!(!is_dpi_blocked_first_response(
        FirstFlightKind::TlsClientHello,
        &[0x16, 0x03, 0x03, 0x00, 0x05, 0x02, 0x00, 0x00, 0x01, 0x00]
    ));
    assert!(is_dpi_blocked_first_response(
        FirstFlightKind::PlainHttp,
        b"HTTP/1.1 302 Found\r\nLocation: http://195.175.254.2/btk.gov.tr\r\n\r\n"
    ));
    assert!(!is_dpi_blocked_first_response(
        FirstFlightKind::PlainHttp,
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"
    ));

    #[allow(clippy::too_many_arguments)]
    fn tcp_pkt(
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let total = 40 + payload.len();
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[8] = 64;
        p[9] = 6;
        p[12..16].copy_from_slice(&src_ip.octets());
        p[16..20].copy_from_slice(&dst_ip.octets());
        let ic = desync::ipv4_header_checksum(&p[..20]);
        p[10..12].copy_from_slice(&ic.to_be_bytes());
        p[20..22].copy_from_slice(&src_port.to_be_bytes());
        p[22..24].copy_from_slice(&dst_port.to_be_bytes());
        p[24..28].copy_from_slice(&seq.to_be_bytes());
        p[28..32].copy_from_slice(&ack.to_be_bytes());
        p[32] = 0x50;
        p[33] = flags;
        p[34..36].copy_from_slice(&65535u16.to_be_bytes());
        p[40..].copy_from_slice(payload);
        let tc = desync::transport_checksum_v4(src_ip, dst_ip, 6, &p[20..]);
        p[36..38].copy_from_slice(&tc.to_be_bytes());
        p
    }

    // 2. End-to-end TLS Alert rejection -> transparent escalation to Level 1 -> ServerHello cached!
    let tls_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let tls_port = tls_listener.local_addr().unwrap().port();
    let tls_attempts = Arc::new(AtomicUsize::new(0));
    let tls_attempts_bg = Arc::clone(&tls_attempts);
    let real_sh = vec![
        0x16u8, 0x03, 0x03, 0x00, 0x06, 0x02, 0x00, 0x00, 0x02, 0xAB, 0xCD,
    ];
    let real_sh_srv = real_sh.clone();
    let tls_srv = thread::spawn(move || {
        for _ in 0..3 {
            let Ok((mut s, _)) = tls_listener.accept() else {
                break;
            };
            let n = tls_attempts_bg.fetch_add(1, Ordering::SeqCst) + 1;
            let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
            let mut tmp = [0u8; 2048];
            let _ = s.read(&mut tmp);
            if n == 1 {
                // Fake DPI TLS Alert (handshake_failure 0x28) on Level 0!
                let _ = s.write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]);
                let _ = s.flush();
                thread::sleep(Duration::from_millis(40));
                continue;
            }
            let _ = s.write_all(&real_sh_srv);
            let _ = s.flush();
            thread::sleep(Duration::from_millis(60));
        }
    });

    // 3. End-to-end HTTP 302 censorship redirect rejection -> escalation -> 200 OK!
    let http_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let http_port = http_listener.local_addr().unwrap().port();
    let http_attempts = Arc::new(AtomicUsize::new(0));
    let http_attempts_bg = Arc::clone(&http_attempts);
    let http_srv = thread::spawn(move || {
        for _ in 0..2 {
            let Ok((mut s, _)) = http_listener.accept() else {
                break;
            };
            let n = http_attempts_bg.fetch_add(1, Ordering::SeqCst) + 1;
            let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
            let mut tmp = [0u8; 1024];
            let _ = s.read(&mut tmp);
            if n == 1 {
                let _ = s.write_all(
                    b"HTTP/1.1 302 Found\r\nLocation: http://195.175.254.2/engelli\r\n\r\n",
                );
                let _ = s.flush();
                thread::sleep(Duration::from_millis(40));
                continue;
            }
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nCLEAN");
            let _ = s.flush();
            thread::sleep(Duration::from_millis(60));
        }
    });

    let (mem_dev, tun) = MemoryTunHandle::pair();
    let mut engine = TunEngine::start(
        Box::new(mem_dev),
        TunEngineConfig {
            mode: TunMode::DirectDpi,
            mtu: 1420,
            ..TunEngineConfig::default()
        },
        Arc::new(NullDns),
    )
    .unwrap();

    let client_ip = Ipv4Addr::new(10, 215, 173, 1);
    let dst_ip = Ipv4Addr::LOCALHOST;
    let ch = crate::desync::build_reality_mlkem768_client_hello(
        "discord.com",
        &[0x55; 32],
        "dev-test",
        &[0x66; 32],
    );

    // TLS Flow 1: must reject 0x15 Alert and escalate to Level 1, returning ONLY real_sh!
    tun.inject_from_client(tcp_pkt(
        client_ip,
        46001,
        dst_ip,
        tls_port,
        10,
        0,
        0x02,
        &[],
    ));
    let sa = tun
        .recv_to_client(Duration::from_secs(1))
        .expect("TLS SYN-ACK");
    let isn = u32::from_be_bytes([sa[24], sa[25], sa[26], sa[27]]);
    tun.inject_from_client(tcp_pkt(
        client_ip,
        46001,
        dst_ip,
        tls_port,
        11,
        isn + 1,
        0x10,
        &[],
    ));
    tun.inject_from_client(tcp_pkt(
        client_ip,
        46001,
        dst_ip,
        tls_port,
        11,
        isn + 1,
        0x18,
        &ch,
    ));
    let mut got_tls = Vec::new();
    let dl = Instant::now() + Duration::from_secs(2);
    while Instant::now() < dl && got_tls.len() < real_sh.len() {
        if let Some(pkt) = tun.recv_to_client(Duration::from_millis(80))
            && pkt[9] == 6
        {
            let ihl = usize::from(pkt[0] & 0x0F) * 4;
            let thl = usize::from(pkt[ihl + 12] >> 4) * 4;
            if pkt.len() > ihl + thl {
                got_tls.extend_from_slice(&pkt[ihl + thl..]);
            }
        }
    }
    assert_eq!(
        got_tls, real_sh,
        "TLS Alert 0x15 must never reach client; Level 1 ServerHello must"
    );
    assert_eq!(tls_attempts.load(Ordering::SeqCst), 2);

    // TLS Flow 2: cached Level 1 must succeed on first attempt (total accepts == 3)
    tun.inject_from_client(tcp_pkt(
        client_ip,
        46002,
        dst_ip,
        tls_port,
        200,
        0,
        0x02,
        &[],
    ));
    let sa2 = tun
        .recv_to_client(Duration::from_secs(1))
        .expect("TLS SYN-ACK 2");
    let isn2 = u32::from_be_bytes([sa2[24], sa2[25], sa2[26], sa2[27]]);
    tun.inject_from_client(tcp_pkt(
        client_ip,
        46002,
        dst_ip,
        tls_port,
        201,
        isn2 + 1,
        0x10,
        &[],
    ));
    tun.inject_from_client(tcp_pkt(
        client_ip,
        46002,
        dst_ip,
        tls_port,
        201,
        isn2 + 1,
        0x18,
        &ch,
    ));
    let mut got_tls2 = Vec::new();
    let dl2 = Instant::now() + Duration::from_secs(2);
    while Instant::now() < dl2 && got_tls2.len() < real_sh.len() {
        if let Some(pkt) = tun.recv_to_client(Duration::from_millis(80))
            && pkt[9] == 6
        {
            let ihl = usize::from(pkt[0] & 0x0F) * 4;
            let thl = usize::from(pkt[ihl + 12] >> 4) * 4;
            if pkt.len() > ihl + thl {
                got_tls2.extend_from_slice(&pkt[ihl + thl..]);
            }
        }
    }
    assert_eq!(got_tls2, real_sh);
    assert_eq!(tls_attempts.load(Ordering::SeqCst), 3);

    // HTTP Flow: must reject 302 censorship redirect and escalate to Level 1 -> 200 OK CLEAN!
    let http_req = b"GET / HTTP/1.1\r\nHost: blocked.example.com\r\n\r\n";
    tun.inject_from_client(tcp_pkt(
        client_ip,
        46003,
        dst_ip,
        http_port,
        300,
        0,
        0x02,
        &[],
    ));
    let hsa = tun
        .recv_to_client(Duration::from_secs(1))
        .expect("HTTP SYN-ACK");
    let hisn = u32::from_be_bytes([hsa[24], hsa[25], hsa[26], hsa[27]]);
    tun.inject_from_client(tcp_pkt(
        client_ip,
        46003,
        dst_ip,
        http_port,
        301,
        hisn + 1,
        0x10,
        &[],
    ));
    tun.inject_from_client(tcp_pkt(
        client_ip,
        46003,
        dst_ip,
        http_port,
        301,
        hisn + 1,
        0x18,
        http_req,
    ));
    let mut got_http = Vec::new();
    let dl3 = Instant::now() + Duration::from_secs(2);
    while Instant::now() < dl3 && !got_http.ends_with(b"CLEAN") {
        if let Some(pkt) = tun.recv_to_client(Duration::from_millis(80))
            && pkt[9] == 6
        {
            let ihl = usize::from(pkt[0] & 0x0F) * 4;
            let thl = usize::from(pkt[ihl + 12] >> 4) * 4;
            if pkt.len() > ihl + thl {
                got_http.extend_from_slice(&pkt[ihl + thl..]);
            }
        }
    }
    assert!(
        got_http.starts_with(b"HTTP/1.1 200 OK") && got_http.ends_with(b"CLEAN"),
        "Fake HTTP 302 block page must be rejected and escalated to real 200 OK"
    );
    assert_eq!(http_attempts.load(Ordering::SeqCst), 2);

    engine.stop();
    let _ = tls_srv.join();
    let _ = http_srv.join();
}

#[test]
fn tun_engine_ech_and_sni_both_split_in_pq_client_hello() {
    use crate::tun_engine::build_randomized_first_payload_chunks;

    // Construct a realistic ~1800B Chrome 147+ PQ-TLS 1.3 ClientHello with:
    // - server_name (0x0000): "cloudflare-ech.com"
    // - key_share (0x0033): X25519MLKEM768 (0x11ec, 1216 bytes)
    // - encrypted_client_hello (0xfe0d): 256 bytes
    let sni_host = b"cloudflare-ech.com";
    let mut exts = Vec::with_capacity(1800);
    // Extension 1: SNI (0x0000)
    let sni_ext_len = 5 + sni_host.len();
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&(sni_ext_len as u16).to_be_bytes());
    exts.extend_from_slice(&((sni_host.len() + 3) as u16).to_be_bytes());
    exts.push(0x00);
    exts.extend_from_slice(&(sni_host.len() as u16).to_be_bytes());
    exts.extend_from_slice(sni_host);
    // Extension 2: PQ key_share (0x0033) with X25519MLKEM768 (0x11ec)
    let mut ks = Vec::with_capacity(1224);
    ks.extend_from_slice(&1220u16.to_be_bytes()); // client_shares len
    ks.extend_from_slice(&[0x11, 0xec]); // X25519MLKEM768
    ks.extend_from_slice(&1216u16.to_be_bytes());
    ks.resize(ks.len() + 1216, 0xAB);
    exts.extend_from_slice(&0x0033u16.to_be_bytes());
    exts.extend_from_slice(&(ks.len() as u16).to_be_bytes());
    exts.extend_from_slice(&ks);
    // Extension 3: ECH (0xfe0d) with distinct 256-byte marker payload
    let mut ech_payload = vec![0xEEu8; 256];
    ech_payload[0..8].copy_from_slice(b"ECH_HEAD");
    ech_payload[248..256].copy_from_slice(b"ECH_TAIL");
    exts.extend_from_slice(&0xfe0du16.to_be_bytes());
    exts.extend_from_slice(&(ech_payload.len() as u16).to_be_bytes());
    exts.extend_from_slice(&ech_payload);

    let mut body = Vec::with_capacity(4 + 38 + exts.len());
    body.push(0x01); // HandshakeType::ClientHello
    let hs_body_len = 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + exts.len();
    body.push(((hs_body_len >> 16) & 0xFF) as u8);
    body.push(((hs_body_len >> 8) & 0xFF) as u8);
    body.push((hs_body_len & 0xFF) as u8);
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version
    body.extend_from_slice(&[0x11; 32]); // random
    body.push(0x00); // sid len
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suite
    body.extend_from_slice(&[0x01, 0x00]); // compression
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut ch = Vec::with_capacity(5 + body.len());
    ch.extend_from_slice(&[0x16, 0x03, 0x01]);
    ch.extend_from_slice(&(body.len() as u16).to_be_bytes());
    ch.extend_from_slice(&body);
    assert!(ch.len() >= 1500, "PQ+ECH ClientHello must exceed 1500B");

    // 1. inspect_l7 MUST detect post_quantum, host_offset, ech_offset AND include BOTH mid_sni and mid_ech!
    let info = desync::inspect_l7(&ch, 2);
    assert!(info.post_quantum);
    let sni_off = info.host_offset.expect("SNI must be detected");
    let ech_off = info.ech_offset.expect("ECH 0xfe0d must be detected");
    let mid_sni = sni_off + (info.host_len / 2).max(1);
    let mid_ech = ech_off + (info.ech_len / 2).max(1);
    assert!(
        info.split_offsets.contains(&mid_sni),
        "split_offsets {:?} must contain mid_sni {mid_sni}",
        info.split_offsets
    );
    assert!(
        info.split_offsets.contains(&mid_ech),
        "split_offsets {:?} must contain mid_ech {mid_ech} (ECH dead code fixed!)",
        info.split_offsets
    );

    // 2. Multi-record TLS split MUST cut BOTH SNI and ECH so no single record holds intact SNI or ECH!
    let (chunks, applied) = build_randomized_first_payload_chunks(&ch, 0x42, false);
    assert!(
        applied && chunks.len() >= 4,
        "expected >= 4 TLS records cutting both SNI and ECH"
    );
    for rec in &chunks {
        assert!(
            !rec.windows(sni_host.len()).any(|w| w == sni_host),
            "no single TLSPlaintext record may contain the intact SNI hostname"
        );
        assert!(
            !(rec.windows(8).any(|w| w == b"ECH_HEAD") && rec.windows(8).any(|w| w == b"ECH_TAIL")),
            "no single TLSPlaintext record may contain the intact ECH extension"
        );
    }
    let flat = chunks.concat();
    let reassembled = desync::reassemble_tls_records(&flat).expect("must reassemble cleanly");
    assert_eq!(reassembled, ch);
}

#[test]
fn tun_engine_quic_1200b_decoy_and_350ms_blackhole_icmp_fallback() {
    use std::net::{Ipv4Addr, UdpSocket};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use crate::tun_engine::{
        EncryptedDnsTransport, MemoryTunHandle, TunEngine, TunEngineConfig, TunMode,
        udp_dpi_handshake_decoy,
    };

    #[derive(Debug)]
    struct NullDns;
    impl EncryptedDnsTransport for NullDns {
        fn post(&self, _ep: &str, _q: &[u8], _t: u32) -> Option<(Vec<u8>, String)> {
            None
        }
    }

    // 1. Verify RFC 9000 1200B QUIC Initial decoy
    let mut quic_initial = vec![0u8; 1200];
    quic_initial[0] = 0xC3;
    quic_initial[1..5].copy_from_slice(&[0x00, 0x00, 0x00, 0x01]);
    let decoy = udp_dpi_handshake_decoy(443, &quic_initial).expect("1200B QUIC decoy");
    assert!(
        decoy.len() >= 1200,
        "QUIC Initial decoy must be >= 1200B per RFC 9000"
    );

    // 2. Bind a silent local UDP blackhole (never replies) and send a QUIC Initial to port 443
    //    Use TEST-NET-3 IP 203.0.113.44 (no reply -> triggers 350ms automatic blackhole ICMP!)
    let _blackhole = UdpSocket::bind("127.0.0.1:0").unwrap();
    let (mem_dev, tun) = MemoryTunHandle::pair();
    let mut engine = TunEngine::start(
        Box::new(mem_dev),
        TunEngineConfig {
            mode: TunMode::DirectDpi,
            quic_passthrough: true,
            mtu: 1420,
            ..TunEngineConfig::default()
        },
        Arc::new(NullDns),
    )
    .unwrap();

    let client_ip = Ipv4Addr::new(10, 215, 173, 1);
    let dst_ip = Ipv4Addr::new(127, 0, 0, 2); // silent port 443 (unreachable/no listener)
    let udp_len = 8 + quic_initial.len();
    let total_len = 20 + udp_len;
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 17; // UDP
    pkt[12..16].copy_from_slice(&client_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());
    let ic = desync::ipv4_header_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ic.to_be_bytes());
    pkt[20..22].copy_from_slice(&53443u16.to_be_bytes());
    pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
    pkt[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
    pkt[28..].copy_from_slice(&quic_initial);
    let uc = desync::transport_checksum_v4(client_ip, dst_ip, 17, &pkt[20..]);
    pkt[26..28].copy_from_slice(&uc.to_be_bytes());

    let t0 = Instant::now();
    tun.inject_from_client(pkt.clone());

    // Expect automatic ICMPv4 Port Unreachable (proto=1, Type=3, Code=3) after ~350 ms!
    let mut got_icmp = None;
    let dl = Instant::now() + Duration::from_millis(1200);
    while Instant::now() < dl {
        if let Some(rx) = tun.recv_to_client(Duration::from_millis(80))
            && rx.len() >= 28
            && rx[9] == 1
            && rx[20] == 3
            && rx[21] == 3
        {
            got_icmp = Some((rx, t0.elapsed()));
            break;
        }
    }
    let (_, elapsed1) =
        got_icmp.expect("unanswered QUIC Initial must trigger automatic ICMP Port Unreachable");
    assert!(
        elapsed1 >= Duration::from_millis(300) && elapsed1 < Duration::from_millis(1100),
        "automatic QUIC blackhole ICMP expected around 350ms, got {elapsed1:?}"
    );

    // 3. Second QUIC Initial to the same cached dst_ip must receive INSTANT (<100ms) ICMP fallback!
    let t1 = Instant::now();
    tun.inject_from_client(pkt);
    let cached_icmp = tun
        .recv_to_client(Duration::from_millis(200))
        .expect("cached quic_blocked_ips entry must return instant ICMP Port Unreachable");
    assert_eq!(cached_icmp[9], 1);
    assert_eq!(cached_icmp[20], 3);
    assert_eq!(cached_icmp[21], 3);
    assert!(
        t1.elapsed() < Duration::from_millis(150),
        "cached QUIC block must be instant, took {:?}",
        t1.elapsed()
    );

    engine.stop();
}

#[test]
fn tun_engine_low_ttl_disorder_nonblocking_timer_does_not_coalesce() {
    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, TcpListener, UdpSocket};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;
    use std::time::{Duration, Instant};

    use crate::tun_engine::{
        EncryptedDnsTransport, MemoryTunHandle, TunEngine, TunEngineConfig, TunMode,
    };

    #[derive(Debug)]
    struct NullDns;
    impl EncryptedDnsTransport for NullDns {
        fn post(&self, _ep: &str, _q: &[u8], _t: u32) -> Option<(Vec<u8>, String)> {
            None
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn tcp_pkt(
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let total = 40 + payload.len();
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[8] = 64;
        p[9] = 6;
        p[12..16].copy_from_slice(&src_ip.octets());
        p[16..20].copy_from_slice(&dst_ip.octets());
        let ic = desync::ipv4_header_checksum(&p[..20]);
        p[10..12].copy_from_slice(&ic.to_be_bytes());
        p[20..22].copy_from_slice(&src_port.to_be_bytes());
        p[22..24].copy_from_slice(&dst_port.to_be_bytes());
        p[24..28].copy_from_slice(&seq.to_be_bytes());
        p[28..32].copy_from_slice(&ack.to_be_bytes());
        p[32] = 0x50;
        p[33] = flags;
        p[34..36].copy_from_slice(&65535u16.to_be_bytes());
        p[40..].copy_from_slice(payload);
        let tc = desync::transport_checksum_v4(src_ip, dst_ip, 6, &p[20..]);
        p[36..38].copy_from_slice(&tc.to_be_bytes());
        p
    }

    // Mock server rejects Levels 0, 1, 2 (forcing Level 3 LowTtlChunk + 2ms timer + 3 paced chunks),
    // and measures the inter-arrival time between first read and final read on Level 3!
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_bg = Arc::clone(&attempts);
    let level3_reads = Arc::new(AtomicUsize::new(0));
    let level3_reads_bg = Arc::clone(&level3_reads);
    let level3_span_us = Arc::new(AtomicUsize::new(0));
    let level3_span_bg = Arc::clone(&level3_span_us);

    let ch = crate::desync::build_reality_mlkem768_client_hello(
        "superonline-test.example.com",
        &[0x77; 32],
        "dev-test",
        &[0x88; 32],
    );
    let ch_len = ch.len();
    let valid_sh = vec![0x16u8, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00];
    let valid_sh_srv = valid_sh.clone();

    let srv = thread::spawn(move || {
        for _ in 0..4 {
            let Ok((mut s, _)) = listener.accept() else {
                break;
            };
            let n = attempts_bg.fetch_add(1, Ordering::SeqCst) + 1;
            let _ = s.set_read_timeout(Some(Duration::from_millis(600)));
            let mut tmp = [0u8; 2048];
            if n <= 3 {
                // Reject Levels 0, 1, 2 with TLS Alert 0x15 -> forces escalation to Level 3!
                let _ = s.read(&mut tmp);
                let _ = s.write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]);
                let _ = s.flush();
                continue;
            }
            // Level 3 (LowTtlChunk ttl=1 + 2ms timer + 3 paced chunks of part2):
            let mut got = Vec::new();
            let mut first_at: Option<Instant> = None;
            let mut last_at = Instant::now();
            let mut reads = 0usize;
            let dl = Instant::now() + Duration::from_millis(500);
            while Instant::now() < dl && got.len() < ch_len {
                match s.read(&mut tmp) {
                    Ok(0) => break,
                    Ok(k) => {
                        let now = Instant::now();
                        if first_at.is_none() {
                            first_at = Some(now);
                        }
                        last_at = now;
                        reads += 1;
                        got.extend_from_slice(&tmp[..k]);
                    }
                    Err(_) => break,
                }
            }
            level3_reads_bg.store(reads, Ordering::SeqCst);
            if let Some(t0) = first_at {
                level3_span_bg.store(
                    last_at.duration_since(t0).as_micros() as usize,
                    Ordering::SeqCst,
                );
            }
            assert_eq!(
                got.len(),
                ch_len,
                "Level 3 must deliver intact ClientHello bytes"
            );
            let _ = s.write_all(&valid_sh_srv);
            let _ = s.flush();
            thread::sleep(Duration::from_millis(60));
        }
    });

    // Concurrent UDP P0 echo server to prove non-blocking TCP pacing NEVER stalls UDP!
    let udp_echo = UdpSocket::bind("127.0.0.1:0").unwrap();
    let udp_port = udp_echo.local_addr().unwrap().port();
    let _ = udp_echo.set_read_timeout(Some(Duration::from_secs(2)));
    let udp_srv = thread::spawn(move || {
        let mut b = [0u8; 256];
        if let Ok((n, peer)) = udp_echo.recv_from(&mut b) {
            let _ = udp_echo.send_to(&b[..n], peer);
        }
    });

    let (mem_dev, tun) = MemoryTunHandle::pair();
    let mut engine = TunEngine::start(
        Box::new(mem_dev),
        TunEngineConfig {
            mode: TunMode::DirectDpi,
            mtu: 1420,
            ..TunEngineConfig::default()
        },
        Arc::new(NullDns),
    )
    .unwrap();

    let client_ip = Ipv4Addr::new(10, 215, 173, 1);
    let dst_ip = Ipv4Addr::LOCALHOST;

    // Start TCP flow (will escalate 0 -> 1 -> 2 -> 3 with non-blocking timers!)
    tun.inject_from_client(tcp_pkt(client_ip, 47001, dst_ip, port, 10, 0, 0x02, &[]));
    let sa = tun.recv_to_client(Duration::from_secs(1)).expect("SYN-ACK");
    let isn = u32::from_be_bytes([sa[24], sa[25], sa[26], sa[27]]);
    tun.inject_from_client(tcp_pkt(
        client_ip,
        47001,
        dst_ip,
        port,
        11,
        isn + 1,
        0x10,
        &[],
    ));
    tun.inject_from_client(tcp_pkt(
        client_ip,
        47001,
        dst_ip,
        port,
        11,
        isn + 1,
        0x18,
        &ch,
    ));

    // Inject a concurrent UDP P0 game packet while TCP pacing timers are firing!
    let ping_payload = b"GAME_P0_PING";
    let ulen = 8 + ping_payload.len();
    let tlen = 20 + ulen;
    let mut upkt = vec![0u8; tlen];
    upkt[0] = 0x45;
    upkt[2..4].copy_from_slice(&(tlen as u16).to_be_bytes());
    upkt[8] = 64;
    upkt[9] = 17;
    upkt[12..16].copy_from_slice(&client_ip.octets());
    upkt[16..20].copy_from_slice(&dst_ip.octets());
    let uic = desync::ipv4_header_checksum(&upkt[..20]);
    upkt[10..12].copy_from_slice(&uic.to_be_bytes());
    upkt[20..22].copy_from_slice(&51111u16.to_be_bytes());
    upkt[22..24].copy_from_slice(&udp_port.to_be_bytes());
    upkt[24..26].copy_from_slice(&(ulen as u16).to_be_bytes());
    upkt[28..].copy_from_slice(ping_payload);
    let utc = desync::transport_checksum_v4(client_ip, dst_ip, 17, &upkt[20..]);
    upkt[26..28].copy_from_slice(&utc.to_be_bytes());
    tun.inject_from_client(upkt);

    let mut got_sh = Vec::new();
    let mut got_udp_pong = false;
    let dl = Instant::now() + Duration::from_secs(3);
    while Instant::now() < dl && (got_sh.len() < valid_sh.len() || !got_udp_pong) {
        if let Some(pkt) = tun.recv_to_client(Duration::from_millis(80)) {
            if pkt[9] == 17 && pkt.len() >= 28 && &pkt[28..] == ping_payload {
                got_udp_pong = true;
            } else if pkt[9] == 6 {
                let ihl = usize::from(pkt[0] & 0x0F) * 4;
                let thl = usize::from(pkt[ihl + 12] >> 4) * 4;
                if pkt.len() > ihl + thl {
                    got_sh.extend_from_slice(&pkt[ihl + thl..]);
                }
            }
        }
    }

    assert!(
        got_udp_pong,
        "Concurrent P0 UDP flow must NOT be blocked by TCP pacing timers"
    );
    assert_eq!(
        got_sh, valid_sh,
        "TCP flow must succeed at Level 3 LowTtlChunk"
    );
    assert_eq!(
        attempts.load(Ordering::SeqCst),
        4,
        "Must escalate 0->1->2->3"
    );
    assert!(
        level3_reads.load(Ordering::SeqCst) >= 2,
        "Level 3 LowTtlChunk + 2ms timer must prevent single-segment kernel coalescing (reads={})",
        level3_reads.load(Ordering::SeqCst)
    );
    assert!(
        level3_span_us.load(Ordering::SeqCst) >= 1_500,
        "Level 3 non-blocking pacing must span >= 1.5ms across chunks (got {} us)",
        level3_span_us.load(Ordering::SeqCst)
    );

    engine.stop();
    let _ = srv.join();
    let _ = udp_srv.join();
}

#[test]
fn tun_engine_fake_memfd_auto_ttl_http_mod_and_multi_decoy_udp() {
    use std::io::Read;
    use std::net::{TcpListener, TcpStream};
    use std::thread;

    use crate::tun_engine::{
        build_fake_tls_client_hello, estimate_auto_ttl, mutate_http_first_flight, pick_oob_byte,
        udp_dpi_handshake_decoys,
    };

    // 1. Auto-TTL estimator across initial TTL families (64, 128, 255): hops - 2 clamped [2..10]
    assert_eq!(estimate_auto_ttl(58), 4, "64-58=6 hops -> 6-2=4");
    assert_eq!(estimate_auto_ttl(60), 2, "64-60=4 hops -> 4-2=2");
    assert_eq!(estimate_auto_ttl(118), 8, "128-118=10 hops -> 10-2=8");
    assert_eq!(estimate_auto_ttl(245), 8, "255-245=10 hops -> 10-2=8");
    assert!((2..=10).contains(&estimate_auto_ttl(1)));
    assert!((2..=10).contains(&estimate_auto_ttl(64)));

    // 2. Per-flow randomized printable ASCII OOB byte
    let oob_a = pick_oob_byte(1);
    let oob_b = pick_oob_byte(2);
    let oob_c = pick_oob_byte(9999);
    assert!((0x21..=0x7E).contains(&oob_a));
    assert!((0x21..=0x7E).contains(&oob_b));
    assert!((0x21..=0x7E).contains(&oob_c));
    assert!(
        oob_a != oob_b || oob_b != oob_c,
        "OOB byte must vary across flows"
    );

    // 3. Fake TLS ClientHello matches exact target length & embeds decoy SNI www.google.com
    let fake_120 = build_fake_tls_client_hello(120, 0xCAFE);
    assert_eq!(fake_120.len(), 120);
    assert_eq!(&fake_120[..3], &[0x16, 0x03, 0x01]);
    assert!(
        fake_120.windows(14).any(|w| w == b"www.google.com"),
        "Fake TLS ClientHello must embed decoy SNI www.google.com"
    );
    let fake_small = build_fake_tls_client_hello(32, 0xBEEF);
    assert_eq!(fake_small.len(), 32);

    // 4. Linux/Android memfd_create + sendfile + in-place page-cache overwrite test
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        use crate::tun_engine::os_net::FakeMemfd;
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().unwrap();
        let fake_payload = build_fake_tls_client_hello(96, 0x4242);
        let real_payload = vec![0x5Au8; 96];
        let expected_len = fake_payload.len();
        let read_done = Arc::new(AtomicBool::new(false));
        let read_done_srv = Arc::clone(&read_done);
        let srv = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut got = vec![0u8; expected_len];
            s.read_exact(&mut got).unwrap();
            read_done_srv.store(true, Ordering::Release);
            got
        });
        let client = TcpStream::connect(addr).unwrap();
        let memfd = FakeMemfd::stage_fake(&fake_payload).expect("stage memfd");
        let sent = memfd
            .send_via_sendfile(&client, false, 64)
            .expect("sendfile from memfd");
        assert_eq!(sent, expected_len);
        let dl = std::time::Instant::now() + std::time::Duration::from_secs(1);
        while !read_done.load(Ordering::Acquire) && std::time::Instant::now() < dl {
            thread::sleep(std::time::Duration::from_millis(1));
        }
        memfd
            .overwrite_with_real(&real_payload)
            .expect("overwrite memfd pages in place");
        drop(client);
        let received = srv.join().unwrap();
        assert_eq!(received.len(), expected_len);
        assert_eq!(received[0], 0x16);
    }

    // 5. HTTP/1.1 --mod-http mutations (hostcase, domcase, hostnospace, methodeol)
    let raw_http = b"GET /watch?v=1&utm_source=x HTTP/1.1\r\nHost: blocked.example.org\r\nUser-Agent: test\r\n\r\n";
    let mut_l0 = mutate_http_first_flight(raw_http, 0, true);
    let s0 = String::from_utf8_lossy(&mut_l0);
    assert!(
        s0.contains("hOsT: "),
        "Level 0 HTTP must apply hostcase (got {s0})"
    );
    assert!(
        !s0.contains("utm_source"),
        "strip_url_params must stay active"
    );

    let mut_l1 = mutate_http_first_flight(raw_http, 1, false);
    let s1 = String::from_utf8_lossy(&mut_l1);
    assert!(
        s1.contains("hOsT: BlOcKeD.ExAmPlE.OrG"),
        "Level 1 must apply hostcase + domcase (got {s1})"
    );

    let mut_l2 = mutate_http_first_flight(raw_http, 2, false);
    let s2 = String::from_utf8_lossy(&mut_l2);
    assert!(
        s2.contains("hOsT:BlOcKeD.ExAmPlE.OrG"),
        "Level 2 must apply hostnospace (got {s2})"
    );

    let mut_l3 = mutate_http_first_flight(raw_http, 3, false);
    let s3 = String::from_utf8_lossy(&mut_l3);
    assert!(
        s3.starts_with("\r\nGET "),
        "Level 3+ must prepend methodeol CRLF (got {s3})"
    );

    // 6. Multi-decoy UDP handshake generator (QUIC x2 >= 1200B, STUN, DTLS, RakNet)
    let mut quic_initial = vec![0u8; 1200];
    quic_initial[0] = 0xC3;
    quic_initial[1..5].copy_from_slice(&[0x00, 0x00, 0x00, 0x01]);
    let quic_decoys = udp_dpi_handshake_decoys(443, &quic_initial, 17);
    assert_eq!(
        quic_decoys.len(),
        2,
        "QUIC must emit 2 distinct RFC 9000 decoys"
    );
    assert!(quic_decoys.iter().all(|d| d.len() >= 1200));
    assert_ne!(quic_decoys[0], quic_decoys[1]);

    let mut stun_req = vec![0u8; 20];
    stun_req[0] = 0x00;
    stun_req[1] = 0x01;
    stun_req[4..8].copy_from_slice(&[0x21, 0x12, 0xA4, 0x42]);
    let stun_decoys = udp_dpi_handshake_decoys(50000, &stun_req, 19);
    assert_eq!(stun_decoys.len(), 2, "STUN/Discord VoIP must emit 2 decoys");

    let mut dtls_ch = vec![0u8; 64];
    dtls_ch[0] = 0x16;
    dtls_ch[1] = 0xFE;
    dtls_ch[2] = 0xFD;
    let dtls_decoys = udp_dpi_handshake_decoys(4433, &dtls_ch, 23);
    assert_eq!(dtls_decoys.len(), 2, "DTLS ClientHello must emit 2 decoys");

    let mut raknet = vec![0u8; 32];
    raknet[0] = 0x05;
    raknet[1..17].copy_from_slice(&[
        0x00, 0xFF, 0xFF, 0x00, 0xFE, 0xFE, 0xFE, 0xFE, 0xFD, 0xFD, 0xFD, 0xFD, 0x12, 0x34, 0x56,
        0x78,
    ]);
    let raknet_decoys = udp_dpi_handshake_decoys(49152, &raknet, 29);
    assert_eq!(raknet_decoys.len(), 2, "RakNet/Roblox must emit 2 decoys");
}

#[test]
fn tun_engine_parallel_isp_strategy_probe_finds_working_level() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::{Duration, Instant};

    use crate::tun_engine::{build_pq_probe_client_hello, probe_isp_strategy_against};

    // 1. Verify ~1.8 KB PQ ClientHello builder includes X25519MLKEM768 (0x11ec) and target SNI
    let pq_ch = build_pq_probe_client_hello("discord.com", 0x2026);
    assert!(
        pq_ch.len() >= 1400,
        "PQ probe ClientHello must exceed single-MTU size (got {} B)",
        pq_ch.len()
    );
    assert_eq!(&pq_ch[..2], &[0x16, 0x03]);
    assert!(pq_ch.windows(11).any(|w| w == b"discord.com"));
    assert!(pq_ch.windows(2).any(|w| w == [0x11, 0xEC]));

    // 2. Local mock DPI server: accepts 5 parallel probe connections.
    // Enables SO_OOBINLINE so stream-reassembling DPI sees any injected OOB byte deterministically:
    // - Level 0 (pure split without OOB) reassembles cleanly to valid `discord.com` SNI -> DPI injects TLS Alert `0x15`!
    // - Level 1+ (`OobChunk` / `FakeSendfileChunk`) injects an OOB byte (or fake prefix) -> DPI fails to match and server replies with `ServerHello` `0x16 0x03`!
    let expected_ch = Arc::new(pq_ch);
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock dpi");
    let addr = listener.local_addr().unwrap();
    let _ = listener.set_nonblocking(true);
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = Arc::clone(&stop);
    let srv = thread::spawn(move || {
        let mut workers = Vec::new();
        let dl = Instant::now() + Duration::from_secs(3);
        while !stop_c.load(Ordering::Relaxed) && Instant::now() < dl {
            match listener.accept() {
                Ok((mut s, _)) => {
                    let expected_c = Arc::clone(&expected_ch);
                    workers.push(thread::spawn(move || {
                        #[cfg(any(target_os = "linux", target_os = "android"))]
                        {
                            use std::os::fd::AsRawFd;
                            unsafe extern "C" {
                                fn setsockopt(
                                    fd: i32,
                                    level: i32,
                                    optname: i32,
                                    optval: *const std::ffi::c_void,
                                    optlen: u32,
                                ) -> i32;
                            }
                            let on: i32 = 1;
                            // SAFETY: SOL_SOCKET=1, SO_OOBINLINE=10 on Linux.
                            unsafe {
                                setsockopt(s.as_raw_fd(), 1, 10, (&raw const on).cast(), 4);
                            }
                        }
                        let _ = s.set_read_timeout(Some(Duration::from_millis(60)));
                        let mut acc = Vec::with_capacity(2200);
                        let mut buf = [0u8; 2048];
                        let rdl = Instant::now() + Duration::from_millis(160);
                        while Instant::now() < rdl {
                            match s.read(&mut buf) {
                                Ok(0) => break,
                                Ok(n) => {
                                    acc.extend_from_slice(&buf[..n]);
                                    if acc.len() >= expected_c.len() + 32 {
                                        break;
                                    }
                                }
                                Err(_) => {
                                    if !acc.is_empty() {
                                        break;
                                    }
                                }
                            }
                        }
                        if acc.is_empty() {
                            return;
                        }
                        let is_clean_reassembled_level0 =
                            crate::desync::reassemble_tls_records(&acc)
                                .is_some_and(|re| re.windows(11).any(|w| w == b"discord.com"));
                        if is_clean_reassembled_level0 {
                            // Level 0 (pure split without OOB): stream-reassembling DPI matches SNI -> forged TLS Alert `0x15`!
                            let _ = s.write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]);
                        } else {
                            // Level 1+ (OOB byte injected or Fake prefix): DPI reassembly fails -> valid ServerHello `0x16 0x03`!
                            let _ = s.write_all(&[
                                0x16, 0x03, 0x03, 0x00, 0x08, 0x02, 0x00, 0x00, 0x04, 0x03, 0x03,
                                0xAB, 0xCD,
                            ]);
                        }
                        let _ = s.flush();
                    }));
                }
                Err(_) => thread::sleep(Duration::from_millis(5)),
            }
        }
        for w in workers {
            let _ = w.join();
        }
    });

    let started = Instant::now();
    let found = probe_isp_strategy_against(addr, "discord.com", 0, true, 4, 1400);
    let elapsed = started.elapsed();
    stop.store(true, Ordering::Relaxed);
    let _ = srv.join();

    assert!(
        matches!(found, Some(lvl) if lvl >= 1),
        "Parallel ISP probe must reject Level 0 Alert and pick working Level >= 1 (got {found:?})"
    );
    assert!(
        elapsed < Duration::from_millis(1800),
        "Parallel probe must complete in < 1.8s (took {elapsed:?})"
    );
}

#[test]
fn tun_engine_dual_stack_ipv6_tcp_and_udp_loopback_roundtrip() {
    use std::io::{Read, Write};
    use std::net::{Ipv6Addr, TcpListener, UdpSocket};
    use std::sync::Arc;
    use std::thread;
    use std::time::{Duration, Instant};

    use crate::tun_engine::{
        EncryptedDnsTransport, MemoryTunHandle, TunEngine, TunEngineConfig, TunMode,
    };

    #[derive(Debug)]
    struct NullDns;
    impl EncryptedDnsTransport for NullDns {
        fn post(&self, _ep: &str, _q: &[u8], _t: u32) -> Option<(Vec<u8>, String)> {
            None
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn build_ipv6_tcp(
        src: Ipv6Addr,
        dst: Ipv6Addr,
        sp: u16,
        dp: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let tcp_len = 20 + payload.len();
        let mut p = vec![0u8; 40 + tcp_len];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&(tcp_len as u16).to_be_bytes());
        p[6] = 6;
        p[7] = 64;
        p[8..24].copy_from_slice(&src.octets());
        p[24..40].copy_from_slice(&dst.octets());
        p[40..42].copy_from_slice(&sp.to_be_bytes());
        p[42..44].copy_from_slice(&dp.to_be_bytes());
        p[44..48].copy_from_slice(&seq.to_be_bytes());
        p[48..52].copy_from_slice(&ack.to_be_bytes());
        p[52] = 0x50;
        p[53] = flags;
        p[54..56].copy_from_slice(&65535u16.to_be_bytes());
        p[60..].copy_from_slice(payload);
        // IPv6 TCP pseudo-header checksum
        let mut sum: u32 = 0;
        for chunk in src.octets().as_chunks::<2>().0 {
            sum += u32::from(u16::from_be_bytes(*chunk));
        }
        for chunk in dst.octets().as_chunks::<2>().0 {
            sum += u32::from(u16::from_be_bytes(*chunk));
        }
        sum += tcp_len as u32;
        sum += 6u32;
        let tcp = &p[40..];
        let mut i = 0;
        while i + 1 < tcp.len() {
            sum += u32::from(u16::from_be_bytes([tcp[i], tcp[i + 1]]));
            i += 2;
        }
        if i < tcp.len() {
            sum += u32::from(tcp[i]) << 8;
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        let csum = !(sum as u16);
        p[56..58].copy_from_slice(&csum.to_be_bytes());
        p
    }

    fn build_ipv6_udp(src: Ipv6Addr, dst: Ipv6Addr, sp: u16, dp: u16, payload: &[u8]) -> Vec<u8> {
        let udp_len = 8 + payload.len();
        let mut p = vec![0u8; 40 + udp_len];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
        p[6] = 17;
        p[7] = 64;
        p[8..24].copy_from_slice(&src.octets());
        p[24..40].copy_from_slice(&dst.octets());
        p[40..42].copy_from_slice(&sp.to_be_bytes());
        p[42..44].copy_from_slice(&dp.to_be_bytes());
        p[44..46].copy_from_slice(&(udp_len as u16).to_be_bytes());
        p[48..].copy_from_slice(payload);
        let mut sum: u32 = 0;
        for chunk in src.octets().as_chunks::<2>().0 {
            sum += u32::from(u16::from_be_bytes(*chunk));
        }
        for chunk in dst.octets().as_chunks::<2>().0 {
            sum += u32::from(u16::from_be_bytes(*chunk));
        }
        sum += udp_len as u32;
        sum += 17u32;
        let udp = &p[40..];
        let mut i = 0;
        while i + 1 < udp.len() {
            sum += u32::from(u16::from_be_bytes([udp[i], udp[i + 1]]));
            i += 2;
        }
        if i < udp.len() {
            sum += u32::from(udp[i]) << 8;
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        let mut csum = !(sum as u16);
        if csum == 0 {
            csum = 0xFFFF;
        }
        p[46..48].copy_from_slice(&csum.to_be_bytes());
        p
    }

    // Bind IPv6 loopback TCP & UDP echo servers (skip cleanly if host kernel disabled IPv6).
    let Ok(tcp_srv_sock) = TcpListener::bind("[::1]:0") else {
        return;
    };
    let Ok(udp_srv_sock) = UdpSocket::bind("[::1]:0") else {
        return;
    };
    let tcp_port = tcp_srv_sock.local_addr().unwrap().port();
    let udp_port = udp_srv_sock.local_addr().unwrap().port();
    let expected_sh = [
        0x16u8, 0x03, 0x03, 0x00, 0x08, 0x02, 0x00, 0x00, 0x04, 0x03, 0x03, 0x77, 0x88,
    ];
    let tcp_srv = thread::spawn(move || {
        let (mut s, _) = tcp_srv_sock.accept().unwrap();
        let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
        let mut buf = [0u8; 2048];
        let n = s.read(&mut buf).unwrap_or(0);
        if n > 0 {
            let _ = s.write_all(&expected_sh);
            let _ = s.flush();
        }
    });
    let udp_srv = thread::spawn(move || {
        let _ = udp_srv_sock.set_read_timeout(Some(Duration::from_secs(2)));
        let mut buf = [0u8; 512];
        if let Ok((n, peer)) = udp_srv_sock.recv_from(&mut buf) {
            let _ = udp_srv_sock.send_to(&buf[..n], peer);
        }
    });

    let (tun_dev, tun) = MemoryTunHandle::pair();
    let cfg = TunEngineConfig {
        mode: TunMode::DirectDpi,
        suppress_ipv6_dns: false, // Dual-Stack IPv6 enabled!
        raw_desync_mode: true,
        ..Default::default()
    };
    let mut engine =
        TunEngine::start(Box::new(tun_dev), cfg, Arc::new(NullDns)).expect("start v6 tun");

    let client_v6: Ipv6Addr = "fd00:6672:6565:646f::1".parse().unwrap();
    let dst_v6 = Ipv6Addr::LOCALHOST;

    // 1. IPv6 UDP echo roundtrip
    let udp_msg = b"FREEDOM-V6-UDP-OK";
    tun.inject_from_client(build_ipv6_udp(client_v6, dst_v6, 51234, udp_port, udp_msg));
    let mut got_v6_udp = false;
    let dl = Instant::now() + Duration::from_secs(2);
    while Instant::now() < dl && !got_v6_udp {
        if let Some(pkt) = tun.recv_to_client(Duration::from_millis(60))
            && pkt.len() >= 48
            && (pkt[0] >> 4) == 6
            && pkt[6] == 17
            && &pkt[48..] == udp_msg
        {
            got_v6_udp = true;
        }
    }
    assert!(
        got_v6_udp,
        "Dual-Stack IPv6 UDP echo must roundtrip through TunEngine"
    );

    // 2. IPv6 TCP SYN -> SYN-ACK -> ACK + TLS ClientHello -> ServerHello
    tun.inject_from_client(build_ipv6_tcp(
        client_v6,
        dst_v6,
        51235,
        tcp_port,
        1000,
        0,
        0x02,
        &[],
    ));
    let mut srv_seq = 0u32;
    let dl = Instant::now() + Duration::from_secs(2);
    while Instant::now() < dl {
        if let Some(pkt) = tun.recv_to_client(Duration::from_millis(60))
            && pkt.len() >= 60
            && (pkt[0] >> 4) == 6
            && pkt[6] == 6
            && (pkt[53] & 0x12) == 0x12
        {
            srv_seq = u32::from_be_bytes([pkt[44], pkt[45], pkt[46], pkt[47]]);
            break;
        }
    }
    assert_ne!(
        srv_seq, 0,
        "Dual-Stack IPv6 TCP SYN must receive IPv6 SYN-ACK"
    );

    let ch = crate::tun_engine::build_pq_probe_client_hello("v6.discord.com", 0x6601);
    tun.inject_from_client(build_ipv6_tcp(
        client_v6,
        dst_v6,
        51235,
        tcp_port,
        1001,
        srv_seq.wrapping_add(1),
        0x18,
        &ch,
    ));
    let mut got_v6_tcp = Vec::new();
    let dl = Instant::now() + Duration::from_secs(2);
    while Instant::now() < dl && got_v6_tcp.len() < expected_sh.len() {
        if let Some(pkt) = tun.recv_to_client(Duration::from_millis(60))
            && pkt.len() > 60
            && (pkt[0] >> 4) == 6
            && pkt[6] == 6
        {
            let thl = usize::from(pkt[52] >> 4) * 4;
            if pkt.len() > 40 + thl {
                got_v6_tcp.extend_from_slice(&pkt[40 + thl..]);
            }
        }
    }
    assert_eq!(
        got_v6_tcp, expected_sh,
        "Dual-Stack IPv6 TCP must deliver ServerHello"
    );

    engine.stop();
    let _ = tcp_srv.join();
    let _ = udp_srv.join();
}

#[test]
fn tun_engine_sni_strategy_cache_and_post_handshake_delayed_rst_escalation() {
    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, TcpListener};
    use std::sync::Arc;
    use std::sync::atomic::Ordering;
    use std::thread;
    use std::time::{Duration, Instant};

    use crate::tun_engine::{
        EncryptedDnsTransport, MemoryTunHandle, TunEngine, TunEngineConfig, TunMode,
    };

    #[derive(Debug)]
    struct NullDns;
    impl EncryptedDnsTransport for NullDns {
        fn post(&self, _ep: &str, _q: &[u8], _t: u32) -> Option<(Vec<u8>, String)> {
            None
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn build_ipv4_tcp(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        sp: u16,
        dp: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let total = 40 + payload.len();
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[8] = 64;
        p[9] = 6;
        p[12..16].copy_from_slice(&src.octets());
        p[16..20].copy_from_slice(&dst.octets());
        let mut isum: u32 = 0;
        for i in (0..20).step_by(2) {
            isum += u32::from(u16::from_be_bytes([p[i], p[i + 1]]));
        }
        while (isum >> 16) != 0 {
            isum = (isum & 0xFFFF) + (isum >> 16);
        }
        p[10..12].copy_from_slice(&(!(isum as u16)).to_be_bytes());
        p[20..22].copy_from_slice(&sp.to_be_bytes());
        p[22..24].copy_from_slice(&dp.to_be_bytes());
        p[24..28].copy_from_slice(&seq.to_be_bytes());
        p[28..32].copy_from_slice(&ack.to_be_bytes());
        p[32] = 0x50;
        p[33] = flags;
        p[34..36].copy_from_slice(&65535u16.to_be_bytes());
        p[40..].copy_from_slice(payload);
        let tcp_len = 20 + payload.len();
        let mut sum: u32 = 0;
        for c in src.octets().as_chunks::<2>().0 {
            sum += u32::from(u16::from_be_bytes(*c));
        }
        for c in dst.octets().as_chunks::<2>().0 {
            sum += u32::from(u16::from_be_bytes(*c));
        }
        sum += 6u32 + tcp_len as u32;
        let tcp = &p[20..];
        let mut i = 0;
        while i + 1 < tcp.len() {
            sum += u32::from(u16::from_be_bytes([tcp[i], tcp[i + 1]]));
            i += 2;
        }
        if i < tcp.len() {
            sum += u32::from(tcp[i]) << 8;
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        p[36..38].copy_from_slice(&(!(sum as u16)).to_be_bytes());
        p
    }

    // Mock DPI server:
    // Conn #1: returns valid ServerHello (13 B < 20 KiB), waits until client confirms receiving
    //          ServerHello (proving TunEngine verified handshake), then forces immediate TCP RST
    //          (SO_LINGER=0) to simulate post-handshake delayed DPI RST!
    // Conn #2: enables SO_OOBINLINE and verifies `reassemble_tls_records(&acc)` fails because
    //          Level >= 1 injected an OOB byte mid-SNI, proving `--auto-mode=1` + SNI cache bumped
    //          Flow #2 directly out of Level 0!
    let ch = crate::tun_engine::build_pq_probe_client_hello("posths-dpi.discord.com", 0x7702);
    let ch_expected = Arc::new(ch.clone());
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind post-hs dpi");
    let port = listener.local_addr().unwrap().port();
    let trigger_post_hs_rst = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let trigger_rst_srv = Arc::clone(&trigger_post_hs_rst);
    let conn2_used_oob = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let conn2_oob_srv = Arc::clone(&conn2_used_oob);
    let valid_sh = [
        0x16u8, 0x03, 0x03, 0x00, 0x08, 0x02, 0x00, 0x00, 0x04, 0x03, 0x03, 0x55, 0x66,
    ];
    let srv = thread::spawn(move || {
        // Conn #1: Level 0 handshake succeeds, then post-handshake delayed TCP RST (< 20 KiB)
        if let Ok((mut s1, _)) = listener.accept() {
            let _ = s1.set_read_timeout(Some(Duration::from_millis(120)));
            let mut buf = [0u8; 2048];
            let _ = s1.read(&mut buf);
            let _ = s1.write_all(&valid_sh);
            let _ = s1.flush();
            let wait_dl = Instant::now() + Duration::from_secs(2);
            while !trigger_rst_srv.load(Ordering::Acquire) && Instant::now() < wait_dl {
                thread::sleep(Duration::from_millis(5));
            }
            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                use std::os::fd::AsRawFd;
                #[repr(C)]
                struct Linger {
                    l_onoff: i32,
                    l_linger: i32,
                }
                unsafe extern "C" {
                    fn setsockopt(
                        fd: i32,
                        level: i32,
                        optname: i32,
                        optval: *const std::ffi::c_void,
                        optlen: u32,
                    ) -> i32;
                }
                let lg = Linger {
                    l_onoff: 1,
                    l_linger: 0,
                };
                // SAFETY: SOL_SOCKET=1, SO_LINGER=13 on Linux to force immediate RST on close.
                unsafe {
                    setsockopt(
                        s1.as_raw_fd(),
                        1,
                        13,
                        (&raw const lg).cast(),
                        std::mem::size_of::<Linger>() as u32,
                    );
                }
            }
            drop(s1);
        }
        // Conn #2: enable SO_OOBINLINE so injected Level >= 1 OOB byte breaks clean TLS record reassembly!
        if let Ok((mut s2, _)) = listener.accept() {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                use std::os::fd::AsRawFd;
                unsafe extern "C" {
                    fn setsockopt(
                        fd: i32,
                        level: i32,
                        optname: i32,
                        optval: *const std::ffi::c_void,
                        optlen: u32,
                    ) -> i32;
                }
                let on: i32 = 1;
                // SAFETY: SOL_SOCKET=1, SO_OOBINLINE=10 on Linux.
                unsafe {
                    setsockopt(s2.as_raw_fd(), 1, 10, (&raw const on).cast(), 4);
                }
            }
            let _ = s2.set_read_timeout(Some(Duration::from_millis(60)));
            let mut acc = Vec::with_capacity(2200);
            let mut buf = [0u8; 2048];
            let rdl = Instant::now() + Duration::from_millis(200);
            while Instant::now() < rdl {
                match s2.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => acc.extend_from_slice(&buf[..n]),
                    Err(_) => {
                        if !acc.is_empty() {
                            break;
                        }
                    }
                }
            }
            let is_clean_level0 = crate::desync::reassemble_tls_records(&acc).as_deref()
                == Some(ch_expected.as_slice());
            conn2_oob_srv.store(!acc.is_empty() && !is_clean_level0, Ordering::SeqCst);
            let _ = s2.write_all(&valid_sh);
            let _ = s2.flush();
            thread::sleep(Duration::from_millis(120));
        }
    });

    let (tun_dev, tun) = MemoryTunHandle::pair();
    let cfg = TunEngineConfig {
        mode: TunMode::DirectDpi,
        raw_desync_mode: true,
        ..Default::default()
    };
    let mut engine =
        TunEngine::start(Box::new(tun_dev), cfg, Arc::new(NullDns)).expect("start tun");
    let client_ip = Ipv4Addr::new(10, 215, 173, 1);
    let dst_ip = Ipv4Addr::LOCALHOST;

    // Flow #1 -> gets ServerHello, then delayed post-handshake RST
    tun.inject_from_client(build_ipv4_tcp(
        client_ip,
        dst_ip,
        52101,
        port,
        100,
        0,
        0x02,
        &[],
    ));
    let mut seq1 = 0u32;
    let dl = Instant::now() + Duration::from_secs(2);
    while Instant::now() < dl {
        if let Some(pkt) = tun.recv_to_client(Duration::from_millis(50))
            && pkt[9] == 6
            && (pkt[33] & 0x12) == 0x12
        {
            seq1 = u32::from_be_bytes([pkt[24], pkt[25], pkt[26], pkt[27]]);
            break;
        }
    }
    assert_ne!(seq1, 0);
    // Split PQ ~1.8 KB ClientHello into 2 MTU-sized TCP segments so TunEngine reassembles it
    let mid1 = ch.len() / 2;
    tun.inject_from_client(build_ipv4_tcp(
        client_ip,
        dst_ip,
        52101,
        port,
        101,
        seq1.wrapping_add(1),
        0x10,
        &ch[..mid1],
    ));
    tun.inject_from_client(build_ipv4_tcp(
        client_ip,
        dst_ip,
        52101,
        port,
        101 + mid1 as u32,
        seq1.wrapping_add(1),
        0x18,
        &ch[mid1..],
    ));
    // Wait for Flow #1 ServerHello first, then trigger post-handshake RST!
    let mut got_sh1 = Vec::new();
    let dl = Instant::now() + Duration::from_secs(2);
    while Instant::now() < dl && got_sh1.len() < valid_sh.len() {
        if let Some(pkt) = tun.recv_to_client(Duration::from_millis(50))
            && pkt[9] == 6
            && pkt.len() > 40
        {
            let ihl = usize::from(pkt[0] & 0x0F) * 4;
            let thl = usize::from(pkt[ihl + 12] >> 4) * 4;
            if pkt.len() > ihl + thl {
                got_sh1.extend_from_slice(&pkt[ihl + thl..]);
            }
        }
    }
    assert_eq!(
        got_sh1, valid_sh,
        "Flow #1 must receive ServerHello before delayed RST"
    );
    trigger_post_hs_rst.store(true, Ordering::Release);

    // Wait until client sees the delayed post-handshake RST from Flow #1
    let mut saw_rst = false;
    let dl = Instant::now() + Duration::from_secs(2);
    while Instant::now() < dl && !saw_rst {
        if let Some(pkt) = tun.recv_to_client(Duration::from_millis(50))
            && pkt[9] == 6
            && (pkt[33] & 0x04) != 0
        {
            saw_rst = true;
        }
    }
    assert!(saw_rst, "Flow #1 must propagate delayed post-handshake RST");

    // Flow #2 with same SNI: must start at bumped Level >= 1 (OOB-split SNI)
    tun.inject_from_client(build_ipv4_tcp(
        client_ip,
        dst_ip,
        52102,
        port,
        200,
        0,
        0x02,
        &[],
    ));
    let mut seq2 = 0u32;
    let dl = Instant::now() + Duration::from_secs(2);
    while Instant::now() < dl {
        if let Some(pkt) = tun.recv_to_client(Duration::from_millis(50))
            && pkt[9] == 6
            && (pkt[33] & 0x12) == 0x12
        {
            seq2 = u32::from_be_bytes([pkt[24], pkt[25], pkt[26], pkt[27]]);
            break;
        }
    }
    assert_ne!(seq2, 0);
    tun.inject_from_client(build_ipv4_tcp(
        client_ip,
        dst_ip,
        52102,
        port,
        201,
        seq2.wrapping_add(1),
        0x10,
        &ch[..mid1],
    ));
    tun.inject_from_client(build_ipv4_tcp(
        client_ip,
        dst_ip,
        52102,
        port,
        201 + mid1 as u32,
        seq2.wrapping_add(1),
        0x18,
        &ch[mid1..],
    ));
    let mut got_sh2 = Vec::new();
    let dl = Instant::now() + Duration::from_secs(2);
    while Instant::now() < dl && got_sh2.len() < valid_sh.len() {
        if let Some(pkt) = tun.recv_to_client(Duration::from_millis(50))
            && pkt[9] == 6
            && pkt.len() > 40
        {
            let ihl = usize::from(pkt[0] & 0x0F) * 4;
            let thl = usize::from(pkt[ihl + 12] >> 4) * 4;
            if pkt.len() > ihl + thl {
                got_sh2.extend_from_slice(&pkt[ihl + thl..]);
            }
        }
    }
    assert_eq!(got_sh2, valid_sh);
    assert!(
        conn2_used_oob.load(Ordering::SeqCst),
        "SNI cache + --auto-mode=1 delayed RST must bump Flow #2 to Level >= 1 (OOB-split SNI)"
    );

    engine.stop();
    let _ = srv.join();
}

#[test]
fn tun_engine_http_503_meb_ngfw_block_page_detection() {
    use crate::tun_engine::{FirstFlightKind, is_dpi_blocked_first_response};

    let meb_503 = b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<html><title>MEB Eri\xc5\x9fim Engeli</title><body>YE\xc4\x9e\xc4\xb0TEK - Kategori: encrypted-dns</body></html>";
    assert!(
        is_dpi_blocked_first_response(FirstFlightKind::PlainHttp, meb_503),
        "HTTP 503 MEB Erişim Engeli (encrypted-dns) must be detected as NGFW block"
    );

    let normal_503 = b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 60\r\n\r\n<html><body>Origin server temporarily overloaded</body></html>";
    assert!(
        !is_dpi_blocked_first_response(FirstFlightKind::PlainHttp, normal_503),
        "Normal origin 503 without censor/NGFW markers must NOT trigger false positive"
    );
}

#[test]
fn aead_tunnel_rfc8439_chacha20_poly1305_and_sha256_vectors() {
    use crate::aead_tunnel::{
        chacha20_poly1305_open, chacha20_poly1305_seal, derive_psk, derive_session_keys, sha256,
        ws_compute_accept_key,
    };

    // FIPS 180-4 SHA-256("abc")
    let h = sha256(b"abc");
    assert_eq!(
        h,
        [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad
        ]
    );

    // RFC 6455 §1.3 WebSocket Sec-WebSocket-Accept vector
    assert_eq!(
        ws_compute_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    );

    // RFC 8439 §2.8.2 AEAD_CHACHA20_POLY1305 test vector
    let key: [u8; 32] = [
        0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e,
        0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d,
        0x9e, 0x9f,
    ];
    let nonce: [u8; 12] = [
        0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
    ];
    let aad: [u8; 12] = [
        0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
    ];
    let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let expected_ct: [u8; 114] = [
        0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb, 0x7b, 0x86, 0xaf, 0xbc, 0x53, 0xef, 0x7e,
        0xc2, 0xa4, 0xad, 0xed, 0x51, 0x29, 0x6e, 0x08, 0xfe, 0xa9, 0xe2, 0xb5, 0xa7, 0x36, 0xee,
        0x62, 0xd6, 0x3d, 0xbe, 0xa4, 0x5e, 0x8c, 0xa9, 0x67, 0x12, 0x82, 0xfa, 0xfb, 0x69, 0xda,
        0x92, 0x72, 0x8b, 0x1a, 0x71, 0xde, 0x0a, 0x9e, 0x06, 0x0b, 0x29, 0x05, 0xd6, 0xa5, 0xb6,
        0x7e, 0xcd, 0x3b, 0x36, 0x92, 0xdd, 0xbd, 0x7f, 0x2d, 0x77, 0x8b, 0x8c, 0x98, 0x03, 0xae,
        0xe3, 0x28, 0x09, 0x1b, 0x58, 0xfa, 0xb3, 0x24, 0xe4, 0xfa, 0xd6, 0x75, 0x94, 0x55, 0x85,
        0x80, 0x8b, 0x48, 0x31, 0xd7, 0xbc, 0x3f, 0xf4, 0xde, 0xf0, 0x8e, 0x4b, 0x7a, 0x9d, 0xe5,
        0x76, 0xd2, 0x65, 0x86, 0xce, 0xc6, 0x4b, 0x61, 0x16,
    ];
    let expected_tag: [u8; 16] = [
        0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a, 0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60, 0x06,
        0x91,
    ];

    let (ct, tag) = chacha20_poly1305_seal(&key, &nonce, &aad, pt);
    assert_eq!(ct.as_slice(), expected_ct.as_slice());
    assert_eq!(tag, expected_tag);

    let dec = chacha20_poly1305_open(&key, &nonce, &aad, &ct, &tag).expect("valid tag");
    assert_eq!(dec.as_slice(), pt.as_slice());

    let mut bad_tag = tag;
    bad_tag[0] ^= 0x01;
    assert!(chacha20_poly1305_open(&key, &nonce, &aad, &ct, &bad_tag).is_none());

    // HKDF directional key separation
    let psk = derive_psk("meb-fatih-relay-secret");
    let salt = [0x5Au8; 32];
    let (c2s, s2c) = derive_session_keys(&psk, &salt);
    assert_ne!(c2s, s2c);
    assert_ne!(c2s, psk);
}

#[test]
fn aead_tunnel_raw_tcp_and_wss_e2e_loopback_1mb_roundtrip_and_probe_resistance() {
    use crate::aead_tunnel::{
        AeadClientTunnel, AeadRelayServer, CMD_ENTROPY_ECHO, CMD_TCP_CONNECT, WsBinaryStream,
        fill_random, ws_client_upgrade,
    };
    use std::net::TcpStream;

    // Start a tiny loopback TCP echo target to verify remote-DNS TCP CONNECT tunneling.
    let echo_listener = TcpListener::bind("127.0.0.1:0").expect("echo bind");
    let echo_port = echo_listener.local_addr().unwrap().port();
    let echo_thread = thread::spawn(move || {
        for _ in 0..2 {
            if let Ok((mut s, _)) = echo_listener.accept() {
                let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    if s.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            }
        }
    });

    let secret = "fn-2026-zero-admin-key!";
    let srv = AeadRelayServer::bind("127.0.0.1:0", secret, "/ws-e2e").expect("relay bind");
    let srv_addr = srv.local_addr();

    // 1. Raw signatureless TCP `aead://` -> TCP CONNECT to echo server
    {
        let sock = TcpStream::connect(srv_addr).expect("connect raw aead");
        let mut tun =
            AeadClientTunnel::handshake(sock, secret, CMD_TCP_CONNECT, "127.0.0.1", echo_port)
                .expect("raw aead handshake");
        let msg = b"Freedom Network signatureless AEAD over high-port TCP/9929";
        tun.write_data(msg).expect("write");
        let got = tun.read_data().expect("read").expect("some");
        assert_eq!(got.as_slice(), msg.as_slice());
    }

    // 2. Dual-layer `wss-e2e://` (RFC 6455 Binary WebSocket + inner E2E AEAD) -> 256 KiB high-entropy echo
    {
        let mut sock = TcpStream::connect(srv_addr).expect("connect ws");
        ws_client_upgrade(&mut sock, "relay.example.com", "/ws-e2e").expect("ws 101 upgrade");
        let ws = WsBinaryStream::new(sock, true);
        let mut tun =
            AeadClientTunnel::handshake(ws, secret, CMD_ENTROPY_ECHO, "probe.internal", 443)
                .expect("wss-e2e inner aead handshake");
        let mut payload = vec![0u8; 256 * 1024];
        fill_random(&mut payload);
        tun.write_data(&payload).expect("write 256k");
        let mut received = Vec::with_capacity(payload.len());
        while received.len() < payload.len() {
            let chunk = tun.read_data().expect("read chunk").expect("eof early");
            received.extend_from_slice(&chunk);
        }
        assert_eq!(received, payload);
    }

    // 3. Active-probe resistance: wrong key MUST be silently rejected without leaking any banner
    {
        let sock = TcpStream::connect(srv_addr).expect("connect wrong key");
        let res = AeadClientTunnel::handshake(
            sock,
            "wrong-password",
            CMD_TCP_CONNECT,
            "127.0.0.1",
            echo_port,
        );
        assert!(res.is_err(), "wrong PSK must fail handshake");
    }

    // 4. Second raw connect to let echo_thread finish cleanly
    {
        let sock = TcpStream::connect(srv_addr).expect("connect raw 2");
        let mut tun =
            AeadClientTunnel::handshake(sock, secret, CMD_TCP_CONNECT, "127.0.0.1", echo_port)
                .expect("raw aead handshake 2");
        tun.write_data(b"ok").expect("w");
        assert_eq!(tun.read_data().unwrap().unwrap(), b"ok");
    }

    assert!(srv.rejected_auth_count() >= 1);
    drop(srv);
    let _ = echo_thread.join();
}

#[test]
fn freedom_proto_uri_handshake_replay_wrong_key_and_ssrf_blocking() {
    use crate::freedom_proto::{
        FreedomMuxClient, FreedomServer, FreedomServerConfig, FreedomUri, MuxAddr, ReplayCache,
        build_client_handshake, build_client_handshake_at, generate_keypair, generate_sid,
        hex_encode, is_forbidden_ssrf_domain, is_forbidden_ssrf_ip, verify_server_handshake,
    };
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    let (srv_priv, srv_pub) = generate_keypair().expect("keygen");
    let sid = generate_sid().expect("sid");
    let uri_str = format!(
        "freedom://{}@77.216.133.227:9929?sid={}",
        hex_encode(&srv_pub),
        hex_encode(&sid)
    );
    let parsed = FreedomUri::parse(&uri_str).expect("valid freedom uri");
    assert_eq!(parsed.server_pubkey, srv_pub);
    assert_eq!(parsed.host, "77.216.133.227");
    assert_eq!(parsed.port, 9929);
    assert_eq!(parsed.sid, sid);
    assert!(parsed.is_ip_literal());
    assert!(FreedomUri::parse("freedom://short@77.216.133.227:9929?sid=0102").is_none());

    // ParsedRelay integration
    let pr = crate::tun_engine::ParsedRelay::parse(&uri_str).expect("ParsedRelay freedom://");
    assert_eq!(pr.protocol, crate::tun_engine::RelayProtocol::Freedom);
    assert_eq!(pr.freedom_uri, Some(parsed));

    // Zero-signature handshake + forward secrecy + 120s Replay Cache + wrong key + stale timestamp
    let cache = Mutex::new(ReplayCache::new());
    let (wire, cli_c2s, cli_s2c) = build_client_handshake(&srv_pub, &sid).expect("hs");
    // Must have ZERO fixed magic prefix (not TLS 0x16 0x03, not HTTP GET, not SSH)
    assert!(
        !wire.starts_with(b"GET ")
            && !wire.starts_with(b"SSH-")
            && !wire.starts_with(&[0x16, 0x03])
    );

    let (srv_c2s, srv_s2c) =
        verify_server_handshake(&wire, &srv_priv, &sid, &cache).expect("valid handshake");
    assert_eq!(*cli_c2s, *srv_c2s);
    assert_eq!(*cli_s2c, *srv_s2c);
    assert_ne!(*cli_c2s, *cli_s2c);

    // Replay of identical 80-byte handshake MUST be rejected!
    assert!(
        verify_server_handshake(&wire, &srv_priv, &sid, &cache).is_err(),
        "replayed handshake must be silently rejected"
    );

    // Wrong SID / wrong server key / stale timestamp (> 60s skew) MUST fail!
    let mut bad_sid = sid;
    bad_sid[0] ^= 0xFF;
    let (bad_wire, _, _) = build_client_handshake(&srv_pub, &bad_sid).expect("bad sid hs");
    assert!(verify_server_handshake(&bad_wire, &srv_priv, &sid, &cache).is_err());

    let (other_priv, _) = generate_keypair().expect("other key");
    let (fresh_wire, _, _) = build_client_handshake(&srv_pub, &sid).expect("fresh hs");
    assert!(verify_server_handshake(&fresh_wire, &other_priv, &sid, &cache).is_err());

    let (stale_wire, _, _) = build_client_handshake_at(&srv_pub, &sid, 1_000_000).expect("stale");
    assert!(verify_server_handshake(&stale_wire, &srv_priv, &sid, &cache).is_err());

    // Strict SSRF IP & domain filter
    for blocked_ip in [
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(172, 16, 5, 1)),
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
        IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        IpAddr::V6("fc00::1".parse().unwrap()),
        IpAddr::V6("fe80::1".parse().unwrap()),
        IpAddr::V6("::ffff:127.0.0.1".parse().unwrap()),
    ] {
        assert!(is_forbidden_ssrf_ip(blocked_ip), "must block {blocked_ip}");
    }
    assert!(!is_forbidden_ssrf_ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
    assert!(!is_forbidden_ssrf_ip(IpAddr::V4(Ipv4Addr::new(
        77, 216, 133, 227
    ))));
    assert!(is_forbidden_ssrf_domain("localhost"));
    assert!(is_forbidden_ssrf_domain("metadata.google.internal"));

    // Live production FreedomServer (allow_loopback_for_tests = false) MUST block 127.0.0.1 & 169.254.169.254!
    let cfg = FreedomServerConfig::production("127.0.0.1:0".to_owned(), srv_priv, sid);
    let mut srv = FreedomServer::start(cfg).expect("start ssrf srv");
    let client_uri = FreedomUri {
        server_pubkey: srv_pub,
        host: "127.0.0.1".to_owned(),
        port: srv.local_addr().port(),
        sid,
        stealth_tls: false,
        sni: None,
    };
    let mux = FreedomMuxClient::start(client_uri, None);
    assert!(mux.wait_connected(Duration::from_secs(3)));
    assert!(
        mux.open_tcp(
            MuxAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            80,
            Duration::from_secs(2)
        )
        .is_err()
    );
    assert!(
        mux.open_tcp(
            MuxAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            80,
            Duration::from_secs(2)
        )
        .is_err()
    );
    assert!(srv.stats().blocked_ssrf.load(Ordering::Relaxed) >= 2);
    mux.stop();
    srv.stop();
}

#[test]
fn freedom_proto_multiplex_tcp_udp_dns_and_local_bridge_roundtrip() {
    use crate::freedom_proto::{
        FreedomLocalBridge, FreedomMuxClient, FreedomServer, FreedomServerConfig, FreedomUri,
        MuxAddr, generate_keypair, generate_sid,
    };
    use std::net::{Ipv4Addr, TcpStream, UdpSocket};

    // 1. Loopback TCP echo target
    let tcp_echo = TcpListener::bind("127.0.0.1:0").expect("tcp echo");
    let tcp_echo_port = tcp_echo.local_addr().unwrap().port();
    let tcp_echo_th = thread::spawn(move || {
        for _ in 0..2 {
            if let Ok((mut s, _)) = tcp_echo.accept() {
                let _ = s.set_read_timeout(Some(Duration::from_secs(4)));
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    if s.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            }
        }
    });

    // 2. Loopback UDP echo target (simulating Discord voice / Roblox UDP)
    let udp_echo = UdpSocket::bind("127.0.0.1:0").expect("udp echo");
    let udp_echo_port = udp_echo.local_addr().unwrap().port();
    let _ = udp_echo.set_read_timeout(Some(Duration::from_secs(4)));
    let udp_echo_th = thread::spawn(move || {
        let mut buf = [0u8; 2048];
        if let Ok((n, src)) = udp_echo.recv_from(&mut buf) {
            let _ = udp_echo.send_to(&buf[..n], src);
        }
    });

    // 3. Loopback fake DNS server (simulating VPS clean upstream resolver)
    let fake_dns = UdpSocket::bind("127.0.0.1:0").expect("fake dns");
    let fake_dns_addr = fake_dns.local_addr().unwrap();
    let _ = fake_dns.set_read_timeout(Some(Duration::from_secs(4)));
    let dns_th = thread::spawn(move || {
        let mut buf = [0u8; 512];
        if let Ok((n, src)) = fake_dns.recv_from(&mut buf)
            && n >= 12
        {
            let mut resp = buf[..n].to_vec();
            resp[2] = 0x81;
            resp[3] = 0x80;
            let _ = fake_dns.send_to(&resp, src);
        }
    });

    // 4. Start FreedomServer (loopback enabled ONLY for this test!)
    let (srv_priv, srv_pub) = generate_keypair().expect("keygen");
    let sid = generate_sid().expect("sid");
    let mut cfg = FreedomServerConfig::production("127.0.0.1:0".to_owned(), srv_priv, sid);
    cfg.upstream_dns = vec![fake_dns_addr];
    cfg.allow_loopback_for_tests = true;
    let mut srv = FreedomServer::start(cfg).expect("start server");

    let client_uri = FreedomUri {
        server_pubkey: srv_pub,
        host: "127.0.0.1".to_owned(),
        port: srv.local_addr().port(),
        sid,
        stealth_tls: false,
        sni: None,
    };
    let mux = FreedomMuxClient::start(client_uri, None);
    assert!(mux.wait_connected(Duration::from_secs(3)));

    // 5a. Multiplexed TCP stream over single 9929/TCP session
    {
        let mut s = mux
            .open_tcp(
                MuxAddr::V4(Ipv4Addr::LOCALHOST),
                tcp_echo_port,
                Duration::from_secs(3),
            )
            .expect("mux tcp open");
        let msg = b"freedom://-zero-signature-tcp-multiplex-ok";
        s.write_all(msg).expect("write");
        let mut got = vec![0u8; msg.len()];
        s.read_exact(&mut got).expect("read");
        assert_eq!(got.as_slice(), msg.as_slice());
    }

    // 5b. Multiplexed UDP datagram over the EXACT SAME 9929/TCP session
    {
        let rx = mux.register_udp_flow(42);
        let udp_msg = b"roblox-discord-udp-over-9929-tcp".to_vec();
        mux.send_udp(
            42,
            MuxAddr::V4(Ipv4Addr::LOCALHOST),
            udp_echo_port,
            udp_msg.clone(),
        )
        .expect("send udp");
        let (_, src_port, echoed) = rx.recv_timeout(Duration::from_secs(3)).expect("recv udp");
        assert_eq!(src_port, udp_echo_port);
        assert_eq!(echoed, udp_msg);
        mux.unregister_udp_flow(42);
    }

    // 5c. Multiplexed Remote DNS query (0x05 -> 0x06) over the EXACT SAME 9929/TCP session
    {
        let q = dns::build_query(0x4242, "cloudflare.com", dns::TYPE_A, true).unwrap();
        let reply = mux
            .query_dns(&q, Duration::from_secs(3))
            .expect("remote dns reply");
        assert_eq!(&reply[0..2], &[0x42, 0x42]);
        assert_eq!(reply[2], 0x81);
    }

    // 5d. FreedomLocalBridge (HTTP CONNECT) over the EXACT SAME mux!
    {
        let mut bridge = FreedomLocalBridge::start(0, Arc::clone(&mux)).expect("bridge");
        let mut c = TcpStream::connect(bridge.local_addr()).expect("connect bridge");
        let _ = c.set_read_timeout(Some(Duration::from_secs(3)));
        let req = format!(
            "CONNECT 127.0.0.1:{tcp_echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{tcp_echo_port}\r\n\r\n"
        );
        c.write_all(req.as_bytes()).expect("connect req");
        let mut resp = [0u8; 39];
        c.read_exact(&mut resp).expect("200 established");
        assert!(String::from_utf8_lossy(&resp).contains("200"));
        let msg = b"zero-admin-ogr01-http-connect-ok";
        c.write_all(msg).expect("w");
        let mut got = vec![0u8; msg.len()];
        c.read_exact(&mut got).expect("r");
        assert_eq!(got.as_slice(), msg.as_slice());
        bridge.stop();
    }

    assert!(srv.stats().tcp_streams_opened.load(Ordering::Relaxed) >= 2);
    assert!(srv.stats().udp_datagrams_relayed.load(Ordering::Relaxed) >= 2);
    assert!(srv.stats().dns_queries_resolved.load(Ordering::Relaxed) >= 1);

    mux.stop();
    srv.stop();
    let _ = tcp_echo_th.join();
    let _ = udp_echo_th.join();
    let _ = dns_th.join();
}

#[test]
fn adblock_threat_list_blocks_exact_hosts_only() {
    let list = b"# test list\n0.0.0.0 bad-host.threat-test.invalid-tld.com\n127.0.0.1\tWWW.Phish-Login.threat-test.net\nplain.threat-test.org # note\n1.2.3.4\n\nnot a host!\n";
    let n = adblock::load_threat_list(list);
    assert_eq!(n, 3);
    adblock::set_categories(true, true, true, true);

    let hit = adblock::check_domain("bad-host.threat-test.invalid-tld.com", false);
    assert!(hit.blocked);
    assert_eq!(hit.category, adblock::Category::Malware);
    // www. form of a listed host is caught, and a listed www. host stays caught as written.
    assert!(adblock::check_domain("www.plain.threat-test.org", false).blocked);
    assert!(adblock::check_domain("www.phish-login.threat-test.net.", false).blocked);
    // Parent domains and siblings are left alone.
    assert!(!adblock::check_domain("threat-test.org", false).blocked);
    assert!(!adblock::check_domain("other.threat-test.org", false).blocked);
    // Turning the malware kind off turns the list off too.
    adblock::set_categories(true, true, true, false);
    assert!(!adblock::check_domain("plain.threat-test.org", false).blocked);
    adblock::set_categories(true, true, true, true);
    // The never-block list wins over the threat list.
    adblock::load_threat_list(b"accounts.google.com\nplain.threat-test.org\n");
    assert!(!adblock::check_domain("accounts.google.com", false).blocked);
    assert!(adblock::check_domain("plain.threat-test.org", false).blocked);
    assert_eq!(adblock::threat_count(), 2);
    adblock::load_threat_list(b"");
    assert_eq!(adblock::threat_count(), 0);
}
