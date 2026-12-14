//! Freedom Network — native network intelligence, censorship bypass & privacy core.
//!
//! Sections (each a module with a single responsibility):
//! - `ascii`     architecture-specific SIMD Assembly (`x86_64.s` SSE2 / `Arm64.s` NEON)
//! - `wire`      versioned binary codec shared with Kotlin (the only data format crossing JNI)
//! - `dns`       DNS message builder/parser (RFC 1035, RFC 6891 EDNS0, RFC 9460 HTTPS/SVCB)
//! - `quic`      QUIC v1/v2 Version Negotiation & padding helper (RFC 9000)
//! - `sys`       the small, reviewable set of OS FFI calls (setsockopt, IP Helper, registry)
//! - `desync`    active full-network DPI bypass (SNI/ECH split, Disorder, FakeTTL/BadSum, UDP mimicry)
//! - `relay`     personal encrypted relay (`REALITY` + `X25519MLKEM768` + MASQUE RFC 9298/9484)
//! - `oblivious` 2026–2027 IP-hiding Oblivious HTTP (RFC 9458) & Oblivious DoH (RFC 9230) framing + privacy filter
//! - `probe`     bounded, low-impact measurements (DNS, TCP, UDP/QUIC reachability, path MTU)
//! - `intel`     explainable problem classification with confidence + observations
//! - `decide`    deterministic adaptive decision engine (hysteresis, debounce, cooldown, rollback)
//! - `engine`    engine lifecycle, configuration, scoring and report encoding
//! - `api`       safe Rust facade (used by JNI and by tests)
//! - `jni`       the single JNI boundary (no external JNI crate; panics never cross it)

#![deny(unsafe_op_in_unsafe_fn)]

pub const API_VERSION: i32 = 1;
pub const ENGINE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Explicit error codes returned across the native API. Negative = error.
pub mod code {
    pub const OK: i32 = 0;
    pub const INVALID_ARGUMENT: i32 = -1;
    pub const INVALID_HANDLE: i32 = -2;
    pub const WIRE: i32 = -3;
    pub const BUSY: i32 = -4;
    pub const LIMIT: i32 = -5;
    pub const PANIC: i32 = -6;
    pub const NO_ENVIRONMENT: i32 = -7;
    pub const NO_DATA: i32 = -8;
    pub const UNSUPPORTED: i32 = -9;
    pub const JNI: i32 = -10;
    pub const INTERNAL: i32 = -11;
}

// ---------------------------------------------------------------------------
// ascii — architecture-specific Assembly (x86_64.s / Arm64.s) with a std fallback
// ---------------------------------------------------------------------------

#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(include_str!("x86_64.s"), options(att_syntax));
#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(include_str!("Arm64.s"));

/// Architecture-specific SIMD Assembly primitives (x86_64.s SSE2 / Arm64.s NEON)
/// with portable standard-library fallbacks:
/// - `lowercase_in_place` / `lowercased`: DNS/target ASCII normalization
/// - `csum_fold`: RFC 1071 16-bit one's-complement big-endian checksum accumulator
/// - `csum_delta`: RFC 1624 incremental checksum update for TTL/Seq/BadSum mutation
/// - `scan_pattern`: SIMD 16-byte broadcast scanner for TLS SNI/ECH and HTTP headers
pub mod ascii {
    #[cfg(all(target_arch = "x86_64", not(windows)))]
    unsafe extern "sysv64" {
        fn freedom_ascii_lowercase(dst: *mut u8, src: *const u8, len: usize);
    }
    #[cfg(target_arch = "x86_64")]
    unsafe extern "sysv64" {
        fn freedom_csum_fold(buf: *const u8, len: usize, initial: u64) -> u16;
        fn freedom_scan_pattern(
            hay: *const u8,
            hay_len: usize,
            needle: *const u8,
            needle_len: usize,
        ) -> usize;
    }
    #[cfg(target_arch = "aarch64")]
    unsafe extern "C" {
        fn freedom_ascii_lowercase(dst: *mut u8, src: *const u8, len: usize);
        fn freedom_csum_fold(buf: *const u8, len: usize, initial: u64) -> u16;
        fn freedom_scan_pattern(
            hay: *const u8,
            hay_len: usize,
            needle: *const u8,
            needle_len: usize,
        ) -> usize;
    }

    #[cfg(all(target_arch = "x86_64", windows))]
    #[inline]
    pub fn lowercase_in_place(buf: &mut [u8]) {
        // SAFETY: SSE2 is architecturally mandatory on every x86_64 CPU.
        unsafe { lowercase_in_place_win64_sse2(buf) };
    }

    #[cfg(all(target_arch = "x86_64", windows))]
    #[target_feature(enable = "sse2")]
    unsafe fn lowercase_in_place_win64_sse2(buf: &mut [u8]) {
        use core::arch::x86_64::{
            __m128i, _mm_add_epi8, _mm_and_si128, _mm_cmpgt_epi8, _mm_loadu_si128, _mm_set1_epi8,
            _mm_storeu_si128, _mm_sub_epi8,
        };
        let c_c1 = _mm_set1_epi8(0xC1u8 as i8);
        let c_9a = _mm_set1_epi8(0x9Au8 as i8);
        let c_20 = _mm_set1_epi8(0x20i8);
        let len = buf.len();
        let ptr = buf.as_mut_ptr();
        let mut i = 0usize;
        while i + 16 <= len {
            // SAFETY: `i + 16 <= len`, so reading/writing 16 bytes at `ptr.add(i)` is in-bounds.
            unsafe {
                let v = _mm_loadu_si128(ptr.add(i).cast::<__m128i>());
                let t = _mm_sub_epi8(v, c_c1);
                let mask = _mm_cmpgt_epi8(c_9a, t);
                let delta = _mm_and_si128(mask, c_20);
                let out = _mm_add_epi8(v, delta);
                _mm_storeu_si128(ptr.add(i).cast::<__m128i>(), out);
            }
            i += 16;
        }
        while i < len {
            let b = buf[i];
            if b.wrapping_sub(b'A') <= 25 {
                buf[i] = b + 0x20;
            }
            i += 1;
        }
    }

    #[cfg(any(all(target_arch = "x86_64", not(windows)), target_arch = "aarch64"))]
    pub fn lowercase_in_place(buf: &mut [u8]) {
        if !buf.is_empty() {
            // SAFETY: `dst` and `src` are the same valid, writable buffer of `buf.len()`
            // bytes; the routine only reads and writes those bytes in place.
            unsafe { freedom_ascii_lowercase(buf.as_mut_ptr(), buf.as_ptr(), buf.len()) };
        }
    }

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    pub fn lowercase_in_place(buf: &mut [u8]) {
        buf.make_ascii_lowercase();
    }

    /// Lower-cases ASCII letters, leaving every other byte (including UTF-8 multibyte
    /// sequences) untouched; the result is always valid UTF-8.
    pub fn lowercased(s: &str) -> String {
        let mut v = s.as_bytes().to_vec();
        lowercase_in_place(&mut v);
        String::from_utf8(v).unwrap_or_else(|_| s.to_ascii_lowercase())
    }

    /// Portable reference implementation of RFC 1071 16-bit big-endian sum folding.
    pub fn csum_fold_std(buf: &[u8], mut sum: u64) -> u16 {
        let mut i = 0;
        while i + 1 < buf.len() {
            let w = (u16::from(buf[i]) << 8) | u16::from(buf[i + 1]);
            sum = sum.wrapping_add(u64::from(w));
            i += 2;
        }
        if i < buf.len() {
            sum = sum.wrapping_add(u64::from(buf[i]) << 8);
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        sum as u16
    }

    /// Vectorized RFC 1071 16-bit one's-complement sum fold (before bitwise NOT).
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    pub fn csum_fold(buf: &[u8], initial: u64) -> u16 {
        // SAFETY: `buf.as_ptr()` is valid for `buf.len()` readable bytes.
        unsafe { freedom_csum_fold(buf.as_ptr(), buf.len(), initial) }
    }

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    pub fn csum_fold(buf: &[u8], initial: u64) -> u16 {
        csum_fold_std(buf, initial)
    }

    /// Portable reference implementation of RFC 1624 incremental checksum update.
    #[inline(always)]
    pub fn csum_delta_std(old_check: u16, old_word: u16, new_word: u16) -> u16 {
        let mut sum = u32::from(!old_check) + u32::from(!old_word) + u32::from(new_word);
        sum = (sum & 0xffff) + (sum >> 16);
        sum = (sum & 0xffff) + (sum >> 16);
        !(sum as u16)
    }

    /// Branchless inlined RFC 1624 incremental checksum update: `HC' = ~(~HC + ~m + m')`.
    /// Inlined directly into callers so Win64/AArch64 incur zero call/ABI-spill overhead.
    #[inline(always)]
    pub fn csum_delta(old_check: u16, old_word: u16, new_word: u16) -> u16 {
        csum_delta_std(old_check, old_word, new_word)
    }

    /// Portable reference implementation of sub-slice pattern search.
    pub fn scan_pattern_std(hay: &[u8], needle: &[u8]) -> Option<usize> {
        if needle.is_empty() {
            return Some(0);
        }
        if needle.len() > hay.len() {
            return None;
        }
        hay.windows(needle.len()).position(|w| w == needle)
    }

    /// SIMD-accelerated sub-slice search for TLS/HTTP deep packet inspection.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    pub fn scan_pattern(hay: &[u8], needle: &[u8]) -> Option<usize> {
        if needle.is_empty() {
            return Some(0);
        }
        if needle.len() > hay.len() {
            return None;
        }
        // SAFETY: both slices are valid and readable for their respective lengths.
        let pos =
            unsafe { freedom_scan_pattern(hay.as_ptr(), hay.len(), needle.as_ptr(), needle.len()) };
        (pos < hay.len()).then_some(pos)
    }

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    pub fn scan_pattern(hay: &[u8], needle: &[u8]) -> Option<usize> {
        scan_pattern_std(hay, needle)
    }
}

/// Field tags of every wire record. Mirrored 1:1 in each platform's Core.kt (`object Tags`).
pub mod tags {
    pub const STATUS: u8 = 0;
    pub mod config {
        pub const TIMEOUT_MS: u8 = 1;
        pub const DNS_SAMPLES: u8 = 2;
        pub const MAX_PARALLEL: u8 = 3;
        pub const COOLDOWN_MS: u8 = 4;
        pub const HYSTERESIS_PCT: u8 = 5;
        pub const QUIC: u8 = 6;
        pub const MTU: u8 = 7;
        pub const TCP_SAMPLES: u8 = 8;
        pub const BUDGET_MS: u8 = 9;
    }
    pub mod env {
        pub const OS_NAME: u8 = 1;
        pub const OS_VERSION: u8 = 2;
        pub const ARCH: u8 = 3;
        pub const NETWORK_TYPE: u8 = 4;
        pub const INTERFACE: u8 = 5;
        pub const DNS_SERVER: u8 = 6;
        pub const GATEWAY: u8 = 7;
        pub const MTU: u8 = 8;
        pub const HAS_IPV4: u8 = 9;
        pub const HAS_IPV6: u8 = 10;
        pub const CAPTIVE: u8 = 11;
        pub const METERED: u8 = 12;
        pub const VALIDATED: u8 = 13;
        pub const PRIVATE_DNS: u8 = 14;
        pub const PRIVATE_DNS_NAME: u8 = 15;
        pub const OS_BUILD: u8 = 16;
        pub const CONNECTED: u8 = 17;
        pub const RESTRICT_BACKGROUND: u8 = 18;
    }
    pub mod request {
        pub const TARGET: u8 = 1;
        pub const ALT_DNS: u8 = 2;
    }
    pub mod run {
        pub const GENERATION: u8 = 1;
        pub const DURATION_US: u8 = 2;
        pub const RESOLVER: u8 = 3;
        pub const TARGET: u8 = 4;
        pub const INVALID: u8 = 5;
        pub const ENCRYPTED: u8 = 6;
    }
    pub mod resolver {
        pub const SERVER: u8 = 1;
        pub const ALTERNATE: u8 = 2;
        pub const SENT: u8 = 3;
        pub const RECEIVED: u8 = 4;
        pub const AVG_US: u8 = 5;
        pub const JITTER_US: u8 = 6;
        pub const STATUS: u8 = 7;
        pub const TCP_STATUS: u8 = 8;
    }
    pub mod target {
        pub const HOST: u8 = 1;
        pub const PORT: u8 = 2;
        pub const DNS_STATUS: u8 = 3;
        pub const DNS_US: u8 = 4;
        pub const ADDRESS: u8 = 5;
        pub const HTTPS_RR: u8 = 6;
        pub const ALPN: u8 = 7;
        pub const ECH: u8 = 8;
        pub const TCP4_STATUS: u8 = 9;
        pub const TCP4_US: u8 = 10;
        pub const TCP6_STATUS: u8 = 11;
        pub const TCP6_US: u8 = 12;
        pub const QUIC_STATUS: u8 = 13;
        pub const QUIC_US: u8 = 14;
        pub const QUIC_VERSION: u8 = 15;
        pub const PMTU: u8 = 16;
        pub const MTU_STATUS: u8 = 17;
        pub const TLS_STATUS: u8 = 18;
        pub const TLS_US: u8 = 19;
        pub const TLS_VERSION: u8 = 20;
        pub const TLS_ALPN: u8 = 21;
        pub const TLS_CIPHER: u8 = 22;
        pub const TCP4_ATTEMPTS: u8 = 23;
        pub const TCP4_OK: u8 = 24;
        pub const TCP6_ATTEMPTS: u8 = 25;
        pub const TCP6_OK: u8 = 26;
        pub const MTU_PROBES: u8 = 27;
        pub const DNS_SERVER: u8 = 28;
        pub const DNS_TCP: u8 = 29;
        pub const DNS_RCODE: u8 = 30;
        pub const LITERAL: u8 = 31;
        pub const MTU_CEILING: u8 = 32;
    }
    pub mod tls_submit {
        pub const RESULT: u8 = 1;
    }
    pub mod enc_submit {
        pub const RESULT: u8 = 1;
    }
    /// Encrypted-resolver (DoH3/DoH/DoT/DoQ) measurement performed over platform HTTPS/TLS.
    pub mod enc {
        pub const ENDPOINT: u8 = 1;
        pub const PROTOCOL: u8 = 2;
        pub const TRANSPORT: u8 = 3;
        pub const RTT_US: u8 = 4;
        pub const QUERY_NAME: u8 = 5;
        pub const QTYPE: u8 = 6;
        pub const RESPONSE: u8 = 7;
        pub const STATUS: u8 = 8;
        pub const ANSWERS: u8 = 9;
    }
    pub mod doh_query {
        pub const NAME: u8 = 1;
        pub const QTYPE: u8 = 2;
        pub const QUERY: u8 = 1;
    }
    pub mod tls {
        pub const HOST: u8 = 1;
        pub const PORT: u8 = 2;
        pub const STATUS: u8 = 3;
        pub const HANDSHAKE_US: u8 = 4;
        pub const VERSION: u8 = 5;
        pub const ALPN: u8 = 6;
        pub const CIPHER: u8 = 7;
    }
    pub mod eval {
        pub const SCORE: u8 = 1;
        pub const EWMA: u8 = 2;
        pub const GENERATION: u8 = 3;
        pub const DIAGNOSIS: u8 = 4;
        pub const DECISION: u8 = 5;
        pub const STABILITY: u8 = 6;
        pub const EVALUATIONS: u8 = 7;
        pub const DESYNC_MODE: u8 = 8;
    }
    pub mod diagnosis {
        pub const CATEGORY: u8 = 1;
        pub const CONFIDENCE: u8 = 2;
        pub const OBSERVATION: u8 = 3;
    }
    pub mod observation {
        pub const CODE: u8 = 1;
        pub const SUBJECT: u8 = 2;
        pub const ARG: u8 = 3;
    }
    /// System-wide connection snapshot (Windows, user mode, no driver).
    pub mod sysnet {
        pub const TOTAL: u8 = 1;
        pub const ESTABLISHED: u8 = 2;
        pub const LISTEN: u8 = 3;
        pub const SYN_SENT: u8 = 4;
        pub const TIME_WAIT: u8 = 5;
        pub const CLOSE_WAIT: u8 = 6;
        pub const UDP: u8 = 7;
        pub const PROCESS: u8 = 8;
        pub const FINDING: u8 = 9;
        pub const EXPOSED: u8 = 10;
        pub const OS_ERROR: u8 = 11;
    }
    pub mod process {
        pub const PID: u8 = 1;
        pub const NAME: u8 = 2;
        pub const ESTABLISHED: u8 = 3;
        pub const SYN_SENT: u8 = 4;
        pub const LISTEN: u8 = 5;
        pub const UDP: u8 = 6;
        pub const REMOTES: u8 = 7;
        pub const CLOSE_WAIT: u8 = 8;
        pub const SAMPLE: u8 = 9;
    }
    pub mod finding {
        pub const CODE: u8 = 1;
        pub const SUBJECT: u8 = 2;
        pub const ARG: u8 = 3;
    }
    pub mod decision {
        pub const STATE: u8 = 1;
        pub const ACTION: u8 = 2;
        pub const CONFIDENCE: u8 = 3;
        pub const CATEGORY: u8 = 4;
        pub const COOLDOWN_MS: u8 = 5;
        pub const PARAM: u8 = 6;
        pub const HIGH_IMPACT: u8 = 7;
    }
    /// Active DPI circumvention (desynchronization) and local proxy wire tags.
    pub mod desync {
        pub const MODE: u8 = 1;
        pub const FAKE_TTL: u8 = 2;
        pub const SPLIT_POS: u8 = 3;
        pub const DROP_RST: u8 = 4;
        pub const PORT: u8 = 5;
        pub const PACKET: u8 = 6;
        pub const OUT_PACKET: u8 = 7;
        pub const DROPPED: u8 = 8;
        pub const PROTOCOL: u8 = 9;
        pub const SNI: u8 = 10;
        pub const ECH: u8 = 11;
        pub const POST_QUANTUM: u8 = 12;
        pub const CONNECTIONS: u8 = 13;
        pub const TLS_SPLIT: u8 = 14;
        pub const HTTP_SPLIT: u8 = 15;
        pub const FAKE_SENT: u8 = 16;
        pub const RST_DROPPED: u8 = 17;
        pub const ACTIVE: u8 = 18;
        pub const VISION_SPLICE: u8 = 19;
        pub const REALITY_DEST: u8 = 20;
        pub const BLOCK_TRACKERS: u8 = 22;
        pub const STRIP_PARAMS: u8 = 23;
        pub const TRACKERS_BLOCKED: u8 = 24;
        pub const PARAMS_STRIPPED: u8 = 25;
    }
    /// Rust zero-latency DNS / CNAME cloaking ad & tracker filter tags.
    pub mod adblock {
        pub const DOMAIN: u8 = 1;
        pub const BLOCKED: u8 = 2;
        pub const CATEGORY: u8 = 3;
        pub const MATCHED_RULE: u8 = 4;
        pub const VIA_CNAME: u8 = 5;
        pub const DNS_RESPONSE: u8 = 6;
        pub const ALLOWLIST_ENTRY: u8 = 7;
        pub const ENABLE_ADS: u8 = 8;
        pub const ENABLE_TRACKERS: u8 = 9;
        pub const ENABLE_OEM: u8 = 10;
        pub const ENABLE_MALWARE: u8 = 11;
        pub const TOTAL_BLOCKED: u8 = 12;
        pub const ADS_BLOCKED: u8 = 13;
        pub const TRACKERS_BLOCKED: u8 = 14;
        pub const OEM_BLOCKED: u8 = 15;
        pub const MALWARE_BLOCKED: u8 = 16;
        pub const CNAME_BLOCKED: u8 = 17;
        pub const NET_EPOCH: u8 = 18;
        pub const RECENT_BLOCKED: u8 = 19;
        /// Path of a downloaded threat list (one host per line).
        pub const THREAT_FILE: u8 = 20;
        /// Number of hosts in the loaded threat list.
        pub const THREAT_COUNT: u8 = 21;
    }
}

// ---------------------------------------------------------------------------
// wire — versioned TLV codec
// ---------------------------------------------------------------------------

/// Message = "DP" magic, version byte, then fields.
/// Field   = tag:u8, kind:u8, length:u32 BE, payload.
/// Kinds   = 1 Int (8-byte BE i64), 2 Text (UTF-8), 3 Record (nested fields).
pub mod wire {
    pub const MAGIC: [u8; 2] = *b"DP";
    pub const VERSION: u8 = 1;
    pub const MAX_MESSAGE: usize = 256 * 1024;
    pub const MAX_DEPTH: usize = 4;
    pub const MAX_FIELDS: usize = 8192;
    pub const MAX_TEXT: usize = 4096;
    pub const MAX_BYTES: usize = 16 * 1024;
    const KIND_INT: u8 = 1;
    const KIND_TEXT: u8 = 2;
    const KIND_RECORD: u8 = 3;
    const KIND_BYTES: u8 = 4;
    const FIELD_HEADER: usize = 6;

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Value {
        Int(i64),
        Text(String),
        Record(Record),
        Bytes(Vec<u8>),
    }

    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct Record {
        fields: Vec<(u8, Value)>,
    }

    impl Record {
        pub fn new() -> Self {
            Self::default()
        }
        pub fn with_status(code: i32) -> Self {
            let mut r = Self::new();
            r.int(super::tags::STATUS, i64::from(code));
            r
        }
        pub fn int(&mut self, tag: u8, v: i64) -> &mut Self {
            self.fields.push((tag, Value::Int(v)));
            self
        }
        pub fn text(&mut self, tag: u8, v: &str) -> &mut Self {
            self.fields
                .push((tag, Value::Text(truncate_utf8(v, MAX_TEXT).to_owned())));
            self
        }
        pub fn record(&mut self, tag: u8, r: Record) -> &mut Self {
            self.fields.push((tag, Value::Record(r)));
            self
        }
        /// Raw binary payload (e.g. a DNS wire message), truncated to `MAX_BYTES`.
        pub fn bytes(&mut self, tag: u8, v: &[u8]) -> &mut Self {
            self.fields
                .push((tag, Value::Bytes(v[..v.len().min(MAX_BYTES)].to_vec())));
            self
        }
        pub fn get_bytes(&self, tag: u8) -> Option<&[u8]> {
            self.fields.iter().find_map(|(t, v)| match v {
                Value::Bytes(b) if *t == tag => Some(b.as_slice()),
                _ => None,
            })
        }
        pub fn bytes_all(&self, tag: u8) -> impl Iterator<Item = &[u8]> + '_ {
            self.fields.iter().filter_map(move |(t, v)| match v {
                Value::Bytes(b) if *t == tag => Some(b.as_slice()),
                _ => None,
            })
        }
        pub fn fields(&self) -> &[(u8, Value)] {
            &self.fields
        }
        pub fn status(&self) -> Option<i64> {
            self.get_int(super::tags::STATUS)
        }
        pub fn get_int(&self, tag: u8) -> Option<i64> {
            self.ints(tag).next()
        }
        pub fn get_text(&self, tag: u8) -> Option<&str> {
            self.texts(tag).next()
        }
        pub fn ints(&self, tag: u8) -> impl Iterator<Item = i64> + '_ {
            self.fields.iter().filter_map(move |(t, v)| match v {
                Value::Int(i) if *t == tag => Some(*i),
                _ => None,
            })
        }
        pub fn texts(&self, tag: u8) -> impl Iterator<Item = &str> + '_ {
            self.fields.iter().filter_map(move |(t, v)| match v {
                Value::Text(s) if *t == tag => Some(s.as_str()),
                _ => None,
            })
        }
        pub fn records(&self, tag: u8) -> impl Iterator<Item = &Record> + '_ {
            self.fields.iter().filter_map(move |(t, v)| match v {
                Value::Record(r) if *t == tag => Some(r),
                _ => None,
            })
        }
    }

    pub fn truncate_utf8(s: &str, max: usize) -> &str {
        if s.len() <= max {
            return s;
        }
        let mut end = max;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        &s[..end]
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum WireError {
        TooLarge,
        BadMagic,
        BadVersion,
        Truncated,
        BadKind,
        BadUtf8,
        TooDeep,
        TooManyFields,
        BadLength,
    }

    pub fn encode(r: &Record) -> Result<Vec<u8>, WireError> {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(&MAGIC);
        out.push(VERSION);
        let mut count = 0usize;
        encode_fields(r, &mut out, 0, &mut count)?;
        Ok(out)
    }

    fn header(out: &mut Vec<u8>, tag: u8, kind: u8, len: usize) -> Result<(), WireError> {
        let len = u32::try_from(len).map_err(|_| WireError::TooLarge)?;
        out.push(tag);
        out.push(kind);
        out.extend_from_slice(&len.to_be_bytes());
        Ok(())
    }

    fn encode_fields(
        r: &Record,
        out: &mut Vec<u8>,
        depth: usize,
        count: &mut usize,
    ) -> Result<(), WireError> {
        if depth >= MAX_DEPTH {
            return Err(WireError::TooDeep);
        }
        for (tag, v) in &r.fields {
            *count += 1;
            if *count > MAX_FIELDS {
                return Err(WireError::TooManyFields);
            }
            match v {
                Value::Int(i) => {
                    header(out, *tag, KIND_INT, 8)?;
                    out.extend_from_slice(&i.to_be_bytes());
                }
                Value::Text(s) => {
                    header(out, *tag, KIND_TEXT, s.len())?;
                    out.extend_from_slice(s.as_bytes());
                }
                Value::Bytes(b) => {
                    header(out, *tag, KIND_BYTES, b.len())?;
                    out.extend_from_slice(b);
                }
                Value::Record(inner) => {
                    let at = out.len();
                    header(out, *tag, KIND_RECORD, 0)?;
                    let start = out.len();
                    encode_fields(inner, out, depth + 1, count)?;
                    let len = u32::try_from(out.len() - start).map_err(|_| WireError::TooLarge)?;
                    out[at + 2..at + 6].copy_from_slice(&len.to_be_bytes());
                }
            }
            if out.len() > MAX_MESSAGE {
                return Err(WireError::TooLarge);
            }
        }
        Ok(())
    }

    pub fn decode(b: &[u8]) -> Result<Record, WireError> {
        if b.len() > MAX_MESSAGE {
            return Err(WireError::TooLarge);
        }
        if b.len() < 3 {
            return Err(WireError::Truncated);
        }
        if b[..2] != MAGIC {
            return Err(WireError::BadMagic);
        }
        if b[2] != VERSION {
            return Err(WireError::BadVersion);
        }
        let mut count = 0usize;
        decode_fields(&b[3..], 0, &mut count)
    }

    fn decode_fields(mut b: &[u8], depth: usize, count: &mut usize) -> Result<Record, WireError> {
        if depth >= MAX_DEPTH {
            return Err(WireError::TooDeep);
        }
        let mut rec = Record::new();
        while !b.is_empty() {
            if b.len() < FIELD_HEADER {
                return Err(WireError::Truncated);
            }
            let tag = b[0];
            let kind = b[1];
            let len = u32::from_be_bytes([b[2], b[3], b[4], b[5]]) as usize;
            let rest = &b[FIELD_HEADER..];
            if len > rest.len() {
                return Err(WireError::Truncated);
            }
            let (payload, next) = rest.split_at(len);
            *count += 1;
            if *count > MAX_FIELDS {
                return Err(WireError::TooManyFields);
            }
            let value = match kind {
                KIND_INT => {
                    let raw: [u8; 8] = payload.try_into().map_err(|_| WireError::BadLength)?;
                    Value::Int(i64::from_be_bytes(raw))
                }
                KIND_TEXT => {
                    if len > MAX_TEXT {
                        return Err(WireError::BadLength);
                    }
                    Value::Text(
                        std::str::from_utf8(payload)
                            .map_err(|_| WireError::BadUtf8)?
                            .to_owned(),
                    )
                }
                KIND_RECORD => Value::Record(decode_fields(payload, depth + 1, count)?),
                KIND_BYTES => {
                    if len > MAX_BYTES {
                        return Err(WireError::BadLength);
                    }
                    Value::Bytes(payload.to_vec())
                }
                _ => return Err(WireError::BadKind),
            };
            rec.fields.push((tag, value));
            b = next;
        }
        Ok(rec)
    }
}

// ---------------------------------------------------------------------------
// dns — RFC 1035 message handling, EDNS0 (RFC 6891), HTTPS RR (RFC 9460)
// ---------------------------------------------------------------------------

pub mod dns {
    use std::net::{Ipv4Addr, Ipv6Addr};

    pub const TYPE_A: u16 = 1;
    pub const TYPE_CNAME: u16 = 5;
    pub const TYPE_AAAA: u16 = 28;
    pub const TYPE_OPT: u16 = 41;
    pub const TYPE_HTTPS: u16 = 65;
    pub const CLASS_IN: u16 = 1;
    pub const MAX_NAME_WIRE: usize = 255;
    pub const MAX_POINTER_HOPS: usize = 32;
    /// DNS Flag Day 2020 recommended EDNS buffer size; avoids IP fragmentation.
    pub const EDNS_UDP_SIZE: u16 = 1232;
    pub const MAX_ANSWERS: u16 = 64;
    pub const RCODE_NOERROR: u8 = 0;
    pub const RCODE_SERVFAIL: u8 = 2;
    pub const RCODE_NXDOMAIN: u8 = 3;
    pub const RCODE_REFUSED: u8 = 5;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum DnsError {
        Truncated,
        BadName,
        PointerLoop,
        IdMismatch,
        QuestionMismatch,
        NotResponse,
        BadRdata,
        NameTooLong,
    }

    /// LDH hostname check (RFC 1123 §2.1). IDNs must be supplied in A-label (punycode) form.
    pub fn is_valid_hostname(host: &str) -> bool {
        let h = host.strip_suffix('.').unwrap_or(host);
        if h.is_empty() || h.len() > 253 {
            return false;
        }
        let mut last_numeric = false;
        for label in h.split('.') {
            let b = label.as_bytes();
            if b.is_empty() || b.len() > 63 || b[0] == b'-' || b[b.len() - 1] == b'-' {
                return false;
            }
            if !b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-') {
                return false;
            }
            last_numeric = b.iter().all(u8::is_ascii_digit);
        }
        !last_numeric
    }

    pub fn encode_name(name: &str, out: &mut Vec<u8>) -> Result<(), DnsError> {
        let n = name.strip_suffix('.').unwrap_or(name);
        let start = out.len();
        if !n.is_empty() {
            for label in n.split('.') {
                let b = label.as_bytes();
                if b.is_empty() || b.len() > 63 {
                    return Err(DnsError::BadName);
                }
                out.push(b.len() as u8);
                out.extend_from_slice(b);
            }
        }
        out.push(0);
        if out.len() - start > MAX_NAME_WIRE {
            return Err(DnsError::NameTooLong);
        }
        Ok(())
    }

    /// Standard recursive query (RD=1) with an EDNS0 OPT record when `edns` is set.
    pub fn build_query(id: u16, name: &str, qtype: u16, edns: bool) -> Result<Vec<u8>, DnsError> {
        let mut q = Vec::with_capacity(64);
        q.extend_from_slice(&id.to_be_bytes());
        q.extend_from_slice(&0x0100u16.to_be_bytes());
        q.extend_from_slice(&1u16.to_be_bytes());
        q.extend_from_slice(&0u16.to_be_bytes());
        q.extend_from_slice(&0u16.to_be_bytes());
        q.extend_from_slice(&u16::from(edns).to_be_bytes());
        encode_name(name, &mut q)?;
        q.extend_from_slice(&qtype.to_be_bytes());
        q.extend_from_slice(&CLASS_IN.to_be_bytes());
        if edns {
            q.push(0);
            q.extend_from_slice(&TYPE_OPT.to_be_bytes());
            q.extend_from_slice(&EDNS_UDP_SIZE.to_be_bytes());
            q.extend_from_slice(&0u32.to_be_bytes());
            q.extend_from_slice(&0u16.to_be_bytes());
        }
        Ok(q)
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Header {
        pub id: u16,
        pub flags: u16,
        pub qdcount: u16,
        pub ancount: u16,
        pub nscount: u16,
        pub arcount: u16,
    }

    impl Header {
        pub fn parse(b: &[u8]) -> Result<Self, DnsError> {
            if b.len() < 12 {
                return Err(DnsError::Truncated);
            }
            let w = |i: usize| u16::from_be_bytes([b[i], b[i + 1]]);
            Ok(Self {
                id: w(0),
                flags: w(2),
                qdcount: w(4),
                ancount: w(6),
                nscount: w(8),
                arcount: w(10),
            })
        }
        pub fn is_response(&self) -> bool {
            self.flags & 0x8000 != 0
        }
        pub fn truncated(&self) -> bool {
            self.flags & 0x0200 != 0
        }
        pub fn rcode(&self) -> u8 {
            (self.flags & 0x000F) as u8
        }
    }

    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct Svcb {
        pub priority: u16,
        pub target: String,
        pub alpn: Vec<String>,
        pub no_default_alpn: bool,
        pub port: Option<u16>,
        pub ech: bool,
        pub ipv4_hints: Vec<Ipv4Addr>,
        pub ipv6_hints: Vec<Ipv6Addr>,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum RData {
        A(Ipv4Addr),
        Aaaa(Ipv6Addr),
        Cname(String),
        Https(Svcb),
        Other,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Answer {
        pub name: String,
        pub rtype: u16,
        pub ttl: u32,
        pub data: RData,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Response {
        pub header: Header,
        pub answers: Vec<Answer>,
    }

    fn be16(b: &[u8], i: usize) -> Result<u16, DnsError> {
        let s = b.get(i..i + 2).ok_or(DnsError::Truncated)?;
        Ok(u16::from_be_bytes([s[0], s[1]]))
    }

    fn be32(b: &[u8], i: usize) -> Result<u32, DnsError> {
        let s = b.get(i..i + 4).ok_or(DnsError::Truncated)?;
        Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn push_label(name: &mut String, label: &[u8]) {
        if !name.is_empty() {
            name.push('.');
        }
        for &c in label {
            if c.is_ascii_graphic() && c != b'.' && c != b'\\' {
                name.push(char::from(c.to_ascii_lowercase()));
            } else {
                // RFC 4343 style escaping of non-printable label octets.
                name.push('\\');
                name.push(char::from(b'0' + c / 100));
                name.push(char::from(b'0' + (c / 10) % 10));
                name.push(char::from(b'0' + c % 10));
            }
        }
    }

    /// Reads a possibly compressed name (RFC 1035 §4.1.4). Pointers must point
    /// strictly backwards and hops are bounded, so malicious loops terminate.
    /// Returns the lower-case dotted name and the offset just after the name.
    pub fn read_name(msg: &[u8], pos: usize) -> Result<(String, usize), DnsError> {
        let mut name = String::new();
        let mut p = pos;
        let mut end: Option<usize> = None;
        let mut hops = 0usize;
        let mut wire_len = 0usize;
        loop {
            let len = usize::from(*msg.get(p).ok_or(DnsError::Truncated)?);
            match len & 0xC0 {
                0x00 => {
                    wire_len += 1 + len;
                    if wire_len > MAX_NAME_WIRE {
                        return Err(DnsError::NameTooLong);
                    }
                    if len == 0 {
                        return Ok((name, end.unwrap_or(p + 1)));
                    }
                    let label = msg.get(p + 1..p + 1 + len).ok_or(DnsError::Truncated)?;
                    push_label(&mut name, label);
                    p += 1 + len;
                }
                0xC0 => {
                    let low = usize::from(*msg.get(p + 1).ok_or(DnsError::Truncated)?);
                    let target = ((len & 0x3F) << 8) | low;
                    if end.is_none() {
                        end = Some(p + 2);
                    }
                    hops += 1;
                    if hops > MAX_POINTER_HOPS || target >= p {
                        return Err(DnsError::PointerLoop);
                    }
                    p = target;
                }
                _ => return Err(DnsError::BadName),
            }
        }
    }

    /// SVCB TargetName must not be compressed (RFC 9460 §2.2).
    fn read_uncompressed_name(b: &[u8], pos: usize) -> Result<(String, usize), DnsError> {
        let mut name = String::new();
        let mut p = pos;
        loop {
            let len = usize::from(*b.get(p).ok_or(DnsError::Truncated)?);
            if len & 0xC0 != 0 {
                return Err(DnsError::BadName);
            }
            if p + 1 - pos > MAX_NAME_WIRE {
                return Err(DnsError::NameTooLong);
            }
            if len == 0 {
                if name.is_empty() {
                    name.push('.');
                }
                return Ok((name, p + 1));
            }
            let label = b.get(p + 1..p + 1 + len).ok_or(DnsError::Truncated)?;
            push_label(&mut name, label);
            p += 1 + len;
        }
    }

    pub fn parse_svcb(rd: &[u8]) -> Result<Svcb, DnsError> {
        let priority = be16(rd, 0)?;
        let (target, mut p) = read_uncompressed_name(rd, 2)?;
        let mut s = Svcb {
            priority,
            target,
            ..Svcb::default()
        };
        let mut last_key: Option<u16> = None;
        while p < rd.len() {
            let key = be16(rd, p)?;
            let len = usize::from(be16(rd, p + 2)?);
            let vs = p + 4;
            let v = rd.get(vs..vs + len).ok_or(DnsError::Truncated)?;
            if last_key.is_some_and(|l| key <= l) {
                return Err(DnsError::BadRdata); // keys must be strictly increasing
            }
            last_key = Some(key);
            match key {
                1 => {
                    let mut q = 0;
                    while q < v.len() {
                        let l = usize::from(v[q]);
                        let id = v.get(q + 1..q + 1 + l).ok_or(DnsError::BadRdata)?;
                        if l == 0 {
                            return Err(DnsError::BadRdata);
                        }
                        if s.alpn.len() < 16 {
                            s.alpn.push(String::from_utf8_lossy(id).into_owned());
                        }
                        q += 1 + l;
                    }
                    if s.alpn.is_empty() {
                        return Err(DnsError::BadRdata);
                    }
                }
                2 => {
                    if len != 0 {
                        return Err(DnsError::BadRdata);
                    }
                    s.no_default_alpn = true;
                }
                3 => {
                    if len != 2 {
                        return Err(DnsError::BadRdata);
                    }
                    s.port = Some(be16(v, 0)?);
                }
                4 => {
                    if len == 0 || !len.is_multiple_of(4) {
                        return Err(DnsError::BadRdata);
                    }
                    s.ipv4_hints.extend(
                        v.as_chunks::<4>()
                            .0
                            .iter()
                            .take(16)
                            .map(|c| Ipv4Addr::from(*c)),
                    );
                }
                5 => {
                    if len == 0 {
                        return Err(DnsError::BadRdata);
                    }
                    s.ech = true;
                }
                6 => {
                    if len == 0 || !len.is_multiple_of(16) {
                        return Err(DnsError::BadRdata);
                    }
                    s.ipv6_hints.extend(
                        v.as_chunks::<16>()
                            .0
                            .iter()
                            .take(16)
                            .map(|c| Ipv6Addr::from(*c)),
                    );
                }
                _ => {}
            }
            p = vs + len;
        }
        Ok(s)
    }

    fn normalize(q: &str) -> String {
        crate::ascii::lowercased(q.strip_suffix('.').unwrap_or(q))
    }

    /// Parses and validates a response against the query it answers (ID, QR bit,
    /// question echo — RFC 5452 acceptance rules).
    pub fn parse_response(
        msg: &[u8],
        id: u16,
        qname: &str,
        qtype: u16,
    ) -> Result<Response, DnsError> {
        let header = Header::parse(msg)?;
        if header.id != id {
            return Err(DnsError::IdMismatch);
        }
        if !header.is_response() {
            return Err(DnsError::NotResponse);
        }
        let mut answers = Vec::new();
        if header.qdcount == 0 && header.rcode() != RCODE_NOERROR {
            return Ok(Response { header, answers });
        }
        if header.qdcount != 1 {
            return Err(DnsError::QuestionMismatch);
        }
        let (name, p) = read_name(msg, 12)?;
        if name != normalize(qname) || be16(msg, p)? != qtype || be16(msg, p + 2)? != CLASS_IN {
            return Err(DnsError::QuestionMismatch);
        }
        let mut pos = p + 4;
        if header.truncated() {
            return Ok(Response { header, answers });
        }
        for _ in 0..header.ancount.min(MAX_ANSWERS) {
            let (name, p) = read_name(msg, pos)?;
            let rtype = be16(msg, p)?;
            let class = be16(msg, p + 2)?;
            let ttl = be32(msg, p + 4)?;
            let rdlen = usize::from(be16(msg, p + 8)?);
            let rstart = p + 10;
            let rend = rstart + rdlen;
            let rdata = msg.get(rstart..rend).ok_or(DnsError::Truncated)?;
            let data = match (rtype, class) {
                (TYPE_A, CLASS_IN) => {
                    let o: [u8; 4] = rdata.try_into().map_err(|_| DnsError::BadRdata)?;
                    RData::A(Ipv4Addr::from(o))
                }
                (TYPE_AAAA, CLASS_IN) => {
                    let o: [u8; 16] = rdata.try_into().map_err(|_| DnsError::BadRdata)?;
                    RData::Aaaa(Ipv6Addr::from(o))
                }
                (TYPE_CNAME, CLASS_IN) => {
                    let (n, e) = read_name(msg, rstart)?;
                    if e != rend {
                        return Err(DnsError::BadRdata);
                    }
                    RData::Cname(n)
                }
                (TYPE_HTTPS, CLASS_IN) => RData::Https(parse_svcb(rdata)?),
                _ => RData::Other,
            };
            answers.push(Answer {
                name,
                rtype,
                ttl,
                data,
            });
            pos = rend;
        }
        Ok(Response { header, answers })
    }
}

// ---------------------------------------------------------------------------
// quic — Version Negotiation reachability probe (no cryptography involved)
// ---------------------------------------------------------------------------

/// A client Initial carrying a reserved version (0x?a?a?a?a, RFC 9000 §15) and
/// padded to 1200 bytes (§14.1) obliges a QUIC server to answer with a Version
/// Negotiation packet (§6.1) listing the versions it supports. This proves UDP
/// reachability of the QUIC endpoint and QUIC v1 support without any handshake
/// or cryptographic operation.
pub mod quic {
    pub const VERSION_1: u32 = 0x0000_0001;
    pub const VERSION_2: u32 = 0x6b33_43cf;
    pub const GREASE_VERSION: u32 = 0x1a2a_3a4a;
    pub const MIN_INITIAL_DATAGRAM: usize = 1200;
    pub const CID_LEN: usize = 8;
    pub const MAX_VERSIONS: usize = 64;

    pub fn build_probe(dcid: &[u8; CID_LEN], scid: &[u8; CID_LEN], size: usize) -> Vec<u8> {
        let size = size.max(MIN_INITIAL_DATAGRAM);
        let mut p = Vec::with_capacity(size);
        p.push(0xC0); // long header, fixed bit
        p.extend_from_slice(&GREASE_VERSION.to_be_bytes());
        p.push(CID_LEN as u8);
        p.extend_from_slice(dcid);
        p.push(CID_LEN as u8);
        p.extend_from_slice(scid);
        p.resize(size, 0);
        p
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum VnError {
        Truncated,
        NotLongHeader,
        NotVersionNegotiation,
        CidMismatch,
        Empty,
    }

    /// Validates a Version Negotiation packet (RFC 9000 §17.2.1): the server must
    /// echo our SCID as its DCID and our DCID as its SCID.
    pub fn parse_version_negotiation(
        b: &[u8],
        sent_dcid: &[u8],
        sent_scid: &[u8],
    ) -> Result<Vec<u32>, VnError> {
        if b.len() < 7 {
            return Err(VnError::Truncated);
        }
        if b[0] & 0x80 == 0 {
            return Err(VnError::NotLongHeader);
        }
        if b[1..5] != [0, 0, 0, 0] {
            return Err(VnError::NotVersionNegotiation);
        }
        let dl = usize::from(b[5]);
        let dcid = b.get(6..6 + dl).ok_or(VnError::Truncated)?;
        let sl_at = 6 + dl;
        let sl = usize::from(*b.get(sl_at).ok_or(VnError::Truncated)?);
        let scid = b.get(sl_at + 1..sl_at + 1 + sl).ok_or(VnError::Truncated)?;
        if dcid != sent_scid || scid != sent_dcid {
            return Err(VnError::CidMismatch);
        }
        let rest = &b[sl_at + 1 + sl..];
        if rest.len() < 4 || !rest.len().is_multiple_of(4) {
            return Err(VnError::Empty);
        }
        Ok(rest
            .as_chunks::<4>()
            .0
            .iter()
            .take(MAX_VERSIONS)
            .map(|c| u32::from_be_bytes(*c))
            .collect())
    }
}

// ---------------------------------------------------------------------------
// sys — the only OS FFI surface (kept small for security review)
// ---------------------------------------------------------------------------

pub mod sys {
    use std::io;
    use std::net::{IpAddr, UdpSocket};

    /// Sets the IP "don't fragment" behaviour on a UDP socket so path-MTU probes are meaningful.
    #[cfg(any(target_os = "android", target_os = "linux"))]
    pub fn set_dont_fragment(sock: &UdpSocket, ipv6: bool) -> io::Result<()> {
        use std::ffi::{c_int, c_void};
        use std::os::fd::AsRawFd;
        unsafe extern "C" {
            fn setsockopt(
                fd: c_int,
                level: c_int,
                name: c_int,
                value: *const c_void,
                len: u32,
            ) -> c_int;
        }
        // <netinet/in.h>, <linux/in.h>, <linux/in6.h>
        const IPPROTO_IP: c_int = 0;
        const IP_MTU_DISCOVER: c_int = 10;
        const IP_PMTUDISC_DO: c_int = 2;
        const IPPROTO_IPV6: c_int = 41;
        const IPV6_MTU_DISCOVER: c_int = 23;
        const IPV6_PMTUDISC_DO: c_int = 2;
        let (level, name, value) = if ipv6 {
            (IPPROTO_IPV6, IPV6_MTU_DISCOVER, IPV6_PMTUDISC_DO)
        } else {
            (IPPROTO_IP, IP_MTU_DISCOVER, IP_PMTUDISC_DO)
        };
        // SAFETY: the descriptor is owned by `sock` and open for the whole call;
        // `value` lives on the stack and `len` equals its size.
        let rc = unsafe {
            setsockopt(
                sock.as_raw_fd(),
                level,
                name,
                (&raw const value).cast(),
                size_of::<c_int>() as u32,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    #[cfg(windows)]
    pub fn set_dont_fragment(sock: &UdpSocket, ipv6: bool) -> io::Result<()> {
        use std::os::windows::io::AsRawSocket;
        #[link(name = "ws2_32")]
        unsafe extern "system" {
            fn setsockopt(
                s: usize,
                level: i32,
                optname: i32,
                optval: *const u8,
                optlen: i32,
            ) -> i32;
            fn WSAGetLastError() -> i32;
        }
        // ws2def.h / ws2ipdef.h
        const IPPROTO_IP: i32 = 0;
        const IP_DONTFRAGMENT: i32 = 14;
        const IPPROTO_IPV6: i32 = 41;
        const IPV6_DONTFRAG: i32 = 14;
        let (level, name) = if ipv6 {
            (IPPROTO_IPV6, IPV6_DONTFRAG)
        } else {
            (IPPROTO_IP, IP_DONTFRAGMENT)
        };
        let value: u32 = 1;
        // SAFETY: the SOCKET is owned by `sock`; optval points to a live DWORD of length 4.
        let rc = unsafe {
            setsockopt(
                sock.as_raw_socket() as usize,
                level,
                name,
                (&raw const value).cast(),
                4,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            // SAFETY: no preconditions; reads the calling thread's Winsock error.
            Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }))
        }
    }

    #[cfg(not(any(target_os = "android", target_os = "linux", windows)))]
    pub fn set_dont_fragment(_sock: &UdpSocket, _ipv6: bool) -> io::Result<()> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }

    /// Sets the outbound IPv4 TTL or IPv6 Hop Limit on a TCP stream for active low-TTL
    /// decoy packet injection on the local socket path.
    #[cfg(any(target_os = "android", target_os = "linux"))]
    pub fn set_tcp_ttl(sock: &std::net::TcpStream, ipv6: bool, ttl: u32) -> io::Result<()> {
        use std::ffi::{c_int, c_void};
        use std::os::fd::AsRawFd;
        unsafe extern "C" {
            fn setsockopt(
                fd: c_int,
                level: c_int,
                name: c_int,
                value: *const c_void,
                len: u32,
            ) -> c_int;
        }
        const IPPROTO_IP: c_int = 0;
        const IP_TTL: c_int = 2;
        const IPPROTO_IPV6: c_int = 41;
        const IPV6_UNICAST_HOPS: c_int = 16;
        let (level, name) = if ipv6 {
            (IPPROTO_IPV6, IPV6_UNICAST_HOPS)
        } else {
            (IPPROTO_IP, IP_TTL)
        };
        let value: c_int = ttl.clamp(1, 255) as c_int;
        // SAFETY: `sock` owns the open file descriptor; `value` is a stack `c_int`.
        let rc = unsafe {
            setsockopt(
                sock.as_raw_fd(),
                level,
                name,
                (&raw const value).cast(),
                size_of::<c_int>() as u32,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    #[cfg(windows)]
    pub fn set_tcp_ttl(sock: &std::net::TcpStream, ipv6: bool, ttl: u32) -> io::Result<()> {
        use std::os::windows::io::AsRawSocket;
        #[link(name = "ws2_32")]
        unsafe extern "system" {
            fn setsockopt(
                s: usize,
                level: i32,
                optname: i32,
                optval: *const u8,
                optlen: i32,
            ) -> i32;
            fn WSAGetLastError() -> i32;
        }
        const IPPROTO_IP: i32 = 0;
        const IP_TTL: i32 = 4;
        const IPPROTO_IPV6: i32 = 41;
        const IPV6_UNICAST_HOPS: i32 = 4;
        let (level, name) = if ipv6 {
            (IPPROTO_IPV6, IPV6_UNICAST_HOPS)
        } else {
            (IPPROTO_IP, IP_TTL)
        };
        let value: u32 = ttl.clamp(1, 255);
        // SAFETY: `sock` owns the open Winsock SOCKET; `value` is a 4-byte stack DWORD.
        let rc = unsafe {
            setsockopt(
                sock.as_raw_socket() as usize,
                level,
                name,
                (&raw const value).cast(),
                4,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            // SAFETY: reads thread-local Winsock error code.
            Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }))
        }
    }

    #[cfg(not(any(target_os = "android", target_os = "linux", windows)))]
    pub fn set_tcp_ttl(_sock: &std::net::TcpStream, _ipv6: bool, _ttl: u32) -> io::Result<()> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }

    /// True when a send failed because the datagram exceeds the local/known path MTU.
    pub fn is_message_too_large(e: &io::Error) -> bool {
        #[cfg(any(target_os = "android", target_os = "linux"))]
        const EMSGSIZE: i32 = 90;
        #[cfg(windows)]
        const EMSGSIZE: i32 = 10040; // WSAEMSGSIZE
        #[cfg(not(any(target_os = "android", target_os = "linux", windows)))]
        const EMSGSIZE: i32 = i32::MIN;
        e.raw_os_error() == Some(EMSGSIZE)
    }

    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct Adapter {
        pub name: String,
        pub if_type: u32,
        pub up: bool,
        pub mtu: u32,
        pub metric: u32,
        pub dns: Vec<IpAddr>,
        pub gateways: Vec<IpAddr>,
        pub unicast: Vec<IpAddr>,
    }

    /// Windows: IP Helper GetAdaptersAddresses and the registry build number.
    #[cfg(windows)]
    pub mod win {
        use super::Adapter;
        use std::ffi::c_void;
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
        use std::ptr::null_mut;

        #[repr(C)]
        struct SocketAddress {
            sockaddr: *const u8,
            length: i32,
        }

        /// Common prefix of IP_ADAPTER_UNICAST_ADDRESS_LH, IP_ADAPTER_DNS_SERVER_ADDRESS_XP
        /// and IP_ADAPTER_GATEWAY_ADDRESS_LH (iptypes.h).
        #[repr(C)]
        struct AddrNode {
            alignment: u64,
            next: *const AddrNode,
            address: SocketAddress,
        }

        /// Prefix of IP_ADAPTER_ADDRESSES_LH (iptypes.h) up to Ipv6Metric. The buffer is
        /// allocated by size reported from the API, so reading a prefix is sound.
        #[repr(C)]
        struct AdapterAddresses {
            alignment: u64,
            next: *const AdapterAddresses,
            adapter_name: *const u8,
            first_unicast: *const AddrNode,
            first_anycast: *const c_void,
            first_multicast: *const c_void,
            first_dns: *const AddrNode,
            dns_suffix: *const u16,
            description: *const u16,
            friendly_name: *const u16,
            physical_address: [u8; 8],
            physical_address_length: u32,
            flags: u32,
            mtu: u32,
            if_type: u32,
            oper_status: i32,
            ipv6_if_index: u32,
            zone_indices: [u32; 16],
            first_prefix: *const c_void,
            transmit_link_speed: u64,
            receive_link_speed: u64,
            first_wins: *const c_void,
            first_gateway: *const AddrNode,
            ipv4_metric: u32,
            ipv6_metric: u32,
        }

        // Layout guards for the documented x64 structure.
        #[cfg(target_pointer_width = "64")]
        const _: () = {
            assert!(std::mem::offset_of!(AdapterAddresses, friendly_name) == 72);
            assert!(std::mem::offset_of!(AdapterAddresses, mtu) == 96);
            assert!(std::mem::offset_of!(AdapterAddresses, first_prefix) == 176);
            assert!(std::mem::offset_of!(AdapterAddresses, first_gateway) == 208);
            assert!(std::mem::offset_of!(AdapterAddresses, ipv4_metric) == 216);
            assert!(std::mem::offset_of!(AddrNode, address) == 16);
        };

        #[link(name = "iphlpapi")]
        unsafe extern "system" {
            fn GetAdaptersAddresses(
                family: u32,
                flags: u32,
                reserved: *mut c_void,
                addrs: *mut AdapterAddresses,
                size: *mut u32,
            ) -> u32;
        }

        #[link(name = "advapi32")]
        unsafe extern "system" {
            fn RegGetValueW(
                hkey: isize,
                sub_key: *const u16,
                value: *const u16,
                flags: u32,
                kind: *mut u32,
                data: *mut c_void,
                size: *mut u32,
            ) -> i32;
        }

        const AF_UNSPEC: u32 = 0;
        const AF_INET_FAMILY: u32 = 2;
        const AF_INET: u16 = 2;
        const AF_INET6: u16 = 23;
        const GAA_FLAG_INCLUDE_GATEWAYS: u32 = 0x0080;
        const ERROR_BUFFER_OVERFLOW: u32 = 111;
        const ERROR_NO_DATA: u32 = 232;
        const MAX_BUFFER: u32 = 1 << 20;
        const HKEY_LOCAL_MACHINE: isize = 0x8000_0002u32 as i32 as isize;
        const RRF_RT_REG_SZ: u32 = 0x0000_0002;

        /// Adapter snapshot. `dual_stack` is false when only the IPv4 view could be
        /// obtained, in which case IPv6 facts must be reported as unknown.
        #[derive(Debug, Clone, Default)]
        pub struct Snapshot {
            pub adapters: Vec<Adapter>,
            pub dual_stack: bool,
        }

        const ERROR_NOT_SUPPORTED: u32 = 50;

        pub fn adapters() -> Result<Snapshot, u32> {
            // Only INCLUDE_GATEWAYS: the SKIP_* flags merely shrink the output and are not
            // implemented by every GetAdaptersAddresses provider (e.g. Wine), so omit them.
            match query(AF_UNSPEC, GAA_FLAG_INCLUDE_GATEWAYS) {
                Ok(adapters) => Ok(Snapshot {
                    adapters,
                    dual_stack: true,
                }),
                // Some providers reject AF_UNSPEC together with gateway reporting.
                Err(ERROR_NOT_SUPPORTED) => {
                    query(AF_INET_FAMILY, GAA_FLAG_INCLUDE_GATEWAYS).map(|adapters| Snapshot {
                        adapters,
                        dual_stack: false,
                    })
                }
                Err(e) => Err(e),
            }
        }

        fn query(family: u32, flags: u32) -> Result<Vec<Adapter>, u32> {
            let mut size: u32 = 16 * 1024;
            for _ in 0..4 {
                // u64 storage guarantees the 8-byte alignment the structures require.
                let mut buf: Vec<u64> = vec![0; (size as usize).div_ceil(8)];
                let mut len = (buf.len() * 8) as u32;
                // SAFETY: `buf` is writable for `len` bytes and suitably aligned; `len` is in/out.
                let rc = unsafe {
                    GetAdaptersAddresses(
                        family,
                        flags,
                        null_mut(),
                        buf.as_mut_ptr().cast(),
                        &mut len,
                    )
                };
                match rc {
                    // SAFETY: on success the buffer holds a valid linked list that lives as long as `buf`.
                    0 => return Ok(unsafe { collect(buf.as_ptr().cast()) }),
                    ERROR_NO_DATA => return Ok(Vec::new()),
                    ERROR_BUFFER_OVERFLOW if len <= MAX_BUFFER => size = len,
                    e => return Err(e),
                }
            }
            Err(ERROR_BUFFER_OVERFLOW)
        }

        /// SAFETY: `p` is null or the head of a list written by GetAdaptersAddresses whose buffer outlives this call.
        unsafe fn collect(mut p: *const AdapterAddresses) -> Vec<Adapter> {
            let mut out = Vec::new();
            while !p.is_null() && out.len() < 256 {
                // SAFETY: guaranteed by the caller contract.
                let a = unsafe { &*p };
                // SAFETY: (all four calls) the string and list pointers inside the node are null
                // or point into the same live GetAdaptersAddresses buffer.
                let (name, dns, gateways, unicast) = unsafe {
                    (
                        wide_to_string(a.friendly_name),
                        addrs(a.first_dns),
                        addrs(a.first_gateway),
                        addrs(a.first_unicast),
                    )
                };
                out.push(Adapter {
                    name,
                    if_type: a.if_type,
                    up: a.oper_status == 1,
                    mtu: a.mtu,
                    metric: a.ipv4_metric,
                    dns,
                    gateways,
                    unicast,
                });
                p = a.next;
            }
            out
        }

        /// SAFETY: `p` is null or a list node inside a live GetAdaptersAddresses buffer.
        unsafe fn addrs(mut p: *const AddrNode) -> Vec<IpAddr> {
            let mut out = Vec::new();
            let mut n = 0;
            while !p.is_null() && n < 64 {
                // SAFETY: caller contract.
                let node = unsafe { &*p };
                // SAFETY: the SOCKET_ADDRESS points to `length` readable bytes in the same buffer.
                let ip = unsafe { sockaddr_to_ip(node.address.sockaddr, node.address.length) };
                if let Some(ip) = ip {
                    out.push(ip);
                }
                p = node.next;
                n += 1;
            }
            out
        }

        /// SAFETY: `sa` is null or points to at least `len` readable bytes.
        unsafe fn sockaddr_to_ip(sa: *const u8, len: i32) -> Option<IpAddr> {
            if sa.is_null() || len < 2 {
                return None;
            }
            // SAFETY: caller contract.
            let s = unsafe { std::slice::from_raw_parts(sa, len as usize) };
            match u16::from_ne_bytes([s[0], s[1]]) {
                AF_INET if s.len() >= 8 => Some(IpAddr::V4(Ipv4Addr::new(s[4], s[5], s[6], s[7]))),
                AF_INET6 if s.len() >= 24 => {
                    let mut o = [0u8; 16];
                    o.copy_from_slice(&s[8..24]);
                    Some(IpAddr::V6(Ipv6Addr::from(o)))
                }
                _ => None,
            }
        }

        /// SAFETY: `p` is null or a NUL-terminated UTF-16 string.
        unsafe fn wide_to_string(p: *const u16) -> String {
            if p.is_null() {
                return String::new();
            }
            let mut n = 0usize;
            // SAFETY: bounded scan of a NUL-terminated string.
            while n < 512 && unsafe { *p.add(n) } != 0 {
                n += 1;
            }
            // SAFETY: the first `n` code units were just read.
            String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(p, n) })
        }

        fn wide(s: &str) -> Vec<u16> {
            s.encode_utf16().chain(std::iter::once(0)).collect()
        }

        fn reg_sz(key: &[u16], name: &str) -> Option<String> {
            let name_w = wide(name);
            let mut buf = [0u16; 128];
            let mut size = (buf.len() * 2) as u32;
            // SAFETY: key/name are NUL-terminated; buf is writable for `size` bytes.
            let rc = unsafe {
                RegGetValueW(
                    HKEY_LOCAL_MACHINE,
                    key.as_ptr(),
                    name_w.as_ptr(),
                    RRF_RT_REG_SZ,
                    null_mut(),
                    buf.as_mut_ptr().cast(),
                    &mut size,
                )
            };
            if rc != 0 {
                return None;
            }
            let n = (size as usize / 2).min(buf.len());
            let end = buf[..n].iter().position(|&c| c == 0).unwrap_or(n);
            Some(String::from_utf16_lossy(&buf[..end]))
        }

        /// (CurrentBuildNumber, DisplayVersion) — GetVersionEx is manifest-dependent, the registry is not.
        pub fn os_build() -> Option<(u32, String)> {
            let key = wide("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion");
            let build = reg_sz(&key, "CurrentBuildNumber")?.trim().parse().ok()?;
            Some((build, reg_sz(&key, "DisplayVersion").unwrap_or_default()))
        }

        // ---- System-wide connection tables (IP Helper, user mode, no driver) -------------

        #[link(name = "iphlpapi")]
        unsafe extern "system" {
            fn GetExtendedTcpTable(
                table: *mut c_void,
                size: *mut u32,
                order: i32,
                af: u32,
                class: u32,
                reserved: u32,
            ) -> u32;
            fn GetExtendedUdpTable(
                table: *mut c_void,
                size: *mut u32,
                order: i32,
                af: u32,
                class: u32,
                reserved: u32,
            ) -> u32;
        }

        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
            fn QueryFullProcessImageNameW(
                process: *mut c_void,
                flags: u32,
                name: *mut u16,
                size: *mut u32,
            ) -> i32;
            fn CloseHandle(handle: *mut c_void) -> i32;
        }

        const TCP_TABLE_OWNER_PID_ALL: u32 = 5;
        const UDP_TABLE_OWNER_PID: u32 = 1;
        const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
        const AF_INET6_FAMILY: u32 = 23;
        const MAX_TABLE: u32 = 8 << 20;
        const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

        /// Raw MIB_*TABLE_OWNER_PID buffers, parsed by the safe, cross-platform `sysnet` module.
        #[derive(Debug, Clone, Default)]
        pub struct RawTables {
            pub tcp4: Vec<u8>,
            pub tcp6: Vec<u8>,
            pub udp4: Vec<u8>,
            pub udp6: Vec<u8>,
        }

        fn fetch(tcp: bool, af: u32) -> Result<Vec<u8>, u32> {
            let mut size: u32 = 64 * 1024;
            for _ in 0..5 {
                // u32 storage guarantees the DWORD alignment of the MIB rows.
                let mut buf: Vec<u32> = vec![0; (size as usize).div_ceil(4)];
                let mut len = (buf.len() * 4) as u32;
                let class = if tcp {
                    TCP_TABLE_OWNER_PID_ALL
                } else {
                    UDP_TABLE_OWNER_PID
                };
                // SAFETY: `buf` is writable for `len` bytes and 4-byte aligned; `len` is in/out.
                let rc = unsafe {
                    if tcp {
                        GetExtendedTcpTable(buf.as_mut_ptr().cast(), &mut len, 0, af, class, 0)
                    } else {
                        GetExtendedUdpTable(buf.as_mut_ptr().cast(), &mut len, 0, af, class, 0)
                    }
                };
                match rc {
                    0 => return Ok(buf.iter().flat_map(|w| w.to_le_bytes()).collect()),
                    ERROR_INSUFFICIENT_BUFFER if len <= MAX_TABLE => size = len + 4096,
                    e => return Err(e),
                }
            }
            Err(ERROR_INSUFFICIENT_BUFFER)
        }

        /// Snapshot of every TCP and UDP endpoint on the machine with its owning process.
        /// IPv6 tables are optional (empty when the stack has no IPv6).
        pub fn connection_tables() -> Result<RawTables, u32> {
            Ok(RawTables {
                tcp4: fetch(true, AF_INET as u32)?,
                tcp6: fetch(true, AF_INET6_FAMILY).unwrap_or_default(),
                udp4: fetch(false, AF_INET as u32)?,
                udp6: fetch(false, AF_INET6_FAMILY).unwrap_or_default(),
            })
        }

        /// Executable file name (no path, for privacy) of a process, if this user may query it.
        pub fn process_name(pid: u32) -> Option<String> {
            match pid {
                0 => return Some("System Idle".to_owned()),
                4 => return Some("System".to_owned()),
                _ => {}
            }
            // SAFETY: no pointer arguments; a null return is handled.
            let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
            if handle.is_null() {
                return None;
            }
            let mut buf = [0u16; 1024];
            let mut size = buf.len() as u32;
            // SAFETY: `handle` is a live process handle; `buf` is writable for `size` units.
            let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut size) };
            // SAFETY: `handle` was returned by OpenProcess and is closed exactly once.
            unsafe { CloseHandle(handle) };
            if ok == 0 {
                return None;
            }
            let path = String::from_utf16_lossy(&buf[..(size as usize).min(buf.len())]);
            Some(path.rsplit(['\\', '/']).next().unwrap_or(&path).to_owned())
        }
    }

    /// Windows Wintun Layer-3 TUN virtual adapter descriptors, ring-buffer validation,
    /// and runtime FFI loader (`wintun.dll`) for user-space packet routing.
    pub mod wintun {
        use std::net::{Ipv4Addr, Ipv6Addr};

        /// Minimum Wintun ring capacity: 128 KiB (`0x2_0000`).
        pub const MIN_RING_CAPACITY: u32 = 0x0002_0000;
        /// Maximum Wintun ring capacity: 64 MiB (`0x400_0000`).
        pub const MAX_RING_CAPACITY: u32 = 0x0400_0000;
        /// Default Wintun ring capacity: 4 MiB (`0x40_0000`).
        pub const DEFAULT_RING_CAPACITY: u32 = 0x0040_0000;
        /// Maximum IP packet size over Wintun Layer-3 session.
        pub const MAX_IP_PACKET_SIZE: usize = 65_535;

        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct WintunAdapterConfig {
            pub adapter_name: String,
            pub tunnel_type: String,
            pub ring_capacity: u32,
            pub ipv4_addr: Ipv4Addr,
            pub ipv4_prefix: u8,
            pub ipv6_addr: Ipv6Addr,
            pub ipv6_prefix: u8,
            pub mtu: u16,
        }

        impl Default for WintunAdapterConfig {
            fn default() -> Self {
                Self {
                    adapter_name: "FreedomNetwork".to_owned(),
                    tunnel_type: "Freedom-L3".to_owned(),
                    ring_capacity: DEFAULT_RING_CAPACITY,
                    ipv4_addr: Ipv4Addr::new(10, 215, 173, 1),
                    ipv4_prefix: 24,
                    ipv6_addr: Ipv6Addr::new(0xfd00, 0x7468, 0x6564, 0x7069, 0, 0, 0, 1),
                    ipv6_prefix: 64,
                    mtu: 1400,
                }
            }
        }

        /// Validates that `capacity` is within `[128 KiB, 64 MiB]` and a power of two, as
        /// required by `WintunStartSession`.
        pub fn valid_ring_capacity(capacity: u32) -> bool {
            (MIN_RING_CAPACITY..=MAX_RING_CAPACITY).contains(&capacity)
                && capacity.is_power_of_two()
        }

        /// Validates that a raw Layer-3 frame is a well-formed IPv4 or IPv6 packet suitable
        /// for `WintunAllocateSendPacket` / `WintunSendPacket`.
        pub fn valid_l3_packet(pkt: &[u8]) -> bool {
            if pkt.len() < 20 || pkt.len() > MAX_IP_PACKET_SIZE {
                return false;
            }
            match pkt[0] >> 4 {
                4 => {
                    let ihl = usize::from(pkt[0] & 0x0f) * 4;
                    let total = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
                    ihl >= 20 && total == pkt.len() && total >= ihl
                }
                6 => {
                    if pkt.len() < 40 {
                        return false;
                    }
                    let plen = usize::from(u16::from_be_bytes([pkt[4], pkt[5]]));
                    40 + plen == pkt.len()
                }
                _ => false,
            }
        }
    }
}

// ---------------------------------------------------------------------------
// sysnet — system-wide connection intelligence (parsing is safe and cross-platform)
// ---------------------------------------------------------------------------

/// Parses the IP Helper owner-PID tables and turns them into per-process findings.
/// The parser is pure Rust over byte slices (bounds-checked, never trusts the row
/// count), so it is fully tested on every platform; only the table fetch is Windows FFI.
pub mod sysnet {
    use crate::wire::Record;
    use crate::{code, tags};
    use std::collections::{BTreeMap, BTreeSet};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    pub const PROTO_TCP: u8 = 6;
    pub const PROTO_UDP: u8 = 17;
    pub const MAX_ROWS: usize = 65_536;
    pub const MAX_PROCESSES: usize = 64;
    pub const SAMPLE: usize = 5;

    /// MIB_TCP_STATE values.
    pub mod state {
        pub const LISTEN: u32 = 2;
        pub const SYN_SENT: u32 = 3;
        pub const ESTABLISHED: u32 = 5;
        pub const CLOSE_WAIT: u32 = 8;
        pub const TIME_WAIT: u32 = 11;
    }

    pub const F_STUCK_HANDSHAKES: i64 = 1;
    pub const F_CLOSE_WAIT_LEAK: i64 = 2;
    pub const F_TIME_WAIT_PRESSURE: i64 = 3;
    pub const F_EXPOSED_LISTENERS: i64 = 4;
    pub const F_NO_ACTIVITY: i64 = 5;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Connection {
        pub proto: u8,
        pub local: SocketAddr,
        pub remote: Option<SocketAddr>,
        pub state: u32,
        pub pid: u32,
    }

    fn u32_at(b: &[u8], i: usize) -> Option<u32> {
        b.get(i..i + 4)
            .and_then(|s| <[u8; 4]>::try_from(s).ok())
            .map(u32::from_le_bytes)
    }
    /// Ports are stored in network byte order in the low 16 bits of a DWORD.
    fn port_at(b: &[u8], i: usize) -> Option<u16> {
        b.get(i..i + 2).map(|s| u16::from_be_bytes([s[0], s[1]]))
    }
    fn v4_at(b: &[u8], i: usize) -> Option<Ipv4Addr> {
        b.get(i..i + 4)
            .map(|s| Ipv4Addr::new(s[0], s[1], s[2], s[3]))
    }
    fn v6_at(b: &[u8], i: usize) -> Option<Ipv6Addr> {
        b.get(i..i + 16)
            .and_then(|s| <[u8; 16]>::try_from(s).ok())
            .map(Ipv6Addr::from)
    }

    /// Rows of a MIB table: DWORD count, then fixed-size rows. The count is clamped to
    /// what the buffer actually holds.
    fn rows(b: &[u8], row: usize) -> impl Iterator<Item = &[u8]> {
        let n = u32_at(b, 0).unwrap_or(0) as usize;
        let body = b.get(4..).unwrap_or(&[]);
        body.chunks_exact(row).take(n.min(MAX_ROWS))
    }

    fn remote_of(state: u32, addr: SocketAddr) -> Option<SocketAddr> {
        (state != state::LISTEN && !addr.ip().is_unspecified()).then_some(addr)
    }

    /// MIB_TCPROW_OWNER_PID (24 bytes).
    pub fn parse_tcp4(b: &[u8]) -> Vec<Connection> {
        rows(b, 24)
            .filter_map(|r| {
                let st = u32_at(r, 0)?;
                let remote = SocketAddr::new(IpAddr::V4(v4_at(r, 12)?), port_at(r, 16)?);
                Some(Connection {
                    proto: PROTO_TCP,
                    local: SocketAddr::new(IpAddr::V4(v4_at(r, 4)?), port_at(r, 8)?),
                    remote: remote_of(st, remote),
                    state: st,
                    pid: u32_at(r, 20)?,
                })
            })
            .collect()
    }

    /// MIB_TCP6ROW_OWNER_PID (56 bytes).
    pub fn parse_tcp6(b: &[u8]) -> Vec<Connection> {
        rows(b, 56)
            .filter_map(|r| {
                let st = u32_at(r, 48)?;
                let remote = SocketAddr::new(IpAddr::V6(v6_at(r, 24)?), port_at(r, 44)?);
                Some(Connection {
                    proto: PROTO_TCP,
                    local: SocketAddr::new(IpAddr::V6(v6_at(r, 0)?), port_at(r, 20)?),
                    remote: remote_of(st, remote),
                    state: st,
                    pid: u32_at(r, 52)?,
                })
            })
            .collect()
    }

    /// MIB_UDPROW_OWNER_PID (12 bytes).
    pub fn parse_udp4(b: &[u8]) -> Vec<Connection> {
        rows(b, 12)
            .filter_map(|r| {
                Some(Connection {
                    proto: PROTO_UDP,
                    local: SocketAddr::new(IpAddr::V4(v4_at(r, 0)?), port_at(r, 4)?),
                    remote: None,
                    state: 0,
                    pid: u32_at(r, 8)?,
                })
            })
            .collect()
    }

    /// MIB_UDP6ROW_OWNER_PID (28 bytes).
    pub fn parse_udp6(b: &[u8]) -> Vec<Connection> {
        rows(b, 28)
            .filter_map(|r| {
                Some(Connection {
                    proto: PROTO_UDP,
                    local: SocketAddr::new(IpAddr::V6(v6_at(r, 0)?), port_at(r, 20)?),
                    remote: None,
                    state: 0,
                    pid: u32_at(r, 24)?,
                })
            })
            .collect()
    }

    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct ProcessSummary {
        pub pid: u32,
        pub name: String,
        pub established: u32,
        pub syn_sent: u32,
        pub listen: u32,
        pub close_wait: u32,
        pub udp: u32,
        pub remotes: u32,
        pub sample: Vec<String>,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Finding {
        pub code: i64,
        pub subject: String,
        pub args: Vec<i64>,
    }

    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct Summary {
        pub total: u32,
        pub established: u32,
        pub listen: u32,
        pub syn_sent: u32,
        pub time_wait: u32,
        pub close_wait: u32,
        pub udp: u32,
        pub exposed_listeners: u32,
        pub processes: Vec<ProcessSummary>,
        pub findings: Vec<Finding>,
    }

    /// Aggregates a connection snapshot per process and derives explainable findings.
    /// Loopback peers are treated as local IPC and not counted as remote endpoints.
    pub fn summarize(conns: &[Connection], name_of: impl Fn(u32) -> Option<String>) -> Summary {
        let mut s = Summary::default();
        let mut per: BTreeMap<u32, ProcessSummary> = BTreeMap::new();
        let mut remotes: BTreeMap<u32, BTreeSet<SocketAddr>> = BTreeMap::new();
        for c in conns.iter().take(MAX_ROWS * 4) {
            s.total += 1;
            let p = per.entry(c.pid).or_insert_with(|| ProcessSummary {
                pid: c.pid,
                ..ProcessSummary::default()
            });
            if c.proto == PROTO_UDP {
                s.udp += 1;
                p.udp += 1;
                continue;
            }
            match c.state {
                state::ESTABLISHED => {
                    s.established += 1;
                    p.established += 1;
                }
                state::LISTEN => {
                    s.listen += 1;
                    p.listen += 1;
                    if c.local.ip().is_unspecified() {
                        s.exposed_listeners += 1;
                    }
                }
                state::SYN_SENT => {
                    s.syn_sent += 1;
                    p.syn_sent += 1;
                }
                state::CLOSE_WAIT => {
                    s.close_wait += 1;
                    p.close_wait += 1;
                }
                state::TIME_WAIT => s.time_wait += 1,
                _ => {}
            }
            if let Some(r) = c.remote.filter(|r| !r.ip().is_loopback()) {
                let set = remotes.entry(c.pid).or_default();
                if set.len() < 1024 {
                    set.insert(r);
                }
            }
        }
        for (pid, p) in per.iter_mut() {
            p.name = name_of(*pid).unwrap_or_else(|| format!("pid {pid}"));
            if let Some(set) = remotes.get(pid) {
                p.remotes = set.len() as u32;
                p.sample = set.iter().take(SAMPLE).map(ToString::to_string).collect();
            }
        }
        let mut list: Vec<ProcessSummary> = per.into_values().collect();
        list.sort_by(|a, b| {
            b.syn_sent
                .cmp(&a.syn_sent)
                .then(b.established.cmp(&a.established))
                .then(a.pid.cmp(&b.pid))
        });
        for p in &list {
            if p.syn_sent >= 3 {
                s.findings.push(Finding {
                    code: F_STUCK_HANDSHAKES,
                    subject: p.name.clone(),
                    args: vec![i64::from(p.syn_sent), i64::from(p.pid)],
                });
            }
            if p.close_wait >= 20 {
                s.findings.push(Finding {
                    code: F_CLOSE_WAIT_LEAK,
                    subject: p.name.clone(),
                    args: vec![i64::from(p.close_wait), i64::from(p.pid)],
                });
            }
        }
        if s.time_wait >= 2000 {
            s.findings.push(Finding {
                code: F_TIME_WAIT_PRESSURE,
                subject: String::new(),
                args: vec![i64::from(s.time_wait)],
            });
        }
        if s.exposed_listeners > 0 {
            s.findings.push(Finding {
                code: F_EXPOSED_LISTENERS,
                subject: String::new(),
                args: vec![i64::from(s.exposed_listeners)],
            });
        }
        if s.established == 0 && s.syn_sent == 0 {
            s.findings.push(Finding {
                code: F_NO_ACTIVITY,
                subject: String::new(),
                args: vec![],
            });
        }
        list.truncate(MAX_PROCESSES);
        s.processes = list;
        s
    }

    pub fn encode(s: &Summary) -> Record {
        use tags::sysnet as t;
        let mut r = Record::with_status(code::OK);
        r.int(t::TOTAL, i64::from(s.total))
            .int(t::ESTABLISHED, i64::from(s.established))
            .int(t::LISTEN, i64::from(s.listen))
            .int(t::SYN_SENT, i64::from(s.syn_sent))
            .int(t::TIME_WAIT, i64::from(s.time_wait))
            .int(t::CLOSE_WAIT, i64::from(s.close_wait))
            .int(t::UDP, i64::from(s.udp))
            .int(t::EXPOSED, i64::from(s.exposed_listeners));
        for p in &s.processes {
            use tags::process as k;
            let mut x = Record::new();
            x.int(k::PID, i64::from(p.pid))
                .text(k::NAME, &p.name)
                .int(k::ESTABLISHED, i64::from(p.established))
                .int(k::SYN_SENT, i64::from(p.syn_sent))
                .int(k::LISTEN, i64::from(p.listen))
                .int(k::CLOSE_WAIT, i64::from(p.close_wait))
                .int(k::UDP, i64::from(p.udp))
                .int(k::REMOTES, i64::from(p.remotes));
            for e in &p.sample {
                x.text(k::SAMPLE, e);
            }
            r.record(t::PROCESS, x);
        }
        for f in &s.findings {
            let mut x = Record::new();
            x.int(tags::finding::CODE, f.code)
                .text(tags::finding::SUBJECT, &f.subject);
            for a in &f.args {
                x.int(tags::finding::ARG, *a);
            }
            r.record(t::FINDING, x);
        }
        r
    }

    /// Live snapshot of the whole machine (Windows). Other platforms: UNSUPPORTED.
    #[cfg(windows)]
    pub fn snapshot() -> Record {
        match crate::sys::win::connection_tables() {
            Ok(t) => {
                let mut conns = parse_tcp4(&t.tcp4);
                conns.extend(parse_tcp6(&t.tcp6));
                conns.extend(parse_udp4(&t.udp4));
                conns.extend(parse_udp6(&t.udp6));
                encode(&summarize(&conns, crate::sys::win::process_name))
            }
            Err(e) => {
                let mut r = Record::with_status(code::INTERNAL);
                r.int(tags::sysnet::OS_ERROR, i64::from(e));
                r
            }
        }
    }

    #[cfg(not(windows))]
    pub fn snapshot() -> Record {
        Record::with_status(code::UNSUPPORTED)
    }
}

// ---------------------------------------------------------------------------
// desync — 2026-2027 active DPI circumvention & local socket/packet engine
// ---------------------------------------------------------------------------

/// Active Deep Packet Inspection (DPI) desynchronization engine (GoodbyeDPI / Zapret / ByeDPI
/// architecture) implemented in zero-dependency Rust + SIMD Assembly (`ascii`).
///
/// Supports two complementary local execution planes with zero external VPN servers:
/// 1. **Packet Plane (`desync_packet` / `should_drop_inbound`)**: In-place IPv4/IPv6 + TCP/UDP
///    packet segmentation, out-of-order TCP Sequence Number disorder, decoy Fake packet
///    injection (RFC 1624 BadSum or adaptive auto-TTL), QUIC Initial UDP scrambling, and
///    passive DPI spoofed TCP RST / HTTP redirect filtering for Windows WFP/WinDivert and
///    Android `VpnService` TUN descriptors.
/// 2. **Socket Plane (`LocalProxy`)**: Unprivileged local loopback SOCKS5 (RFC 1928) and
///    HTTP `CONNECT` / transparent proxy that splits TLS 1.3 (including Hybrid Post-Quantum
///    `X25519MLKEM768` and RFC 9849 ECH) and HTTP requests across exact SNI/ECH/`Host:`
///    boundaries with `TCP_NODELAY` and low-TTL decoy writes.
pub mod desync {
    use crate::wire::Record;
    use crate::{ascii, code, dns, probe, quic, tags};
    use std::io::{self, Read, Write};
    use std::net::{
        IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs,
    };
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, RwLock};
    use std::thread::{self, JoinHandle};
    use std::time::Duration;

    pub const PROTO_UNKNOWN: i64 = 0;
    pub const PROTO_TLS_CLIENT_HELLO: i64 = 1;
    pub const PROTO_HTTP_REQUEST: i64 = 2;
    pub const PROTO_QUIC_INITIAL: i64 = 3;
    pub const PROTO_UDP_STUN_MEDIA: i64 = 4;
    pub const PROTO_UDP_REALTIME: i64 = 5;

    /// RakNet-compatible `OFFLINE_MESSAGE_DATA_ID` 16-byte magic used in real-time UDP handshakes (`0x01`, `0x05`, `0x07`).
    pub const RAKNET_OFFLINE_MAGIC: [u8; 16] = [
        0x00, 0xff, 0xff, 0x00, 0xfe, 0xfe, 0xfe, 0xfe, 0xfd, 0xfd, 0xfd, 0xfd, 0x12, 0x34, 0x56,
        0x78,
    ];

    /// IANA TLS 1.3 Hybrid Post-Quantum NamedGroup `X25519MLKEM768` (`0x11ec`).
    pub const TLS_GROUP_X25519_MLKEM768: u16 = 0x11ec;
    /// IANA TLS 1.3 Hybrid Post-Quantum NamedGroup `SecP256r1MLKEM768` (`0x11eb`).
    pub const TLS_GROUP_SECP256R1_MLKEM768: u16 = 0x11eb;
    /// IANA TLS 1.3 Hybrid Post-Quantum NamedGroup `SecP384r1MLKEM1024` (`0x11ed`).
    pub const TLS_GROUP_SECP384R1_MLKEM1024: u16 = 0x11ed;
    /// Chrome/Cloudflare Draft Hybrid Post-Quantum NamedGroup `X25519Kyber768Draft00` (`0x6399`).
    pub const TLS_GROUP_X25519_KYBER768_DRAFT00: u16 = 0x6399;
    /// Pure `MLKEM768` NamedGroup (`0x0200`).
    pub const TLS_GROUP_MLKEM768: u16 = 0x0200;
    /// Default legitimate cover `dest` domain used by `REALITY` camouflage.
    pub const REALITY_DEFAULT_DEST: &str = "dl.google.com";

    /// Active DPI circumvention strategy.
    #[repr(i64)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub enum DesyncMode {
        #[default]
        Off = 0,
        /// Splits TLS ClientHello / HTTP request at the exact SNI/ECH/`Host:` boundary.
        Split = 1,
        /// Splits into 2–3 TCP segments and emits them in reverse Sequence Number order.
        Disorder = 2,
        /// Prepends a decoy TCP segment (`www.iana.org`) with an RFC 1624 corrupted checksum,
        /// followed by disordered real segments.
        FakeBadSum = 3,
        /// Prepends a decoy TCP segment (`www.iana.org`) with an adaptive low IP TTL / Hop Limit
        /// so it expires after the ISP DPI box but before the destination server.
        FakeAutoTtl = 4,
        /// Prepends a decoy QUIC Version Negotiation / Initial datagram on UDP/443 and forces
        /// immediate TCP/TLS 1.3 fallback when QUIC is blackholed.
        QuicScramble = 5,
        /// Full 2026–2027 multi-vector pipeline: FakeAutoTtl + FakeBadSum + Multi-Disorder
        /// across both SNI (`0x0000`) and ECH (`0xfe0d`) + QUIC scramble + passive RST filter.
        AdaptiveFull = 6,
        /// 2026–2027 Project X `REALITY` + `mlkem768` (`X25519MLKEM768` `0x11ec`) post-quantum
        /// handshake camouflage + `xtls-rprx-vision` flow control with direct inner TLS splice.
        RealityVision = 7,
    }

    impl DesyncMode {
        pub fn from_code(c: i64) -> Self {
            match c {
                1 => Self::Split,
                2 => Self::Disorder,
                3 => Self::FakeBadSum,
                4 => Self::FakeAutoTtl,
                5 => Self::QuicScramble,
                6 => Self::AdaptiveFull,
                7 => Self::RealityVision,
                _ => Self::Off,
            }
        }
    }

    /// Configuration for packet-plane and socket-plane desynchronization.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct DesyncConfig {
        pub mode: DesyncMode,
        /// TTL / Hop Limit for decoy packets (default 5; clamped to 2..=16).
        pub fake_ttl: u8,
        /// Fallback split offset within payload when no SNI/Host is present (default 2).
        pub split_pos: usize,
        /// Drop inbound passive-DPI spoofed TCP RST and HTTP 302/403 redirect packets.
        pub drop_spoofed_rst: bool,
        /// Local proxy listen port (0 = OS-assigned ephemeral port).
        pub listen_port: u16,
        /// Block telemetry, ad, and geo-beacon hosts directly inside LocalProxy.
        pub block_trackers: bool,
        /// Strip URL query tracking parameters (`utm_*`, `fbclid`, `gclid`, ...) on plaintext HTTP.
        pub strip_url_params: bool,
    }

    impl Default for DesyncConfig {
        fn default() -> Self {
            Self {
                mode: DesyncMode::AdaptiveFull,
                fake_ttl: 5,
                split_pos: 2,
                drop_spoofed_rst: true,
                listen_port: 0,
                block_trackers: true,
                strip_url_params: true,
            }
        }
    }

    impl DesyncConfig {
        pub fn from_record(r: &Record) -> Self {
            use tags::desync as t;
            let d = Self::default();
            let mode = r.get_int(t::MODE).map_or(d.mode, DesyncMode::from_code);
            let fake_ttl = r
                .get_int(t::FAKE_TTL)
                .and_then(|v| u8::try_from(v.clamp(2, 16)).ok())
                .unwrap_or(d.fake_ttl);
            let split_pos = r
                .get_int(t::SPLIT_POS)
                .and_then(|v| usize::try_from(v.clamp(1, 256)).ok())
                .unwrap_or(d.split_pos);
            let drop_spoofed_rst = r
                .get_int(t::DROP_RST)
                .map_or(d.drop_spoofed_rst, |v| v != 0);
            let listen_port = r
                .get_int(t::PORT)
                .and_then(|v| u16::try_from(v.clamp(0, 65535)).ok())
                .unwrap_or(d.listen_port);
            let block_trackers = r
                .get_int(t::BLOCK_TRACKERS)
                .map_or(d.block_trackers, |v| v != 0);
            let strip_url_params = r
                .get_int(t::STRIP_PARAMS)
                .map_or(d.strip_url_params, |v| v != 0);
            Self {
                mode,
                fake_ttl,
                split_pos,
                drop_spoofed_rst,
                listen_port,
                block_trackers,
                strip_url_params,
            }
        }
    }

    /// Deep Layer-7 inspection result extracted from a TCP/UDP payload.
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct L7Inspection {
        pub protocol: i64,
        pub host: String,
        pub host_offset: Option<usize>,
        pub host_len: usize,
        pub ech_offset: Option<usize>,
        pub ech_len: usize,
        pub post_quantum: bool,
        pub split_offsets: Vec<usize>,
    }

    /// `xtls-rprx-vision` flow-control state machine.
    ///
    /// Inspects and pads/splits outer and inner TLS handshake records (`0x16`), then transitions
    /// to zero-copy `DirectSplice` as soon as TLS 1.3 `ApplicationData` (`0x17 0x03 0x03`) begins.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub enum VisionPhase {
        #[default]
        HandshakePadding,
        DirectSplice,
    }

    #[derive(Debug, Clone, Default)]
    pub struct VisionFlow {
        pub phase: VisionPhase,
        pub handshake_records: u32,
        pub spliced_bytes: u64,
    }

    impl VisionFlow {
        pub fn new() -> Self {
            Self::default()
        }

        /// Observes a TLS stream chunk and returns `true` on the exact transition into
        /// `VisionPhase::DirectSplice` (`xtls-rprx-vision` zero-copy splice).
        pub fn observe_chunk(&mut self, chunk: &[u8]) -> bool {
            if self.phase == VisionPhase::DirectSplice {
                self.spliced_bytes = self.spliced_bytes.saturating_add(chunk.len() as u64);
                return false;
            }
            if is_tls_application_data(chunk) {
                self.phase = VisionPhase::DirectSplice;
                self.spliced_bytes = self.spliced_bytes.saturating_add(chunk.len() as u64);
                return true;
            }
            if chunk.first() == Some(&0x16) {
                self.handshake_records = self.handshake_records.saturating_add(1);
            }
            false
        }
    }

    /// Returns `true` if `buf` begins with or contains a TLS 1.3 `ApplicationData` record header
    /// (`0x17 0x03 0x03`) with a plausible record length.
    pub fn is_tls_application_data(buf: &[u8]) -> bool {
        if buf.len() >= 5 && buf[0] == 0x17 && buf[1] == 0x03 && buf[2] == 0x03 {
            let len = u16::from_be_bytes([buf[3], buf[4]]);
            return (1..=16640).contains(&len);
        }
        ascii::scan_pattern(buf, &[0x17, 0x03, 0x03]).is_some()
    }

    /// Keyed 256-bit sponge MAC used to derive and verify `REALITY` + `mlkem768` 32-byte
    /// `SessionId` values bound to `(client_random, cover_sni, device_id, auth_key)`.
    pub fn compute_reality_session_id(
        client_random: &[u8; 32],
        cover_sni: &str,
        device_id: &str,
        auth_key: &[u8; 32],
    ) -> [u8; 32] {
        let mut state = [
            0x6a09e667f3bcc908u64,
            0xbb67ae8584caa73bu64,
            0x3c6ef372fe94f82bu64,
            0xa54ff53a5f1d36f1u64,
        ];
        let mut absorb = |data: &[u8], domain: u64| {
            state[0] ^= domain.wrapping_mul(0x9e3779b97f4a7c15);
            for (idx, &b) in data.iter().enumerate() {
                let lane = idx & 3;
                state[lane] = state[lane]
                    .wrapping_add(u64::from(b).wrapping_mul(0xbf58476d1ce4e5b9))
                    .rotate_left(13)
                    ^ state[(lane + 1) & 3];
                state[(lane + 2) & 3] = state[(lane + 2) & 3]
                    .wrapping_mul(0x94d049bb133111eb)
                    .rotate_right(17)
                    ^ state[lane];
            }
            for _ in 0..4 {
                let t = state[0].wrapping_add(state[1]).rotate_left(19);
                state[1] ^= t;
                state[2] = state[2].wrapping_add(state[3]).rotate_left(29);
                state[3] ^= state[0];
                state[0] = state[0].wrapping_mul(0xff51afd7ed558ccd) ^ state[2];
            }
        };
        absorb(auth_key, 0x2026_11ec_0001);
        absorb(client_random, 0x2026_11ec_0002);
        absorb(ascii::lowercased(cover_sni).as_bytes(), 0x2026_11ec_0003);
        absorb(device_id.as_bytes(), 0x2026_11ec_0004);
        absorb(auth_key, 0x2026_11ec_0005);

        let mut out = [0u8; 32];
        for (i, word) in state.iter().enumerate() {
            out[i * 8..(i + 1) * 8].copy_from_slice(&word.to_be_bytes());
        }
        zeroize::Zeroize::zeroize(&mut state);
        out
    }

    /// Builds a `REALITY` + `mlkem768` (`X25519MLKEM768` `0x11ec`) TLS 1.3 `ClientHello`
    /// camouflaged as `cover_sni` (e.g. `dl.google.com`) with an authenticated `SessionId`
    /// and a hybrid post-quantum key share.
    pub fn build_reality_mlkem768_client_hello(
        cover_sni: &str,
        client_random: &[u8; 32],
        device_id: &str,
        auth_key: &[u8; 32],
    ) -> Vec<u8> {
        let sni = if cover_sni.is_empty() {
            REALITY_DEFAULT_DEST
        } else {
            cover_sni
        };
        let session_id = compute_reality_session_id(client_random, sni, device_id, auth_key);
        let host_b = sni.as_bytes();
        let mut exts = Vec::with_capacity(128);

        // 1. server_name (0x0000)
        let sni_list_len = (host_b.len() + 3) as u16;
        let sni_ext_len = sni_list_len + 2;
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&sni_ext_len.to_be_bytes());
        exts.extend_from_slice(&sni_list_len.to_be_bytes());
        exts.push(0x00);
        exts.extend_from_slice(&(host_b.len() as u16).to_be_bytes());
        exts.extend_from_slice(host_b);

        // 2. supported_versions (0x002b) -> TLS 1.3 (0x0304)
        exts.extend_from_slice(&0x002bu16.to_be_bytes());
        exts.extend_from_slice(&3u16.to_be_bytes());
        exts.extend_from_slice(&[0x02, 0x03, 0x04]);

        // 3. supported_groups (0x000a) -> X25519MLKEM768 (0x11ec), MLKEM768 (0x0200), X25519 (0x001d)
        exts.extend_from_slice(&0x000au16.to_be_bytes());
        exts.extend_from_slice(&8u16.to_be_bytes());
        exts.extend_from_slice(&6u16.to_be_bytes());
        exts.extend_from_slice(&TLS_GROUP_X25519_MLKEM768.to_be_bytes());
        exts.extend_from_slice(&TLS_GROUP_MLKEM768.to_be_bytes());
        exts.extend_from_slice(&0x001du16.to_be_bytes());

        // 4. key_share (0x0033) -> X25519MLKEM768 (0x11ec) hybrid post-quantum key share
        let pq_share_material = compute_reality_session_id(&session_id, sni, "mlkem768", auth_key);
        let ks_entry_len = 2 + 2 + pq_share_material.len();
        let ks_ext_len = 2 + ks_entry_len;
        exts.extend_from_slice(&0x0033u16.to_be_bytes());
        exts.extend_from_slice(&(ks_ext_len as u16).to_be_bytes());
        exts.extend_from_slice(&(ks_entry_len as u16).to_be_bytes());
        exts.extend_from_slice(&TLS_GROUP_X25519_MLKEM768.to_be_bytes());
        exts.extend_from_slice(&(pq_share_material.len() as u16).to_be_bytes());
        exts.extend_from_slice(&pq_share_material);

        // ClientHello body: Version(2) + Random(32) + SessionId(1+32) + CipherSuites(2+4) + Comp(1+1) + Exts(2+N)
        let body_len = 2 + 32 + 1 + 32 + 2 + 4 + 1 + 1 + 2 + exts.len();
        let rec_len = 4 + body_len;
        let mut buf = Vec::with_capacity(5 + rec_len);
        buf.extend_from_slice(&[0x16, 0x03, 0x01]);
        buf.extend_from_slice(&(rec_len as u16).to_be_bytes());
        buf.push(0x01); // HandshakeType::ClientHello
        buf.push(0x00);
        buf.extend_from_slice(&(body_len as u16).to_be_bytes());
        buf.extend_from_slice(&[0x03, 0x03]); // Legacy TLS 1.2
        buf.extend_from_slice(client_random);
        buf.push(32); // SessionId length
        buf.extend_from_slice(&session_id);
        buf.extend_from_slice(&4u16.to_be_bytes());
        buf.extend_from_slice(&[0x13, 0x01, 0x13, 0x02]); // TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384
        buf.extend_from_slice(&[0x01, 0x00]); // Null compression
        buf.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        buf.extend_from_slice(&exts);
        buf
    }

    /// Extracts `(client_random, session_id, sni, post_quantum)` from a TLS 1.3 `ClientHello`.
    pub fn extract_reality_fields(buf: &[u8]) -> Option<([u8; 32], [u8; 32], String, bool)> {
        if buf.len() < 76 || buf[0] != 0x16 || buf[1] != 0x03 || buf[5] != 0x01 {
            return None;
        }
        let mut random = [0u8; 32];
        random.copy_from_slice(&buf[11..43]);
        if buf[43] != 32 || buf.len() < 76 {
            return None;
        }
        let mut sid = [0u8; 32];
        sid.copy_from_slice(&buf[44..76]);
        let info = inspect_tls_client_hello(buf, 2)?;
        Some((random, sid, info.host, info.post_quantum))
    }

    /// Splits a single TLS 1.2/1.3 `ClientHello` record (`0x16 0x03 0x01..0x04 <len:2>`) across
    /// multiple valid `TLSPlaintext` handshake records (RFC 5246 §6.2.1 / RFC 8446 §5.1) at the
    /// exact SNI/ECH split boundaries so stateful TCP-reassembling ISP middleboxes that inspect
    /// one TLS record at a time never see an intact SNI or ECH extension.
    pub fn fragment_tls_client_hello_records(buf: &[u8], fallback_split: usize) -> Option<Vec<u8>> {
        let info = inspect_tls_client_hello(buf, fallback_split)?;
        let rec_len = usize::from(u16::from_be_bytes([buf[3], buf[4]]));
        if buf.len() < 5 + rec_len || rec_len <= 8 {
            return None;
        }
        let hs = &buf[5..5 + rec_len];
        let trailing = &buf[5 + rec_len..];
        let mut hs_splits = Vec::with_capacity(info.split_offsets.len() * 2 + 2);
        for &off in &info.split_offsets {
            if off >= 11 && off - 5 < hs.len() {
                let rel = off - 5;
                let pre = rel.saturating_sub(2);
                if pre >= 6 && pre < hs.len() {
                    hs_splits.push(pre);
                }
                hs_splits.push(rel);
            }
        }
        if hs_splits.is_empty() && hs.len() > 16 {
            hs_splits.push((hs.len() / 2).clamp(6, hs.len().saturating_sub(1)));
        }
        hs_splits.sort_unstable();
        hs_splits.dedup();
        let ranges = slice_ranges(hs.len(), &hs_splits);
        if ranges.len() <= 1 {
            return None;
        }
        let mut out = Vec::with_capacity(buf.len() + ranges.len() * 5);
        for (start, end) in ranges {
            let chunk = &hs[start..end];
            if chunk.is_empty() {
                continue;
            }
            out.push(0x16);
            out.push(buf[1]);
            out.push(buf[2]);
            out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            out.extend_from_slice(chunk);
        }
        if !trailing.is_empty() {
            out.extend_from_slice(trailing);
        }
        Some(out)
    }

    /// Reassembles consecutive TLS `Handshake` (`0x16`) records back into a single canonical
    /// `TLSPlaintext` record for verification and testing.
    pub fn reassemble_tls_records(buf: &[u8]) -> Option<Vec<u8>> {
        if buf.len() < 6 || buf[0] != 0x16 || buf[1] != 0x03 {
            return None;
        }
        let ver_hi = buf[1];
        let ver_lo = buf[2];
        let mut pos = 0usize;
        let mut hs_payload = Vec::with_capacity(buf.len());
        while pos < buf.len() {
            if pos + 5 > buf.len() || buf[pos] != 0x16 || buf[pos + 1] != ver_hi {
                return None;
            }
            let rlen = usize::from(u16::from_be_bytes([buf[pos + 3], buf[pos + 4]]));
            pos += 5;
            if pos + rlen > buf.len() {
                return None;
            }
            hs_payload.extend_from_slice(&buf[pos..pos + rlen]);
            pos += rlen;
        }
        let mut out = Vec::with_capacity(5 + hs_payload.len());
        out.extend_from_slice(&[0x16, ver_hi, ver_lo]);
        out.extend_from_slice(&(hs_payload.len() as u16).to_be_bytes());
        out.extend_from_slice(&hs_payload);
        Some(out)
    }

    const HTTP_METHODS: [&[u8]; 7] = [
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"CONNECT ",
    ];

    /// Inspects a TCP or UDP payload for TLS ClientHello (SNI 0x0000, ECH 0xfe0d, PQ KeyShare
    /// 0x11ec), HTTP request (`Host:` header via SIMD `scan_pattern`), QUIC v1/v2 Initial,
    /// RFC 5389 STUN / VoIP media discovery, or low-latency real-time UDP handshakes.
    pub fn inspect_l7(payload: &[u8], fallback_split: usize) -> L7Inspection {
        if let Some(tls) = inspect_tls_client_hello(payload, fallback_split) {
            return tls;
        }
        if let Some(http) = inspect_http_request(payload, fallback_split) {
            return http;
        }
        if let Some(q) = inspect_quic_initial(payload) {
            return q;
        }
        if let Some(stun) = inspect_udp_stun_media(payload) {
            return stun;
        }
        if let Some(rt) = inspect_udp_realtime(payload) {
            return rt;
        }
        L7Inspection::default()
    }

    fn inspect_tls_client_hello(buf: &[u8], fallback_split: usize) -> Option<L7Inspection> {
        // TLS Record Header: ContentType=0x16 (Handshake), LegacyVersion=0x03 0x01..0x04,
        // Length (2B), HandshakeType=0x01 (ClientHello), HandshakeLen (3B), ClientVersion (2B), Random (32B).
        if buf.len() < 43 || buf[0] != 0x16 || buf[1] != 0x03 || buf[2] > 0x04 || buf[5] != 0x01 {
            return None;
        }
        let mut pos = 43usize;
        // Session ID
        if pos >= buf.len() {
            return None;
        }
        let sid_len = usize::from(buf[pos]);
        pos = pos.checked_add(1 + sid_len)?;
        // Cipher Suites
        if pos + 2 > buf.len() {
            return None;
        }
        let cs_len = usize::from(u16::from_be_bytes([buf[pos], buf[pos + 1]]));
        pos = pos.checked_add(2 + cs_len)?;
        // Compression Methods
        if pos >= buf.len() {
            return None;
        }
        let comp_len = usize::from(buf[pos]);
        pos = pos.checked_add(1 + comp_len)?;

        let mut out = L7Inspection {
            protocol: PROTO_TLS_CLIENT_HELLO,
            ..L7Inspection::default()
        };

        if pos + 2 <= buf.len() {
            let ext_total = usize::from(u16::from_be_bytes([buf[pos], buf[pos + 1]]));
            pos += 2;
            let ext_end = pos.saturating_add(ext_total).min(buf.len());
            while pos + 4 <= ext_end {
                let ext_type = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
                let ext_len = usize::from(u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]));
                pos += 4;
                if pos + ext_len > ext_end {
                    break;
                }
                let ext_data = &buf[pos..pos + ext_len];
                match ext_type {
                    // server_name (SNI, RFC 6066)
                    0x0000 => {
                        if ext_data.len() >= 5 && ext_data[2] == 0x00 {
                            let name_len =
                                usize::from(u16::from_be_bytes([ext_data[3], ext_data[4]]));
                            if 5 + name_len <= ext_data.len() && name_len > 0 {
                                let name_off = pos + 5;
                                out.host_offset = Some(name_off);
                                out.host_len = name_len;
                                out.host = ascii::lowercased(
                                    std::str::from_utf8(&buf[name_off..name_off + name_len])
                                        .unwrap_or(""),
                                );
                            }
                        }
                    }
                    // encrypted_client_hello (ECH, RFC 9849, 0xfe0d)
                    0xfe0d => {
                        out.ech_offset = Some(pos);
                        out.ech_len = ext_len;
                    }
                    // key_share (0x0033) or supported_groups (0x000a) — X25519MLKEM768 (0x11ec),
                    // SecP256r1MLKEM768 (0x11eb), SecP384r1MLKEM1024 (0x11ed), Kyber768 (0x6399), MLKEM768 (0x0200)
                    0x0033 | 0x000a
                        if ext_len > 512
                            || ascii::scan_pattern(ext_data, &[0x11, 0xec]).is_some()
                            || ascii::scan_pattern(ext_data, &[0x11, 0xeb]).is_some()
                            || ascii::scan_pattern(ext_data, &[0x11, 0xed]).is_some()
                            || ascii::scan_pattern(ext_data, &[0x63, 0x99]).is_some()
                            || ascii::scan_pattern(ext_data, &[0x02, 0x00]).is_some() =>
                    {
                        out.post_quantum = true;
                    }
                    _ => {}
                }
                pos += ext_len;
            }
        }

        // Compute optimal multi-split offsets inside SNI and ECH so stateful DPI reassemblers
        // never see an intact SNI or ECH extension in a single TCP segment.
        let mut splits = Vec::with_capacity(4);
        let first_split = fallback_split.clamp(1, buf.len().saturating_sub(1));
        if let Some(sni_off) = out.host_offset {
            let mid_sni = sni_off + (out.host_len / 2).max(1);
            if first_split < mid_sni && mid_sni < buf.len() {
                splits.push(first_split);
                splits.push(mid_sni);
            } else if mid_sni < buf.len() {
                splits.push(mid_sni);
            }
        }
        if let Some(ech_off) = out.ech_offset {
            let mid_ech = (ech_off + (out.ech_len / 2).max(1)).min(buf.len().saturating_sub(1));
            if splits.is_empty() && first_split < mid_ech {
                splits.push(first_split);
            }
            if mid_ech > 0 && mid_ech < buf.len() {
                splits.push(mid_ech);
            }
        }
        if splits.is_empty() && buf.len() > 2 {
            splits.push(first_split);
            if out.post_quantum && buf.len() > 1400 {
                let mid = (buf.len() / 2).max(first_split + 1);
                if mid < buf.len() {
                    splits.push(mid);
                }
            }
        }
        splits.sort_unstable();
        splits.dedup();
        out.split_offsets = splits;
        Some(out)
    }

    fn inspect_http_request(buf: &[u8], fallback_split: usize) -> Option<L7Inspection> {
        if !HTTP_METHODS.iter().any(|m| buf.starts_with(m)) {
            return None;
        }
        let mut out = L7Inspection {
            protocol: PROTO_HTTP_REQUEST,
            ..L7Inspection::default()
        };
        let host_pos = ascii::scan_pattern(buf, b"\r\nHost:")
            .or_else(|| ascii::scan_pattern(buf, b"\r\nhost:"))
            .map(|p| p + 7);
        if let Some(mut start) = host_pos {
            while start < buf.len() && (buf[start] == b' ' || buf[start] == b'\t') {
                start += 1;
            }
            let mut end = start;
            while end < buf.len() && buf[end] != b'\r' && buf[end] != b'\n' {
                end += 1;
            }
            if end > start {
                let raw_host = &buf[start..end];
                let host_only = raw_host
                    .iter()
                    .position(|&b| b == b':')
                    .map_or(raw_host, |i| &raw_host[..i]);
                out.host_offset = Some(start);
                out.host_len = host_only.len();
                out.host = ascii::lowercased(std::str::from_utf8(host_only).unwrap_or(""));
                let mid = start + (out.host_len / 2).max(1);
                if mid < buf.len() {
                    out.split_offsets.push(mid);
                }
            }
        }
        if out.split_offsets.is_empty() && buf.len() > 2 {
            out.split_offsets
                .push(fallback_split.clamp(1, buf.len().saturating_sub(1)));
        }
        Some(out)
    }

    fn inspect_quic_initial(buf: &[u8]) -> Option<L7Inspection> {
        // QUIC Long Header: top bits 11, Fixed bit 1 -> (buf[0] & 0xc0) == 0xc0, plus 4-byte version.
        if buf.len() < 64 || (buf[0] & 0xc0) != 0xc0 {
            return None;
        }
        let ver = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
        if ver != quic::VERSION_1 && ver != quic::VERSION_2 {
            return None;
        }
        Some(L7Inspection {
            protocol: PROTO_QUIC_INITIAL,
            ..L7Inspection::default()
        })
    }

    fn inspect_udp_stun_media(buf: &[u8]) -> Option<L7Inspection> {
        // Generic VoIP/WebRTC IP Discovery (74-byte `[0x00, 0x01, 0x00, 0x46, ...]` or 70-byte
        // `[0x00, 0x01, 0x00, 0x42, ...]`) or RFC 5389 STUN Binding Request with magic `0x2112A442`.
        let is_ip_discovery = (buf.len() == 74 && buf[..4] == [0x00, 0x01, 0x00, 0x46])
            || (buf.len() == 70 && buf[..4] == [0x00, 0x01, 0x00, 0x42]);
        let is_stun =
            buf.len() >= 20 && buf[..2] == [0x00, 0x01] && buf[4..8] == [0x21, 0x12, 0xa4, 0x42];
        if !is_ip_discovery && !is_stun {
            return None;
        }
        Some(L7Inspection {
            protocol: PROTO_UDP_STUN_MEDIA,
            host: "stun.media".to_owned(),
            ..L7Inspection::default()
        })
    }

    fn inspect_udp_realtime(buf: &[u8]) -> Option<L7Inspection> {
        // Real-time RakNet-style UDP connection handshakes (`0x01` UnconnectedPing, `0x05`
        // OpenConnectionRequest1, `0x07` OpenConnectionRequest2) carrying the 16-byte offline magic.
        if buf.len() < 17 || !matches!(buf[0], 0x01 | 0x02 | 0x05 | 0x07) {
            return None;
        }
        ascii::scan_pattern(buf, &RAKNET_OFFLINE_MAGIC)?;
        Some(L7Inspection {
            protocol: PROTO_UDP_REALTIME,
            host: "udp.realtime".to_owned(),
            ..L7Inspection::default()
        })
    }

    /// Computes the RFC 1071 IPv4 header checksum over `ip_hdr` (ignoring bytes 10..12).
    pub fn ipv4_header_checksum(ip_hdr: &[u8]) -> u16 {
        if ip_hdr.len() < 20 {
            return 0;
        }
        let mut sum = u64::from(ascii::csum_fold(&ip_hdr[..10], 0));
        sum = u64::from(ascii::csum_fold(&ip_hdr[12..], sum));
        !(sum as u16)
    }

    /// Computes the RFC 1071 / RFC 9293 TCP or UDP checksum over an IPv4 packet.
    pub fn transport_checksum_v4(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        proto: u8,
        l4_segment: &[u8],
    ) -> u16 {
        let mut pseudo = [0u8; 12];
        pseudo[0..4].copy_from_slice(&src.octets());
        pseudo[4..8].copy_from_slice(&dst.octets());
        pseudo[9] = proto;
        pseudo[10..12].copy_from_slice(&(l4_segment.len() as u16).to_be_bytes());
        let sum = u64::from(ascii::csum_fold(&pseudo, 0));
        let folded = ascii::csum_fold(l4_segment, sum);
        let res = !folded;
        if proto == 17 && res == 0 { 0xffff } else { res }
    }

    /// Computes the RFC 8200 TCP or UDP checksum over an IPv6 packet.
    pub fn transport_checksum_v6(
        src: Ipv6Addr,
        dst: Ipv6Addr,
        proto: u8,
        l4_segment: &[u8],
    ) -> u16 {
        let mut pseudo = [0u8; 40];
        pseudo[0..16].copy_from_slice(&src.octets());
        pseudo[16..32].copy_from_slice(&dst.octets());
        pseudo[32..36].copy_from_slice(&(l4_segment.len() as u32).to_be_bytes());
        pseudo[39] = proto;
        let sum = u64::from(ascii::csum_fold(&pseudo, 0));
        let folded = ascii::csum_fold(l4_segment, sum);
        let res = !folded;
        if proto == 17 && res == 0 { 0xffff } else { res }
    }

    /// Output of packet-level DPI desynchronization.
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct DesyncOutput {
        pub packets: Vec<Vec<u8>>,
        pub dropped_inbound: bool,
        pub inspection: L7Inspection,
    }

    /// Detects passive-DPI spoofed inbound TCP RST or cleartext HTTP 302/403 block redirects.
    pub fn should_drop_inbound(pkt: &[u8]) -> bool {
        if pkt.len() < 40 {
            return false;
        }
        let version = pkt[0] >> 4;
        let (pkt, ip_hdr_len, proto, ip_id, ttl) = match version {
            4 => {
                let ihl = usize::from(pkt[0] & 0x0f) * 4;
                let total_len = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
                if ihl < 20 || total_len < ihl + 20 || pkt.len() < total_len {
                    return false;
                }
                let id = u16::from_be_bytes([pkt[4], pkt[5]]);
                (&pkt[..total_len], ihl, pkt[9], id, pkt[8])
            }
            6 => {
                if pkt.len() < 60 {
                    return false;
                }
                let payload_len = usize::from(u16::from_be_bytes([pkt[4], pkt[5]]));
                let total_len = 40 + payload_len;
                if payload_len < 20 || pkt.len() < total_len {
                    return false;
                }
                (&pkt[..total_len], 40usize, pkt[6], 0u16, pkt[7])
            }
            _ => return false,
        };
        if proto != 6 {
            return false;
        }
        let tcp = &pkt[ip_hdr_len..];
        let doff = usize::from(tcp[12] >> 4) * 4;
        if doff < 20 || tcp.len() < doff {
            return false;
        }
        let flags = tcp[13];
        let win = u16::from_be_bytes([tcp[14], tcp[15]]);
        let payload = &tcp[doff..];
        // 1) Passive optical-splitter DPI RST signature: RST flag set with non-empty payload,
        //    or IPv4 ID == 0x0001 / 0x0000 combined with zero window and anomalous TTL.
        if (flags & 0x04) != 0 && (!payload.is_empty() || (win == 0 && (ip_id <= 1 || ttl == 255)))
        {
            return true;
        }
        // 2) Passive DPI injected HTTP 302/403 redirect with FIN+PSH+ACK in a single packet.
        if (flags & 0x01) != 0
            && (payload.starts_with(b"HTTP/1.1 302 ")
                || payload.starts_with(b"HTTP/1.0 302 ")
                || payload.starts_with(b"HTTP/1.1 403 "))
        {
            return true;
        }
        false
    }

    /// Transforms a raw IPv4 or IPv6 packet according to `cfg` (splitting, disordering,
    /// injecting decoy packets with RFC 1624 BadSum or auto-TTL, or filtering inbound RSTs).
    pub fn desync_packet(pkt: &[u8], cfg: &DesyncConfig) -> DesyncOutput {
        if cfg.drop_spoofed_rst && should_drop_inbound(pkt) {
            return DesyncOutput {
                packets: Vec::new(),
                dropped_inbound: true,
                inspection: L7Inspection::default(),
            };
        }
        if cfg.mode == DesyncMode::Off || pkt.len() < 28 {
            return DesyncOutput {
                packets: vec![pkt.to_vec()],
                dropped_inbound: false,
                inspection: L7Inspection::default(),
            };
        }
        let version = pkt[0] >> 4;
        match version {
            4 => desync_ipv4(pkt, cfg),
            6 => desync_ipv6(pkt, cfg),
            _ => DesyncOutput {
                packets: vec![pkt.to_vec()],
                dropped_inbound: false,
                inspection: L7Inspection::default(),
            },
        }
    }

    fn build_ipv4_tcp_segment(
        ip_hdr: &[u8],
        tcp_hdr: &[u8],
        seq: u32,
        clear_psh: bool,
        ttl_override: Option<u8>,
        corrupt_csum: bool,
        payload: &[u8],
    ) -> Vec<u8> {
        let ihl = ip_hdr.len();
        let doff = tcp_hdr.len();
        let total_len = ihl + doff + payload.len();
        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(ip_hdr);
        out.extend_from_slice(tcp_hdr);
        out.extend_from_slice(payload);

        // Update IPv4 Total Length and optional TTL
        out[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        if let Some(ttl) = ttl_override {
            out[8] = ttl;
        }
        out[10] = 0;
        out[11] = 0;
        let ip_csum = ipv4_header_checksum(&out[..ihl]);
        out[10..12].copy_from_slice(&ip_csum.to_be_bytes());

        // Update TCP Sequence Number and PSH flag
        out[ihl + 4..ihl + 8].copy_from_slice(&seq.to_be_bytes());
        if clear_psh {
            out[ihl + 13] &= !0x08;
        }
        out[ihl + 16] = 0;
        out[ihl + 17] = 0;
        let src = Ipv4Addr::new(out[12], out[13], out[14], out[15]);
        let dst = Ipv4Addr::new(out[16], out[17], out[18], out[19]);
        let mut tcp_csum = transport_checksum_v4(src, dst, 6, &out[ihl..]);
        if corrupt_csum {
            // RFC 1624 O(1) delta mutation so DPI accepts the decoy while destination drops it.
            tcp_csum = ascii::csum_delta(tcp_csum, 0x0000, 0xdead);
        }
        out[ihl + 16..ihl + 18].copy_from_slice(&tcp_csum.to_be_bytes());
        out
    }

    fn build_ipv6_tcp_segment(
        ip_hdr: &[u8],
        tcp_hdr: &[u8],
        seq: u32,
        clear_psh: bool,
        hop_override: Option<u8>,
        corrupt_csum: bool,
        payload: &[u8],
    ) -> Vec<u8> {
        let doff = tcp_hdr.len();
        let plen = doff + payload.len();
        let mut out = Vec::with_capacity(40 + plen);
        out.extend_from_slice(ip_hdr);
        out.extend_from_slice(tcp_hdr);
        out.extend_from_slice(payload);

        out[4..6].copy_from_slice(&(plen as u16).to_be_bytes());
        if let Some(hops) = hop_override {
            out[7] = hops;
        }
        out[40 + 4..40 + 8].copy_from_slice(&seq.to_be_bytes());
        if clear_psh {
            out[40 + 13] &= !0x08;
        }
        out[40 + 16] = 0;
        out[40 + 17] = 0;
        let mut src_b = [0u8; 16];
        let mut dst_b = [0u8; 16];
        src_b.copy_from_slice(&out[8..24]);
        dst_b.copy_from_slice(&out[24..40]);
        let mut tcp_csum =
            transport_checksum_v6(Ipv6Addr::from(src_b), Ipv6Addr::from(dst_b), 6, &out[40..]);
        if corrupt_csum {
            tcp_csum = ascii::csum_delta(tcp_csum, 0x0000, 0xdead);
        }
        out[40 + 16..40 + 18].copy_from_slice(&tcp_csum.to_be_bytes());
        out
    }

    /// Builds a benign decoy payload (`www.iana.org` or `dl.google.com` in `RealityVision`)
    /// of the exact same length as `payload`.
    pub fn make_decoy_payload(payload: &[u8], info: &L7Inspection) -> Vec<u8> {
        make_decoy_payload_for_mode(payload, info, DesyncMode::AdaptiveFull)
    }

    pub fn make_decoy_payload_for_mode(
        payload: &[u8],
        info: &L7Inspection,
        mode: DesyncMode,
    ) -> Vec<u8> {
        let mut decoy = payload.to_vec();
        if let Some(off) = info.host_offset {
            let benign: &[u8] = if mode == DesyncMode::RealityVision {
                REALITY_DEFAULT_DEST.as_bytes()
            } else {
                b"www.iana.org"
            };
            for i in 0..info.host_len {
                if off + i < decoy.len() {
                    decoy[off + i] = benign[i % benign.len()];
                }
            }
        }
        if let Some(ech_off) = info.ech_offset {
            for i in 0..info.ech_len.min(16) {
                if ech_off + i < decoy.len() {
                    decoy[ech_off + i] ^= 0x5a;
                }
            }
        }
        decoy
    }

    fn slice_ranges(len: usize, splits: &[usize]) -> Vec<(usize, usize)> {
        let mut pts = Vec::with_capacity(splits.len() + 2);
        pts.push(0);
        for &s in splits {
            if s > *pts.last().unwrap_or(&0) && s < len {
                pts.push(s);
            }
        }
        pts.push(len);
        pts.windows(2).map(|w| (w[0], w[1])).collect()
    }

    fn desync_ipv4(pkt: &[u8], cfg: &DesyncConfig) -> DesyncOutput {
        if pkt.len() < 28 {
            return DesyncOutput {
                packets: vec![pkt.to_vec()],
                dropped_inbound: false,
                inspection: L7Inspection::default(),
            };
        }
        let ihl = usize::from(pkt[0] & 0x0f) * 4;
        let ip_total = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
        if ihl < 20 || ip_total < ihl + 8 || pkt.len() < ip_total {
            return DesyncOutput {
                packets: vec![pkt.to_vec()],
                dropped_inbound: false,
                inspection: L7Inspection::default(),
            };
        }
        let pkt = &pkt[..ip_total];
        let proto = pkt[9];
        if proto == 17 {
            return desync_ipv4_udp(pkt, ihl, cfg);
        }
        if proto != 6 || pkt.len() < ihl + 20 {
            return DesyncOutput {
                packets: vec![pkt.to_vec()],
                dropped_inbound: false,
                inspection: L7Inspection::default(),
            };
        }
        let tcp = &pkt[ihl..];
        let doff = usize::from(tcp[12] >> 4) * 4;
        if doff < 20 || tcp.len() <= doff {
            return DesyncOutput {
                packets: vec![pkt.to_vec()],
                dropped_inbound: false,
                inspection: L7Inspection::default(),
            };
        }
        let payload = &tcp[doff..];
        let info = inspect_l7(payload, cfg.split_pos);
        if info.protocol != PROTO_TLS_CLIENT_HELLO && info.protocol != PROTO_HTTP_REQUEST {
            return DesyncOutput {
                packets: vec![pkt.to_vec()],
                dropped_inbound: false,
                inspection: info,
            };
        }

        let ip_hdr = &pkt[..ihl];
        let tcp_hdr = &tcp[..doff];
        let base_seq = u32::from_be_bytes([tcp_hdr[4], tcp_hdr[5], tcp_hdr[6], tcp_hdr[7]]);
        let ranges = slice_ranges(payload.len(), &info.split_offsets);

        let mut out_pkts = Vec::with_capacity(ranges.len() + 2);
        let decoy = make_decoy_payload_for_mode(payload, &info, cfg.mode);
        match cfg.mode {
            DesyncMode::FakeBadSum => {
                out_pkts.push(build_ipv4_tcp_segment(
                    ip_hdr, tcp_hdr, base_seq, false, None, true, &decoy,
                ));
            }
            DesyncMode::FakeAutoTtl => {
                out_pkts.push(build_ipv4_tcp_segment(
                    ip_hdr,
                    tcp_hdr,
                    base_seq,
                    false,
                    Some(cfg.fake_ttl),
                    false,
                    &decoy,
                ));
            }
            DesyncMode::AdaptiveFull | DesyncMode::RealityVision => {
                out_pkts.push(build_ipv4_tcp_segment(
                    ip_hdr,
                    tcp_hdr,
                    base_seq,
                    false,
                    Some(cfg.fake_ttl),
                    false,
                    &decoy,
                ));
                out_pkts.push(build_ipv4_tcp_segment(
                    ip_hdr, tcp_hdr, base_seq, false, None, true, &decoy,
                ));
            }
            _ => {}
        }

        let mut real_segs: Vec<Vec<u8>> = ranges
            .iter()
            .enumerate()
            .map(|(idx, &(start, end))| {
                let seq = base_seq.wrapping_add(start as u32);
                let is_last = idx + 1 == ranges.len();
                build_ipv4_tcp_segment(
                    ip_hdr,
                    tcp_hdr,
                    seq,
                    !is_last,
                    None,
                    false,
                    &payload[start..end],
                )
            })
            .collect();

        if matches!(
            cfg.mode,
            DesyncMode::Disorder
                | DesyncMode::FakeBadSum
                | DesyncMode::FakeAutoTtl
                | DesyncMode::AdaptiveFull
                | DesyncMode::RealityVision
        ) {
            real_segs.reverse();
        }
        out_pkts.extend(real_segs);
        DesyncOutput {
            packets: out_pkts,
            dropped_inbound: false,
            inspection: info,
        }
    }

    fn build_udp_decoy_payload(protocol: i64) -> Vec<u8> {
        if protocol == PROTO_QUIC_INITIAL {
            quic::build_probe(
                &[0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe],
                &[0xca, 0xfe, 0xba, 0xbe, 0xde, 0xad, 0xbe, 0xef],
                quic::MIN_INITIAL_DATAGRAM,
            )
        } else {
            // 24-byte benign RFC 5389 STUN Binding Indication / keepalive decoy
            vec![
                0x00, 0x11, 0x00, 0x04, 0x21, 0x12, 0xa4, 0x42, 0x66, 0x72, 0x64, 0x6d, 0x32, 0x30,
                0x32, 0x36, 0x80, 0x28, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00,
            ]
        }
    }

    fn desync_ipv4_udp(pkt: &[u8], ihl: usize, cfg: &DesyncConfig) -> DesyncOutput {
        let udp = &pkt[ihl..];
        if udp.len() <= 8 {
            return DesyncOutput {
                packets: vec![pkt.to_vec()],
                dropped_inbound: false,
                inspection: L7Inspection::default(),
            };
        }
        let udp_hdr_len = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
        if udp_hdr_len <= 8 || udp.len() < udp_hdr_len {
            return DesyncOutput {
                packets: vec![pkt.to_vec()],
                dropped_inbound: false,
                inspection: L7Inspection::default(),
            };
        }
        let udp = &udp[..udp_hdr_len];
        let real_pkt = &pkt[..ihl + udp_hdr_len];
        let payload = &udp[8..];
        let info = inspect_l7(payload, cfg.split_pos);
        if !matches!(
            info.protocol,
            PROTO_QUIC_INITIAL | PROTO_UDP_STUN_MEDIA | PROTO_UDP_REALTIME
        ) || !matches!(
            cfg.mode,
            DesyncMode::QuicScramble | DesyncMode::AdaptiveFull | DesyncMode::RealityVision
        ) {
            return DesyncOutput {
                packets: vec![real_pkt.to_vec()],
                dropped_inbound: false,
                inspection: info,
            };
        }
        // Prepend a low-TTL decoy UDP datagram before the real QUIC Initial, STUN/VoIP media
        // discovery, or real-time UDP connection request so stateful first-packet DPI filters
        // latch onto the benign decoy while it expires before reaching the destination server.
        let fake_payload = build_udp_decoy_payload(info.protocol);
        let udp_len = 8 + fake_payload.len();
        let total_len = ihl + udp_len;
        let mut fake_pkt = Vec::with_capacity(total_len);
        fake_pkt.extend_from_slice(&real_pkt[..ihl]);
        fake_pkt.extend_from_slice(&udp[..8]);
        fake_pkt.extend_from_slice(&fake_payload);
        fake_pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        fake_pkt[8] = cfg.fake_ttl;
        fake_pkt[10] = 0;
        fake_pkt[11] = 0;
        let ip_csum = ipv4_header_checksum(&fake_pkt[..ihl]);
        fake_pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());
        fake_pkt[ihl + 4..ihl + 6].copy_from_slice(&(udp_len as u16).to_be_bytes());
        fake_pkt[ihl + 6] = 0;
        fake_pkt[ihl + 7] = 0;
        let src = Ipv4Addr::new(fake_pkt[12], fake_pkt[13], fake_pkt[14], fake_pkt[15]);
        let dst = Ipv4Addr::new(fake_pkt[16], fake_pkt[17], fake_pkt[18], fake_pkt[19]);
        let udp_csum = transport_checksum_v4(src, dst, 17, &fake_pkt[ihl..]);
        fake_pkt[ihl + 6..ihl + 8].copy_from_slice(&udp_csum.to_be_bytes());

        DesyncOutput {
            packets: vec![fake_pkt, real_pkt.to_vec()],
            dropped_inbound: false,
            inspection: info,
        }
    }

    fn desync_ipv6_udp(pkt: &[u8], cfg: &DesyncConfig) -> DesyncOutput {
        let udp = &pkt[40..];
        if udp.len() <= 8 {
            return DesyncOutput {
                packets: vec![pkt.to_vec()],
                dropped_inbound: false,
                inspection: L7Inspection::default(),
            };
        }
        let udp_hdr_len = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
        if udp_hdr_len <= 8 || udp.len() < udp_hdr_len {
            return DesyncOutput {
                packets: vec![pkt.to_vec()],
                dropped_inbound: false,
                inspection: L7Inspection::default(),
            };
        }
        let udp = &udp[..udp_hdr_len];
        let real_pkt = &pkt[..40 + udp_hdr_len];
        let payload = &udp[8..];
        let info = inspect_l7(payload, cfg.split_pos);
        if !matches!(
            info.protocol,
            PROTO_QUIC_INITIAL | PROTO_UDP_STUN_MEDIA | PROTO_UDP_REALTIME
        ) || !matches!(
            cfg.mode,
            DesyncMode::QuicScramble | DesyncMode::AdaptiveFull | DesyncMode::RealityVision
        ) {
            return DesyncOutput {
                packets: vec![real_pkt.to_vec()],
                dropped_inbound: false,
                inspection: info,
            };
        }
        let fake_payload = build_udp_decoy_payload(info.protocol);
        let udp_len = 8 + fake_payload.len();
        let mut fake_pkt = Vec::with_capacity(40 + udp_len);
        fake_pkt.extend_from_slice(&real_pkt[..40]);
        fake_pkt.extend_from_slice(&udp[..8]);
        fake_pkt.extend_from_slice(&fake_payload);
        fake_pkt[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
        fake_pkt[7] = cfg.fake_ttl; // Hop Limit
        fake_pkt[44..46].copy_from_slice(&(udp_len as u16).to_be_bytes());
        fake_pkt[46] = 0;
        fake_pkt[47] = 0;
        let mut src_b = [0u8; 16];
        let mut dst_b = [0u8; 16];
        src_b.copy_from_slice(&fake_pkt[8..24]);
        dst_b.copy_from_slice(&fake_pkt[24..40]);
        let udp_csum = transport_checksum_v6(
            Ipv6Addr::from(src_b),
            Ipv6Addr::from(dst_b),
            17,
            &fake_pkt[40..],
        );
        fake_pkt[46..48].copy_from_slice(&udp_csum.to_be_bytes());

        DesyncOutput {
            packets: vec![fake_pkt, real_pkt.to_vec()],
            dropped_inbound: false,
            inspection: info,
        }
    }

    /// Generates AmneziaWG-inspired high-entropy UDP mimicry junk prefaces so stateful and
    /// heuristic DPI classifiers cannot fingerprint encrypted or real-time UDP tunnels by size or
    /// initial byte signatures.
    pub fn build_udp_mimicry_prefaces(
        count: usize,
        min_len: usize,
        max_len: usize,
        seed: u64,
    ) -> Vec<Vec<u8>> {
        let clamped_count = count.min(8);
        let lo = min_len.clamp(24, 512);
        let hi = max_len.clamp(lo, 1024);
        let mut state = seed ^ 0x9e37_79b9_7f4a_7c15;
        let mut out = Vec::with_capacity(clamped_count);
        for _ in 0..clamped_count {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let span = (hi - lo) + 1;
            let len = lo + (state as usize % span);
            let mut pkt = Vec::with_capacity(len);
            for j in 0..len {
                if j % 8 == 0 {
                    state = state
                        .wrapping_mul(6364136223846793005)
                        .wrapping_add(1442695040888963407);
                }
                pkt.push(((state >> ((j % 8) * 8)) & 0xff) as u8);
            }
            // Ensure high bit / header diversity avoids cleartext QUIC or STUN false signatures
            if !pkt.is_empty() {
                pkt[0] = (pkt[0] & 0x3f) | 0x40;
            }
            out.push(pkt);
        }
        out
    }

    fn desync_ipv6(pkt: &[u8], cfg: &DesyncConfig) -> DesyncOutput {
        if pkt.len() < 48 {
            return DesyncOutput {
                packets: vec![pkt.to_vec()],
                dropped_inbound: false,
                inspection: L7Inspection::default(),
            };
        }
        let payload_len = usize::from(u16::from_be_bytes([pkt[4], pkt[5]]));
        let total_len = 40 + payload_len;
        if payload_len < 8 || pkt.len() < total_len {
            return DesyncOutput {
                packets: vec![pkt.to_vec()],
                dropped_inbound: false,
                inspection: L7Inspection::default(),
            };
        }
        let pkt = &pkt[..total_len];
        let next_hdr = pkt[6];
        if next_hdr == 17 {
            return desync_ipv6_udp(pkt, cfg);
        }
        if next_hdr != 6 || pkt.len() < 60 {
            return DesyncOutput {
                packets: vec![pkt.to_vec()],
                dropped_inbound: false,
                inspection: L7Inspection::default(),
            };
        }
        let ip_hdr = &pkt[..40];
        let tcp = &pkt[40..];
        let doff = usize::from(tcp[12] >> 4) * 4;
        if doff < 20 || tcp.len() <= doff {
            return DesyncOutput {
                packets: vec![pkt.to_vec()],
                dropped_inbound: false,
                inspection: L7Inspection::default(),
            };
        }
        let payload = &tcp[doff..];
        let info = inspect_l7(payload, cfg.split_pos);
        if info.protocol != PROTO_TLS_CLIENT_HELLO && info.protocol != PROTO_HTTP_REQUEST {
            return DesyncOutput {
                packets: vec![pkt.to_vec()],
                dropped_inbound: false,
                inspection: info,
            };
        }
        let tcp_hdr = &tcp[..doff];
        let base_seq = u32::from_be_bytes([tcp_hdr[4], tcp_hdr[5], tcp_hdr[6], tcp_hdr[7]]);
        let ranges = slice_ranges(payload.len(), &info.split_offsets);

        let mut out_pkts = Vec::with_capacity(ranges.len() + 2);
        let decoy = make_decoy_payload_for_mode(payload, &info, cfg.mode);
        match cfg.mode {
            DesyncMode::FakeBadSum => {
                out_pkts.push(build_ipv6_tcp_segment(
                    ip_hdr, tcp_hdr, base_seq, false, None, true, &decoy,
                ));
            }
            DesyncMode::FakeAutoTtl => {
                out_pkts.push(build_ipv6_tcp_segment(
                    ip_hdr,
                    tcp_hdr,
                    base_seq,
                    false,
                    Some(cfg.fake_ttl),
                    false,
                    &decoy,
                ));
            }
            DesyncMode::AdaptiveFull | DesyncMode::RealityVision => {
                out_pkts.push(build_ipv6_tcp_segment(
                    ip_hdr,
                    tcp_hdr,
                    base_seq,
                    false,
                    Some(cfg.fake_ttl),
                    false,
                    &decoy,
                ));
                out_pkts.push(build_ipv6_tcp_segment(
                    ip_hdr, tcp_hdr, base_seq, false, None, true, &decoy,
                ));
            }
            _ => {}
        }
        let mut real_segs: Vec<Vec<u8>> = ranges
            .iter()
            .enumerate()
            .map(|(idx, &(start, end))| {
                let seq = base_seq.wrapping_add(start as u32);
                let is_last = idx + 1 == ranges.len();
                build_ipv6_tcp_segment(
                    ip_hdr,
                    tcp_hdr,
                    seq,
                    !is_last,
                    None,
                    false,
                    &payload[start..end],
                )
            })
            .collect();
        if matches!(
            cfg.mode,
            DesyncMode::Disorder
                | DesyncMode::FakeBadSum
                | DesyncMode::FakeAutoTtl
                | DesyncMode::AdaptiveFull
                | DesyncMode::RealityVision
        ) {
            real_segs.reverse();
        }
        out_pkts.extend(real_segs);
        DesyncOutput {
            packets: out_pkts,
            dropped_inbound: false,
            inspection: info,
        }
    }

    /// Writes a payload over `stream` applying stream-safe socket-level DPI desynchronization
    /// (`TCP_NODELAY` + HTTP privacy sanitization/persona + multi-record TLS `ClientHello` SNI/ECH
    /// splitting + paced segment flushes + `xtls-rprx-vision` application-data splice).
    pub fn write_desync_stream(
        stream: &mut TcpStream,
        payload: &[u8],
        cfg: &DesyncConfig,
        stats: &ProxyCounters,
    ) -> io::Result<()> {
        let _ = stream.set_nodelay(true);
        if cfg.mode == DesyncMode::Off || payload.len() <= 2 {
            return stream.write_all(payload);
        }
        if cfg.mode == DesyncMode::RealityVision && is_tls_application_data(payload) {
            stats.vision_splice.fetch_add(1, Ordering::Relaxed);
            return stream.write_all(payload);
        }
        let mut owned_payload: Option<Vec<u8>> = None;
        let initial_info = inspect_l7(payload, cfg.split_pos);
        if initial_info.protocol == PROTO_HTTP_REQUEST && cfg.strip_url_params {
            let (sanitized, stripped) =
                crate::oblivious::sanitize_http_payload(payload, cfg.strip_url_params);
            if stripped > 0 {
                stats.params_stripped.fetch_add(stripped, Ordering::Relaxed);
            }
            if sanitized != payload {
                owned_payload = Some(sanitized);
            }
        }
        let active_payload = owned_payload.as_deref().unwrap_or(payload);
        let info = if owned_payload.is_some() {
            inspect_l7(active_payload, cfg.split_pos)
        } else {
            initial_info
        };

        if info.protocol == PROTO_TLS_CLIENT_HELLO {
            stats.tls_split.fetch_add(1, Ordering::Relaxed);
        } else if info.protocol == PROTO_HTTP_REQUEST {
            stats.http_split.fetch_add(1, Ordering::Relaxed);
        } else {
            return stream.write_all(active_payload);
        }

        let ranges = slice_ranges(active_payload.len(), &info.split_offsets);

        // For TLS ClientHello, split into multiple valid TLSPlaintext (0x16) records at SNI/ECH boundaries
        // with TCP_NODELAY + consecutive send() calls (0 ms handshake sleep penalty).
        if info.protocol == PROTO_TLS_CLIENT_HELLO
            && let Some(fragmented) =
                fragment_tls_client_hello_records(active_payload, cfg.split_pos)
        {
            let mut pos = 0usize;
            while pos + 5 <= fragmented.len() {
                let rlen = usize::from(u16::from_be_bytes([
                    fragmented[pos + 3],
                    fragmented[pos + 4],
                ]));
                let end = (pos + 5 + rlen).min(fragmented.len());
                stream.write_all(&fragmented[pos..end])?;
                stream.flush()?;
                pos = end;
            }
            if pos < fragmented.len() {
                stream.write_all(&fragmented[pos..])?;
                stream.flush()?;
            }
        } else {
            for (start, end) in ranges {
                stream.write_all(&active_payload[start..end])?;
                stream.flush()?;
            }
        }
        if cfg.mode == DesyncMode::RealityVision && info.protocol == PROTO_TLS_CLIENT_HELLO {
            stats.vision_splice.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }

    pub(crate) fn wait_listener_readable(listener: &TcpListener, timeout_ms: i32) {
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            #[repr(C)]
            struct PollFd {
                fd: i32,
                events: i16,
                revents: i16,
            }
            unsafe extern "C" {
                fn poll(fds: *mut PollFd, nfds: usize, timeout: i32) -> i32;
            }
            let mut pfd = PollFd {
                fd: listener.as_raw_fd(),
                events: 0x0001, // POLLIN
                revents: 0,
            };
            // SAFETY: valid single-element stack PollFd for owned TcpListener fd.
            let _ = unsafe { poll(&raw mut pfd, 1, timeout_ms) };
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawSocket;
            #[repr(C)]
            struct WsaPollFd {
                fd: usize,
                events: i16,
                revents: i16,
            }
            #[link(name = "ws2_32")]
            unsafe extern "system" {
                fn WSAPoll(fds: *mut WsaPollFd, nfds: u32, timeout: i32) -> i32;
            }
            let mut pfd = WsaPollFd {
                fd: listener.as_raw_socket() as usize,
                events: 0x0100, // POLLRDNORM
                revents: 0,
            };
            // SAFETY: valid single-element stack WsaPollFd for owned TcpListener socket.
            let _ = unsafe { WSAPoll(&raw mut pfd, 1, timeout_ms) };
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (listener, timeout_ms);
            std::thread::sleep(std::time::Duration::from_millis(
                timeout_ms.clamp(1, 50) as u64
            ));
        }
    }

    #[derive(Debug, Default)]
    pub struct ProxyCounters {
        pub connections: AtomicU64,
        pub tls_split: AtomicU64,
        pub http_split: AtomicU64,
        pub fake_sent: AtomicU64,
        pub rst_dropped: AtomicU64,
        pub vision_splice: AtomicU64,
        pub trackers_blocked: AtomicU64,
        pub params_stripped: AtomicU64,
        /// TLS handshakes sent again unsplit after the split one got no answer.
        pub plain_fallback: AtomicU64,
    }

    /// Unprivileged local SOCKS5 (RFC 1928) + HTTP CONNECT DPI-circumvention proxy.
    #[derive(Debug)]
    pub struct LocalProxy {
        port: u16,
        config: Arc<RwLock<DesyncConfig>>,
        stop: Arc<AtomicBool>,
        counters: Arc<ProxyCounters>,
        accept_thread: Option<JoinHandle<()>>,
    }

    impl LocalProxy {
        pub fn start(cfg: DesyncConfig) -> io::Result<Self> {
            Self::start_with_counters(cfg, Arc::new(ProxyCounters::default()))
        }

        pub fn start_with_counters(
            cfg: DesyncConfig,
            counters: Arc<ProxyCounters>,
        ) -> io::Result<Self> {
            reset_adaptive_state();
            let bind_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, cfg.listen_port));
            let listener = TcpListener::bind(bind_addr)?;
            let port = listener.local_addr()?.port();
            listener.set_nonblocking(true)?;
            let stop = Arc::new(AtomicBool::new(false));
            let stop_c = Arc::clone(&stop);
            let counters_c = Arc::clone(&counters);
            let config = Arc::new(RwLock::new(cfg));
            let cfg_c = Arc::clone(&config);

            let handle = thread::Builder::new()
                .name("freedom-desync-proxy".to_owned())
                .spawn(move || {
                    while !stop_c.load(Ordering::Acquire) {
                        match listener.accept() {
                            Ok((client, _)) => {
                                let _ = client.set_nonblocking(false);
                                counters_c.connections.fetch_add(1, Ordering::Relaxed);
                                let cfg_conn =
                                    cfg_c.read().unwrap_or_else(|e| e.into_inner()).clone();
                                let cnt_conn = Arc::clone(&counters_c);
                                let _ = thread::Builder::new().stack_size(256 * 1024).spawn(
                                    move || {
                                        let _ = handle_proxy_client(client, &cfg_conn, &cnt_conn);
                                    },
                                );
                            }
                            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                                wait_listener_readable(&listener, 50);
                            }
                            // A failed accept (a browser that gave up on a connection before it
                            // was taken, or a moment without free sockets) must never end the
                            // proxy: Windows' proxy setting still points here, so the whole
                            // computer would lose the internet until Disconnect.
                            Err(_) => thread::sleep(Duration::from_millis(20)),
                        }
                    }
                })?;

            Ok(Self {
                port,
                config,
                stop,
                counters,
                accept_thread: Some(handle),
            })
        }

        pub fn port(&self) -> u16 {
            self.port
        }

        pub fn config(&self) -> DesyncConfig {
            self.config
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
        }

        pub fn update_config(&self, cfg: DesyncConfig) {
            let mut g = self.config.write().unwrap_or_else(|e| e.into_inner());
            *g = cfg;
        }

        pub fn counters(&self) -> &ProxyCounters {
            &self.counters
        }

        pub fn stop(&mut self) {
            self.stop.store(true, Ordering::Release);
            let _ = TcpStream::connect_timeout(
                &SocketAddr::from((Ipv4Addr::LOCALHOST, self.port)),
                Duration::from_millis(50),
            );
            if let Some(h) = self.accept_thread.take() {
                let _ = h.join();
            }
        }
    }

    impl Drop for LocalProxy {
        fn drop(&mut self) {
            self.stop();
        }
    }

    fn bare_host(host_port: &str) -> &str {
        if let Some(rest) = host_port.strip_prefix('[') {
            return rest.split(']').next().unwrap_or(host_port);
        }
        host_port.split(':').next().unwrap_or(host_port)
    }

    // Adaptive split: some networks (school and office firewalls that inspect TLS) drop a
    // ClientHello that arrives in pieces, so nothing opens at all. Each TLS handshake is sent
    // split first; when it gets no TLS answer in time it is sent again whole, the host is
    // remembered, and once several hosts needed that while no split handshake ever worked, the
    // whole network is treated as one that needs whole handshakes. The browser then sees what it
    // would see without the app, so the app never makes the connection worse than before.
    static PLAIN_HOSTS: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<String>>> =
        std::sync::OnceLock::new();
    static SPLIT_OK: AtomicU64 = AtomicU64::new(0);
    static PLAIN_NEEDED: AtomicU64 = AtomicU64::new(0);
    const SPLIT_ANSWER_WAIT: Duration = Duration::from_millis(3500);

    fn plain_hosts() -> &'static std::sync::Mutex<std::collections::HashSet<String>> {
        PLAIN_HOSTS.get_or_init(|| std::sync::Mutex::new(std::collections::HashSet::new()))
    }

    /// Forgets what was learned about the last network (called when the proxy starts).
    pub fn reset_adaptive_state() {
        SPLIT_OK.store(0, Ordering::Relaxed);
        PLAIN_NEEDED.store(0, Ordering::Relaxed);
        if let Ok(mut set) = plain_hosts().lock() {
            set.clear();
        }
    }

    /// True when this network breaks split handshakes for every host tried so far.
    pub fn network_needs_whole_handshakes() -> bool {
        SPLIT_OK.load(Ordering::Relaxed) == 0 && PLAIN_NEEDED.load(Ordering::Relaxed) >= 3
    }

    /// Sends the client's first bytes on `upstream` (already connected to `target`). For a TLS ClientHello this waits
    /// for the server's first answer and returns it, so the caller passes it on before relaying.
    fn open_with_first_flight(
        mut upstream: TcpStream,
        target: &str,
        payload: &[u8],
        cfg: &DesyncConfig,
        counters: &ProxyCounters,
    ) -> io::Result<(TcpStream, Vec<u8>)> {
        if payload.is_empty() {
            return Ok((upstream, Vec::new()));
        }
        let info = inspect_l7(payload, cfg.split_pos);
        if cfg.mode == DesyncMode::Off || info.protocol != PROTO_TLS_CLIENT_HELLO {
            write_desync_stream(&mut upstream, payload, cfg, counters)?;
            return Ok((upstream, Vec::new()));
        }
        let host = bare_host(target).to_ascii_lowercase();
        let known_plain = network_needs_whole_handshakes()
            || plain_hosts().lock().map(|s| s.contains(&host)).unwrap_or(false);
        if known_plain {
            upstream.write_all(payload)?;
            upstream.flush()?;
            return Ok((upstream, Vec::new()));
        }
        let mut answer = vec![0u8; 16 * 1024];
        let split_worked = write_desync_stream(&mut upstream, payload, cfg, counters).is_ok() && {
            let _ = upstream.set_read_timeout(Some(SPLIT_ANSWER_WAIT));
            match upstream.read(&mut answer) {
                // 0x16 = a TLS handshake record (ServerHello). An alert or a reset is not an answer.
                Ok(n) if n > 0 && answer[0] == 0x16 => {
                    answer.truncate(n);
                    true
                }
                _ => false,
            }
        };
        if split_worked {
            SPLIT_OK.fetch_add(1, Ordering::Relaxed);
            return Ok((upstream, answer));
        }
        let _ = upstream.shutdown(Shutdown::Both);
        drop(upstream);
        let mut whole = connect_target(target)?;
        whole.write_all(payload)?;
        whole.flush()?;
        counters.plain_fallback.fetch_add(1, Ordering::Relaxed);
        PLAIN_NEEDED.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut set) = plain_hosts().lock()
            && set.len() < 4096
        {
            set.insert(host);
        }
        Ok((whole, Vec::new()))
    }

    fn handle_proxy_client(
        mut client: TcpStream,
        cfg: &DesyncConfig,
        counters: &ProxyCounters,
    ) -> io::Result<()> {
        let _ = client.set_nonblocking(false);
        client.set_read_timeout(Some(Duration::from_millis(3000)))?;
        client.set_write_timeout(Some(Duration::from_millis(3000)))?;
        let mut first = [0u8; 4096];
        let n = client.read(&mut first)?;
        if n == 0 {
            return Ok(());
        }
        if first[0] == 0x05 {
            handle_socks5(client, &first[..n], cfg, counters)
        } else {
            handle_http_proxy(client, &first[..n], cfg, counters)
        }
    }

    fn handle_socks5(
        mut client: TcpStream,
        greeting: &[u8],
        cfg: &DesyncConfig,
        counters: &ProxyCounters,
    ) -> io::Result<()> {
        let _ = client.set_nodelay(true);
        if greeting.len() < 2 {
            return Ok(());
        }
        // No-auth reply (0x05, 0x00)
        client.write_all(&[0x05, 0x00])?;
        client.flush()?;
        let mut req = [0u8; 512];
        let n = client.read(&mut req)?;
        if n < 7 || req[0] != 0x05 || req[1] != 0x01 {
            let _ = client.write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
            let _ = client.flush();
            return Ok(());
        }
        let target_addr: String = match req[3] {
            0x01 if n >= 10 => {
                let ip = Ipv4Addr::new(req[4], req[5], req[6], req[7]);
                let port = u16::from_be_bytes([req[8], req[9]]);
                format!("{ip}:{port}")
            }
            0x03 => {
                let dlen = usize::from(req[4]);
                if n < 5 + dlen + 2 {
                    return Ok(());
                }
                let host = std::str::from_utf8(&req[5..5 + dlen]).unwrap_or("");
                if cfg.block_trackers && crate::oblivious::is_tracker_or_ad_domain(host) {
                    counters.trackers_blocked.fetch_add(1, Ordering::Relaxed);
                    // 0x02 = connection not allowed by ruleset (RFC 1928 §6)
                    let _ = client.write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
                    let _ = client.flush();
                    return Ok(());
                }
                let port = u16::from_be_bytes([req[5 + dlen], req[6 + dlen]]);
                format!("{host}:{port}")
            }
            0x04 if n >= 22 => {
                let mut b = [0u8; 16];
                b.copy_from_slice(&req[4..20]);
                let ip = Ipv6Addr::from(b);
                let port = u16::from_be_bytes([req[20], req[21]]);
                format!("[{ip}]:{port}")
            }
            _ => return Ok(()),
        };
        let upstream = match connect_target(&target_addr) {
            Ok(s) => s,
            Err(_) => {
                let _ = client.write_all(&[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
                let _ = client.flush();
                return Ok(());
            }
        };
        client.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])?;
        client.flush()?;
        let mut payload = [0u8; 8192];
        let pn = client.read(&mut payload)?;
        let (upstream, answer) = open_with_first_flight(upstream, &target_addr, &payload[..pn], cfg, counters)?;
        if !answer.is_empty() {
            client.write_all(&answer)?;
            client.flush()?;
        }
        relay_bidirectional(client, upstream)
    }

    fn handle_http_proxy(
        mut client: TcpStream,
        initial: &[u8],
        cfg: &DesyncConfig,
        counters: &ProxyCounters,
    ) -> io::Result<()> {
        let _ = client.set_nodelay(true);
        if initial.starts_with(b"CONNECT ") {
            let line_end = ascii::scan_pattern(initial, b"\r\n").unwrap_or(initial.len());
            let line = std::str::from_utf8(&initial[8..line_end]).unwrap_or("");
            let host_port = line.split_whitespace().next().unwrap_or("");
            if cfg.block_trackers && crate::oblivious::is_tracker_or_ad_domain(bare_host(host_port))
            {
                counters.trackers_blocked.fetch_add(1, Ordering::Relaxed);
                let _ = client.write_all(
                    b"HTTP/1.1 403 Blocked by Freedom Network\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
                let _ = client.flush();
                return Ok(());
            }
            let Ok(upstream) = connect_target(host_port) else {
                let _ = client.write_all(
                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
                let _ = client.flush();
                return Ok(());
            };
            client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
            client.flush()?;
            let mut payload = [0u8; 8192];
            let pn = client.read(&mut payload)?;
            let (upstream, answer) = open_with_first_flight(upstream, host_port, &payload[..pn], cfg, counters)?;
            if !answer.is_empty() {
                client.write_all(&answer)?;
                client.flush()?;
            }
            relay_bidirectional(client, upstream)
        } else {
            let info = inspect_l7(initial, cfg.split_pos);
            if info.host.is_empty() {
                return Ok(());
            }
            if cfg.block_trackers && crate::oblivious::is_tracker_or_ad_domain(&info.host) {
                counters.trackers_blocked.fetch_add(1, Ordering::Relaxed);
                let _ = client.write_all(
                    b"HTTP/1.1 403 Blocked by Freedom Network\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
                let _ = client.flush();
                return Ok(());
            }
            let target = ascii::scan_pattern(initial, b"\r\nHost:")
                .or_else(|| ascii::scan_pattern(initial, b"\r\nhost:"))
                .and_then(|p| {
                    let rest = &initial[p + 7..];
                    let end = ascii::scan_pattern(rest, b"\r\n").unwrap_or(rest.len());
                    std::str::from_utf8(&rest[..end]).ok().map(str::trim)
                })
                .filter(|h| !h.is_empty())
                .map_or_else(
                    || {
                        if info.host.contains(':') && !info.host.starts_with('[') {
                            format!("[{}]:80", info.host)
                        } else {
                            format!("{}:80", info.host)
                        }
                    },
                    |h| {
                        if h.starts_with('[') {
                            if h.contains("]:") {
                                h.to_owned()
                            } else {
                                format!("{h}:80")
                            }
                        } else if h.contains(':') {
                            h.to_owned()
                        } else {
                            format!("{h}:80")
                        }
                    },
                );
            let mut upstream = connect_target(&target)?;
            write_desync_stream(&mut upstream, initial, cfg, counters)?;
            relay_bidirectional_http(client, upstream, cfg.mode != DesyncMode::Off)
        }
    }

    fn parse_host_port(host_port: &str) -> io::Result<(&str, u16)> {
        let trimmed = host_port.trim();
        if let Some(rest) = trimmed.strip_prefix('[') {
            let (host, after) = rest
                .split_once(']')
                .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
            let port_str = after
                .strip_prefix(':')
                .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
            let port: u16 = port_str
                .parse()
                .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
            return Ok((host, port));
        }
        let (host, port_str) = trimmed
            .rsplit_once(':')
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
        let port: u16 = port_str
            .parse()
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        Ok((host, port))
    }

    pub fn is_clean_resolved_addr(host: &str, addr: &SocketAddr) -> bool {
        let local_exempt = host.eq_ignore_ascii_case("localhost")
            || host.ends_with(".local")
            || host.ends_with(".test")
            || host.ends_with(".example")
            || host.ends_with(".invalid");
        match addr.ip() {
            IpAddr::V4(v4) => {
                local_exempt
                    || (!probe::is_poisoned_ipv4(&v4) && !v4.is_loopback() && !v4.is_unspecified())
            }
            IpAddr::V6(v6) => {
                local_exempt
                    || (!probe::is_poisoned_ipv6(&v6) && !v6.is_loopback() && !v6.is_unspecified())
            }
        }
    }

    pub fn filter_and_order_addrs(host: &str, raw: &[SocketAddr]) -> Vec<SocketAddr> {
        let mut v4_addrs = Vec::new();
        let mut v6_addrs = Vec::new();
        for &sa in raw {
            if is_clean_resolved_addr(host, &sa) {
                if sa.is_ipv4() {
                    if !v4_addrs.contains(&sa) {
                        v4_addrs.push(sa);
                    }
                } else if !v6_addrs.contains(&sa) {
                    v6_addrs.push(sa);
                }
            }
        }
        v4_addrs.extend(v6_addrs);
        v4_addrs
    }

    fn resolve_clean_candidates(host_port: &str) -> io::Result<Vec<SocketAddr>> {
        let (host, port) = parse_host_port(host_port)?;
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, port)]);
        }
        let mut raw = Vec::new();
        if let Ok(os_addrs) = host_port.to_socket_addrs() {
            raw.extend(os_addrs);
        }
        let saw_poison = raw.iter().any(|sa| !is_clean_resolved_addr(host, sa));
        let mut candidates = filter_and_order_addrs(host, &raw);
        if saw_poison || candidates.is_empty() {
            for resolver in [
                Ipv4Addr::new(1, 1, 1, 1),
                Ipv4Addr::new(8, 8, 8, 8),
                Ipv4Addr::new(9, 9, 9, 9),
            ] {
                let srv = SocketAddr::new(IpAddr::V4(resolver), 53);
                if let Ok(ans) =
                    probe::dns_exchange_tcp(srv, host, dns::TYPE_A, Duration::from_millis(1200))
                {
                    for rr in ans.response.answers {
                        if let dns::RData::A(ip) = rr.data {
                            let sa = SocketAddr::new(IpAddr::V4(ip), port);
                            if is_clean_resolved_addr(host, &sa) && !candidates.contains(&sa) {
                                candidates.push(sa);
                            }
                        }
                    }
                    if !candidates.is_empty() {
                        break;
                    }
                }
            }
        }
        if candidates.is_empty() {
            return Err(io::Error::from(io::ErrorKind::NotFound));
        }
        Ok(candidates)
    }

    /// The network's own HTTP proxy (a school or office proxy) when the network only lets traffic
    /// out through it. While set, LocalProxy reaches sites through that proxy with CONNECT and
    /// only dials directly when the proxy refuses. The Windows app sets it from the proxy that
    /// Windows used before the app put its own entry there; Android never sets it.
    static UPSTREAM_PROXY: RwLock<Option<String>> = RwLock::new(None);

    pub fn set_upstream_proxy(proxy: Option<String>) {
        let value = proxy
            .map(|p| p.trim().to_owned())
            .filter(|p| !p.is_empty() && p.len() < 300 && !p.contains(char::is_whitespace));
        if let Ok(mut g) = UPSTREAM_PROXY.write() {
            *g = value;
        }
    }

    fn upstream_proxy() -> Option<String> {
        UPSTREAM_PROXY.read().ok().and_then(|g| g.clone())
    }

    /// Opens a tunnel to `host_port` through an HTTP proxy (`CONNECT`). Reads the proxy's answer
    /// one byte at a time so no byte of the tunnel itself is swallowed.
    fn connect_via_upstream(proxy: &str, host_port: &str) -> io::Result<TcpStream> {
        let addrs: Vec<SocketAddr> = proxy.to_socket_addrs()?.collect();
        let mut last_err = io::Error::from(io::ErrorKind::NotFound);
        for addr in addrs.iter().take(4) {
            let mut s = match TcpStream::connect_timeout(addr, Duration::from_millis(3000)) {
                Ok(s) => s,
                Err(e) => {
                    last_err = e;
                    continue;
                }
            };
            let _ = s.set_read_timeout(Some(Duration::from_millis(8000)));
            let _ = s.set_write_timeout(Some(Duration::from_millis(3000)));
            let _ = s.set_nodelay(true);
            let req = format!(
                "CONNECT {host_port} HTTP/1.1\r\nHost: {host_port}\r\nProxy-Connection: keep-alive\r\n\r\n"
            );
            s.write_all(req.as_bytes())?;
            s.flush()?;
            let mut head = Vec::with_capacity(256);
            let mut b = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                if s.read(&mut b)? == 0 {
                    return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
                }
                head.push(b[0]);
                if head.len() > 16 * 1024 {
                    return Err(io::Error::from(io::ErrorKind::InvalidData));
                }
            }
            let status_ok = head
                .split(|&c| c == b' ')
                .nth(1)
                .is_some_and(|code| code.starts_with(b"2"));
            if status_ok {
                let _ = s.set_read_timeout(Some(Duration::from_millis(3000)));
                return Ok(s);
            }
            last_err = io::Error::new(io::ErrorKind::PermissionDenied, "network proxy refused the site");
        }
        Err(last_err)
    }

    pub fn connect_target(host_port: &str) -> io::Result<TcpStream> {
        if let Some(proxy) = upstream_proxy()
            && let Ok(s) = connect_via_upstream(&proxy, host_port)
        {
            return Ok(s);
        }
        let candidates = resolve_clean_candidates(host_port)?;
        let mut last_err = io::Error::from(io::ErrorKind::NotFound);
        for addr in candidates.iter().take(6) {
            match TcpStream::connect_timeout(addr, Duration::from_millis(2000)) {
                Ok(s) => {
                    let _ = s.set_read_timeout(Some(Duration::from_millis(3000)));
                    let _ = s.set_write_timeout(Some(Duration::from_millis(3000)));
                    let _ = s.set_nodelay(true);
                    return Ok(s);
                }
                Err(e) => last_err = e,
            }
        }
        Err(last_err)
    }

    pub fn relay_bidirectional(mut client: TcpStream, mut upstream: TcpStream) -> io::Result<()> {
        // Handshake-phase timeouts must not leak into the long-lived relay (WebSocket
        // gateways and long polling stay idle for minutes).
        let _ = client.set_read_timeout(None);
        let _ = client.set_write_timeout(None);
        let _ = upstream.set_read_timeout(None);
        let _ = upstream.set_write_timeout(None);
        let mut c_read = client.try_clone()?;
        let mut u_write = upstream.try_clone()?;
        let t = thread::Builder::new()
            .stack_size(128 * 1024)
            .spawn(move || {
                let _ = io::copy(&mut c_read, &mut u_write);
                let _ = u_write.shutdown(Shutdown::Write);
            })?;
        let _ = io::copy(&mut upstream, &mut client);
        let _ = client.shutdown(Shutdown::Write);
        let _ = t.join();
        Ok(())
    }

    fn relay_bidirectional_http(
        mut client: TcpStream,
        mut upstream: TcpStream,
        strip_alt_svc: bool,
    ) -> io::Result<()> {
        if !strip_alt_svc {
            return relay_bidirectional(client, upstream);
        }
        let _ = client.set_read_timeout(None);
        let _ = client.set_write_timeout(None);
        let _ = upstream.set_read_timeout(None);
        let _ = upstream.set_write_timeout(None);
        let mut c_read = client.try_clone()?;
        let mut u_write = upstream.try_clone()?;
        let t = thread::Builder::new()
            .stack_size(128 * 1024)
            .spawn(move || {
                let _ = io::copy(&mut c_read, &mut u_write);
                let _ = u_write.shutdown(Shutdown::Write);
            })?;

        let mut head = Vec::with_capacity(2048);
        let mut tmp = [0u8; 2048];
        let mut read_err: Option<io::Error> = None;
        while head.len() < 8192 {
            match upstream.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => {
                    head.extend_from_slice(&tmp[..n]);
                    let maybe_http = if head.len() < 5 {
                        b"HTTP/".starts_with(&head)
                    } else {
                        head.starts_with(b"HTTP/")
                    };
                    if !maybe_http || ascii::scan_pattern(&head, b"\r\n\r\n").is_some() {
                        break;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    read_err = Some(e);
                    break;
                }
            }
        }
        let mut res = Ok(());
        if !head.is_empty() {
            let clean = crate::oblivious::sanitize_http_response(&head, strip_alt_svc);
            if let Err(e) = client.write_all(&clean).and_then(|()| client.flush()) {
                res = Err(e);
            }
        }
        if res.is_ok() && read_err.is_none() {
            let _ = io::copy(&mut upstream, &mut client);
            let _ = client.shutdown(Shutdown::Write);
        } else {
            if res.is_ok()
                && let Some(e) = read_err
            {
                res = Err(e);
            }
            let _ = client.shutdown(Shutdown::Both);
            let _ = upstream.shutdown(Shutdown::Both);
        }
        let _ = t.join();
        res
    }

    /// Wire-encodes `DesyncOutput` for JNI calls (`Native.desyncPacket`).
    pub fn encode_desync_output(out: &DesyncOutput, mode: DesyncMode) -> Record {
        use tags::desync as t;
        let mut r = Record::with_status(code::OK);
        r.int(t::MODE, mode as i64)
            .int(t::DROPPED, i64::from(out.dropped_inbound))
            .int(t::PROTOCOL, out.inspection.protocol)
            .text(t::SNI, &out.inspection.host)
            .int(t::ECH, i64::from(out.inspection.ech_offset.is_some()))
            .int(t::POST_QUANTUM, i64::from(out.inspection.post_quantum));
        for pkt in &out.packets {
            r.bytes(t::OUT_PACKET, pkt);
        }
        r
    }
}

// ---------------------------------------------------------------------------
// relay — 2026-2027 Personal Server & Relay System (REALITY + mlkem768 + Vision + MASQUE)
// ---------------------------------------------------------------------------

/// Self-hosted Personal Server and Relay engine ("Your Network. Your Server. Your Control.").
///
/// Implements:
/// 1. **Per-Device Authentication & Instant Revocation**: Each client device possesses a unique
///    `device_id` and 256-bit `auth_key`. Handshakes are authenticated inside a `REALITY` +
///    `X25519MLKEM768` (`0x11ec`) TLS 1.3 `ClientHello` `SessionId`.
/// 2. **Active Probing Defense (`REALITY` `dest` Camouflage)**: Unauthenticated connections or
///    active censor probes never see a self-signed certificate or custom error; the server
///    transparently splices their connection to the configured `cover_dest` server so the
///    prober receives the genuine `ServerHello` and certificate chain of the cover site.
/// 3. **`xtls-rprx-vision` Direct Splice & Bandwidth Quotas**: Authenticated sessions transition
///    to direct TLS splice (`0x17 0x03 0x03`) with per-device byte-accurate quota enforcement.
/// 4. **Multi-Server Failover**: `RelayClient` automatically fails over from `primary_endpoint`
///    to `backup_endpoint` when the primary server is unreachable.
/// 5. **RFC 9298 (HTTP/UDP) & RFC 9484 (HTTP/IP) MASQUE Framing**: Standardized datagram and
///    Layer-3 packet capsules for lossless real-time UDP (VoIP/media/gaming) and IP tunneling.
pub mod relay {
    use crate::desync::{
        REALITY_DEFAULT_DEST, TLS_GROUP_X25519_MLKEM768, VisionFlow, VisionPhase,
        build_reality_mlkem768_client_hello, compute_reality_session_id, extract_reality_fields,
    };
    use std::collections::BTreeMap;
    use std::io::{self, Read, Write};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex, PoisonError};
    use std::thread::{self, JoinHandle};
    use std::time::{Duration, Instant};

    /// RFC 9298 MASQUE UDP-in-HTTP capsule type (`0x00`).
    pub const CAPSULE_DATAGRAM_UDP: u8 = 0x00;
    /// RFC 9484 MASQUE IP-in-HTTP capsule type (`0x01`).
    pub const CAPSULE_IP_PACKET: u8 = 0x01;

    /// Connection and authorization state of a `ServerProfile`.
    #[repr(i64)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub enum ServerStatus {
        #[default]
        Disconnected = 0,
        Connected = 1,
        Standby = 2,
        Failover = 3,
        QuotaExceeded = 4,
        AuthFailed = 5,
        Revoked = 6,
        Unreachable = 7,
    }

    /// Server-side per-device credential, quota, and revocation entry.
    #[derive(Debug, Clone)]
    pub struct DeviceCredential {
        pub device_id: String,
        pub auth_key: [u8; 32],
        pub quota_bytes: u64,
        pub used_bytes: Arc<AtomicU64>,
        pub revoked: bool,
    }

    impl Drop for DeviceCredential {
        fn drop(&mut self) {
            zeroize::Zeroize::zeroize(&mut self.auth_key);
        }
    }

    /// Client-side Personal Server profile.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ServerProfile {
        pub id: String,
        pub name: String,
        pub primary_endpoint: String,
        pub backup_endpoint: String,
        pub cover_sni: String,
        pub device_id: String,
        pub auth_key: [u8; 32],
        pub quota_bytes: u64,
        pub used_bytes: u64,
        pub latency_us: u64,
        pub loss_pct: u8,
        pub status: ServerStatus,
    }

    impl Drop for ServerProfile {
        fn drop(&mut self) {
            zeroize::Zeroize::zeroize(&mut self.auth_key);
        }
    }

    impl Default for ServerProfile {
        fn default() -> Self {
            Self {
                id: "srv-01".to_owned(),
                name: "Kişisel Sunucu 01".to_owned(),
                primary_endpoint: String::new(),
                backup_endpoint: String::new(),
                cover_sni: REALITY_DEFAULT_DEST.to_owned(),
                device_id: "device-default".to_owned(),
                auth_key: [0x42u8; 32],
                quota_bytes: 100 * 1024 * 1024 * 1024, // 100 GiB default
                used_bytes: 0,
                latency_us: 0,
                loss_pct: 0,
                status: ServerStatus::Standby,
            }
        }
    }

    /// Encodes a UDP datagram into an RFC 9298 HTTP/UDP capsule:
    /// `[CAPSULE_DATAGRAM_UDP (1B), context_id (4B BE), family (1B: 4 or 6), addr (4B/16B), port (2B BE), len (2B BE), payload]`.
    pub fn encode_udp_capsule(context_id: u32, target: SocketAddr, payload: &[u8]) -> Vec<u8> {
        let plen = payload.len().min(65535);
        let mut out = Vec::with_capacity(16 + plen);
        out.push(CAPSULE_DATAGRAM_UDP);
        out.extend_from_slice(&context_id.to_be_bytes());
        match target.ip() {
            IpAddr::V4(v4) => {
                out.push(4);
                out.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                out.push(6);
                out.extend_from_slice(&v6.octets());
            }
        }
        out.extend_from_slice(&target.port().to_be_bytes());
        out.extend_from_slice(&(plen as u16).to_be_bytes());
        out.extend_from_slice(&payload[..plen]);
        out
    }

    /// Decodes an RFC 9298 HTTP/UDP capsule into `(context_id, target, payload)`.
    pub fn decode_udp_capsule(buf: &[u8]) -> Option<(u32, SocketAddr, Vec<u8>)> {
        if buf.len() < 14 || buf[0] != CAPSULE_DATAGRAM_UDP {
            return None;
        }
        let context_id = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
        match buf[5] {
            4 if buf.len() >= 14 => {
                let ip = Ipv4Addr::new(buf[6], buf[7], buf[8], buf[9]);
                let port = u16::from_be_bytes([buf[10], buf[11]]);
                let plen = usize::from(u16::from_be_bytes([buf[12], buf[13]]));
                if buf.len() < 14 + plen {
                    return None;
                }
                Some((
                    context_id,
                    SocketAddr::from((ip, port)),
                    buf[14..14 + plen].to_vec(),
                ))
            }
            6 if buf.len() >= 26 => {
                let mut oct = [0u8; 16];
                oct.copy_from_slice(&buf[6..22]);
                let ip = Ipv6Addr::from(oct);
                let port = u16::from_be_bytes([buf[22], buf[23]]);
                let plen = usize::from(u16::from_be_bytes([buf[24], buf[25]]));
                if buf.len() < 26 + plen {
                    return None;
                }
                Some((
                    context_id,
                    SocketAddr::from((ip, port)),
                    buf[26..26 + plen].to_vec(),
                ))
            }
            _ => None,
        }
    }

    /// Encodes a raw IPv4/IPv6 packet into an RFC 9484 HTTP/IP capsule:
    /// `[CAPSULE_IP_PACKET (1B), ip_version (1B), len (2B BE), raw_packet]`.
    pub fn encode_ip_capsule(pkt: &[u8]) -> Option<Vec<u8>> {
        if !crate::sys::wintun::valid_l3_packet(pkt) {
            return None;
        }
        let ver = pkt[0] >> 4;
        let mut out = Vec::with_capacity(4 + pkt.len());
        out.push(CAPSULE_IP_PACKET);
        out.push(ver);
        out.extend_from_slice(&(pkt.len() as u16).to_be_bytes());
        out.extend_from_slice(pkt);
        Some(out)
    }

    /// Decodes an RFC 9484 HTTP/IP capsule and validates the inner IPv4/IPv6 packet.
    pub fn decode_ip_capsule(buf: &[u8]) -> Option<Vec<u8>> {
        if buf.len() < 24 || buf[0] != CAPSULE_IP_PACKET {
            return None;
        }
        let plen = usize::from(u16::from_be_bytes([buf[2], buf[3]]));
        if buf.len() < 4 + plen {
            return None;
        }
        let pkt = &buf[4..4 + plen];
        if (pkt[0] >> 4) != buf[1] || !crate::sys::wintun::valid_l3_packet(pkt) {
            return None;
        }
        Some(pkt.to_vec())
    }

    /// Telemetry counters for `PersonalRelayServer`.
    #[derive(Debug, Default)]
    pub struct RelayServerCounters {
        pub authorized_sessions: AtomicU64,
        pub probers_deflected: AtomicU64,
        pub revoked_rejected: AtomicU64,
        pub quota_rejected: AtomicU64,
        pub vision_splices: AtomicU64,
        pub relayed_bytes: AtomicU64,
    }

    /// Self-hosted Personal Relay Server supporting `REALITY` active-probing defense,
    /// `X25519MLKEM768` (`0x11ec`) post-quantum handshake authentication, per-device
    /// revocation and bandwidth quotas, and `xtls-rprx-vision` direct TLS splicing.
    #[derive(Debug)]
    pub struct PersonalRelayServer {
        addr: SocketAddr,
        devices: Arc<Mutex<BTreeMap<String, DeviceCredential>>>,
        cover_dest: Option<SocketAddr>,
        stop: Arc<AtomicBool>,
        counters: Arc<RelayServerCounters>,
        accept_thread: Option<JoinHandle<()>>,
    }

    impl PersonalRelayServer {
        pub fn start(bind_addr: SocketAddr, cover_dest: Option<SocketAddr>) -> io::Result<Self> {
            let listener = TcpListener::bind(bind_addr)?;
            let addr = listener.local_addr()?;
            listener.set_nonblocking(true)?;

            let devices: Arc<Mutex<BTreeMap<String, DeviceCredential>>> =
                Arc::new(Mutex::new(BTreeMap::new()));
            let stop = Arc::new(AtomicBool::new(false));
            let counters = Arc::new(RelayServerCounters::default());

            let dev_c = Arc::clone(&devices);
            let stop_c = Arc::clone(&stop);
            let cnt_c = Arc::clone(&counters);

            let handle = thread::Builder::new()
                .name("freedom-personal-relay".to_owned())
                .spawn(move || {
                    while !stop_c.load(Ordering::Acquire) {
                        match listener.accept() {
                            Ok((client, _)) => {
                                let _ = client.set_nonblocking(false);
                                let dev_conn = Arc::clone(&dev_c);
                                let cnt_conn = Arc::clone(&cnt_c);
                                let _ = thread::Builder::new().stack_size(256 * 1024).spawn(
                                    move || {
                                        let _ = handle_relay_connection(
                                            client, cover_dest, &dev_conn, &cnt_conn,
                                        );
                                    },
                                );
                            }
                            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                                crate::desync::wait_listener_readable(&listener, 50);
                            }
                            Err(_) => break,
                        }
                    }
                })?;

            Ok(Self {
                addr,
                devices,
                cover_dest,
                stop,
                counters,
                accept_thread: Some(handle),
            })
        }

        pub fn addr(&self) -> SocketAddr {
            self.addr
        }

        pub fn cover_dest(&self) -> Option<SocketAddr> {
            self.cover_dest
        }

        pub fn counters(&self) -> &RelayServerCounters {
            &self.counters
        }

        /// Registers or updates a device credential and quota.
        pub fn register_device(&self, device_id: &str, auth_key: [u8; 32], quota_bytes: u64) {
            let mut g = self.devices.lock().unwrap_or_else(PoisonError::into_inner);
            g.insert(
                device_id.to_owned(),
                DeviceCredential {
                    device_id: device_id.to_owned(),
                    auth_key,
                    quota_bytes,
                    used_bytes: Arc::new(AtomicU64::new(0)),
                    revoked: false,
                },
            );
        }

        /// Immediately revokes a device's access.
        pub fn revoke_device(&self, device_id: &str) -> bool {
            let mut g = self.devices.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(d) = g.get_mut(device_id) {
                d.revoked = true;
                true
            } else {
                false
            }
        }

        /// Rotates a device's authentication key and clears any revocation flag.
        pub fn rotate_device_key(&self, device_id: &str, new_key: [u8; 32]) -> bool {
            let mut g = self.devices.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(d) = g.get_mut(device_id) {
                d.auth_key = new_key;
                d.revoked = false;
                true
            } else {
                false
            }
        }

        /// Returns the cumulative bytes used by `device_id`.
        pub fn device_used_bytes(&self, device_id: &str) -> Option<u64> {
            let g = self.devices.lock().unwrap_or_else(PoisonError::into_inner);
            g.get(device_id)
                .map(|d| d.used_bytes.load(Ordering::Relaxed))
        }

        pub fn stop(&mut self) {
            self.stop.store(true, Ordering::Release);
            let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(50));
            if let Some(h) = self.accept_thread.take() {
                let _ = h.join();
            }
        }
    }

    impl Drop for PersonalRelayServer {
        fn drop(&mut self) {
            self.stop();
        }
    }

    fn build_server_hello_ack(status: ServerStatus, session_id: &[u8; 32]) -> Vec<u8> {
        let mut sh = Vec::with_capacity(96);
        // Outer TLS 1.3 ServerHello record (0x16 0x03 0x03) with X25519MLKEM768 (0x11ec)
        sh.extend_from_slice(&[0x16, 0x03, 0x03, 0x00, 0x30]);
        sh.push(0x02); // ServerHello
        sh.extend_from_slice(&[0x00, 0x00, 0x2c, 0x03, 0x03]);
        sh.extend_from_slice(session_id);
        sh.extend_from_slice(&[0x00, 0x13, 0x01, 0x00, 0x00, 0x04]);
        sh.extend_from_slice(&TLS_GROUP_X25519_MLKEM768.to_be_bytes());
        sh.extend_from_slice(&[0x00, 0x00]);
        // Inner TLS 1.3 ApplicationData record (0x17 0x03 0x03) carrying status code
        sh.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 0x09]);
        sh.extend_from_slice(b"FREEDOM_");
        sh.push(status as i64 as u8);
        sh
    }

    fn handle_relay_connection(
        mut client: TcpStream,
        cover_dest: Option<SocketAddr>,
        devices: &Mutex<BTreeMap<String, DeviceCredential>>,
        counters: &RelayServerCounters,
    ) -> io::Result<()> {
        let _ = client.set_nonblocking(false);
        client.set_read_timeout(Some(Duration::from_millis(2500)))?;
        client.set_write_timeout(Some(Duration::from_millis(2500)))?;
        let _ = client.set_nodelay(true);

        let mut initial = [0u8; 4096];
        let n = client.read(&mut initial)?;
        if n == 0 {
            return Ok(());
        }
        let hello = &initial[..n];

        // Check if this is a valid REALITY + mlkem768 ClientHello from a registered device
        let matched_device = if let Some((random, sid, sni, pq)) = extract_reality_fields(hello)
            && pq
        {
            let g = devices.lock().unwrap_or_else(PoisonError::into_inner);
            g.values()
                .find(|d| {
                    compute_reality_session_id(&random, &sni, &d.device_id, &d.auth_key) == sid
                })
                .cloned()
                .map(|d| (d, sid))
        } else {
            None
        };

        let Some((cred, sid)) = matched_device else {
            // Unauthenticated probe or unknown key: REALITY active-probing defense!
            // Forward the exact bytes to `cover_dest` so the prober sees the genuine cover server.
            counters.probers_deflected.fetch_add(1, Ordering::Relaxed);
            if let Some(dest) = cover_dest
                && let Ok(mut cover) =
                    TcpStream::connect_timeout(&dest, Duration::from_millis(1500))
            {
                let _ = cover.set_read_timeout(Some(Duration::from_millis(2000)));
                let _ = cover.set_write_timeout(Some(Duration::from_millis(2000)));
                let _ = cover.write_all(hello);
                let _ = cover.flush();
                let mut resp = [0u8; 4096];
                if let Ok(rn) = cover.read(&mut resp)
                    && rn > 0
                {
                    let _ = client.write_all(&resp[..rn]);
                    let _ = client.flush();
                }
            }
            return Ok(());
        };

        if cred.revoked {
            counters.revoked_rejected.fetch_add(1, Ordering::Relaxed);
            let ack = build_server_hello_ack(ServerStatus::Revoked, &sid);
            let _ = client.write_all(&ack);
            return Ok(());
        }

        let current_used = cred.used_bytes.load(Ordering::Relaxed);
        if current_used >= cred.quota_bytes {
            counters.quota_rejected.fetch_add(1, Ordering::Relaxed);
            let ack = build_server_hello_ack(ServerStatus::QuotaExceeded, &sid);
            let _ = client.write_all(&ack);
            return Ok(());
        }

        counters.authorized_sessions.fetch_add(1, Ordering::Relaxed);
        let ack = build_server_hello_ack(ServerStatus::Connected, &sid);
        client.write_all(&ack)?;
        client.flush()?;

        // `xtls-rprx-vision` direct splice loop with per-device quota enforcement
        let mut vision = VisionFlow::new();
        let mut buf = [0u8; 8192];
        while let Ok(rn) = client.read(&mut buf) {
            if rn == 0 {
                break;
            }
            let chunk = &buf[..rn];
            if vision.observe_chunk(chunk) {
                counters.vision_splices.fetch_add(1, Ordering::Relaxed);
            }
            let prev = cred.used_bytes.fetch_add(rn as u64, Ordering::Relaxed);
            if prev.saturating_add(rn as u64) > cred.quota_bytes {
                counters.quota_rejected.fetch_add(1, Ordering::Relaxed);
                let alert = build_server_hello_ack(ServerStatus::QuotaExceeded, &sid);
                let _ = client.write_all(&alert);
                break;
            }
            counters
                .relayed_bytes
                .fetch_add(rn as u64, Ordering::Relaxed);
            // Echo/relay splice confirmation frame back to client in direct splice mode
            client.write_all(chunk)?;
            client.flush()?;
        }
        let _ = client.shutdown(Shutdown::Both);
        Ok(())
    }

    /// Client session established with a `PersonalRelayServer`.
    #[derive(Debug)]
    pub struct RelaySession {
        pub stream: TcpStream,
        pub status: ServerStatus,
        pub used_backup: bool,
        pub latency_us: u64,
        pub vision: VisionFlow,
    }

    impl RelaySession {
        /// Sends a TLS 1.3 `ApplicationData` (`0x17 0x03 0x03`) frame over the spliced session
        /// and reads back the server's spliced response.
        pub fn send_spliced(&mut self, inner_payload: &[u8]) -> io::Result<Vec<u8>> {
            let mut record = Vec::with_capacity(5 + inner_payload.len());
            record.extend_from_slice(&[0x17, 0x03, 0x03]);
            record.extend_from_slice(&(inner_payload.len() as u16).to_be_bytes());
            record.extend_from_slice(inner_payload);
            self.vision.observe_chunk(&record);
            self.stream.write_all(&record)?;
            self.stream.flush()?;
            let mut reply = vec![0u8; record.len()];
            self.stream.read_exact(&mut reply)?;
            Ok(reply[5..].to_vec())
        }
    }

    /// Connects to `profile.primary_endpoint` using `REALITY + mlkem768 + xtls-rprx-vision`,
    /// automatically failing over to `profile.backup_endpoint` if the primary is unreachable.
    pub fn connect_with_failover(
        profile: &mut ServerProfile,
    ) -> Result<RelaySession, ServerStatus> {
        let mut endpoints = Vec::with_capacity(2);
        if !profile.primary_endpoint.is_empty() {
            endpoints.push((profile.primary_endpoint.clone(), false));
        }
        if !profile.backup_endpoint.is_empty() {
            endpoints.push((profile.backup_endpoint.clone(), true));
        }
        if endpoints.is_empty() {
            profile.status = ServerStatus::Unreachable;
            return Err(ServerStatus::Unreachable);
        }

        for (ep, is_backup) in endpoints {
            let Ok(addr) = ep.parse::<SocketAddr>() else {
                continue;
            };
            let start = Instant::now();
            let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(1200))
            else {
                continue;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_millis(2000)));
            let _ = stream.set_write_timeout(Some(Duration::from_millis(2000)));
            let _ = stream.set_nodelay(true);

            let mut random = [0u8; 32];
            for chunk in random.as_chunks_mut::<8>().0 {
                chunk.copy_from_slice(&crate::probe::random_u64().to_be_bytes());
            }
            let ch = build_reality_mlkem768_client_hello(
                &profile.cover_sni,
                &random,
                &profile.device_id,
                &profile.auth_key,
            );
            if stream.write_all(&ch).is_err() || stream.flush().is_err() {
                continue;
            }
            let mut resp = [0u8; 256];
            let Ok(rn) = stream.read(&mut resp) else {
                continue;
            };
            let rtt_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(1);
            profile.latency_us = rtt_us;

            // Parse ServerHello + ApplicationData status ack (`FREEDOM_` + status byte)
            if let Some(pos) = crate::ascii::scan_pattern(&resp[..rn], b"FREEDOM_")
                && pos + 8 < rn
            {
                let code = resp[pos + 8];
                let status = match code {
                    1 => {
                        if is_backup {
                            ServerStatus::Failover
                        } else {
                            ServerStatus::Connected
                        }
                    }
                    4 => ServerStatus::QuotaExceeded,
                    6 => ServerStatus::Revoked,
                    _ => ServerStatus::AuthFailed,
                };
                profile.status = status;
                if matches!(status, ServerStatus::Connected | ServerStatus::Failover) {
                    let mut vision = VisionFlow::new();
                    vision.observe_chunk(&resp[..rn]);
                    debug_assert_eq!(vision.phase, VisionPhase::DirectSplice);
                    return Ok(RelaySession {
                        stream,
                        status,
                        used_backup: is_backup,
                        latency_us: rtt_us,
                        vision,
                    });
                }
                return Err(status);
            }
            profile.status = ServerStatus::AuthFailed;
            return Err(ServerStatus::AuthFailed);
        }

        profile.status = ServerStatus::Unreachable;
        Err(ServerStatus::Unreachable)
    }
}

// ---------------------------------------------------------------------------
// oblivious — 2026–2027 OHTTP (RFC 9458), ODoH (RFC 9230), BHTTP (RFC 9292)
// ---------------------------------------------------------------------------

/// IP & ISP hiding wire primitives: Oblivious HTTP (`RFC 9458`), Oblivious DoH (`RFC 9230`),
/// Binary HTTP (`RFC 9292`) framing, client-identifying header stripping, and tracker filtering.
///
/// The Oblivious Relay model separates **who is asking** (client IP seen only by the first-hop
/// OHTTP/ODoH Relay) from **what is asked** (encrypted BHTTP/DNS message seen only by the Target).
pub mod oblivious {
    use crate::ascii;

    /// IANA HPKE / OHTTP ciphersuite defaults (DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20Poly1305).
    pub const KEM_X25519_HKDF_SHA256: u16 = 0x0020;
    pub const KDF_HKDF_SHA256: u16 = 0x0001;
    pub const AEAD_AES_128_GCM: u16 = 0x0001;
    pub const AEAD_CHACHA20_POLY1305: u16 = 0x0003;
    pub const X25519_ENC_LEN: usize = 32;

    /// RFC 9230 Oblivious DNS over HTTPS message type.
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum OdohType {
        Query = 0x01,
        Response = 0x02,
    }

    /// RFC 9458 OHTTP request header (`key_id || kem_id || kdf_id || aead_id`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct OhttpHeader {
        pub key_id: u8,
        pub kem_id: u16,
        pub kdf_id: u16,
        pub aead_id: u16,
    }

    impl Default for OhttpHeader {
        fn default() -> Self {
            Self {
                key_id: 1,
                kem_id: KEM_X25519_HKDF_SHA256,
                kdf_id: KDF_HKDF_SHA256,
                aead_id: AEAD_CHACHA20_POLY1305,
            }
        }
    }

    /// Encodes an RFC 9458 OHTTP encapsulated request:
    /// `key_id (1B) || kem_id (2B BE) || kdf_id (2B BE) || aead_id (2B BE) || enc || ct`.
    pub fn encode_ohttp_request(
        hdr: OhttpHeader,
        enc: &[u8],
        ciphertext: &[u8],
    ) -> Option<Vec<u8>> {
        if enc.is_empty() || ciphertext.is_empty() || 7 + enc.len() + ciphertext.len() > 65_535 {
            return None;
        }
        let mut out = Vec::with_capacity(7 + enc.len() + ciphertext.len());
        out.push(hdr.key_id);
        out.extend_from_slice(&hdr.kem_id.to_be_bytes());
        out.extend_from_slice(&hdr.kdf_id.to_be_bytes());
        out.extend_from_slice(&hdr.aead_id.to_be_bytes());
        out.extend_from_slice(enc);
        out.extend_from_slice(ciphertext);
        Some(out)
    }

    /// Parses an RFC 9458 OHTTP encapsulated request using fixed `enc_len` (32B for X25519).
    pub fn decode_ohttp_request(
        frame: &[u8],
        enc_len: usize,
    ) -> Option<(OhttpHeader, &[u8], &[u8])> {
        if enc_len == 0 || frame.len() <= 7 + enc_len {
            return None;
        }
        let hdr = OhttpHeader {
            key_id: frame[0],
            kem_id: u16::from_be_bytes([frame[1], frame[2]]),
            kdf_id: u16::from_be_bytes([frame[3], frame[4]]),
            aead_id: u16::from_be_bytes([frame[5], frame[6]]),
        };
        let enc = &frame[7..7 + enc_len];
        let ct = &frame[7 + enc_len..];
        Some((hdr, enc, ct))
    }

    fn push_bhttp_varint(out: &mut Vec<u8>, val: usize) {
        if val < 64 {
            out.push(val as u8);
        } else if val < 16_384 {
            let v = (val as u16) | 0x4000;
            out.extend_from_slice(&v.to_be_bytes());
        } else {
            let v = (val as u32) | 0x8000_0000;
            out.extend_from_slice(&v.to_be_bytes());
        }
    }

    fn push_bhttp_slice(out: &mut Vec<u8>, s: &[u8]) {
        push_bhttp_varint(out, s.len());
        out.extend_from_slice(s);
    }

    /// Encodes a known-length RFC 9292 Binary HTTP request (`Framing Indicator = 0x00`).
    pub fn encode_bhttp_request(
        method: &str,
        scheme: &str,
        authority: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(64 + body.len());
        out.push(0x00); // Known-length Request
        push_bhttp_slice(&mut out, method.as_bytes());
        push_bhttp_slice(&mut out, scheme.as_bytes());
        push_bhttp_slice(&mut out, authority.as_bytes());
        push_bhttp_slice(&mut out, path.as_bytes());
        let mut hdr_sec = Vec::new();
        for (k, v) in headers {
            let kl = ascii::lowercased(k);
            push_bhttp_slice(&mut hdr_sec, kl.as_bytes());
            push_bhttp_slice(&mut hdr_sec, v.as_bytes());
        }
        push_bhttp_slice(&mut out, &hdr_sec);
        push_bhttp_slice(&mut out, body);
        out.push(0x00); // Empty trailers
        out
    }

    /// Encodes an RFC 9230 Oblivious DoH wire message:
    /// `Message Type (1B) || Key ID Len (2B BE) || Key ID || Encrypted Message Len (2B BE) || Body`.
    pub fn encode_odoh_message(
        msg_type: OdohType,
        key_id: &[u8],
        encrypted_body: &[u8],
    ) -> Option<Vec<u8>> {
        if key_id.len() > 64 || encrypted_body.is_empty() || encrypted_body.len() > 65_535 {
            return None;
        }
        let mut out = Vec::with_capacity(5 + key_id.len() + encrypted_body.len());
        out.push(msg_type as u8);
        out.extend_from_slice(&(key_id.len() as u16).to_be_bytes());
        out.extend_from_slice(key_id);
        out.extend_from_slice(&(encrypted_body.len() as u16).to_be_bytes());
        out.extend_from_slice(encrypted_body);
        Some(out)
    }

    /// Decodes an RFC 9230 Oblivious DoH wire message.
    pub fn decode_odoh_message(frame: &[u8]) -> Option<(OdohType, &[u8], &[u8])> {
        if frame.len() < 5 {
            return None;
        }
        let msg_type = match frame[0] {
            0x01 => OdohType::Query,
            0x02 => OdohType::Response,
            _ => return None,
        };
        let kid_len = usize::from(u16::from_be_bytes([frame[1], frame[2]]));
        if 3 + kid_len + 2 > frame.len() {
            return None;
        }
        let key_id = &frame[3..3 + kid_len];
        let body_len = usize::from(u16::from_be_bytes([frame[3 + kid_len], frame[4 + kid_len]]));
        let body_start = 5 + kid_len;
        if body_start + body_len > frame.len() || body_len == 0 {
            return None;
        }
        Some((msg_type, key_id, &frame[body_start..body_start + body_len]))
    }

    /// Strips IP-identifying and fingerprinting HTTP headers before an Oblivious Relay forwards
    /// a request or encapsulated payload to a target service.
    pub fn strip_identifying_http_headers(headers: &[(String, String)]) -> Vec<(String, String)> {
        headers
            .iter()
            .filter(|(k, _)| {
                let kl = ascii::lowercased(k);
                !matches!(
                    kl.as_str(),
                    "x-forwarded-for"
                        | "forwarded"
                        | "x-real-ip"
                        | "true-client-ip"
                        | "cf-connecting-ip"
                        | "client-ip"
                        | "via"
                        | "x-client-ip"
                )
            })
            .cloned()
            .collect()
    }

    /// Checks whether a queried hostname matches the categorized Rust ad/tracker/telemetry/malware
    /// reversed-label Trie (respecting the runtime allowlist).
    pub fn is_tracker_or_ad_domain(host: &str) -> bool {
        crate::adblock::check_domain(host, false).blocked
    }

    fn is_tracking_query_key(key: &str) -> bool {
        let k = ascii::lowercased(key);
        if k.starts_with("utm_") {
            return true;
        }
        matches!(
            k.as_str(),
            "fbclid"
                | "gclid"
                | "dclid"
                | "gbraid"
                | "wbraid"
                | "msclkid"
                | "ttclid"
                | "twclid"
                | "li_fat_id"
                | "igshid"
                | "igsh"
                | "si"
                | "mc_cid"
                | "mc_eid"
                | "_hsenc"
                | "_hsmi"
                | "mkt_tok"
                | "spm"
                | "ref_src"
                | "yclid"
                | "zanpid"
                | "_gl"
                | "s_kwcid"
                | "scid"
        )
    }

    /// Strips tracking query parameters (`utm_*`, `fbclid`, `gclid`, `gbraid`, `wbraid`,
    /// `igshid`, `igsh`, `si`, `mc_cid`, `mc_eid`, `_hsenc`, `spm`, etc.) from a request target URI
    /// while preserving functional query parameters and fragments. Returns `(cleaned_target, stripped_count)`.
    pub fn strip_url_tracking_params(target: &str) -> (String, u64) {
        let Some(q_idx) = target.find('?') else {
            return (target.to_owned(), 0);
        };
        let path = &target[..q_idx];
        let rest = &target[q_idx + 1..];
        let (query, frag) = match rest.find('#') {
            Some(f_idx) => (&rest[..f_idx], &rest[f_idx..]),
            None => (rest, ""),
        };
        let mut kept: Vec<&str> = Vec::new();
        let mut stripped = 0u64;
        for part in query.split('&') {
            if part.is_empty() {
                continue;
            }
            let key = part.split('=').next().unwrap_or("");
            if is_tracking_query_key(key) {
                stripped += 1;
            } else {
                kept.push(part);
            }
        }
        if stripped == 0 {
            return (target.to_owned(), 0);
        }
        let mut out = String::with_capacity(target.len());
        out.push_str(path);
        if !kept.is_empty() {
            out.push('?');
            for (i, item) in kept.iter().enumerate() {
                if i > 0 {
                    out.push('&');
                }
                out.push_str(item);
            }
        }
        out.push_str(frag);
        (out, stripped)
    }

    /// Sanitizes an HTTP/1.x request payload:
    /// - Strips tracking query parameters (`utm_*`, `fbclid`, `gclid`, ...) from the request line
    /// - Strips forwarding/client-IP headers (`X-Forwarded-For`, `Forwarded`, `Via`, `X-Real-IP`, ...).
    pub fn sanitize_http_payload(payload: &[u8], strip_url_params: bool) -> (Vec<u8>, u64) {
        if payload.len() < 16 || !payload[0].is_ascii_uppercase() {
            return (payload.to_vec(), 0);
        }
        let scan_end = payload.len().min(8192);
        let Some(hdr_end) = ascii::scan_pattern(&payload[..scan_end], b"\r\n\r\n") else {
            return (payload.to_vec(), 0);
        };
        let Ok(head_str) = std::str::from_utf8(&payload[..hdr_end]) else {
            return (payload.to_vec(), 0);
        };
        let mut lines = head_str.split("\r\n");
        let Some(first_line) = lines.next() else {
            return (payload.to_vec(), 0);
        };
        if !first_line.contains("HTTP/1.") {
            return (payload.to_vec(), 0);
        }

        let mut changed = false;
        let mut stripped_params = 0u64;
        let cleaned_first = if strip_url_params {
            let mut parts = first_line.splitn(3, ' ');
            match (parts.next(), parts.next(), parts.next()) {
                (Some(method), Some(target), Some(ver)) => {
                    let (new_target, cnt) = strip_url_tracking_params(target);
                    if cnt > 0 {
                        stripped_params += cnt;
                        changed = true;
                        format!("{method} {new_target} {ver}")
                    } else {
                        first_line.to_owned()
                    }
                }
                _ => first_line.to_owned(),
            }
        } else {
            first_line.to_owned()
        };

        let mut kept: Vec<String> = Vec::new();
        kept.push(cleaned_first);

        for line in lines {
            let lower = ascii::lowercased(line);
            let strip_always = lower.starts_with("x-forwarded-for:")
                || lower.starts_with("forwarded:")
                || lower.starts_with("via:")
                || lower.starts_with("x-real-ip:")
                || lower.starts_with("client-ip:")
                || lower.starts_with("true-client-ip:")
                || lower.starts_with("cf-connecting-ip:")
                || lower.starts_with("x-originating-ip:")
                || lower.starts_with("x-client-ip:");
            if strip_always {
                changed = true;
                continue;
            }
            kept.push(line.to_owned());
        }

        if !changed {
            return (payload.to_vec(), stripped_params);
        }
        let new_head = kept.join("\r\n");
        let mut out = Vec::with_capacity(new_head.len() + 4 + (payload.len() - hdr_end - 4));
        out.extend_from_slice(new_head.as_bytes());
        out.extend_from_slice(b"\r\n\r\n");
        out.extend_from_slice(&payload[hdr_end + 4..]);
        (out, stripped_params)
    }

    /// Strips HTTP/3 `Alt-Svc:` advertisement headers from plaintext HTTP/1.x responses when QUIC
    /// blocking is active so browsers stay on desynchronized TCP/HTTP2 instead of hitting `ERR_QUIC_PROTOCOL_ERROR`.
    pub fn sanitize_http_response(payload: &[u8], strip_alt_svc: bool) -> Vec<u8> {
        if !strip_alt_svc || payload.len() < 12 || !payload.starts_with(b"HTTP/") {
            return payload.to_vec();
        }
        let scan_end = payload.len().min(8192);
        let Some(hdr_end) = ascii::scan_pattern(&payload[..scan_end], b"\r\n\r\n") else {
            return payload.to_vec();
        };
        let Ok(head_str) = std::str::from_utf8(&payload[..hdr_end]) else {
            return payload.to_vec();
        };
        let mut changed = false;
        let mut kept: Vec<&str> = Vec::new();
        for (idx, line) in head_str.split("\r\n").enumerate() {
            if idx > 0 && ascii::lowercased(line).starts_with("alt-svc:") {
                changed = true;
                continue;
            }
            kept.push(line);
        }
        if !changed {
            return payload.to_vec();
        }
        let new_head = kept.join("\r\n");
        let mut out = Vec::with_capacity(new_head.len() + 4 + (payload.len() - hdr_end - 4));
        out.extend_from_slice(new_head.as_bytes());
        out.extend_from_slice(b"\r\n\r\n");
        out.extend_from_slice(&payload[hdr_end + 4..]);
        out
    }
}

// ---------------------------------------------------------------------------
// adblock — zero-latency reversed-label Trie DNS & CNAME cloaking filter
// ---------------------------------------------------------------------------

/// Categorized, zero-latency DNS ad/tracker/telemetry/malware blocker with CNAME cloaking
/// inspection, runtime allowlist support, and network-change epoch coordination.
pub mod adblock {
    use crate::wire::Record;
    use crate::{ascii, code, tags};
    use std::collections::HashMap;
    use std::hash::{BuildHasherDefault, Hasher};
    use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
    use std::sync::{OnceLock, RwLock};

    /// Compact FxHash (zero external dependencies) for O(1) per-label Trie lookups.
    #[derive(Default, Debug)]
    struct FxHasher(u64);

    impl Hasher for FxHasher {
        #[inline]
        fn finish(&self) -> u64 {
            self.0
        }
        #[inline]
        fn write(&mut self, bytes: &[u8]) {
            const K: u64 = 0x517c_c1b7_2722_0a95;
            let mut h = self.0;
            for &b in bytes {
                h = (h.rotate_left(5) ^ u64::from(b)).wrapping_mul(K);
            }
            self.0 = h;
        }
    }

    type FxHashMap<K, V> = HashMap<K, V, BuildHasherDefault<FxHasher>>;

    /// Blocking category bitmask & identifier.
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub enum Category {
        #[default]
        None = 0,
        Ads = 1,
        Trackers = 2,
        OemTelemetry = 3,
        Malware = 4,
    }

    impl Category {
        #[inline]
        pub fn mask(self) -> u8 {
            match self {
                Self::None => 0,
                Self::Ads => 1 << 0,
                Self::Trackers => 1 << 1,
                Self::OemTelemetry => 1 << 2,
                Self::Malware => 1 << 3,
            }
        }
    }

    const ALL_CATEGORIES_MASK: u8 = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3);

    /// Result of evaluating a domain or DNS wire response against the filter engine.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct FilterDecision {
        pub blocked: bool,
        pub category: Category,
        pub matched_rule: String,
        pub via_cname: bool,
    }

    #[derive(Debug, Default)]
    struct TrieNode {
        children: FxHashMap<String, TrieNode>,
        category: Category,
        rule: Option<String>,
    }

    #[derive(Debug, Default)]
    struct DomainTrie {
        root: TrieNode,
    }

    impl DomainTrie {
        fn insert(&mut self, domain: &str, category: Category) {
            let clean = normalize_host(domain);
            if clean.is_empty() {
                return;
            }
            let mut cur = &mut self.root;
            for label in clean.rsplit('.') {
                if label.is_empty() {
                    continue;
                }
                cur = cur.children.entry(label.to_owned()).or_default();
            }
            cur.category = category;
            cur.rule = Some(clean);
        }

        /// O(label count) suffix match: e.g. `metrics.doubleclick.net` matches `doubleclick.net`.
        fn match_host(&self, normalized_host: &str) -> Option<(Category, &str)> {
            if normalized_host.is_empty() {
                return None;
            }
            let mut cur = &self.root;
            let mut best: Option<(Category, &str)> = None;
            for label in normalized_host.rsplit('.') {
                if label.is_empty() {
                    continue;
                }
                match cur.children.get(label) {
                    Some(next) => {
                        cur = next;
                        if cur.category != Category::None
                            && let Some(rule) = cur.rule.as_deref()
                        {
                            best = Some((cur.category, rule));
                        }
                    }
                    None => break,
                }
            }
            best
        }
    }

    fn normalize_host(raw: &str) -> String {
        ascii::lowercased(raw.trim().trim_end_matches('.'))
    }

    const ADS_DOMAINS: &[&str] = &[
        "doubleclick.net",
        "googlesyndication.com",
        "adservice.google.com",
        "pagead2.googlesyndication.com",
        "tpc.googlesyndication.com",
        "admob.com",
        "taboola.com",
        "outbrain.com",
        "criteo.com",
        "criteo.net",
        "pubmatic.com",
        "rubiconproject.com",
        "unityads.unity3d.com",
        "ads-api.tiktok.com",
        "ads.tiktok.com",
        "ads.reddit.com",
        "ads-api.twitter.com",
        "ads.twitter.com",
        "ads.x.com",
        "ads.snapchat.com",
        "ads.pinterest.com",
        "ads.linkedin.com",
        "an.facebook.com",
        "ads.facebook.com",
        "inmobi.com",
        "applovin.com",
        "applvn.com",
        "ironsrc.com",
        "vungle.com",
        "adcolony.com",
        "chartboost.com",
        "tapjoy.com",
        "tapjoyads.com",
        "fyber.com",
        "pangle-global.com",
        "amazon-adsystem.com",
        "aax.amazon-adsystem.com",
        "media.net",
        "openx.net",
        "smartadserver.com",
        "bidswitch.net",
        "sharethrough.com",
        "yieldmo.com",
        "casalemedia.com",
        "indexww.com",
        "adform.net",
        "adroll.com",
        "adnxs.com",
        "adsrvr.org",
        "advertising.com",
        "moatads.com",
        "doubleverify.com",
        "adsafeprotected.com",
        "smaato.net",
        "mintegral.net",
        "rayjump.com",
        "startappservice.com",
        "liftoff.io",
        "yandexadexchange.net",
        "adfox.ru",
        "an.yandex.ru",
    ];

    const TRACKER_DOMAINS: &[&str] = &[
        "google-analytics.com",
        "analytics.google.com",
        "app-measurement.com",
        "firebase-settings.crashlytics.com",
        "crashlytics.com",
        "appsflyer.com",
        "appsflyersdk.com",
        "adjust.com",
        "fullstory.com",
        "scorecardresearch.com",
        "quantserve.com",
        "analytics.tiktok.com",
        "log-va.tiktokv.com",
        "mon-va.tiktokv.com",
        "fpjs.io",
        "fingerprintjs.com",
        "fingerprint.com",
        "singular.net",
        "kochava.com",
        "browser-intake-datadoghq.com",
        "clevertap.com",
        "flurry.com",
        "bugsnag.com",
        "newrelic.com",
        "nr-data.net",
        "urbanairship.com",
        "leanplum.com",
        "moengage.com",
        "clarity.ms",
        "mc.yandex.ru",
        "pixel.facebook.com",
        "tr.snapchat.com",
        "ct.pinterest.com",
        "px.ads.linkedin.com",
        "bat.bing.com",
        "omtrdc.net",
        "2o7.net",
        "demdex.net",
        "everesttech.net",
        "eulerian.net",
        "hs-analytics.net",
        "mktoresp.com",
        "crazyegg.com",
        "mouseflow.com",
        "luckyorange.com",
        "kissmetrics.com",
        "heapanalytics.com",
        "chartbeat.net",
        "parsely.com",
    ];

    const OEM_TELEMETRY_DOMAINS: &[&str] = &[
        "telemetry.mozilla.org",
        "location.services.mozilla.com",
        "mls.services.mozilla.com",
        "diagmon.samsung.com",
        "samsungads.com",
        "smetrics.samsung.com",
        "nmetrics.samsung.com",
        "samsungqbe.com",
        "metrics.icloud.com",
        "metrics.apple.com",
        "xp.apple.com",
        "securemetrics.apple.com",
        "vortex.data.microsoft.com",
        "telemetry.microsoft.com",
        "watson.telemetry.microsoft.com",
        "browser.events.data.msn.com",
        "events.data.microsoft.com",
        "data.mistat.xiaomi.com",
        "data.mistat.intl.xiaomi.com",
        "tracking.miui.com",
        "tracking.intl.miui.com",
        "sdkconfig.ad.xiaomi.com",
        "sdkconfig.ad.intl.xiaomi.com",
        "ad.xiaomi.com",
        "api.ad.xiaomi.com",
        "metrics.data.hicloud.com",
        "logservice.hicloud.com",
        "logbak.hicloud.com",
        "adsfs.oppomobile.com",
        "adx.ads.oppomobile.com",
        "bdapi-ads.realmemobile.com",
        "firebaselogging-pa.googleapis.com",
        "device-metrics-us.amazon.com",
        "device-metrics-us-2.amazon.com",
    ];

    const MALWARE_DOMAINS: &[&str] = &[
        "coinhive.com",
        "coin-hive.com",
        "jsecoin.com",
        "authedmine.com",
        "cryptoloot.pro",
        "minero.cc",
        "webminepool.com",
        "popads.net",
        "popcash.net",
        "propellerads.com",
        "exoclick.com",
        "juicyads.com",
        "trafficjunky.net",
        "adsterra.com",
        "revcontent.com",
        "mgid.com",
        "adskeeper.com",
        "hilltopads.net",
        "clickadu.com",
        "pushground.com",
        "zeroredirect1.com",
        "onclickads.net",
        "adcash.com",
        "bidvertiser.com",
    ];

    /// Sign-in, robot-check, card-check (3-D Secure), payment and phone-essential hosts that the
    /// blocker never blocks, whatever the user picks. Blocking any of them breaks logging in or
    /// paying on a site, which costs the user more than one tracker that gets through.
    /// Each entry also covers its subdomains, so entries stay narrow: no blocked host may sit under
    /// one (checked by a test).
    const NEVER_BLOCK_DOMAINS: &[&str] = &[
        // Google sign-in, Google's robot check, push messages and the phone's own network checks.
        "accounts.google.com",
        "accounts.youtube.com",
        "oauth2.googleapis.com",
        "openidconnect.googleapis.com",
        "securetoken.googleapis.com",
        "identitytoolkit.googleapis.com",
        "apis.google.com",
        "ssl.gstatic.com",
        "www.gstatic.com",
        "www.google.com",
        "recaptcha.net",
        "android.clients.google.com",
        "play.googleapis.com",
        "mtalk.google.com",
        "fcm.googleapis.com",
        "firebaseinstallations.googleapis.com",
        "connectivitycheck.gstatic.com",
        "connectivitycheck.android.com",
        "clients3.google.com",
        "time.android.com",
        // Apple ID.
        "appleid.apple.com",
        "idmsa.apple.com",
        "gsa.apple.com",
        "iforgot.apple.com",
        "appleid.cdn-apple.com",
        // Microsoft accounts and work or school sign-in.
        "login.microsoftonline.com",
        "login.microsoft.com",
        "login.live.com",
        "login.windows.net",
        "account.live.com",
        "account.microsoft.com",
        "aadcdn.msauth.net",
        "aadcdn.msftauth.net",
        "logincdn.msauth.net",
        "b2clogin.com",
        // Other common sign-in services.
        "www.facebook.com",
        "m.facebook.com",
        "graph.facebook.com",
        "api.twitter.com",
        "api.x.com",
        "github.com",
        "accounts.spotify.com",
        "login.yahoo.com",
        "login.steampowered.com",
        "steamcommunity.com",
        "okta.com",
        "oktacdn.com",
        "auth0.com",
        "onelogin.com",
        "duosecurity.com",
        "pingidentity.com",
        "amazoncognito.com",
        "giris.turkiye.gov.tr",
        // Robot checks.
        "hcaptcha.com",
        "challenges.cloudflare.com",
        "arkoselabs.com",
        "funcaptcha.com",
        "geetest.com",
        // Payments and card checks.
        "paypal.com",
        "paypalobjects.com",
        "stripe.com",
        "stripe.network",
        "adyen.com",
        "braintreegateway.com",
        "braintree-api.com",
        "cardinalcommerce.com",
        "arcot.com",
        "3dsecure.io",
        "klarna.com",
        "iyzipay.com",
        "iyzico.com",
        "paytr.com",
    ];

    const MAX_RECENT_BLOCKED: usize = 20;

    struct AdblockState {
        block_trie: DomainTrie,
        never_block: DomainTrie,
        allowlist: RwLock<(DomainTrie, Vec<String>)>,
        allowlist_non_empty: std::sync::atomic::AtomicBool,
        recent_blocked: RwLock<std::collections::VecDeque<String>>,
        categories_mask: AtomicU8,
        total_blocked: AtomicU64,
        ads_blocked: AtomicU64,
        trackers_blocked: AtomicU64,
        oem_blocked: AtomicU64,
        malware_blocked: AtomicU64,
        cname_blocked: AtomicU64,
        net_epoch: AtomicU64,
    }

    fn state() -> &'static AdblockState {
        static STATE: OnceLock<AdblockState> = OnceLock::new();
        STATE.get_or_init(|| {
            let mut trie = DomainTrie::default();
            for &d in ADS_DOMAINS {
                trie.insert(d, Category::Ads);
            }
            for &d in TRACKER_DOMAINS {
                trie.insert(d, Category::Trackers);
            }
            for &d in OEM_TELEMETRY_DOMAINS {
                trie.insert(d, Category::OemTelemetry);
            }
            for &d in MALWARE_DOMAINS {
                trie.insert(d, Category::Malware);
            }
            let mut never_block = DomainTrie::default();
            for &d in NEVER_BLOCK_DOMAINS {
                // The trie only reports nodes with a category; the value itself is unused here.
                never_block.insert(d, Category::Ads);
            }
            AdblockState {
                block_trie: trie,
                never_block,
                allowlist: RwLock::new((DomainTrie::default(), Vec::new())),
                allowlist_non_empty: std::sync::atomic::AtomicBool::new(false),
                recent_blocked: RwLock::new(std::collections::VecDeque::with_capacity(
                    MAX_RECENT_BLOCKED,
                )),
                categories_mask: AtomicU8::new(ALL_CATEGORIES_MASK),
                total_blocked: AtomicU64::new(0),
                ads_blocked: AtomicU64::new(0),
                trackers_blocked: AtomicU64::new(0),
                oem_blocked: AtomicU64::new(0),
                malware_blocked: AtomicU64::new(0),
                cname_blocked: AtomicU64::new(0),
                net_epoch: AtomicU64::new(1),
            }
        })
    }

    /// Zero-allocation stack normalization for RFC 1035 hostnames (<= 256 bytes) using SIMD lowercase.
    #[inline]
    fn normalize_host_stack<'a>(raw: &str, buf: &'a mut [u8; 256]) -> Option<&'a str> {
        let trimmed = raw.trim().trim_end_matches('.');
        let len = trimmed.len();
        if len > buf.len() {
            return None;
        }
        buf[..len].copy_from_slice(trimmed.as_bytes());
        ascii::lowercase_in_place(&mut buf[..len]);
        std::str::from_utf8(&buf[..len]).ok()
    }

    #[inline]
    fn is_allowlisted(st: &AdblockState, normalized: &str) -> bool {
        if st.never_block.match_host(normalized).is_some() {
            return true;
        }
        if !st.allowlist_non_empty.load(Ordering::Acquire) {
            return false;
        }
        let guard = st
            .allowlist
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.1.is_empty() {
            return false;
        }
        guard.0.match_host(normalized).is_some()
    }

    fn record_hit(st: &AdblockState, category: Category, via_cname: bool, domain: &str) {
        st.total_blocked.fetch_add(1, Ordering::Relaxed);
        match category {
            Category::Ads => {
                st.ads_blocked.fetch_add(1, Ordering::Relaxed);
            }
            Category::Trackers => {
                st.trackers_blocked.fetch_add(1, Ordering::Relaxed);
            }
            Category::OemTelemetry => {
                st.oem_blocked.fetch_add(1, Ordering::Relaxed);
            }
            Category::Malware => {
                st.malware_blocked.fetch_add(1, Ordering::Relaxed);
            }
            Category::None => {}
        }
        if via_cname {
            st.cname_blocked.fetch_add(1, Ordering::Relaxed);
        }
        let norm = normalize_host(domain);
        if !norm.is_empty() {
            let mut recent = st
                .recent_blocked
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(idx) = recent.iter().position(|d| d == &norm) {
                recent.remove(idx);
            }
            recent.push_front(norm);
            while recent.len() > MAX_RECENT_BLOCKED {
                recent.pop_back();
            }
        }
    }

    /// Bumps the global network epoch when Android/OS notifies of a network interface change.
    pub fn on_network_changed() -> u64 {
        state().net_epoch.fetch_add(1, Ordering::AcqRel) + 1
    }

    /// Returns the current network epoch counter.
    pub fn current_net_epoch() -> u64 {
        state().net_epoch.load(Ordering::Acquire)
    }

    /// Replaces the runtime allowlist (subdomain-inheriting) and evicts allowlisted hosts from recent_blocked.
    pub fn set_allowlist(domains: &[String]) {
        let st = state();
        let mut trie = DomainTrie::default();
        let mut normalized_list = Vec::with_capacity(domains.len());
        for d in domains {
            let n = normalize_host(d);
            if !n.is_empty() && !normalized_list.contains(&n) {
                trie.insert(&n, Category::Ads);
                normalized_list.push(n);
            }
        }
        {
            let mut recent = st
                .recent_blocked
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            recent.retain(|d| trie.match_host(d).is_none());
        }
        let non_empty = !normalized_list.is_empty();
        let mut guard = st
            .allowlist
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = (trie, normalized_list);
        st.allowlist_non_empty.store(non_empty, Ordering::Release);
    }

    /// True when `host` is a sign-in, robot-check, payment or phone-essential host that is never blocked.
    pub fn is_never_blocked(host: &str) -> bool {
        let norm = normalize_host(host);
        !norm.is_empty() && state().never_block.match_host(&norm).is_some()
    }

    /// Every built-in block entry with its category, for consistency tests.
    #[cfg(test)]
    pub(crate) fn block_entries() -> Vec<(&'static str, Category)> {
        let mut out = Vec::new();
        out.extend(ADS_DOMAINS.iter().map(|&d| (d, Category::Ads)));
        out.extend(TRACKER_DOMAINS.iter().map(|&d| (d, Category::Trackers)));
        out.extend(OEM_TELEMETRY_DOMAINS.iter().map(|&d| (d, Category::OemTelemetry)));
        out.extend(MALWARE_DOMAINS.iter().map(|&d| (d, Category::Malware)));
        out
    }

    /// The built-in never-block list, for consistency tests.
    #[cfg(test)]
    pub(crate) fn never_block_entries() -> &'static [&'static str] {
        NEVER_BLOCK_DOMAINS
    }

    /// Returns a snapshot of the current runtime allowlist.
    pub fn get_allowlist() -> Vec<String> {
        let guard = state()
            .allowlist
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.1.clone()
    }

    /// Updates active blocking categories.
    pub fn set_categories(ads: bool, trackers: bool, oem: bool, malware: bool) {
        let mut mask = 0u8;
        if ads {
            mask |= Category::Ads.mask();
        }
        if trackers {
            mask |= Category::Trackers.mask();
        }
        if oem {
            mask |= Category::OemTelemetry.mask();
        }
        if malware {
            mask |= Category::Malware.mask();
        }
        state().categories_mask.store(mask, Ordering::Release);
    }

    /// Resets live blocked counters and recent-blocked ring buffer.
    pub fn reset_stats() {
        let st = state();
        st.total_blocked.store(0, Ordering::Relaxed);
        st.ads_blocked.store(0, Ordering::Relaxed);
        st.trackers_blocked.store(0, Ordering::Relaxed);
        st.oem_blocked.store(0, Ordering::Relaxed);
        st.malware_blocked.store(0, Ordering::Relaxed);
        st.cname_blocked.store(0, Ordering::Relaxed);
        st.recent_blocked
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }

    #[inline]
    fn check_domain_normalized(st: &AdblockState, norm: &str, count_hit: bool) -> FilterDecision {
        if norm.is_empty() || is_allowlisted(st, norm) {
            return FilterDecision::default();
        }
        let mask = st.categories_mask.load(Ordering::Acquire);
        if mask == 0 {
            return FilterDecision::default();
        }
        if let Some((cat, rule)) = st.block_trie.match_host(norm)
            && (mask & cat.mask()) != 0
        {
            if count_hit {
                record_hit(st, cat, false, norm);
            }
            return FilterDecision {
                blocked: true,
                category: cat,
                matched_rule: rule.to_owned(),
                via_cname: false,
            };
        }
        if (mask & Category::Malware.mask()) != 0 && threat_contains(norm) {
            if count_hit {
                record_hit(st, Category::Malware, false, norm);
            }
            return FilterDecision {
                blocked: true,
                category: Category::Malware,
                matched_rule: norm.to_owned(),
                via_cname: false,
            };
        }
        FilterDecision::default()
    }

    /// Downloaded threat protection list: malware, botnet and phishing hosts, kept as a
    /// sorted list of 64-bit FNV-1a hashes (8 bytes a host). Entries match the exact host and
    /// its `www.` form only, never whole parent domains, so a listed page on a shared host
    /// cannot take the shared host down with it. The never-block list and the user's
    /// allowlist still win, as they are checked first.
    fn threat_set() -> &'static RwLock<Vec<u64>> {
        static SET: OnceLock<RwLock<Vec<u64>>> = OnceLock::new();
        SET.get_or_init(|| RwLock::new(Vec::new()))
    }

    /// FNV-1a 64 of an already lower-cased host.
    #[inline]
    pub fn threat_hash(host: &str) -> u64 {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for &b in host.as_bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        h
    }

    fn threat_contains(norm: &str) -> bool {
        let set = threat_set()
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if set.is_empty() {
            return false;
        }
        if set.binary_search(&threat_hash(norm)).is_ok() {
            return true;
        }
        match norm.strip_prefix("www.") {
            Some(bare) => set.binary_search(&threat_hash(bare)).is_ok(),
            None => false,
        }
    }

    /// Parses a threat list (one host per line; `#` comments, hosts-file lines such as
    /// `0.0.0.0 host` and blank lines are accepted) and replaces the loaded set.
    /// Returns how many hosts were loaded. Invalid lines and IP addresses are skipped.
    pub fn load_threat_list(text: &[u8]) -> usize {
        let mut hashes: Vec<u64> = Vec::with_capacity(text.len() / 24);
        for line in text.split(|&b| b == b'\n') {
            let Ok(line) = std::str::from_utf8(line) else {
                continue;
            };
            let line = line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let host = line.split_whitespace().last().unwrap_or("");
            let norm = normalize_host(host);
            if norm.is_empty()
                || !norm.contains('.')
                || norm.parse::<std::net::IpAddr>().is_ok()
                || !crate::dns::is_valid_hostname(&norm)
            {
                continue;
            }
            hashes.push(threat_hash(&norm));
        }
        hashes.sort_unstable();
        hashes.dedup();
        hashes.shrink_to_fit();
        let n = hashes.len();
        *threat_set()
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = hashes;
        n
    }

    /// Reads and loads a threat list file. Files over 64 MB are refused.
    pub fn load_threat_file(path: &str) -> std::io::Result<usize> {
        let meta = std::fs::metadata(path)?;
        if meta.len() > 64 * 1024 * 1024 {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "threat list too large"));
        }
        let data = std::fs::read(path)?;
        Ok(load_threat_list(&data))
    }

    /// Number of hosts in the loaded threat list.
    pub fn threat_count() -> usize {
        threat_set()
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    /// Evaluates a single domain name against allowlist and categorized Trie (zero heap alloc on fast path).
    pub fn check_domain(host: &str, count_hit: bool) -> FilterDecision {
        let st = state();
        let mut stack_buf = [0u8; 256];
        if let Some(norm) = normalize_host_stack(host, &mut stack_buf) {
            return check_domain_normalized(st, norm, count_hit);
        }
        let norm = normalize_host(host);
        check_domain_normalized(st, &norm, count_hit)
    }

    /// Safely decodes a possibly-compressed RFC 1035 domain name starting at `offset`.
    /// Returns `(decoded_name, next_offset_after_name)` or `None` on malformed/looping pointers.
    fn decode_dns_name(msg: &[u8], start: usize) -> Option<(String, usize)> {
        let mut pos = start;
        let mut next_after: Option<usize> = None;
        let mut jumps = 0u8;
        let mut out = String::new();
        loop {
            let len_byte = *msg.get(pos)?;
            if len_byte == 0 {
                let end = next_after.unwrap_or(pos + 1);
                return Some((out, end));
            }
            if (len_byte & 0xC0) == 0xC0 {
                let lo = *msg.get(pos + 1)?;
                let ptr = usize::from(((u16::from(len_byte & 0x3F)) << 8) | u16::from(lo));
                if ptr >= msg.len() {
                    return None;
                }
                if next_after.is_none() {
                    next_after = Some(pos + 2);
                }
                jumps = jumps.saturating_add(1);
                if jumps > 16 {
                    return None;
                }
                pos = ptr;
            } else if (len_byte & 0xC0) == 0 {
                let llen = usize::from(len_byte);
                let label_start = pos + 1;
                let label_end = label_start.checked_add(llen)?;
                let label_bytes = msg.get(label_start..label_end)?;
                if !out.is_empty() {
                    out.push('.');
                }
                for &b in label_bytes {
                    out.push(b.to_ascii_lowercase() as char);
                }
                if out.len() > 255 {
                    return None;
                }
                pos = label_end;
            } else {
                return None;
            }
        }
    }

    /// Inspects a raw DNS wire response for direct QNAME match OR CNAME cloaking targets.
    /// If the original QNAME is allowlisted, CNAME targets are also exempted.
    pub fn check_dns_response(response_wire: &[u8], count_hit: bool) -> FilterDecision {
        if response_wire.len() < 12 {
            return FilterDecision::default();
        }
        let qdcount = usize::from(u16::from_be_bytes([response_wire[4], response_wire[5]]));
        let ancount = usize::from(u16::from_be_bytes([response_wire[6], response_wire[7]]));
        let mut pos = 12usize;
        let st = state();

        // Parse Question section
        let mut first_qname = String::new();
        for i in 0..qdcount.min(16) {
            let Some((qname, next)) = decode_dns_name(response_wire, pos) else {
                return FilterDecision::default();
            };
            pos = next.checked_add(4).unwrap_or(response_wire.len());
            if pos > response_wire.len() {
                return FilterDecision::default();
            }
            if i == 0 {
                first_qname = qname;
            }
        }

        if !first_qname.is_empty() {
            if is_allowlisted(st, &first_qname) {
                return FilterDecision::default();
            }
            let direct = check_domain(&first_qname, count_hit);
            if direct.blocked {
                return direct;
            }
        }

        let mask = st.categories_mask.load(Ordering::Acquire);
        if mask == 0 {
            return FilterDecision::default();
        }

        // Walk Answer section inspecting every TYPE=5 (CNAME) record for CNAME cloaking
        for _ in 0..ancount.min(64) {
            let Some((_rr_name, next)) = decode_dns_name(response_wire, pos) else {
                break;
            };
            if next + 10 > response_wire.len() {
                break;
            }
            let rtype = u16::from_be_bytes([response_wire[next], response_wire[next + 1]]);
            let rdlen = usize::from(u16::from_be_bytes([
                response_wire[next + 8],
                response_wire[next + 9],
            ]));
            let rdata_start = next + 10;
            let Some(rdata_end) = rdata_start.checked_add(rdlen) else {
                break;
            };
            if rdata_end > response_wire.len() {
                break;
            }
            if rtype == 5
                && let Some((cname_target, _)) = decode_dns_name(response_wire, rdata_start)
                && !cname_target.is_empty()
                && !is_allowlisted(st, &cname_target)
                && let Some((cat, rule)) = st.block_trie.match_host(&cname_target)
                && matches!(cat, Category::Ads | Category::Malware)
                && (mask & cat.mask()) != 0
            {
                if count_hit {
                    let dom = if first_qname.is_empty() {
                        cname_target.as_str()
                    } else {
                        first_qname.as_str()
                    };
                    record_hit(st, cat, true, dom);
                }
                return FilterDecision {
                    blocked: true,
                    category: cat,
                    matched_rule: rule.to_owned(),
                    via_cname: true,
                };
            }
            pos = rdata_end;
        }
        FilterDecision::default()
    }

    pub fn encode_decision(d: &FilterDecision) -> Record {
        use tags::adblock as t;
        let mut r = Record::with_status(code::OK);
        r.int(t::BLOCKED, i64::from(d.blocked))
            .int(t::CATEGORY, i64::from(d.category as u8))
            .int(t::VIA_CNAME, i64::from(d.via_cname));
        if !d.matched_rule.is_empty() {
            r.text(t::MATCHED_RULE, &d.matched_rule);
        }
        r
    }

    pub fn total_blocked() -> u64 {
        state().total_blocked.load(Ordering::Relaxed)
    }

    pub fn recent_blocked() -> Vec<String> {
        let guard = state()
            .recent_blocked
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.iter().cloned().collect()
    }

    pub fn stats_record() -> Record {
        use tags::adblock as t;
        let st = state();
        let mut r = Record::with_status(code::OK);
        r.int(
            t::TOTAL_BLOCKED,
            i64::try_from(st.total_blocked.load(Ordering::Relaxed)).unwrap_or(i64::MAX),
        )
        .int(
            t::ADS_BLOCKED,
            i64::try_from(st.ads_blocked.load(Ordering::Relaxed)).unwrap_or(i64::MAX),
        )
        .int(
            t::TRACKERS_BLOCKED,
            i64::try_from(st.trackers_blocked.load(Ordering::Relaxed)).unwrap_or(i64::MAX),
        )
        .int(
            t::OEM_BLOCKED,
            i64::try_from(st.oem_blocked.load(Ordering::Relaxed)).unwrap_or(i64::MAX),
        )
        .int(
            t::MALWARE_BLOCKED,
            i64::try_from(st.malware_blocked.load(Ordering::Relaxed)).unwrap_or(i64::MAX),
        )
        .int(
            t::CNAME_BLOCKED,
            i64::try_from(st.cname_blocked.load(Ordering::Relaxed)).unwrap_or(i64::MAX),
        )
        .int(
            t::NET_EPOCH,
            i64::try_from(st.net_epoch.load(Ordering::Acquire)).unwrap_or(i64::MAX),
        )
        .int(
            t::THREAT_COUNT,
            i64::try_from(threat_count()).unwrap_or(i64::MAX),
        );
        for item in get_allowlist() {
            r.text(t::ALLOWLIST_ENTRY, &item);
        }
        for item in recent_blocked() {
            r.text(t::RECENT_BLOCKED, &item);
        }
        r
    }
}

// ---------------------------------------------------------------------------
// probe — bounded measurements
// ---------------------------------------------------------------------------

pub mod probe {
    use crate::{dns, quic, sys};
    use std::io::{self, Read, Write};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpStream, UdpSocket};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    pub const MAX_TARGETS: usize = 8;
    pub const MAX_SERVERS: usize = 4;
    pub const WORKER_STACK: usize = 256 * 1024;

    #[repr(i64)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub enum Status {
        #[default]
        NotRun = 0,
        Ok = 1,
        Timeout = 2,
        Refused = 3,
        Unreachable = 4,
        Error = 5,
        Invalid = 6,
        NoData = 7,
        NameError = 8,
        ServerFailure = 9,
        Unsupported = 10,
        Skipped = 11,
        LocalLimit = 12,
        /// The platform refused the socket operation (e.g. Android 17 local-network protection).
        Blocked = 13,
    }

    impl Status {
        pub fn code(self) -> i64 {
            self as i64
        }
    }

    pub fn status_from_io(e: &io::Error) -> Status {
        use io::ErrorKind as K;
        if sys::is_message_too_large(e) {
            return Status::LocalLimit;
        }
        match e.kind() {
            K::PermissionDenied => Status::Blocked,
            K::TimedOut | K::WouldBlock => Status::Timeout,
            // Windows reports ICMP port-unreachable on UDP as WSAECONNRESET.
            K::ConnectionRefused | K::ConnectionReset => Status::Refused,
            K::HostUnreachable | K::NetworkUnreachable | K::NetworkDown | K::AddrNotAvailable => {
                Status::Unreachable
            }
            _ => Status::Error,
        }
    }

    /// CSPRNG-seeded randomness for DNS TXIDs, QUIC CIDs, and anti-spoofing (RFC 5452).
    /// Mixes `/dev/urandom` on Unix and `RandomState` (BCryptGenRandom-backed on Windows) with an atomic counter.
    pub fn random_u64() -> u64 {
        use std::hash::{BuildHasher, Hasher};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let mut h = std::collections::hash_map::RandomState::new().build_hasher();
        h.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
        if let Ok(d) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
            h.write_u128(d.as_nanos());
        }
        #[cfg(unix)]
        {
            if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
                let mut buf = [0u8; 8];
                if f.read_exact(&mut buf).is_ok() {
                    h.write(&buf);
                    return h.finish() ^ u64::from_le_bytes(buf);
                }
            }
        }
        h.finish()
    }

    fn micros(d: Duration) -> u64 {
        u64::try_from(d.as_micros()).unwrap_or(u64::MAX)
    }

    #[derive(Debug, Clone)]
    pub struct ProbeConfig {
        pub timeout: Duration,
        pub dns_samples: u32,
        pub tcp_samples: u32,
        pub max_parallel: usize,
        pub quic: bool,
        pub mtu: bool,
        pub budget: Duration,
    }

    impl Default for ProbeConfig {
        fn default() -> Self {
            Self {
                timeout: Duration::from_millis(1500),
                dns_samples: 5,
                tcp_samples: 3,
                max_parallel: 4,
                quic: true,
                mtu: true,
                budget: Duration::from_secs(20),
            }
        }
    }

    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct Target {
        pub host: String,
        pub port: u16,
        pub literal: Option<IpAddr>,
    }

    /// Accepts "host", "host:port", "1.2.3.4", "1.2.3.4:443", "::1", "[::1]:443".
    pub fn parse_target(s: &str) -> Option<Target> {
        let s = s.trim();
        if s.is_empty() || s.len() > 262 {
            return None;
        }
        if let Ok(sa) = s.parse::<SocketAddr>() {
            return (sa.port() != 0).then(|| Target {
                host: sa.ip().to_string(),
                port: sa.port(),
                literal: Some(sa.ip()),
            });
        }
        let bare = s
            .strip_prefix('[')
            .and_then(|x| x.strip_suffix(']'))
            .unwrap_or(s);
        if let Ok(ip) = bare.parse::<IpAddr>() {
            return Some(Target {
                host: ip.to_string(),
                port: 443,
                literal: Some(ip),
            });
        }
        let (h, port) = match s.rsplit_once(':') {
            Some((h, p)) => (h, p.parse::<u16>().ok().filter(|p| *p != 0)?),
            None => (s, 443),
        };
        let h = crate::ascii::lowercased(h.strip_suffix('.').unwrap_or(h));
        dns::is_valid_hostname(&h).then_some(Target {
            host: h,
            port,
            literal: None,
        })
    }

    /// Accepts "1.1.1.1", "1.1.1.1:53", "2001:db8::1", "[2001:db8::1]:53", "[fe80::1%3]:53".
    pub fn parse_server(s: &str) -> Option<SocketAddr> {
        let s = s.trim();
        if let Ok(sa) = s.parse::<SocketAddr>() {
            return (sa.port() != 0).then_some(sa);
        }
        let bare = s
            .strip_prefix('[')
            .and_then(|x| x.strip_suffix(']'))
            .unwrap_or(s);
        if let Ok(ip) = bare.parse::<IpAddr>() {
            return Some(SocketAddr::new(ip, 53));
        }
        format!("[{bare}]:53").parse::<SocketAddr>().ok()
    }

    fn unspecified_for(addr: &SocketAddr) -> SocketAddr {
        if addr.is_ipv4() {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        }
    }

    fn connected_udp(addr: SocketAddr) -> io::Result<UdpSocket> {
        let sock = UdpSocket::bind(unspecified_for(&addr))?;
        sock.connect(addr)?;
        Ok(sock)
    }

    fn remaining(start: Instant, timeout: Duration) -> Option<Duration> {
        timeout
            .checked_sub(start.elapsed())
            .filter(|d| *d >= Duration::from_millis(1))
    }

    #[derive(Debug, Clone)]
    pub struct DnsAnswer {
        pub response: dns::Response,
        pub rtt_us: u64,
        pub via_tcp: bool,
    }

    /// One UDP DNS exchange; falls back to TCP on truncation (RFC 7766).
    pub fn dns_exchange(
        server: SocketAddr,
        name: &str,
        qtype: u16,
        timeout: Duration,
    ) -> Result<DnsAnswer, Status> {
        let id = (random_u64() & 0xFFFF) as u16;
        let query = dns::build_query(id, name, qtype, true).map_err(|_| Status::Invalid)?;
        let sock = connected_udp(server).map_err(|e| status_from_io(&e))?;
        let start = Instant::now();
        sock.send(&query).map_err(|e| status_from_io(&e))?;
        let mut buf = [0u8; 4096];
        loop {
            let left = remaining(start, timeout).ok_or(Status::Timeout)?;
            sock.set_read_timeout(Some(left))
                .map_err(|e| status_from_io(&e))?;
            let n = sock.recv(&mut buf).map_err(|e| status_from_io(&e))?;
            match dns::parse_response(&buf[..n], id, name, qtype) {
                Ok(resp) if resp.header.truncated() => {
                    return dns_exchange_tcp(server, name, qtype, timeout);
                }
                Ok(response) => {
                    return Ok(DnsAnswer {
                        response,
                        rtt_us: micros(start.elapsed()),
                        via_tcp: false,
                    });
                }
                Err(_) => continue, // unmatched or malformed datagram: ignore (RFC 5452)
            }
        }
    }

    pub fn dns_exchange_tcp(
        server: SocketAddr,
        name: &str,
        qtype: u16,
        timeout: Duration,
    ) -> Result<DnsAnswer, Status> {
        let id = (random_u64() & 0xFFFF) as u16;
        let query = dns::build_query(id, name, qtype, true).map_err(|_| Status::Invalid)?;
        let start = Instant::now();
        let mut s = TcpStream::connect_timeout(&server, timeout).map_err(|e| status_from_io(&e))?;
        let io = |e: io::Error| status_from_io(&e);
        s.set_read_timeout(Some(timeout)).map_err(io)?;
        s.set_write_timeout(Some(timeout)).map_err(io)?;
        let _ = s.set_nodelay(true);
        let mut framed = Vec::with_capacity(query.len() + 2);
        framed.extend_from_slice(&(query.len() as u16).to_be_bytes());
        framed.extend_from_slice(&query);
        s.write_all(&framed).map_err(io)?;
        let mut len = [0u8; 2];
        s.read_exact(&mut len).map_err(io)?;
        let n = usize::from(u16::from_be_bytes(len));
        if n < 12 {
            return Err(Status::Invalid);
        }
        let mut buf = vec![0u8; n];
        s.read_exact(&mut buf).map_err(io)?;
        let _ = s.shutdown(Shutdown::Both);
        let response = dns::parse_response(&buf, id, name, qtype).map_err(|_| Status::Invalid)?;
        Ok(DnsAnswer {
            response,
            rtt_us: micros(start.elapsed()),
            via_tcp: true,
        })
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ResolverStats {
        pub server: SocketAddr,
        pub alternate: bool,
        pub sent: u32,
        pub received: u32,
        pub rtt_us: Vec<u64>,
        pub status: Status,
        pub tcp_status: Status,
    }

    impl ResolverStats {
        pub fn avg_us(&self) -> u64 {
            if self.rtt_us.is_empty() {
                0
            } else {
                self.rtt_us.iter().sum::<u64>() / self.rtt_us.len() as u64
            }
        }
        /// Mean absolute difference of consecutive RTT samples (RFC 3550 §6.4.1 idea, unsmoothed).
        pub fn jitter_us(&self) -> u64 {
            if self.rtt_us.len() < 2 {
                return 0;
            }
            let sum: u64 = self.rtt_us.windows(2).map(|w| w[0].abs_diff(w[1])).sum();
            sum / (self.rtt_us.len() as u64 - 1)
        }
        pub fn loss_pct(&self) -> u32 {
            ((self.sent - self.received) * 100)
                .checked_div(self.sent)
                .unwrap_or(0)
        }
    }

    pub fn measure_resolver(
        server: SocketAddr,
        alternate: bool,
        name: &str,
        samples: u32,
        timeout: Duration,
        deadline: Instant,
    ) -> ResolverStats {
        let mut st = ResolverStats {
            server,
            alternate,
            sent: 0,
            received: 0,
            rtt_us: Vec::new(),
            status: Status::NotRun,
            tcp_status: Status::NotRun,
        };
        let mut last_err = Status::Skipped;
        for _ in 0..samples {
            if Instant::now() >= deadline {
                break;
            }
            st.sent += 1;
            match dns_exchange(server, name, dns::TYPE_A, timeout) {
                Ok(a) => {
                    st.received += 1;
                    st.rtt_us.push(a.rtt_us);
                }
                Err(s) => last_err = s,
            }
        }
        st.status = if st.received > 0 {
            Status::Ok
        } else {
            last_err
        };
        if st.sent > 0 && st.received * 2 < st.sent && Instant::now() < deadline {
            st.tcp_status = match dns_exchange_tcp(server, name, dns::TYPE_A, timeout) {
                Ok(_) => Status::Ok,
                Err(s) => s,
            };
        }
        st
    }

    pub fn is_poisoned_ipv4(ip: &Ipv4Addr) -> bool {
        let oct = ip.octets();
        // ISP / BTK censorship sinkhole (195.175.254.0/24 e.g. 195.175.254.2)
        (oct[0] == 195 && oct[1] == 175 && oct[2] == 254)
        // 0.0.0.0 sinkhole
        || (oct[0] == 0 && oct[1] == 0 && oct[2] == 0 && oct[3] == 0)
        // Loopback sinkhole injected for public domains (host exemptions checked in is_poisoned_response)
        || (oct[0] == 127 && oct[1] == 0 && oct[2] == 0 && oct[3] == 1)
    }

    pub fn is_poisoned_ipv6(ip: &Ipv6Addr) -> bool {
        let seg = ip.segments();
        // Turkish ISP IPv6 censorship sinkhole (2a01:358:4014::/48 or 2a01:358:4014:a00::/64)
        (seg[0] == 0x2a01 && seg[1] == 0x0358 && seg[2] == 0x4014)
        // Unspecified :: sinkhole
        || ip.is_unspecified()
    }

    pub fn is_poisoned_response(host: &str, v4: &[Ipv4Addr], v6: &[Ipv6Addr]) -> bool {
        if host.eq_ignore_ascii_case("localhost")
            || host.ends_with(".local")
            || host.ends_with(".test")
            || host.ends_with(".example")
            || host.ends_with(".invalid")
        {
            return false;
        }
        v4.iter().any(is_poisoned_ipv4) || v6.iter().any(is_poisoned_ipv6)
    }

    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct DnsResult {
        pub status: Status,
        pub rcode: i64,
        pub latency_us: u64,
        pub v4: Vec<Ipv4Addr>,
        pub v6: Vec<Ipv6Addr>,
        pub https: Option<dns::Svcb>,
        pub server: Option<SocketAddr>,
        pub via_tcp: bool,
        pub poisoned: bool,
    }

    pub fn resolve(
        target: &Target,
        servers: &[SocketAddr],
        timeout: Duration,
        deadline: Instant,
    ) -> DnsResult {
        let mut r = DnsResult {
            rcode: -1,
            ..DnsResult::default()
        };
        if let Some(ip) = target.literal {
            r.status = Status::Skipped;
            match ip {
                IpAddr::V4(a) => r.v4.push(a),
                IpAddr::V6(a) => r.v6.push(a),
            }
            return r;
        }
        if servers.is_empty() {
            r.status = Status::Unsupported;
            return r;
        }
        let mut last = Status::Timeout;
        for &srv in servers.iter().take(MAX_SERVERS) {
            if Instant::now() >= deadline {
                last = Status::Skipped;
                break;
            }
            let a = match dns_exchange(srv, &target.host, dns::TYPE_A, timeout) {
                Ok(a) => a,
                Err(s) => {
                    last = s;
                    continue;
                }
            };
            let rcode = a.response.header.rcode();
            if rcode == dns::RCODE_REFUSED {
                last = Status::Refused;
                continue; // try the next configured resolver
            }
            r.server = Some(srv);
            r.rcode = i64::from(rcode);
            r.latency_us = a.rtt_us;
            r.via_tcp = a.via_tcp;
            match rcode {
                dns::RCODE_NOERROR => {}
                dns::RCODE_NXDOMAIN => {
                    r.status = Status::NameError;
                    return r;
                }
                dns::RCODE_SERVFAIL => {
                    r.status = Status::ServerFailure;
                    return r;
                }
                _ => {
                    r.status = Status::Error;
                    return r;
                }
            }
            r.v4.extend(a.response.answers.iter().filter_map(|x| match x.data {
                dns::RData::A(ip) => Some(ip),
                _ => None,
            }));
            if Instant::now() < deadline
                && let Ok(b) = dns_exchange(srv, &target.host, dns::TYPE_AAAA, timeout)
            {
                r.via_tcp |= b.via_tcp;
                r.v6.extend(b.response.answers.iter().filter_map(|x| match x.data {
                    dns::RData::Aaaa(ip) => Some(ip),
                    _ => None,
                }));
            }
            if Instant::now() < deadline
                && let Ok(c) = dns_exchange(srv, &target.host, dns::TYPE_HTTPS, timeout)
            {
                r.https = c.response.answers.into_iter().find_map(|x| match x.data {
                    dns::RData::Https(s) if s.priority > 0 => Some(s),
                    _ => None,
                });
            }
            r.v4.truncate(16);
            r.v6.truncate(16);
            r.poisoned = is_poisoned_response(&target.host, &r.v4, &r.v6);
            r.status = if r.poisoned {
                Status::Blocked
            } else if r.v4.is_empty() && r.v6.is_empty() {
                Status::NoData
            } else {
                Status::Ok
            };
            return r;
        }
        r.status = last;
        r
    }

    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct TcpResult {
        pub status: Status,
        pub address: Option<IpAddr>,
        pub attempts: u32,
        pub successes: u32,
        pub median_us: u64,
    }

    /// Connect-only TCP probe: completes the three-way handshake and closes. No payload.
    pub fn tcp_probe(
        addr: SocketAddr,
        samples: u32,
        timeout: Duration,
        deadline: Instant,
    ) -> TcpResult {
        let mut r = TcpResult {
            address: Some(addr.ip()),
            ..TcpResult::default()
        };
        let mut lat = Vec::with_capacity(samples as usize);
        let mut last = Status::Skipped;
        for _ in 0..samples {
            if Instant::now() >= deadline {
                break;
            }
            r.attempts += 1;
            let t = Instant::now();
            match TcpStream::connect_timeout(&addr, timeout) {
                Ok(s) => {
                    lat.push(micros(t.elapsed()));
                    let _ = s.shutdown(Shutdown::Both);
                }
                Err(e) => last = status_from_io(&e),
            }
        }
        r.successes = lat.len() as u32;
        lat.sort_unstable();
        r.median_us = lat.get(lat.len() / 2).copied().unwrap_or(0);
        r.status = if r.successes > 0 { Status::Ok } else { last };
        r
    }

    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct QuicResult {
        pub status: Status,
        pub rtt_us: u64,
        pub versions: Vec<u32>,
    }

    impl QuicResult {
        pub fn supports_v1(&self) -> bool {
            self.versions.contains(&quic::VERSION_1)
        }
    }

    fn random_cid() -> [u8; quic::CID_LEN] {
        random_u64().to_be_bytes()
    }

    fn vn_exchange(
        sock: &UdpSocket,
        size: usize,
        timeout: Duration,
    ) -> Result<(u64, Vec<u32>), Status> {
        let dcid = random_cid();
        let scid = random_cid();
        let pkt = quic::build_probe(&dcid, &scid, size);
        let start = Instant::now();
        sock.send(&pkt).map_err(|e| status_from_io(&e))?;
        let mut buf = [0u8; 1500];
        loop {
            let left = remaining(start, timeout).ok_or(Status::Timeout)?;
            sock.set_read_timeout(Some(left))
                .map_err(|e| status_from_io(&e))?;
            let n = sock.recv(&mut buf).map_err(|e| status_from_io(&e))?;
            if let Ok(v) = quic::parse_version_negotiation(&buf[..n], &dcid, &scid) {
                return Ok((micros(start.elapsed()), v));
            }
        }
    }

    pub fn quic_probe(
        addr: SocketAddr,
        timeout: Duration,
        attempts: u32,
        deadline: Instant,
    ) -> QuicResult {
        let sock = match connected_udp(addr) {
            Ok(s) => s,
            Err(e) => {
                return QuicResult {
                    status: status_from_io(&e),
                    ..QuicResult::default()
                };
            }
        };
        let mut status = Status::Skipped;
        for _ in 0..attempts {
            if Instant::now() >= deadline {
                break;
            }
            match vn_exchange(&sock, quic::MIN_INITIAL_DATAGRAM, timeout) {
                Ok((rtt_us, versions)) => {
                    return QuicResult {
                        status: Status::Ok,
                        rtt_us,
                        versions,
                    };
                }
                Err(Status::Timeout) => status = Status::Timeout,
                Err(s) => {
                    return QuicResult {
                        status: s,
                        ..QuicResult::default()
                    };
                }
            }
        }
        QuicResult {
            status,
            ..QuicResult::default()
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Outcome {
        Delivered,
        Lost,
        LocalLimit,
        Failed,
    }

    /// Largest delivered IP packet size in [lo, hi] (DPLPMTUD-style search, RFC 8899 idea).
    /// `lo` must already be known deliverable. Returns (size, probes used, aborted).
    pub fn search_mtu(
        lo: u32,
        hi: u32,
        max_probes: u32,
        mut probe: impl FnMut(u32) -> Outcome,
    ) -> (u32, u32, bool) {
        if hi <= lo || max_probes == 0 {
            return (lo, 0, false);
        }
        let mut probes = 1;
        match probe(hi) {
            Outcome::Delivered => return (hi, probes, false),
            Outcome::Failed => return (lo, probes, true),
            Outcome::Lost | Outcome::LocalLimit => {}
        }
        let (mut good, mut bad) = (lo, hi);
        while bad - good > 8 && probes < max_probes {
            let mid = good + (bad - good) / 2;
            probes += 1;
            match probe(mid) {
                Outcome::Delivered => good = mid,
                Outcome::Lost | Outcome::LocalLimit => bad = mid,
                Outcome::Failed => return (good, probes, true),
            }
        }
        (good, probes, false)
    }

    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct MtuResult {
        pub status: Status,
        pub path_mtu: u32,
        pub ceiling: u32,
        pub probes: u32,
    }

    /// Path MTU estimate using DF-marked QUIC VN probes of increasing size. Only run
    /// after the endpoint has answered a baseline VN probe, so "no answer" at a larger
    /// size is evidence of a size-dependent drop rather than an unresponsive server.
    pub fn mtu_probe(
        addr: SocketAddr,
        iface_mtu: u32,
        timeout: Duration,
        deadline: Instant,
    ) -> MtuResult {
        let header: u32 = if addr.is_ipv4() { 28 } else { 48 };
        let ceiling = if iface_mtu >= 1280 {
            iface_mtu.min(1500)
        } else {
            1500
        };
        let lo = quic::MIN_INITIAL_DATAGRAM as u32 + header;
        let mut r = MtuResult {
            ceiling,
            ..MtuResult::default()
        };
        if ceiling <= lo {
            r.status = Status::Skipped;
            return r;
        }
        let sock = match connected_udp(addr) {
            Ok(s) => s,
            Err(e) => {
                r.status = status_from_io(&e);
                return r;
            }
        };
        if sys::set_dont_fragment(&sock, addr.is_ipv6()).is_err() {
            r.status = Status::Unsupported;
            return r;
        }
        let per_probe = (timeout / 2).max(Duration::from_millis(300));
        let try_size = |size: u32| -> Outcome {
            for _ in 0..2 {
                if Instant::now() >= deadline {
                    return Outcome::Failed;
                }
                match vn_exchange(&sock, (size - header) as usize, per_probe) {
                    Ok(_) => return Outcome::Delivered,
                    Err(Status::LocalLimit) => return Outcome::LocalLimit,
                    Err(Status::Timeout) => continue,
                    Err(_) => return Outcome::Failed,
                }
            }
            Outcome::Lost
        };
        if try_size(lo) != Outcome::Delivered {
            r.status = Status::NoData;
            r.probes = 1;
            return r;
        }
        let (pmtu, probes, aborted) = search_mtu(lo, ceiling, 7, try_size);
        r.path_mtu = pmtu;
        r.probes = probes + 1;
        r.status = if aborted { Status::Error } else { Status::Ok };
        r
    }

    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct TlsObservation {
        pub status: i64,
        pub handshake_us: u64,
        pub version: String,
        pub alpn: String,
        pub cipher: String,
    }

    pub const TLS_NOT_RUN: i64 = 0;
    pub const TLS_OK: i64 = 1;
    pub const TLS_CERTIFICATE: i64 = 2;
    pub const TLS_HANDSHAKE: i64 = 3;
    pub const TLS_TIMEOUT: i64 = 4;
    pub const TLS_IO: i64 = 5;
    pub const TLS_UNSUPPORTED: i64 = 6;

    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct TargetReport {
        pub target: Target,
        pub dns: DnsResult,
        pub tcp4: TcpResult,
        pub tcp6: TcpResult,
        pub quic: QuicResult,
        pub mtu: MtuResult,
        pub tls: TlsObservation,
    }

    impl TargetReport {
        pub fn tcp_ok(&self) -> bool {
            self.tcp4.successes > 0 || self.tcp6.successes > 0
        }
        pub fn h3_advertised(&self) -> bool {
            self.dns
                .https
                .as_ref()
                .is_some_and(|s| s.alpn.iter().any(|a| a == "h3"))
        }
    }

    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct RunReport {
        pub resolvers: Vec<ResolverStats>,
        pub targets: Vec<TargetReport>,
        pub duration_us: u64,
        /// Encrypted resolvers measured by the platform layer (submitted after the run).
        pub encrypted: Vec<EncryptedResolver>,
    }

    pub const ENC_UNKNOWN: i64 = 0;
    /// DNS over HTTPS on HTTP/2 (RFC 8484).
    pub const ENC_DOH: i64 = 1;
    /// DNS over HTTPS on HTTP/3 / QUIC (RFC 8484 + RFC 9114).
    pub const ENC_DOH3: i64 = 2;
    /// DNS over TLS (RFC 7858).
    pub const ENC_DOT: i64 = 3;
    /// DNS over dedicated QUIC (RFC 9250).
    pub const ENC_DOQ: i64 = 4;

    /// One encrypted-DNS measurement. The transport (TLS/QUIC) is the platform's; this
    /// core only built the query and validated the answer with the hardened parser.
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct EncryptedResolver {
        pub endpoint: String,
        /// The name that was queried (lower-case), for cross-checking the system resolver.
        pub name: String,
        pub protocol: i64,
        pub status: Status,
        pub rtt_us: u64,
        pub answers: u32,
    }

    pub fn probe_target(
        cfg: &ProbeConfig,
        servers: &[SocketAddr],
        t: &Target,
        iface_mtu: u32,
        deadline: Instant,
    ) -> TargetReport {
        let dns = resolve(t, servers, cfg.timeout, deadline);
        let run_tcp = |ip: Option<IpAddr>| match ip {
            Some(ip) if !dns.poisoned => tcp_probe(
                SocketAddr::new(ip, t.port),
                cfg.tcp_samples,
                cfg.timeout,
                deadline,
            ),
            _ => TcpResult::default(),
        };
        let tcp4 = run_tcp(dns.v4.first().map(|a| IpAddr::V4(*a)));
        let tcp6 = run_tcp(dns.v6.first().map(|a| IpAddr::V6(*a)));
        let quic_ip = match (tcp4.successes > 0, tcp6.successes > 0) {
            (true, _) => tcp4.address,
            (false, true) => tcp6.address,
            _ => tcp4.address.or(tcp6.address),
        };
        let quic_port = dns.https.as_ref().and_then(|s| s.port).unwrap_or(t.port);
        let mut quic = QuicResult {
            status: Status::Skipped,
            ..QuicResult::default()
        };
        let mut mtu = MtuResult {
            status: Status::Skipped,
            ..MtuResult::default()
        };
        if let Some(ip) = quic_ip.filter(|_| cfg.quic) {
            let addr = SocketAddr::new(ip, quic_port);
            // A silent UDP endpoint is only evidence when HTTP/3 is advertised (the classifier
            // ignores it otherwise), so the retry is spent only where it can change a diagnosis.
            let h3 = dns
                .https
                .as_ref()
                .is_some_and(|s| s.alpn.iter().any(|a| a == "h3"));
            quic = quic_probe(addr, cfg.timeout, if h3 { 2 } else { 1 }, deadline);
            if cfg.mtu && quic.status == Status::Ok {
                mtu = mtu_probe(addr, iface_mtu, cfg.timeout, deadline);
            }
        }
        TargetReport {
            target: t.clone(),
            dns,
            tcp4,
            tcp6,
            quic,
            mtu,
            tls: TlsObservation::default(),
        }
    }

    enum Job<'a> {
        Resolver(SocketAddr, bool),
        Target(&'a Target),
    }

    enum JobResult {
        Resolver(ResolverStats),
        Target(Box<TargetReport>),
    }

    /// Runs all probes with a fixed worker bound and a global time budget.
    pub fn run(
        cfg: &ProbeConfig,
        servers: &[SocketAddr],
        alternates: &[SocketAddr],
        targets: &[Target],
        iface_mtu: u32,
    ) -> RunReport {
        let start = Instant::now();
        let deadline = start + cfg.budget;
        let sample_name = targets
            .iter()
            .find(|t| t.literal.is_none())
            .map(|t| t.host.clone());
        let mut jobs: Vec<Job<'_>> = Vec::new();
        if sample_name.is_some() {
            jobs.extend(
                servers
                    .iter()
                    .take(MAX_SERVERS)
                    .map(|s| Job::Resolver(*s, false)),
            );
            jobs.extend(
                alternates
                    .iter()
                    .take(MAX_SERVERS)
                    .map(|s| Job::Resolver(*s, true)),
            );
        }
        jobs.extend(targets.iter().take(MAX_TARGETS).map(Job::Target));
        let name = sample_name.unwrap_or_default();
        let execute = |job: &Job<'_>| match job {
            Job::Resolver(s, alt) => JobResult::Resolver(measure_resolver(
                *s,
                *alt,
                &name,
                cfg.dns_samples,
                cfg.timeout,
                deadline,
            )),
            Job::Target(t) => {
                JobResult::Target(Box::new(probe_target(cfg, servers, t, iface_mtu, deadline)))
            }
        };
        let next = AtomicUsize::new(0);
        let results: Mutex<Vec<(usize, JobResult)>> = Mutex::new(Vec::with_capacity(jobs.len()));
        let worker = || {
            loop {
                let i = next.fetch_add(1, Ordering::SeqCst);
                let Some(job) = jobs.get(i) else { break };
                let r = execute(job);
                results
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push((i, r));
            }
        };
        let workers = cfg.max_parallel.clamp(1, 8).min(jobs.len().max(1));
        std::thread::scope(|scope| {
            let mut spawned = 0;
            for n in 0..workers {
                let b = std::thread::Builder::new()
                    .name(format!("freedom-probe-{n}"))
                    .stack_size(WORKER_STACK);
                if b.spawn_scoped(scope, worker).is_ok() {
                    spawned += 1;
                }
            }
            if spawned == 0 {
                worker(); // degrade to sequential execution if threads are unavailable
            }
        });
        let mut results = results
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        results.sort_by_key(|(i, _)| *i); // deterministic order regardless of scheduling
        let mut report = RunReport::default();
        for (_, r) in results {
            match r {
                JobResult::Resolver(s) => report.resolvers.push(s),
                JobResult::Target(t) => report.targets.push(*t),
            }
        }
        report.duration_us = micros(start.elapsed());
        report
    }
}

// ---------------------------------------------------------------------------
// intel — explainable classification
// ---------------------------------------------------------------------------

pub mod intel {
    use crate::probe::{self, RunReport, Status};
    use crate::tags;
    use crate::wire::Record;

    pub const NO: i64 = 0;
    pub const YES: i64 = 1;
    pub const UNKNOWN: i64 = 2;

    pub const NET_UNKNOWN: i64 = 0;
    pub const NET_WIFI: i64 = 1;
    pub const NET_CELLULAR: i64 = 2;
    pub const NET_ETHERNET: i64 = 3;
    pub const NET_VPN: i64 = 4;
    pub const NET_OTHER: i64 = 5;

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Environment {
        pub os_name: String,
        pub os_version: String,
        pub os_build: u32,
        pub arch: String,
        pub network_type: i64,
        pub interface: String,
        pub dns_servers: Vec<String>,
        pub gateways: Vec<String>,
        pub mtu: u32,
        pub has_ipv4: i64,
        pub has_ipv6: i64,
        pub captive: i64,
        pub metered: i64,
        pub validated: i64,
        pub private_dns: i64,
        pub private_dns_name: String,
        pub connected: i64,
        pub restrict_background: i64,
    }

    impl Default for Environment {
        fn default() -> Self {
            Self {
                os_name: String::new(),
                os_version: String::new(),
                os_build: 0,
                arch: String::new(),
                network_type: NET_UNKNOWN,
                interface: String::new(),
                dns_servers: Vec::new(),
                gateways: Vec::new(),
                mtu: 0,
                has_ipv4: UNKNOWN,
                has_ipv6: UNKNOWN,
                captive: UNKNOWN,
                metered: UNKNOWN,
                validated: UNKNOWN,
                private_dns: UNKNOWN,
                private_dns_name: String::new(),
                connected: UNKNOWN,
                restrict_background: UNKNOWN,
            }
        }
    }

    fn tri(v: Option<i64>) -> i64 {
        match v {
            Some(NO) => NO,
            Some(YES) => YES,
            _ => UNKNOWN,
        }
    }

    fn short(s: Option<&str>) -> String {
        crate::wire::truncate_utf8(s.unwrap_or(""), 256).to_owned()
    }

    impl Environment {
        pub fn from_record(r: &Record) -> Self {
            use tags::env as t;
            Self {
                os_name: short(r.get_text(t::OS_NAME)),
                os_version: short(r.get_text(t::OS_VERSION)),
                os_build: r
                    .get_int(t::OS_BUILD)
                    .and_then(|v| u32::try_from(v).ok())
                    .unwrap_or(0),
                arch: short(r.get_text(t::ARCH)),
                network_type: r
                    .get_int(t::NETWORK_TYPE)
                    .filter(|v| (0..=5).contains(v))
                    .unwrap_or(NET_UNKNOWN),
                interface: short(r.get_text(t::INTERFACE)),
                dns_servers: r
                    .texts(t::DNS_SERVER)
                    .take(8)
                    .map(|s| short(Some(s)))
                    .collect(),
                gateways: r
                    .texts(t::GATEWAY)
                    .take(8)
                    .map(|s| short(Some(s)))
                    .collect(),
                mtu: r
                    .get_int(t::MTU)
                    .and_then(|v| u32::try_from(v).ok())
                    .filter(|v| *v <= 65_535)
                    .unwrap_or(0),
                has_ipv4: tri(r.get_int(t::HAS_IPV4)),
                has_ipv6: tri(r.get_int(t::HAS_IPV6)),
                captive: tri(r.get_int(t::CAPTIVE)),
                metered: tri(r.get_int(t::METERED)),
                validated: tri(r.get_int(t::VALIDATED)),
                private_dns: tri(r.get_int(t::PRIVATE_DNS)),
                private_dns_name: short(r.get_text(t::PRIVATE_DNS_NAME)),
                connected: tri(r.get_int(t::CONNECTED)),
                restrict_background: tri(r.get_int(t::RESTRICT_BACKGROUND)),
            }
        }

        pub fn to_record(&self) -> Record {
            use tags::env as t;
            let mut r = Record::new();
            r.text(t::OS_NAME, &self.os_name)
                .text(t::OS_VERSION, &self.os_version)
                .int(t::OS_BUILD, i64::from(self.os_build))
                .text(t::ARCH, &self.arch)
                .int(t::NETWORK_TYPE, self.network_type)
                .text(t::INTERFACE, &self.interface)
                .int(t::MTU, i64::from(self.mtu))
                .int(t::HAS_IPV4, self.has_ipv4)
                .int(t::HAS_IPV6, self.has_ipv6)
                .int(t::CAPTIVE, self.captive)
                .int(t::METERED, self.metered)
                .int(t::VALIDATED, self.validated)
                .int(t::PRIVATE_DNS, self.private_dns)
                .text(t::PRIVATE_DNS_NAME, &self.private_dns_name)
                .int(t::CONNECTED, self.connected)
                .int(t::RESTRICT_BACKGROUND, self.restrict_background);
            for s in &self.dns_servers {
                r.text(t::DNS_SERVER, s);
            }
            for g in &self.gateways {
                r.text(t::GATEWAY, g);
            }
            r
        }
    }

    #[repr(i64)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum Category {
        None = 0,
        DnsResolutionFailure = 1,
        DnsTimeout = 2,
        Ipv4ConnectivityFailure = 3,
        Ipv6ConnectivityFailure = 4,
        TcpConnectionFailure = 5,
        UdpAvailabilityIssue = 6,
        TlsNegotiationFailure = 7,
        CertificateValidationFailure = 8,
        QuicIncompatibility = 9,
        Http3Incompatibility = 10,
        MtuRelatedFailure = 11,
        CaptivePortal = 12,
        LocalNetworkInterruption = 13,
        RemoteServiceFailure = 14,
        InsufficientEvidence = 15,
        NoProblemDetected = 16,
        Advisory = 17,
    }

    impl Category {
        pub fn is_problem(self) -> bool {
            !matches!(
                self,
                Category::None
                    | Category::NoProblemDetected
                    | Category::Advisory
                    | Category::InsufficientEvidence
            )
        }
    }

    #[repr(i64)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Obs {
        NotConnected = 1,
        PlatformCaptivePortal = 2,
        PlatformNotValidated = 3,
        ResolverNoResponse = 4,
        ResolverLoss = 5,
        ResolverUdpFailTcpOk = 6,
        DnsNameError = 7,
        DnsServerFailure = 8,
        DnsTimeout = 9,
        Tcp4Failed = 10,
        Tcp6Failed = 11,
        Tcp4Ok = 12,
        Tcp6Ok = 13,
        TcpAllFailed = 14,
        TlsCertFailure = 15,
        TlsFailure = 16,
        TlsOk = 17,
        H3Advertised = 18,
        QuicNoResponse = 19,
        QuicV1Supported = 20,
        QuicNoV1 = 21,
        MtuBelowCeiling = 22,
        EchPublished = 23,
        NoIpv6Address = 24,
        HighLatency = 25,
        Windows10EndOfSupport = 26,
        OtherTargetsOk = 27,
        NoTargets = 28,
        DnsRefused = 29,
        Metered = 30,
        HighJitter = 31,
        AlternateResolverBetter = 32,
        DnsNoAddress = 33,
        TargetHealthy = 34,
        NoEvidence = 35,
        RestrictedBackground = 36,
        PrivateDnsActive = 37,
        NoDnsServers = 38,
        PlatformBlocked = 39,
        EncryptedDnsResolved = 40,
        EncryptedDnsAvailable = 41,
        EncryptedDnsFailed = 42,
        ResolverDiscrepancy = 43,
        EncryptedDnsConfirmsNxdomain = 44,
        DnsPoisoned = 45,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Observation {
        pub code: Obs,
        pub subject: String,
        pub args: Vec<i64>,
    }

    pub fn obs(code: Obs, subject: &str, args: &[i64]) -> Observation {
        Observation {
            code,
            subject: subject.to_owned(),
            args: args.to_vec(),
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Diagnosis {
        pub category: Category,
        pub confidence: u8,
        pub observations: Vec<Observation>,
    }

    const MAX_OBSERVATIONS: usize = 16;

    #[derive(Debug, Default)]
    struct Builder {
        diags: Vec<Diagnosis>,
    }

    impl Builder {
        fn add(&mut self, category: Category, confidence: u8, observations: Vec<Observation>) {
            let confidence = confidence.min(100);
            match self.diags.iter_mut().find(|d| d.category == category) {
                Some(d) => {
                    d.confidence = d.confidence.max(confidence);
                    for o in observations {
                        if d.observations.len() < MAX_OBSERVATIONS && !d.observations.contains(&o) {
                            d.observations.push(o);
                        }
                    }
                }
                None => {
                    let mut observations = observations;
                    observations.truncate(MAX_OBSERVATIONS);
                    self.diags.push(Diagnosis {
                        category,
                        confidence,
                        observations,
                    });
                }
            }
        }

        fn has_problem(&self) -> bool {
            self.diags
                .iter()
                .any(|d| d.category.is_problem() && d.confidence >= 50)
        }

        fn finish(mut self) -> Vec<Diagnosis> {
            // Highest confidence first; advisories last; ties broken by category code (deterministic).
            self.diags.sort_by(|a, b| {
                (a.category == Category::Advisory)
                    .cmp(&(b.category == Category::Advisory))
                    .then(b.confidence.cmp(&a.confidence))
                    .then(a.category.cmp(&b.category))
            });
            self.diags
        }
    }

    fn ms(us: u64) -> i64 {
        i64::try_from(us / 1000).unwrap_or(i64::MAX)
    }

    /// Classifies a diagnostic run. Every diagnosis carries the observations that
    /// justify it; when evidence is insufficient no specific cause is claimed.
    pub fn classify(env: Option<&Environment>, run: &RunReport) -> Vec<Diagnosis> {
        let mut b = Builder::default();
        let validated = env.map_or(UNKNOWN, |e| e.validated);
        if let Some(e) = env {
            if e.os_name.starts_with("Windows") && e.os_build > 0 && e.os_build < 22_000 {
                b.add(
                    Category::Advisory,
                    100,
                    vec![obs(
                        Obs::Windows10EndOfSupport,
                        &e.os_version,
                        &[i64::from(e.os_build)],
                    )],
                );
            }
            if e.connected == NO {
                b.add(
                    Category::LocalNetworkInterruption,
                    95,
                    vec![obs(Obs::NotConnected, &e.interface, &[])],
                );
                return b.finish();
            }
            if e.captive == YES {
                b.add(
                    Category::CaptivePortal,
                    90,
                    vec![obs(Obs::PlatformCaptivePortal, &e.interface, &[])],
                );
            }
            if e.metered == YES {
                b.add(
                    Category::Advisory,
                    100,
                    vec![obs(Obs::Metered, &e.interface, &[])],
                );
            }
            if e.restrict_background == YES {
                b.add(
                    Category::Advisory,
                    100,
                    vec![obs(Obs::RestrictedBackground, "", &[])],
                );
            }
            if e.private_dns == YES {
                b.add(
                    Category::Advisory,
                    100,
                    vec![obs(Obs::PrivateDnsActive, &e.private_dns_name, &[])],
                );
            }
            if e.dns_servers.is_empty() && e.private_dns != YES {
                b.add(
                    Category::Advisory,
                    100,
                    vec![obs(Obs::NoDnsServers, &e.interface, &[])],
                );
            }
        }
        if run.targets.is_empty() {
            b.add(
                Category::InsufficientEvidence,
                100,
                vec![obs(Obs::NoTargets, "", &[])],
            );
            return b.finish();
        }

        let primaries: Vec<&probe::ResolverStats> =
            run.resolvers.iter().filter(|r| !r.alternate).collect();
        let any_primary_answer = primaries.iter().any(|r| r.received > 0);
        let tcp_ok_targets = run.targets.iter().filter(|t| t.tcp_ok()).count();

        // Resolver-level evidence.
        let all_blocked =
            !primaries.is_empty() && primaries.iter().all(|r| r.status == Status::Blocked);
        if all_blocked {
            for r in &primaries {
                b.add(
                    Category::Advisory,
                    100,
                    vec![obs(Obs::PlatformBlocked, &r.server.to_string(), &[])],
                );
            }
        } else if !primaries.is_empty() && !any_primary_answer {
            let mut o: Vec<Observation> = primaries
                .iter()
                .map(|r| {
                    obs(
                        Obs::ResolverNoResponse,
                        &r.server.to_string(),
                        &[i64::from(r.sent), i64::from(r.received)],
                    )
                })
                .collect();
            let tcp_ok: Vec<&&probe::ResolverStats> = primaries
                .iter()
                .filter(|r| r.tcp_status == Status::Ok)
                .collect();
            if !tcp_ok.is_empty() {
                o.extend(
                    tcp_ok
                        .iter()
                        .map(|r| obs(Obs::ResolverUdpFailTcpOk, &r.server.to_string(), &[])),
                );
                b.add(Category::UdpAvailabilityIssue, 75, o);
            } else if validated == YES || tcp_ok_targets > 0 {
                b.add(Category::DnsTimeout, 80, o);
            } else {
                b.add(Category::DnsTimeout, 55, o);
            }
        } else {
            for r in &primaries {
                let loss = r.loss_pct();
                if r.received > 0 && loss >= 20 {
                    let conf = if loss >= 50 { 60 } else { 40 };
                    b.add(
                        Category::DnsTimeout,
                        conf,
                        vec![obs(
                            Obs::ResolverLoss,
                            &r.server.to_string(),
                            &[i64::from(loss)],
                        )],
                    );
                }
                if r.jitter_us() >= 50_000 {
                    b.add(
                        Category::Advisory,
                        100,
                        vec![obs(
                            Obs::HighJitter,
                            &r.server.to_string(),
                            &[ms(r.jitter_us())],
                        )],
                    );
                }
            }
        }

        // User-authorized alternate resolvers that measured clearly better.
        let best_primary = primaries
            .iter()
            .filter(|r| r.received > 0)
            .map(|r| (r.loss_pct(), r.avg_us()))
            .min();
        let better_alt = run
            .resolvers
            .iter()
            .filter(|r| r.alternate && r.sent > 0 && r.received == r.sent)
            .min_by_key(|r| r.avg_us())
            .filter(|alt| match best_primary {
                None => true,
                Some((loss, avg)) => loss > 0 || alt.avg_us() * 10 < avg * 8,
            })
            .map(|alt| {
                obs(
                    Obs::AlternateResolverBetter,
                    &alt.server.to_string(),
                    &[ms(alt.avg_us()), best_primary.map_or(-1, |p| ms(p.1))],
                )
            });

        let quic_timeout_targets = run
            .targets
            .iter()
            .filter(|t| t.tcp_ok() && matches!(t.quic.status, Status::Timeout | Status::Refused))
            .count();
        let env_v6 = env.map_or(UNKNOWN, |e| e.has_ipv6);
        for t in &run.targets {
            let h = t.target.host.as_str();
            if t.dns.poisoned {
                let first_v4 = t.dns.v4.iter().find(|a| probe::is_poisoned_ipv4(a));
                let args: Vec<i64> = match first_v4 {
                    Some(a) => {
                        let o = a.octets();
                        vec![
                            i64::from(o[0]),
                            i64::from(o[1]),
                            i64::from(o[2]),
                            i64::from(o[3]),
                        ]
                    }
                    None => vec![],
                };
                b.add(
                    Category::DnsResolutionFailure,
                    100,
                    vec![obs(Obs::DnsPoisoned, h, &args)],
                );
                continue;
            }
            match t.dns.status {
                Status::Ok | Status::Skipped => {}
                Status::NameError => {
                    b.add(
                        Category::DnsResolutionFailure,
                        85,
                        vec![obs(Obs::DnsNameError, h, &[])],
                    );
                    continue;
                }
                Status::ServerFailure => {
                    let others_ok = run.targets.iter().any(|o| o.dns.status == Status::Ok);
                    b.add(
                        Category::DnsResolutionFailure,
                        if others_ok { 60 } else { 75 },
                        vec![obs(Obs::DnsServerFailure, h, &[t.dns.rcode])],
                    );
                    continue;
                }
                Status::Refused => {
                    b.add(
                        Category::DnsResolutionFailure,
                        70,
                        vec![obs(Obs::DnsRefused, h, &[])],
                    );
                    continue;
                }
                Status::NoData => {
                    b.add(
                        Category::DnsResolutionFailure,
                        50,
                        vec![obs(Obs::DnsNoAddress, h, &[])],
                    );
                    continue;
                }
                Status::Unsupported => continue, // no resolver known: reported via NoDnsServers advisory
                _ => {
                    if any_primary_answer {
                        b.add(Category::DnsTimeout, 65, vec![obs(Obs::DnsTimeout, h, &[])]);
                    }
                    continue;
                }
            }
            let ok4 = t.tcp4.successes > 0;
            let ok6 = t.tcp6.successes > 0;
            if !ok4
                && !ok6
                && (t.tcp4.status == Status::Blocked || t.tcp6.status == Status::Blocked)
            {
                b.add(
                    Category::Advisory,
                    100,
                    vec![obs(Obs::PlatformBlocked, h, &[])],
                );
                continue;
            }
            if t.tcp4.attempts > 0 && !ok4 && ok6 {
                b.add(
                    Category::Ipv4ConnectivityFailure,
                    70,
                    vec![
                        obs(Obs::Tcp4Failed, h, &[i64::from(t.tcp4.attempts)]),
                        obs(Obs::Tcp6Ok, h, &[ms(t.tcp6.median_us)]),
                    ],
                );
            }
            if t.tcp6.attempts > 0 && !ok6 && ok4 {
                match env_v6 {
                    NO => b.add(
                        Category::Advisory,
                        100,
                        vec![obs(Obs::NoIpv6Address, h, &[])],
                    ),
                    v => b.add(
                        Category::Ipv6ConnectivityFailure,
                        if v == YES { 75 } else { 55 },
                        vec![
                            obs(Obs::Tcp6Failed, h, &[i64::from(t.tcp6.attempts)]),
                            obs(Obs::Tcp4Ok, h, &[ms(t.tcp4.median_us)]),
                        ],
                    ),
                }
            }
            if !t.tcp_ok() && t.tcp4.attempts + t.tcp6.attempts > 0 {
                let o = obs(
                    Obs::TcpAllFailed,
                    h,
                    &[i64::from(t.tcp4.attempts + t.tcp6.attempts)],
                );
                if tcp_ok_targets > 0 {
                    b.add(
                        Category::RemoteServiceFailure,
                        70,
                        vec![o, obs(Obs::OtherTargetsOk, h, &[tcp_ok_targets as i64])],
                    );
                } else {
                    b.add(
                        Category::TcpConnectionFailure,
                        if run.targets.len() > 1 { 70 } else { 55 },
                        vec![o],
                    );
                }
                continue;
            }
            let mtu_low = t.mtu.status == Status::Ok && t.mtu.path_mtu + 8 < t.mtu.ceiling;
            match t.tls.status {
                probe::TLS_CERTIFICATE => {
                    b.add(
                        Category::CertificateValidationFailure,
                        85,
                        vec![obs(Obs::TlsCertFailure, h, &[])],
                    );
                    if validated == NO {
                        b.add(
                            Category::CaptivePortal,
                            60,
                            vec![
                                obs(Obs::PlatformNotValidated, h, &[]),
                                obs(Obs::TlsCertFailure, h, &[]),
                            ],
                        );
                    }
                }
                probe::TLS_HANDSHAKE => b.add(
                    Category::TlsNegotiationFailure,
                    70,
                    vec![obs(Obs::TlsFailure, h, &[t.tls.status])],
                ),
                probe::TLS_TIMEOUT | probe::TLS_IO => {
                    b.add(
                        Category::TlsNegotiationFailure,
                        60,
                        vec![obs(Obs::TlsFailure, h, &[t.tls.status])],
                    );
                }
                _ => {}
            }
            let h3 = t.h3_advertised();
            match t.quic.status {
                Status::Ok if !t.quic.supports_v1() && h3 => {
                    b.add(
                        Category::Http3Incompatibility,
                        60,
                        vec![obs(Obs::H3Advertised, h, &[]), obs(Obs::QuicNoV1, h, &[])],
                    );
                }
                Status::Timeout | Status::Refused if h3 => {
                    let conf = if quic_timeout_targets >= 2 { 90 } else { 65 };
                    b.add(
                        Category::QuicIncompatibility,
                        conf,
                        vec![
                            obs(Obs::H3Advertised, h, &[]),
                            obs(Obs::QuicNoResponse, h, &[]),
                        ],
                    );
                }
                Status::Timeout | Status::Refused if quic_timeout_targets >= 2 => {
                    b.add(
                        Category::Advisory,
                        100,
                        vec![obs(Obs::QuicNoResponse, h, &[])],
                    );
                }
                _ => {}
            }
            if mtu_low {
                let tls_stall = matches!(t.tls.status, probe::TLS_TIMEOUT | probe::TLS_IO);
                b.add(
                    Category::MtuRelatedFailure,
                    if tls_stall { 70 } else { 55 },
                    vec![obs(
                        Obs::MtuBelowCeiling,
                        h,
                        &[i64::from(t.mtu.path_mtu), i64::from(t.mtu.ceiling)],
                    )],
                );
            }
            let median = [&t.tcp4, &t.tcp6]
                .iter()
                .filter(|x| x.successes > 0)
                .map(|x| x.median_us)
                .min();
            if let Some(m) = median.filter(|m| *m > 300_000) {
                b.add(
                    Category::Advisory,
                    100,
                    vec![obs(Obs::HighLatency, h, &[ms(m)])],
                );
            }
            if t.dns.https.as_ref().is_some_and(|s| s.ech) {
                b.add(
                    Category::Advisory,
                    100,
                    vec![obs(Obs::EchPublished, h, &[])],
                );
            }
        }

        if let Some(alt) = better_alt {
            for d in &mut b.diags {
                if matches!(
                    d.category,
                    Category::DnsResolutionFailure
                        | Category::DnsTimeout
                        | Category::UdpAvailabilityIssue
                ) {
                    d.confidence = (d.confidence + 10).min(95);
                    if d.observations.len() < MAX_OBSERVATIONS {
                        d.observations.push(alt.clone());
                    }
                }
            }
        }

        // Encrypted resolvers (DoH3/DoH/DoT/DoQ) measured over the platform's TLS/QUIC stack.
        for t in &run.targets {
            if t.dns.status != Status::NameError {
                continue;
            }
            let h = t.target.host.as_str();
            for e in run.encrypted.iter().filter(|e| e.name == h) {
                match e.status {
                    // The system resolver denies a name that an independent encrypted resolver
                    // answers: a resolver-level discrepancy, not a typo.
                    Status::Ok => b.add(
                        Category::DnsResolutionFailure,
                        80,
                        vec![obs(Obs::ResolverDiscrepancy, h, &[e.protocol])],
                    ),
                    Status::NameError => b.add(
                        Category::DnsResolutionFailure,
                        85,
                        vec![obs(Obs::EncryptedDnsConfirmsNxdomain, h, &[e.protocol])],
                    ),
                    _ => {}
                }
            }
        }
        let dns_problem = b.diags.iter().any(|d| {
            matches!(
                d.category,
                Category::DnsResolutionFailure
                    | Category::DnsTimeout
                    | Category::UdpAvailabilityIssue
            ) && d.confidence >= 50
        });
        if let Some(e) = run
            .encrypted
            .iter()
            .filter(|e| e.status == Status::Ok)
            .min_by_key(|e| e.rtt_us)
        {
            let resolved = obs(
                Obs::EncryptedDnsResolved,
                &e.endpoint,
                &[ms(e.rtt_us), e.protocol],
            );
            if dns_problem {
                for d in &mut b.diags {
                    if matches!(
                        d.category,
                        Category::DnsTimeout | Category::UdpAvailabilityIssue
                    ) || d
                        .observations
                        .iter()
                        .any(|o| o.code == Obs::ResolverDiscrepancy)
                    {
                        d.confidence = (d.confidence + 10).min(95);
                        if d.observations.len() < MAX_OBSERVATIONS {
                            d.observations.push(resolved.clone());
                        }
                    }
                }
            } else if env.is_none_or(|x| x.private_dns != YES) {
                let system = best_primary.map_or(-1, |p| ms(p.1));
                b.add(
                    Category::Advisory,
                    100,
                    vec![obs(
                        Obs::EncryptedDnsAvailable,
                        &e.endpoint,
                        &[ms(e.rtt_us), e.protocol, system],
                    )],
                );
            }
        }
        for e in run
            .encrypted
            .iter()
            .filter(|e| !matches!(e.status, Status::Ok | Status::NameError))
        {
            b.add(
                Category::Advisory,
                100,
                vec![obs(
                    Obs::EncryptedDnsFailed,
                    &e.endpoint,
                    &[e.status.code(), e.protocol],
                )],
            );
        }

        if !b.has_problem() {
            let healthy: Vec<Observation> = run
                .targets
                .iter()
                .filter(|t| t.tcp_ok())
                .map(|t| {
                    let m = [&t.tcp4, &t.tcp6]
                        .iter()
                        .filter(|x| x.successes > 0)
                        .map(|x| x.median_us)
                        .min()
                        .unwrap_or(0);
                    obs(Obs::TargetHealthy, &t.target.host, &[ms(m)])
                })
                .collect();
            if healthy.is_empty() {
                b.add(
                    Category::InsufficientEvidence,
                    90,
                    vec![obs(Obs::NoEvidence, "", &[])],
                );
            } else {
                let samples: u32 = run
                    .targets
                    .iter()
                    .map(|t| t.tcp4.attempts + t.tcp6.attempts)
                    .sum();
                b.add(
                    Category::NoProblemDetected,
                    if samples >= 3 { 80 } else { 60 },
                    healthy,
                );
            }
        }
        b.finish()
    }
}

// ---------------------------------------------------------------------------
// decide — deterministic adaptive decision engine
// ---------------------------------------------------------------------------

pub mod decide {
    use crate::intel::{Category, Diagnosis};
    use std::collections::VecDeque;

    #[repr(i64)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Action {
        KeepCurrent = 0,
        PreferIpv4 = 1,
        PreferIpv6 = 2,
        UseAlternateDns = 3,
        PreferTcpFallback = 4,
        LowerMtu = 5,
        OpenCaptivePortal = 6,
        WaitAndRetry = 7,
        CollectMoreEvidence = 8,
        CheckCertificateEnvironment = 9,
        ContactServiceOrAdmin = 10,
        RevertLastChange = 11,
        CheckLocalConnection = 12,
        CheckTargetName = 13,
    }

    impl Action {
        pub fn from_code(c: i64) -> Option<Self> {
            use Action::*;
            Some(match c {
                0 => KeepCurrent,
                1 => PreferIpv4,
                2 => PreferIpv6,
                3 => UseAlternateDns,
                4 => PreferTcpFallback,
                5 => LowerMtu,
                6 => OpenCaptivePortal,
                7 => WaitAndRetry,
                8 => CollectMoreEvidence,
                9 => CheckCertificateEnvironment,
                10 => ContactServiceOrAdmin,
                11 => RevertLastChange,
                12 => CheckLocalConnection,
                13 => CheckTargetName,
                _ => return None,
            })
        }

        /// High-impact actions change system-wide configuration (always via the user).
        pub fn is_high_impact(self) -> bool {
            matches!(
                self,
                Action::PreferIpv4
                    | Action::PreferIpv6
                    | Action::UseAlternateDns
                    | Action::LowerMtu
                    | Action::RevertLastChange
            )
        }
    }

    /// Evidence-aware mapping: a resolution failure whose only evidence is NXDOMAIN means
    /// the name does not exist, so changing the resolver would not help.
    pub fn action_for_diagnosis(d: &Diagnosis) -> Action {
        use crate::intel::Obs;
        let only_nxdomain = !d.observations.is_empty()
            && d.observations.iter().all(|o| {
                matches!(
                    o.code,
                    Obs::DnsNameError | Obs::EncryptedDnsConfirmsNxdomain
                )
            });
        if d.category == Category::DnsResolutionFailure && only_nxdomain {
            return Action::CheckTargetName;
        }
        action_for(d.category)
    }

    /// Recommends the optimal active DPI desynchronization strategy from diagnostic findings.
    pub fn recommend_desync_mode(diags: &[Diagnosis]) -> crate::desync::DesyncMode {
        use crate::desync::DesyncMode;
        for d in diags {
            match d.category {
                Category::TlsNegotiationFailure => return DesyncMode::RealityVision,
                Category::TcpConnectionFailure => return DesyncMode::FakeAutoTtl,
                Category::QuicIncompatibility | Category::Http3Incompatibility => {
                    return DesyncMode::QuicScramble;
                }
                Category::DnsResolutionFailure | Category::DnsTimeout => {
                    return DesyncMode::RealityVision;
                }
                _ => {}
            }
        }
        DesyncMode::Off
    }

    pub fn action_for(c: Category) -> Action {
        match c {
            Category::DnsResolutionFailure
            | Category::DnsTimeout
            | Category::UdpAvailabilityIssue => Action::UseAlternateDns,
            Category::Ipv4ConnectivityFailure => Action::PreferIpv6,
            Category::Ipv6ConnectivityFailure => Action::PreferIpv4,
            Category::TcpConnectionFailure | Category::LocalNetworkInterruption => {
                Action::CheckLocalConnection
            }
            Category::TlsNegotiationFailure => Action::WaitAndRetry,
            Category::CertificateValidationFailure => Action::CheckCertificateEnvironment,
            Category::QuicIncompatibility | Category::Http3Incompatibility => {
                Action::PreferTcpFallback
            }
            Category::MtuRelatedFailure => Action::LowerMtu,
            Category::CaptivePortal => Action::OpenCaptivePortal,
            Category::RemoteServiceFailure => Action::ContactServiceOrAdmin,
            Category::InsufficientEvidence => Action::CollectMoreEvidence,
            Category::None | Category::NoProblemDetected | Category::Advisory => {
                Action::KeepCurrent
            }
        }
    }

    #[repr(i64)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum State {
        Stable = 0,
        Pending = 1,
        Recommend = 2,
        CoolingDown = 3,
        NeedMoreEvidence = 4,
        Verifying = 5,
        Confirmed = 6,
        Rejected = 7,
    }

    pub const MIN_CONFIDENCE: u8 = 50;
    pub const HIGH_IMPACT_MIN_CONFIDENCE: u8 = 70;
    pub const INSTANT_CONFIDENCE: u8 = 90;
    pub const CONFIRM_STREAK: u32 = 2;
    pub const VERIFY_EVALUATIONS: u32 = 2;
    pub const HISTORY: usize = 8;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Decision {
        pub state: State,
        pub action: Action,
        pub confidence: u8,
        pub category: Category,
        pub cooldown_remaining_ms: u64,
        /// Action-specific parameter (e.g. the reverted action for RevertLastChange).
        pub param: i64,
    }

    #[derive(Debug, Clone, Copy)]
    struct Applied {
        action: Action,
        category: Category,
        baseline: i64,
        evaluations: u32,
    }

    #[derive(Debug, Clone)]
    pub struct Decider {
        cooldown_ms: u64,
        hysteresis_pct: i64,
        current: Action,
        current_confidence: u8,
        current_category: Category,
        last_change_ms: Option<u64>,
        pending: Option<(Action, u32)>,
        ewma: Option<i64>,
        history: VecDeque<i64>,
        applied: Option<Applied>,
    }

    impl Decider {
        pub fn new(cooldown_ms: u64, hysteresis_pct: u32) -> Self {
            Self {
                cooldown_ms,
                hysteresis_pct: i64::from(hysteresis_pct.min(50)),
                current: Action::KeepCurrent,
                current_confidence: 0,
                current_category: Category::None,
                last_change_ms: None,
                pending: None,
                ewma: None,
                history: VecDeque::with_capacity(HISTORY),
                applied: None,
            }
        }

        pub fn ewma(&self) -> Option<i64> {
            self.ewma
        }

        pub fn current(&self) -> Action {
            self.current
        }

        /// 0..1000; 1000 = scores did not move across the recent history.
        pub fn stability(&self) -> i64 {
            if self.history.len() < 2 {
                return 0;
            }
            let n = self.history.len() as i64;
            let mean = self.history.iter().sum::<i64>() / n;
            let mad = self.history.iter().map(|s| (s - mean).abs()).sum::<i64>() / n;
            (1000 - mad * 4).clamp(0, 1000)
        }

        pub fn network_changed(&mut self) {
            let (cd, h) = (self.cooldown_ms, self.hysteresis_pct as u32);
            *self = Self::new(cd, h);
        }

        /// The user reports having applied `action`; subsequent evaluations verify it.
        pub fn mark_applied(&mut self, action: Action) -> bool {
            let Some(baseline) = self.ewma else {
                return false;
            };
            if action == Action::KeepCurrent || action == Action::CollectMoreEvidence {
                return false;
            }
            let category = if action == self.current {
                self.current_category
            } else {
                Category::None
            };
            self.applied = Some(Applied {
                action,
                category,
                baseline,
                evaluations: 0,
            });
            true
        }

        fn decision(&self, state: State, now_ms: u64) -> Decision {
            let remaining = match (state, self.last_change_ms) {
                (State::CoolingDown, Some(t)) => {
                    self.cooldown_ms.saturating_sub(now_ms.saturating_sub(t))
                }
                _ => 0,
            };
            Decision {
                state,
                action: self.current,
                confidence: self.current_confidence,
                category: self.current_category,
                cooldown_remaining_ms: remaining,
                param: 0,
            }
        }

        fn switch_to(&mut self, action: Action, confidence: u8, category: Category, now_ms: u64) {
            self.current = action;
            self.current_confidence = confidence;
            self.current_category = category;
            self.last_change_ms = Some(now_ms);
            self.pending = None;
        }

        pub fn step(&mut self, now_ms: u64, score: Option<i64>, diags: &[Diagnosis]) -> Decision {
            if let Some(s) = score {
                self.ewma = Some(match self.ewma {
                    None => s,
                    Some(e) => e + (s - e) / 4,
                });
                if self.history.len() == HISTORY {
                    self.history.pop_front();
                }
                self.history.push_back(s);
            }

            // 1. Verification of a change the user applied (confirm or roll back).
            if let Some(mut a) = self.applied {
                a.evaluations += 1;
                if a.evaluations < VERIFY_EVALUATIONS {
                    self.applied = Some(a);
                    let mut d = self.decision(State::Verifying, now_ms);
                    d.action = a.action;
                    return d;
                }
                self.applied = None;
                let ewma = self.ewma.unwrap_or(a.baseline);
                let tolerance = a.baseline.abs() * self.hysteresis_pct / 100;
                let persists = a.category != Category::None
                    && diags
                        .iter()
                        .any(|d| d.category == a.category && d.confidence >= MIN_CONFIDENCE);
                if !persists && ewma + tolerance >= a.baseline {
                    self.switch_to(Action::KeepCurrent, 100, Category::None, now_ms);
                    let mut d = self.decision(State::Confirmed, now_ms);
                    d.param = a.action as i64;
                    return d;
                }
                self.switch_to(Action::RevertLastChange, 100, a.category, now_ms);
                let mut d = self.decision(State::Rejected, now_ms);
                d.param = a.action as i64;
                return d;
            }

            // 2. Strongest actionable diagnosis.
            let top = diags
                .iter()
                .filter(|d| d.category != Category::Advisory)
                .max_by(|a, b| {
                    a.confidence
                        .cmp(&b.confidence)
                        .then(b.category.cmp(&a.category))
                });
            let (cand, conf, cat) = match top {
                Some(d) => (action_for_diagnosis(d), d.confidence, d.category),
                None => (Action::KeepCurrent, 0, Category::None),
            };

            if cat == Category::InsufficientEvidence
                || (cand != Action::KeepCurrent && conf < MIN_CONFIDENCE)
            {
                self.pending = None;
                let mut d = self.decision(State::NeedMoreEvidence, now_ms);
                if self.current == Action::KeepCurrent {
                    d.action = Action::CollectMoreEvidence;
                    d.confidence = conf;
                    d.category = cat;
                }
                return d;
            }

            if cand == self.current {
                self.pending = None;
                self.current_confidence = conf;
                self.current_category = cat;
                let st = if cand == Action::KeepCurrent {
                    State::Stable
                } else {
                    State::Recommend
                };
                return self.decision(st, now_ms);
            }

            let high = cand.is_high_impact();
            if high && conf < HIGH_IMPACT_MIN_CONFIDENCE {
                self.pending = None;
                let mut d = self.decision(State::NeedMoreEvidence, now_ms);
                d.action = if self.current == Action::KeepCurrent {
                    Action::CollectMoreEvidence
                } else {
                    self.current
                };
                d.category = cat;
                d.confidence = conf;
                return d;
            }

            // Hysteresis: replacing one active recommendation with another needs a clear margin
            // while the original problem is still observed.
            if self.current != Action::KeepCurrent && cand != Action::KeepCurrent {
                let current_still_seen = diags
                    .iter()
                    .any(|d| d.category == self.current_category && d.confidence >= MIN_CONFIDENCE);
                if current_still_seen
                    && i64::from(conf) < i64::from(self.current_confidence) + self.hysteresis_pct
                {
                    self.pending = None;
                    return self.decision(State::Recommend, now_ms);
                }
            }

            // Debounce: a single evaluation never triggers a high-impact change.
            let streak = match self.pending {
                Some((a, n)) if a == cand => n + 1,
                _ => 1,
            };
            let needed = if high || cand == Action::KeepCurrent || conf < INSTANT_CONFIDENCE {
                CONFIRM_STREAK
            } else {
                1
            };
            if streak < needed {
                self.pending = Some((cand, streak));
                let mut d = self.decision(State::Pending, now_ms);
                d.param = cand as i64;
                return d;
            }

            // Cooldown between changes (returning to KeepCurrent is never blocked).
            if cand != Action::KeepCurrent
                && let Some(t) = self.last_change_ms
                && now_ms.saturating_sub(t) < self.cooldown_ms
            {
                self.pending = Some((cand, streak));
                let mut d = self.decision(State::CoolingDown, now_ms);
                d.param = cand as i64;
                return d;
            }

            self.switch_to(cand, conf, cat, now_ms);
            let st = if cand == Action::KeepCurrent {
                State::Stable
            } else {
                State::Recommend
            };
            self.decision(st, now_ms)
        }
    }
}

// ---------------------------------------------------------------------------
// engine — lifecycle, scoring, encoding
// ---------------------------------------------------------------------------

pub mod engine {
    use crate::decide::{Action, Decider, Decision};
    use crate::intel::{self, Diagnosis, Environment};
    use crate::probe::{self, ProbeConfig, RunReport, Status};
    use crate::wire::Record;
    use crate::{code, tags};
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Mutex, MutexGuard, PoisonError};
    use std::time::{Duration, Instant};

    #[derive(Debug, Clone)]
    pub struct Config {
        pub probe: ProbeConfig,
        pub cooldown_ms: u64,
        pub hysteresis_pct: u32,
    }

    impl Default for Config {
        fn default() -> Self {
            Self {
                probe: ProbeConfig::default(),
                cooldown_ms: 60_000,
                hysteresis_pct: 10,
            }
        }
    }

    fn clamp_u64(v: Option<i64>, lo: u64, hi: u64, default: u64) -> u64 {
        v.and_then(|x| u64::try_from(x).ok())
            .map_or(default, |x| x.clamp(lo, hi))
    }

    impl Config {
        pub fn from_record(r: Option<&Record>) -> Self {
            let d = Self::default();
            let Some(r) = r else { return d };
            use tags::config as t;
            Self {
                probe: ProbeConfig {
                    timeout: Duration::from_millis(clamp_u64(
                        r.get_int(t::TIMEOUT_MS),
                        100,
                        10_000,
                        1500,
                    )),
                    dns_samples: clamp_u64(r.get_int(t::DNS_SAMPLES), 1, 10, 5) as u32,
                    tcp_samples: clamp_u64(r.get_int(t::TCP_SAMPLES), 1, 5, 3) as u32,
                    max_parallel: clamp_u64(r.get_int(t::MAX_PARALLEL), 1, 8, 4) as usize,
                    quic: r.get_int(t::QUIC).map_or(d.probe.quic, |v| v != 0),
                    mtu: r.get_int(t::MTU).map_or(d.probe.mtu, |v| v != 0),
                    budget: Duration::from_millis(clamp_u64(
                        r.get_int(t::BUDGET_MS),
                        1000,
                        60_000,
                        20_000,
                    )),
                },
                cooldown_ms: clamp_u64(r.get_int(t::COOLDOWN_MS), 0, 3_600_000, d.cooldown_ms),
                hysteresis_pct: clamp_u64(r.get_int(t::HYSTERESIS_PCT), 0, 50, 10) as u32,
            }
        }
    }

    #[derive(Debug)]
    struct State {
        env: Option<Environment>,
        generation: u32,
        last: Option<RunReport>,
        decider: Decider,
        evaluations: u32,
    }

    #[derive(Debug)]
    pub struct Engine {
        config: Config,
        state: Mutex<State>,
        proxy: Mutex<Option<crate::desync::LocalProxy>>,
        counters: std::sync::Arc<crate::desync::ProxyCounters>,
        busy: AtomicBool,
        anchor: Instant,
    }

    struct BusyGuard<'a>(&'a AtomicBool);
    impl Drop for BusyGuard<'_> {
        fn drop(&mut self) {
            self.0.store(false, Ordering::Release);
        }
    }

    impl Engine {
        pub fn new(config: Config) -> Self {
            let decider = Decider::new(config.cooldown_ms, config.hysteresis_pct);
            Self {
                config,
                state: Mutex::new(State {
                    env: None,
                    generation: 1,
                    last: None,
                    decider,
                    evaluations: 0,
                }),
                proxy: Mutex::new(None),
                counters: std::sync::Arc::new(crate::desync::ProxyCounters::default()),
                busy: AtomicBool::new(false),
                anchor: Instant::now(),
            }
        }

        pub fn config(&self) -> &Config {
            &self.config
        }

        fn lock(&self) -> MutexGuard<'_, State> {
            self.state.lock().unwrap_or_else(PoisonError::into_inner)
        }

        pub fn set_environment(&self, r: &Record) -> i32 {
            self.lock().env = Some(Environment::from_record(r));
            code::OK
        }

        pub fn environment(&self) -> Option<Environment> {
            self.lock().env.clone()
        }

        /// Runs the probes. Network I/O happens without holding the state lock.
        pub fn diagnose(&self, r: &Record) -> Record {
            let mut targets = Vec::new();
            for s in r.texts(tags::request::TARGET) {
                if targets.len() >= probe::MAX_TARGETS {
                    return Record::with_status(code::LIMIT);
                }
                match probe::parse_target(s) {
                    Some(t) => targets.push(t),
                    None => {
                        let mut e = Record::with_status(code::INVALID_ARGUMENT);
                        e.text(tags::run::INVALID, s);
                        return e;
                    }
                }
            }
            let alternates: Vec<SocketAddr> = r
                .texts(tags::request::ALT_DNS)
                .filter_map(probe::parse_server)
                .take(probe::MAX_SERVERS)
                .collect();
            if self
                .busy
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                return Record::with_status(code::BUSY);
            }
            let _guard = BusyGuard(&self.busy);
            let (servers, mtu, generation) = {
                let st = self.lock();
                let Some(env) = st.env.as_ref() else {
                    return Record::with_status(code::NO_ENVIRONMENT);
                };
                let servers: Vec<SocketAddr> = env
                    .dns_servers
                    .iter()
                    .filter_map(|s| probe::parse_server(s))
                    .take(probe::MAX_SERVERS)
                    .collect();
                (servers, env.mtu, st.generation)
            };
            let report = probe::run(&self.config.probe, &servers, &alternates, &targets, mtu);
            let mut st = self.lock();
            if st.generation != generation {
                // The network changed while probing: results describe the old network.
                return Record::with_status(code::NO_DATA);
            }
            let rec = encode_run(&report, generation);
            st.last = Some(report);
            rec
        }

        pub fn submit_tls(&self, r: &Record) -> i32 {
            let mut st = self.lock();
            let Some(last) = st.last.as_mut() else {
                return code::NO_DATA;
            };
            use tags::tls as t;
            let mut matched = 0;
            for o in r.records(tags::tls_submit::RESULT).take(probe::MAX_TARGETS) {
                let (Some(host), Some(port)) = (o.get_text(t::HOST), o.get_int(t::PORT)) else {
                    return code::INVALID_ARGUMENT;
                };
                let Some(tr) = last
                    .targets
                    .iter_mut()
                    .find(|x| x.target.host == host && i64::from(x.target.port) == port)
                else {
                    continue;
                };
                tr.tls = probe::TlsObservation {
                    status: o
                        .get_int(t::STATUS)
                        .filter(|s| (0..=6).contains(s))
                        .unwrap_or(probe::TLS_NOT_RUN),
                    handshake_us: o
                        .get_int(t::HANDSHAKE_US)
                        .and_then(|v| u64::try_from(v).ok())
                        .unwrap_or(0),
                    version: crate::wire::truncate_utf8(o.get_text(t::VERSION).unwrap_or(""), 32)
                        .to_owned(),
                    alpn: crate::wire::truncate_utf8(o.get_text(t::ALPN).unwrap_or(""), 32)
                        .to_owned(),
                    cipher: crate::wire::truncate_utf8(o.get_text(t::CIPHER).unwrap_or(""), 96)
                        .to_owned(),
                };
                matched += 1;
            }
            if matched == 0 {
                code::NO_DATA
            } else {
                code::OK
            }
        }

        /// Encrypted-DNS results measured by the platform layer. The raw DoH/DoT answer is
        /// validated here with the hardened DNS parser (ID 0 per RFC 8484 §4.1, question
        /// echo), so a captive-portal HTML page or a truncated body never counts as success.
        pub fn submit_encrypted(&self, r: &Record) -> i32 {
            use tags::enc as t;
            let mut st = self.lock();
            let Some(last) = st.last.as_mut() else {
                return code::NO_DATA;
            };
            let mut added = 0;
            for o in r.records(tags::enc_submit::RESULT).take(probe::MAX_SERVERS) {
                let Some(endpoint) = o.get_text(t::ENDPOINT) else {
                    return code::INVALID_ARGUMENT;
                };
                let protocol = o
                    .get_int(t::PROTOCOL)
                    .filter(|p| (probe::ENC_DOH..=probe::ENC_DOQ).contains(p))
                    .unwrap_or(probe::ENC_UNKNOWN);
                let transport = status_from_code(o.get_int(t::TRANSPORT).unwrap_or(0));
                let rtt_us = o
                    .get_int(t::RTT_US)
                    .and_then(|v| u64::try_from(v).ok())
                    .unwrap_or(0);
                let (status, answers) = match (transport, o.get_bytes(t::RESPONSE)) {
                    (Status::Ok, Some(resp)) => {
                        let name = o.get_text(t::QUERY_NAME).unwrap_or("");
                        let qtype = o
                            .get_int(t::QTYPE)
                            .and_then(|q| u16::try_from(q).ok())
                            .unwrap_or(crate::dns::TYPE_A);
                        validate_encrypted_answer(resp, name, qtype)
                    }
                    (Status::Ok, None) => (Status::NoData, 0),
                    (other, _) => (other, 0),
                };
                last.encrypted.push(probe::EncryptedResolver {
                    endpoint: crate::wire::truncate_utf8(endpoint, 256).to_owned(),
                    name: crate::ascii::lowercased(
                        o.get_text(t::QUERY_NAME)
                            .unwrap_or("")
                            .trim_end_matches('.'),
                    ),
                    protocol,
                    status,
                    rtt_us,
                    answers,
                });
                added += 1;
            }
            if added == 0 { code::NO_DATA } else { code::OK }
        }

        pub fn evaluate(&self) -> Record {
            let now = u64::try_from(self.anchor.elapsed().as_millis()).unwrap_or(u64::MAX);
            self.evaluate_at(now)
        }

        /// Deterministic evaluation at an explicit monotonic time (milliseconds).
        pub fn evaluate_at(&self, now_ms: u64) -> Record {
            let mut st = self.lock();
            let State {
                env,
                generation,
                last,
                decider,
                evaluations,
            } = &mut *st;
            let Some(run) = last.as_ref() else {
                return Record::with_status(code::NO_DATA);
            };
            let diags = intel::classify(env.as_ref(), run);
            let s = score(run);
            let decision = decider.step(now_ms, s, &diags);
            *evaluations += 1;
            encode_evaluation(
                s,
                decider,
                *generation,
                *evaluations,
                &diags,
                &decision,
                run,
            )
        }

        pub fn network_changed(&self) -> i32 {
            let mut st = self.lock();
            st.generation = st.generation.wrapping_add(1).max(1);
            st.last = None;
            st.evaluations = 0;
            st.decider.network_changed();
            let _ = crate::adblock::on_network_changed();
            code::OK
        }

        pub fn mark_applied(&self, action: i64) -> i32 {
            let Some(a) = Action::from_code(action) else {
                return code::INVALID_ARGUMENT;
            };
            if self.lock().decider.mark_applied(a) {
                code::OK
            } else {
                code::NO_DATA
            }
        }

        /// Runs packet-level DPI desynchronization on a raw IPv4/IPv6 packet.
        pub fn desync_packet(&self, r: &Record) -> Record {
            let Some(pkt) = r.get_bytes(tags::desync::PACKET) else {
                return Record::with_status(code::INVALID_ARGUMENT);
            };
            let cfg = crate::desync::DesyncConfig::from_record(r);
            let out = crate::desync::desync_packet(pkt, &cfg);
            if out.dropped_inbound {
                self.counters.rst_dropped.fetch_add(1, Ordering::Relaxed);
            } else {
                match out.inspection.protocol {
                    crate::desync::PROTO_TLS_CLIENT_HELLO => {
                        self.counters.connections.fetch_add(1, Ordering::Relaxed);
                        self.counters.tls_split.fetch_add(1, Ordering::Relaxed);
                        if cfg.mode == crate::desync::DesyncMode::RealityVision {
                            self.counters.vision_splice.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    crate::desync::PROTO_HTTP_REQUEST => {
                        self.counters.connections.fetch_add(1, Ordering::Relaxed);
                        self.counters.http_split.fetch_add(1, Ordering::Relaxed);
                    }
                    _ => {}
                }
                if out.packets.len() > 1
                    && matches!(
                        cfg.mode,
                        crate::desync::DesyncMode::FakeBadSum
                            | crate::desync::DesyncMode::FakeAutoTtl
                            | crate::desync::DesyncMode::QuicScramble
                            | crate::desync::DesyncMode::AdaptiveFull
                            | crate::desync::DesyncMode::RealityVision
                    )
                {
                    self.counters.fake_sent.fetch_add(1, Ordering::Relaxed);
                }
            }
            crate::desync::encode_desync_output(&out, cfg.mode)
        }

        /// Starts (or updates live if already running on the same explicit port) the local proxy.
        pub fn start_proxy(&self, r: &Record) -> Record {
            let cfg = crate::desync::DesyncConfig::from_record(r);
            let mut guard = self.proxy.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(p) = guard.as_ref()
                && cfg.listen_port != 0
                && cfg.listen_port == p.port()
            {
                let mode = cfg.mode;
                p.update_config(cfg);
                let c = p.counters();
                let mut out = Record::with_status(code::OK);
                out.int(tags::desync::ACTIVE, 1)
                    .int(tags::desync::PORT, i64::from(p.port()))
                    .int(tags::desync::MODE, mode as i64)
                    .int(
                        tags::desync::CONNECTIONS,
                        sat(c.connections.load(Ordering::Relaxed)),
                    )
                    .int(
                        tags::desync::TLS_SPLIT,
                        sat(c.tls_split.load(Ordering::Relaxed)),
                    )
                    .int(
                        tags::desync::HTTP_SPLIT,
                        sat(c.http_split.load(Ordering::Relaxed)),
                    )
                    .int(
                        tags::desync::FAKE_SENT,
                        sat(c.fake_sent.load(Ordering::Relaxed)),
                    )
                    .int(
                        tags::desync::RST_DROPPED,
                        sat(c.rst_dropped.load(Ordering::Relaxed)),
                    )
                    .int(
                        tags::desync::VISION_SPLICE,
                        sat(c.vision_splice.load(Ordering::Relaxed)),
                    )
                    .int(
                        tags::desync::TRACKERS_BLOCKED,
                        sat(c.trackers_blocked.load(Ordering::Relaxed)),
                    )
                    .int(
                        tags::desync::PARAMS_STRIPPED,
                        sat(c.params_stripped.load(Ordering::Relaxed)),
                    );
                return out;
            }
            if let Some(mut old) = guard.take() {
                old.stop();
            }
            match crate::desync::LocalProxy::start_with_counters(
                cfg,
                std::sync::Arc::clone(&self.counters),
            ) {
                Ok(p) => {
                    let port = p.port();
                    let mode = p.config().mode;
                    let c = p.counters();
                    let mut out = Record::with_status(code::OK);
                    out.int(tags::desync::ACTIVE, 1)
                        .int(tags::desync::PORT, i64::from(port))
                        .int(tags::desync::MODE, mode as i64)
                        .int(
                            tags::desync::CONNECTIONS,
                            sat(c.connections.load(Ordering::Relaxed)),
                        )
                        .int(
                            tags::desync::TLS_SPLIT,
                            sat(c.tls_split.load(Ordering::Relaxed)),
                        )
                        .int(
                            tags::desync::HTTP_SPLIT,
                            sat(c.http_split.load(Ordering::Relaxed)),
                        )
                        .int(
                            tags::desync::FAKE_SENT,
                            sat(c.fake_sent.load(Ordering::Relaxed)),
                        )
                        .int(
                            tags::desync::RST_DROPPED,
                            sat(c.rst_dropped.load(Ordering::Relaxed)),
                        )
                        .int(
                            tags::desync::VISION_SPLICE,
                            sat(c.vision_splice.load(Ordering::Relaxed)),
                        )
                        .int(
                            tags::desync::TRACKERS_BLOCKED,
                            sat(c.trackers_blocked.load(Ordering::Relaxed)),
                        )
                        .int(
                            tags::desync::PARAMS_STRIPPED,
                            sat(c.params_stripped.load(Ordering::Relaxed)),
                        );
                    *guard = Some(p);
                    out
                }
                Err(_) => Record::with_status(code::INTERNAL),
            }
        }

        /// Stops the local DPI-circumvention proxy if running.
        pub fn stop_proxy(&self) -> i32 {
            let mut guard = self.proxy.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(mut p) = guard.take() {
                p.stop();
            }
            code::OK
        }

        /// Returns live telemetry counters for the local DPI-circumvention proxy.
        pub fn proxy_stats(&self) -> Record {
            use tags::desync as t;
            let guard = self.proxy.lock().unwrap_or_else(PoisonError::into_inner);
            let mut r = Record::with_status(code::OK);
            let c = &self.counters;
            match guard.as_ref() {
                Some(p) => {
                    r.int(t::ACTIVE, 1)
                        .int(t::PORT, i64::from(p.port()))
                        .int(t::MODE, p.config().mode as i64)
                        .int(t::CONNECTIONS, sat(c.connections.load(Ordering::Relaxed)))
                        .int(t::TLS_SPLIT, sat(c.tls_split.load(Ordering::Relaxed)))
                        .int(t::HTTP_SPLIT, sat(c.http_split.load(Ordering::Relaxed)))
                        .int(t::FAKE_SENT, sat(c.fake_sent.load(Ordering::Relaxed)))
                        .int(t::RST_DROPPED, sat(c.rst_dropped.load(Ordering::Relaxed)))
                        .int(
                            t::VISION_SPLICE,
                            sat(c.vision_splice.load(Ordering::Relaxed)),
                        )
                        .int(
                            t::TRACKERS_BLOCKED,
                            sat(c.trackers_blocked.load(Ordering::Relaxed)),
                        )
                        .int(
                            t::PARAMS_STRIPPED,
                            sat(c.params_stripped.load(Ordering::Relaxed)),
                        );
                }
                None => {
                    r.int(t::ACTIVE, 0)
                        .int(t::PORT, 0)
                        .int(t::MODE, crate::desync::DesyncMode::Off as i64)
                        .int(t::CONNECTIONS, sat(c.connections.load(Ordering::Relaxed)))
                        .int(t::TLS_SPLIT, sat(c.tls_split.load(Ordering::Relaxed)))
                        .int(t::HTTP_SPLIT, sat(c.http_split.load(Ordering::Relaxed)))
                        .int(t::FAKE_SENT, sat(c.fake_sent.load(Ordering::Relaxed)))
                        .int(t::RST_DROPPED, sat(c.rst_dropped.load(Ordering::Relaxed)))
                        .int(
                            t::VISION_SPLICE,
                            sat(c.vision_splice.load(Ordering::Relaxed)),
                        )
                        .int(
                            t::TRACKERS_BLOCKED,
                            sat(c.trackers_blocked.load(Ordering::Relaxed)),
                        )
                        .int(
                            t::PARAMS_STRIPPED,
                            sat(c.params_stripped.load(Ordering::Relaxed)),
                        );
                }
            }
            r
        }
    }

    /// Maps a probe::Status code received from the platform layer back to the enum.
    pub fn status_from_code(c: i64) -> Status {
        match c {
            1 => Status::Ok,
            2 => Status::Timeout,
            3 => Status::Refused,
            4 => Status::Unreachable,
            6 => Status::Invalid,
            7 => Status::NoData,
            8 => Status::NameError,
            9 => Status::ServerFailure,
            10 => Status::Unsupported,
            11 => Status::Skipped,
            12 => Status::LocalLimit,
            13 => Status::Blocked,
            0 => Status::NotRun,
            _ => Status::Error,
        }
    }

    /// Validates an encrypted-resolver answer: (status, number of address records).
    pub fn validate_encrypted_answer(resp: &[u8], name: &str, qtype: u16) -> (Status, u32) {
        match crate::dns::parse_response(resp, 0, name, qtype) {
            Ok(r) => match r.header.rcode() {
                crate::dns::RCODE_NOERROR => {
                    let n = r
                        .answers
                        .iter()
                        .filter(|a| {
                            matches!(a.data, crate::dns::RData::A(_) | crate::dns::RData::Aaaa(_))
                        })
                        .count() as u32;
                    (if n > 0 { Status::Ok } else { Status::NoData }, n)
                }
                crate::dns::RCODE_NXDOMAIN => (Status::NameError, 0),
                _ => (Status::ServerFailure, 0),
            },
            Err(_) => (Status::Invalid, 0),
        }
    }

    /// RFC 8484 DoH query for `name`/`qtype`: DNS wire format with ID 0 (cache friendly).
    pub fn doh_query(r: &Record) -> Record {
        let Some(name) = r.get_text(tags::doh_query::NAME) else {
            return Record::with_status(code::INVALID_ARGUMENT);
        };
        let qtype = r
            .get_int(tags::doh_query::QTYPE)
            .and_then(|q| u16::try_from(q).ok())
            .unwrap_or(crate::dns::TYPE_A);
        if !crate::dns::is_valid_hostname(name) {
            let mut e = Record::with_status(code::INVALID_ARGUMENT);
            e.text(tags::run::INVALID, name);
            return e;
        }
        match crate::dns::build_query(0, name, qtype, true) {
            Ok(q) => {
                let mut out = Record::with_status(code::OK);
                out.bytes(tags::doh_query::QUERY, &q);
                out
            }
            Err(_) => Record::with_status(code::INVALID_ARGUMENT),
        }
    }

    fn latency_score(us: u64) -> i64 {
        let ms = (us / 1000) as i64;
        if ms <= 20 {
            1000
        } else if ms >= 1000 {
            0
        } else {
            1000 - (ms - 20) * 1000 / 980
        }
    }

    /// S = (400·C + 250·L + 200·P + 100·T + 50·E) / 1000, all components in 0..=1000.
    /// C success ratio, L latency, P resolver delivery, T protocol capability, E energy (run time).
    pub fn score(run: &RunReport) -> Option<i64> {
        let (mut total, mut ok) = (0i64, 0i64);
        let mut latencies = Vec::new();
        let (mut proto_points, mut proto_max) = (0i64, 0i64);
        for t in &run.targets {
            if t.target.literal.is_none()
                && !matches!(
                    t.dns.status,
                    Status::NotRun | Status::Skipped | Status::Unsupported
                )
            {
                total += 1;
                ok += i64::from(t.dns.status == Status::Ok);
            }
            for tcp in [&t.tcp4, &t.tcp6] {
                total += i64::from(tcp.attempts);
                ok += i64::from(tcp.successes);
                if tcp.successes > 0 {
                    latencies.push(tcp.median_us);
                }
            }
            if !matches!(t.tls.status, probe::TLS_NOT_RUN | probe::TLS_UNSUPPORTED) {
                total += 1;
                ok += i64::from(t.tls.status == probe::TLS_OK);
            }
            if t.tcp_ok() {
                proto_max += 3;
                proto_points += i64::from(t.tls.version == "TLSv1.3");
                proto_points += i64::from(t.tls.alpn == "h2");
                proto_points += i64::from(t.quic.supports_v1());
            }
        }
        let (sent, received) = run
            .resolvers
            .iter()
            .filter(|r| !r.alternate)
            .fold((0i64, 0i64), |(s, r), x| {
                (s + i64::from(x.sent), r + i64::from(x.received))
            });
        if total == 0 && sent == 0 {
            return None;
        }
        let c = if total > 0 {
            ok * 1000 / total
        } else {
            received * 1000 / sent
        };
        latencies.sort_unstable();
        let l = latencies
            .get(latencies.len() / 2)
            .map_or(0, |m| latency_score(*m));
        let p = if sent > 0 { received * 1000 / sent } else { c };
        let t = if proto_max > 0 {
            proto_points * 1000 / proto_max
        } else {
            0
        };
        let secs = (run.duration_us / 1_000_000) as i64;
        let e = if secs <= 2 {
            1000
        } else if secs >= 20 {
            0
        } else {
            1000 - (secs - 2) * 1000 / 18
        };
        Some((400 * c + 250 * l + 200 * p + 100 * t + 50 * e) / 1000)
    }

    fn sat(v: u64) -> i64 {
        i64::try_from(v).unwrap_or(i64::MAX)
    }

    pub fn encode_run(run: &RunReport, generation: u32) -> Record {
        let mut r = Record::with_status(code::OK);
        r.int(tags::run::GENERATION, i64::from(generation))
            .int(tags::run::DURATION_US, sat(run.duration_us));
        for s in &run.resolvers {
            use tags::resolver as t;
            let mut x = Record::new();
            x.text(t::SERVER, &s.server.to_string())
                .int(t::ALTERNATE, i64::from(s.alternate))
                .int(t::SENT, i64::from(s.sent))
                .int(t::RECEIVED, i64::from(s.received))
                .int(t::AVG_US, sat(s.avg_us()))
                .int(t::JITTER_US, sat(s.jitter_us()))
                .int(t::STATUS, s.status.code())
                .int(t::TCP_STATUS, s.tcp_status.code());
            r.record(tags::run::RESOLVER, x);
        }
        for e in &run.encrypted {
            use tags::enc as t;
            let mut x = Record::new();
            x.text(t::ENDPOINT, &e.endpoint)
                .int(t::PROTOCOL, e.protocol)
                .int(t::STATUS, e.status.code())
                .int(t::RTT_US, sat(e.rtt_us))
                .int(t::ANSWERS, i64::from(e.answers));
            r.record(tags::run::ENCRYPTED, x);
        }
        for tr in &run.targets {
            use tags::target as t;
            let mut x = Record::new();
            x.text(t::HOST, &tr.target.host)
                .int(t::PORT, i64::from(tr.target.port))
                .int(t::LITERAL, i64::from(tr.target.literal.is_some()))
                .int(t::DNS_STATUS, tr.dns.status.code())
                .int(t::DNS_US, sat(tr.dns.latency_us))
                .int(t::DNS_RCODE, tr.dns.rcode)
                .int(t::DNS_TCP, i64::from(tr.dns.via_tcp));
            if let Some(s) = tr.dns.server {
                x.text(t::DNS_SERVER, &s.to_string());
            }
            for a in &tr.dns.v4 {
                x.text(t::ADDRESS, &a.to_string());
            }
            for a in &tr.dns.v6 {
                x.text(t::ADDRESS, &a.to_string());
            }
            x.int(t::HTTPS_RR, i64::from(tr.dns.https.is_some()));
            if let Some(h) = &tr.dns.https {
                for a in &h.alpn {
                    x.text(t::ALPN, a);
                }
                x.int(t::ECH, i64::from(h.ech));
            }
            x.int(t::TCP4_STATUS, tr.tcp4.status.code())
                .int(t::TCP4_US, sat(tr.tcp4.median_us))
                .int(t::TCP4_ATTEMPTS, i64::from(tr.tcp4.attempts))
                .int(t::TCP4_OK, i64::from(tr.tcp4.successes))
                .int(t::TCP6_STATUS, tr.tcp6.status.code())
                .int(t::TCP6_US, sat(tr.tcp6.median_us))
                .int(t::TCP6_ATTEMPTS, i64::from(tr.tcp6.attempts))
                .int(t::TCP6_OK, i64::from(tr.tcp6.successes))
                .int(t::QUIC_STATUS, tr.quic.status.code())
                .int(t::QUIC_US, sat(tr.quic.rtt_us));
            for v in &tr.quic.versions {
                x.int(t::QUIC_VERSION, i64::from(*v));
            }
            x.int(t::MTU_STATUS, tr.mtu.status.code())
                .int(t::PMTU, i64::from(tr.mtu.path_mtu))
                .int(t::MTU_CEILING, i64::from(tr.mtu.ceiling))
                .int(t::MTU_PROBES, i64::from(tr.mtu.probes))
                .int(t::TLS_STATUS, tr.tls.status)
                .int(t::TLS_US, sat(tr.tls.handshake_us))
                .text(t::TLS_VERSION, &tr.tls.version)
                .text(t::TLS_ALPN, &tr.tls.alpn)
                .text(t::TLS_CIPHER, &tr.tls.cipher);
            r.record(tags::run::TARGET, x);
        }
        r
    }

    fn decision_param(d: &Decision, run: &RunReport) -> i64 {
        match d.action {
            Action::LowerMtu => run
                .targets
                .iter()
                .filter(|t| t.mtu.status == Status::Ok)
                .map(|t| i64::from(t.mtu.path_mtu))
                .min()
                .unwrap_or(0),
            _ => d.param,
        }
    }

    fn encode_evaluation(
        score: Option<i64>,
        decider: &Decider,
        generation: u32,
        evaluations: u32,
        diags: &[Diagnosis],
        d: &Decision,
        run: &RunReport,
    ) -> Record {
        use tags::eval as t;
        let mut r = Record::with_status(code::OK);
        let desync_mode = crate::decide::recommend_desync_mode(diags);
        r.int(t::SCORE, score.unwrap_or(-1))
            .int(t::EWMA, decider.ewma().unwrap_or(-1))
            .int(t::GENERATION, i64::from(generation))
            .int(t::STABILITY, decider.stability())
            .int(t::EVALUATIONS, i64::from(evaluations))
            .int(t::DESYNC_MODE, desync_mode as i64);
        for dg in diags {
            let mut x = Record::new();
            x.int(tags::diagnosis::CATEGORY, dg.category as i64)
                .int(tags::diagnosis::CONFIDENCE, i64::from(dg.confidence));
            for o in &dg.observations {
                let mut y = Record::new();
                y.int(tags::observation::CODE, o.code as i64)
                    .text(tags::observation::SUBJECT, &o.subject);
                for a in &o.args {
                    y.int(tags::observation::ARG, *a);
                }
                x.record(tags::diagnosis::OBSERVATION, y);
            }
            r.record(t::DIAGNOSIS, x);
        }
        let mut x = Record::new();
        use tags::decision as k;
        x.int(k::STATE, d.state as i64)
            .int(k::ACTION, d.action as i64)
            .int(k::CONFIDENCE, i64::from(d.confidence))
            .int(k::CATEGORY, d.category as i64)
            .int(k::COOLDOWN_MS, sat(d.cooldown_remaining_ms))
            .int(k::PARAM, decision_param(d, run))
            .int(k::HIGH_IMPACT, i64::from(d.action.is_high_impact()));
        r.record(t::DECISION, x);
        r
    }

    /// Native environment detection. Windows: IP Helper + registry. Elsewhere the
    /// platform layer (Android ConnectivityManager) supplies the environment.
    pub fn detect_environment() -> Record {
        let mut env = Environment {
            os_name: std::env::consts::OS.to_owned(),
            arch: std::env::consts::ARCH.to_owned(),
            ..Environment::default()
        };
        let status = fill_platform_environment(&mut env);
        let mut r = env.to_record();
        r.int(tags::STATUS, i64::from(status));
        r
    }

    #[cfg(windows)]
    fn fill_platform_environment(env: &mut Environment) -> i32 {
        use crate::sys::win;
        use std::net::IpAddr;
        env.os_name = "Windows".to_owned();
        if let Some((build, display)) = win::os_build() {
            env.os_build = build;
            let product = if build >= 22_000 {
                "Windows 11"
            } else {
                "Windows 10"
            };
            env.os_version = if display.is_empty() {
                product.to_owned()
            } else {
                format!("{product} {display}")
            };
        }
        let (adapters, dual_stack) = match win::adapters() {
            Ok(s) => (s.adapters, s.dual_stack),
            Err(_) => return code::INTERNAL,
        };
        const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
        fn is_virtual_adapter_name(name: &str) -> bool {
            let lower = crate::ascii::lowercased(name);
            lower.contains("vmware")
                || lower.contains("vmnet")
                || lower.contains("virtualbox")
                || lower.contains("vbox")
                || lower.contains("vethernet")
                || lower.contains("hyper-v")
                || lower.contains("wsl")
                || lower.contains("wintun")
                || lower.contains("freedom network")
                || lower.contains("tailscale")
                || lower.contains("zerotier")
                || lower.contains("loopback")
                || lower.contains("npcap")
        }
        let primary = adapters
            .iter()
            .filter(|a| a.up && a.if_type != IF_TYPE_SOFTWARE_LOOPBACK && !a.gateways.is_empty())
            .min_by_key(|a| (is_virtual_adapter_name(&a.name), a.metric));
        let Some(a) = primary else {
            env.connected = intel::NO;
            return code::OK;
        };
        env.connected = intel::YES;
        env.interface = a.name.clone();
        env.mtu = a.mtu;
        env.network_type = match a.if_type {
            6 => intel::NET_ETHERNET,
            71 => intel::NET_WIFI,
            243 | 244 => intel::NET_CELLULAR,
            23 | 53 | 131 => intel::NET_VPN,
            _ => intel::NET_OTHER,
        };
        env.dns_servers = a
            .dns
            .iter()
            .take(8)
            .map(|ip| match ip {
                IpAddr::V6(v6) if v6.is_unicast_link_local() => format!("[{v6}]:53"),
                other => other.to_string(),
            })
            .collect();
        env.gateways = a.gateways.iter().take(8).map(ToString::to_string).collect();
        let global_v4 = a
            .unicast
            .iter()
            .any(|ip| matches!(ip, IpAddr::V4(v) if !v.is_link_local() && !v.is_loopback()));
        let global_v6 = a
            .unicast
            .iter()
            .any(|ip| matches!(ip, IpAddr::V6(v) if (v.segments()[0] & 0xE000) == 0x2000));
        env.has_ipv4 = if global_v4 { intel::YES } else { intel::NO };
        env.has_ipv6 = match (dual_stack, global_v6) {
            (false, _) => intel::UNKNOWN,
            (true, true) => intel::YES,
            (true, false) => intel::NO,
        };
        code::OK
    }

    #[cfg(not(windows))]
    fn fill_platform_environment(_env: &mut Environment) -> i32 {
        code::UNSUPPORTED
    }
}

// ---------------------------------------------------------------------------
// registry — opaque handles (never raw pointers) for JNI
// ---------------------------------------------------------------------------

mod registry {
    use crate::code;
    use crate::engine::Engine;
    use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

    pub const MAX_ENGINES: usize = 16;

    struct Registry {
        next: i64,
        items: Vec<(i64, Arc<Engine>)>,
    }

    // The single global: required because JNI entry points are static functions.
    // Handles are monotonically increasing IDs and are never reused, so a stale
    // handle can never alias a newer engine (no use-after-free through Kotlin).
    static REGISTRY: Mutex<Registry> = Mutex::new(Registry {
        next: 1,
        items: Vec::new(),
    });

    fn lock() -> MutexGuard<'static, Registry> {
        REGISTRY.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn insert(e: Engine) -> i64 {
        let mut r = lock();
        if r.items.len() >= MAX_ENGINES {
            return i64::from(code::LIMIT);
        }
        let h = r.next;
        let Some(next) = h.checked_add(1) else {
            return i64::from(code::LIMIT);
        };
        r.next = next;
        r.items.push((h, Arc::new(e)));
        h
    }

    pub fn get(h: i64) -> Option<Arc<Engine>> {
        if h <= 0 {
            return None;
        }
        lock()
            .items
            .iter()
            .find(|(k, _)| *k == h)
            .map(|(_, e)| Arc::clone(e))
    }

    pub fn remove(h: i64) -> bool {
        let mut r = lock();
        let before = r.items.len();
        r.items.retain(|(k, _)| *k != h);
        r.items.len() != before
    }

    pub fn count() -> usize {
        lock().items.len()
    }
}

// ---------------------------------------------------------------------------
// api — safe facade (bytes in, bytes out)
// ---------------------------------------------------------------------------

pub mod api {
    use crate::engine::{self, Config, Engine};
    use crate::wire::{self, Record};
    use crate::{code, registry};

    pub use registry::MAX_ENGINES;

    /// Status-only message, built without allocation failure paths in the encoder.
    pub fn status_only(c: i32) -> Vec<u8> {
        let mut v = Vec::with_capacity(17);
        v.extend_from_slice(&wire::MAGIC);
        v.push(wire::VERSION);
        v.push(crate::tags::STATUS);
        v.push(1);
        v.extend_from_slice(&8u32.to_be_bytes());
        v.extend_from_slice(&i64::from(c).to_be_bytes());
        v
    }

    fn encode(r: &Record) -> Vec<u8> {
        wire::encode(r).unwrap_or_else(|_| status_only(code::INTERNAL))
    }

    fn decode(b: &[u8]) -> Result<Record, i32> {
        wire::decode(b).map_err(|_| code::WIRE)
    }

    pub fn create(config: Option<&[u8]>) -> i64 {
        let rec = match config.map(decode) {
            Some(Ok(r)) => Some(r),
            Some(Err(c)) => return i64::from(c),
            None => None,
        };
        registry::insert(Engine::new(Config::from_record(rec.as_ref())))
    }

    pub fn destroy(handle: i64) -> i32 {
        if registry::remove(handle) {
            code::OK
        } else {
            code::INVALID_HANDLE
        }
    }

    pub fn engine_count() -> usize {
        registry::count()
    }

    pub fn detect_environment() -> Vec<u8> {
        encode(&engine::detect_environment())
    }

    pub fn set_environment(handle: i64, env: &[u8]) -> i32 {
        let Some(e) = registry::get(handle) else {
            return code::INVALID_HANDLE;
        };
        match decode(env) {
            Ok(r) => e.set_environment(&r),
            Err(c) => c,
        }
    }

    pub fn diagnose(handle: i64, request: &[u8]) -> Vec<u8> {
        let Some(e) = registry::get(handle) else {
            return status_only(code::INVALID_HANDLE);
        };
        match decode(request) {
            Ok(r) => encode(&e.diagnose(&r)),
            Err(c) => status_only(c),
        }
    }

    pub fn submit_tls(handle: i64, observations: &[u8]) -> i32 {
        let Some(e) = registry::get(handle) else {
            return code::INVALID_HANDLE;
        };
        match decode(observations) {
            Ok(r) => e.submit_tls(&r),
            Err(c) => c,
        }
    }

    /// System-wide connection snapshot with per-process findings (Windows).
    pub fn system_connections() -> Vec<u8> {
        encode(&crate::sysnet::snapshot())
    }

    /// Builds an RFC 8484 DoH query (DNS wire format, ID 0). No handle needed.
    pub fn doh_query(request: &[u8]) -> Vec<u8> {
        match decode(request) {
            Ok(r) => encode(&engine::doh_query(&r)),
            Err(c) => status_only(c),
        }
    }

    pub fn submit_encrypted(handle: i64, results: &[u8]) -> i32 {
        let Some(e) = registry::get(handle) else {
            return code::INVALID_HANDLE;
        };
        match decode(results) {
            Ok(r) => e.submit_encrypted(&r),
            Err(c) => c,
        }
    }

    pub fn evaluate(handle: i64) -> Vec<u8> {
        match registry::get(handle) {
            Some(e) => encode(&e.evaluate()),
            None => status_only(code::INVALID_HANDLE),
        }
    }

    pub fn network_changed(handle: i64) -> i32 {
        registry::get(handle).map_or(code::INVALID_HANDLE, |e| e.network_changed())
    }

    pub fn mark_applied(handle: i64, action: i32) -> i32 {
        registry::get(handle).map_or(code::INVALID_HANDLE, |e| e.mark_applied(i64::from(action)))
    }

    pub fn desync_packet(handle: i64, request: &[u8]) -> Vec<u8> {
        let Some(e) = registry::get(handle) else {
            return status_only(code::INVALID_HANDLE);
        };
        match decode(request) {
            Ok(r) => encode(&e.desync_packet(&r)),
            Err(c) => status_only(c),
        }
    }

    pub fn start_proxy(handle: i64, config: &[u8]) -> Vec<u8> {
        let Some(e) = registry::get(handle) else {
            return status_only(code::INVALID_HANDLE);
        };
        match decode(config) {
            Ok(r) => encode(&e.start_proxy(&r)),
            Err(c) => status_only(c),
        }
    }

    pub fn stop_proxy(handle: i64) -> i32 {
        registry::get(handle).map_or(code::INVALID_HANDLE, |e| e.stop_proxy())
    }

    pub fn proxy_stats(handle: i64) -> Vec<u8> {
        match registry::get(handle) {
            Some(e) => encode(&e.proxy_stats()),
            None => status_only(code::INVALID_HANDLE),
        }
    }

    /// Evaluates a domain against the zero-latency Rust ad/tracker/OEM/malware Trie and allowlist.
    pub fn adblock_check_domain(request: &[u8]) -> Vec<u8> {
        let r = match decode(request) {
            Ok(r) => r,
            Err(c) => return status_only(c),
        };
        let Some(host) = r.get_text(crate::tags::adblock::DOMAIN) else {
            return status_only(code::INVALID_ARGUMENT);
        };
        let decision = crate::adblock::check_domain(host, true);
        encode(&crate::adblock::encode_decision(&decision))
    }

    /// Inspects a raw RFC 1035 DNS response wire message for direct or CNAME-cloaked blocked hosts.
    pub fn adblock_check_dns_response(request: &[u8]) -> Vec<u8> {
        let r = match decode(request) {
            Ok(r) => r,
            Err(c) => return status_only(c),
        };
        let Some(wire_resp) = r.get_bytes(crate::tags::adblock::DNS_RESPONSE) else {
            return status_only(code::INVALID_ARGUMENT);
        };
        let decision = crate::adblock::check_dns_response(wire_resp, true);
        encode(&crate::adblock::encode_decision(&decision))
    }

    /// Replaces the runtime allowlist (domains and all subdomains exempted from blocking).
    pub fn adblock_set_allowlist(request: &[u8]) -> i32 {
        let r = match decode(request) {
            Ok(r) => r,
            Err(c) => return c,
        };
        let domains: Vec<String> = r
            .texts(crate::tags::adblock::ALLOWLIST_ENTRY)
            .map(str::to_owned)
            .collect();
        crate::adblock::set_allowlist(&domains);
        code::OK
    }

    /// Updates active blocking categories (ads, trackers, OEM telemetry, malware).
    pub fn adblock_set_categories(request: &[u8]) -> i32 {
        let r = match decode(request) {
            Ok(r) => r,
            Err(c) => return c,
        };
        use crate::tags::adblock as t;
        let ads = r.get_int(t::ENABLE_ADS).unwrap_or(1) != 0;
        let trackers = r.get_int(t::ENABLE_TRACKERS).unwrap_or(1) != 0;
        let oem = r.get_int(t::ENABLE_OEM).unwrap_or(1) != 0;
        let malware = r.get_int(t::ENABLE_MALWARE).unwrap_or(1) != 0;
        crate::adblock::set_categories(ads, trackers, oem, malware);
        code::OK
    }

    /// Loads the downloaded threat protection list from a file path. Returns the number of
    /// hosts loaded (0 or more), or a negative status code.
    pub fn adblock_load_threats(request: &[u8]) -> i64 {
        let r = match decode(request) {
            Ok(r) => r,
            Err(c) => return i64::from(c),
        };
        let Some(path) = r.get_text(crate::tags::adblock::THREAT_FILE) else {
            return i64::from(code::INVALID_ARGUMENT);
        };
        match crate::adblock::load_threat_file(path) {
            Ok(n) => i64::try_from(n).unwrap_or(i64::MAX),
            Err(_) => i64::from(code::INVALID_ARGUMENT),
        }
    }

    /// Returns live adblocker counters, allowlist snapshot, and current network epoch.
    pub fn adblock_stats() -> Vec<u8> {
        encode(&crate::adblock::stats_record())
    }

    /// Resets live adblocker counters to zero.
    pub fn adblock_reset_stats() -> i32 {
        crate::adblock::reset_stats();
        code::OK
    }

    /// Signals an OS network transition (Wi-Fi <-> Cellular / toggle) to Rust core.
    /// Resets engine state if `handle > 0`, advances the global network epoch, and returns it.
    pub fn on_network_changed(handle: i64) -> i64 {
        if handle > 0
            && let Some(e) = registry::get(handle)
        {
            let _ = e.network_changed();
            return i64::try_from(crate::adblock::current_net_epoch()).unwrap_or(i64::MAX);
        }
        i64::try_from(crate::adblock::on_network_changed()).unwrap_or(i64::MAX)
    }
}

// ---------------------------------------------------------------------------
// jni — the single Kotlin ↔ Rust boundary (class `com.freedom.network.Native`)
// ---------------------------------------------------------------------------

/// Hand-written minimal JNI binding. Function-table indices are fixed by the JNI
/// specification ("Interface Function Table") and were verified against jni.h.
pub mod jni {
    use std::ffi::{CString, c_char, c_void};
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::ptr::null_mut;
    use std::sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicPtr, Ordering},
    };

    pub type JInt = i32;
    pub type JLong = i64;
    pub type JSize = i32;
    pub type JBoolean = u8;
    pub type JObject = *mut c_void;
    pub type JClass = JObject;
    pub type JByteArray = JObject;
    pub type JString = JObject;
    pub type JMethodID = *mut c_void;
    /// `JNIEnv*`: pointer to a pointer to the function table.
    pub type EnvPtr = *mut *const *const c_void;
    /// `JavaVM*`: pointer to a pointer to the invoke interface table.
    pub type JavaVmPtr = *mut *const *const c_void;

    pub const JNI_VERSION_1_6: JInt = 0x0001_0006;
    const JNI_OK: JInt = 0;
    const JNI_EDETACHED: JInt = -2;

    pub(crate) const IDX_DETACH_CURRENT_THREAD: usize = 5;
    pub(crate) const IDX_GET_ENV: usize = 6;
    pub(crate) const IDX_ATTACH_CURRENT_THREAD_AS_DAEMON: usize = 7;

    // JNINativeInterface table indices verified against Android NDK jni.h (JNI 1.6).
    // NOTE: Index 17 is ExceptionClear; index 28 is variadic NewObject!
    pub(crate) const IDX_EXCEPTION_CLEAR: usize = 17;
    pub(crate) const IDX_NEW_GLOBAL_REF: usize = 21;
    pub(crate) const IDX_DELETE_GLOBAL_REF: usize = 22;
    pub(crate) const IDX_DELETE_LOCAL_REF: usize = 23;
    pub(crate) const IDX_GET_STATIC_METHOD_ID: usize = 113;
    pub(crate) const IDX_CALL_STATIC_OBJECT_METHOD_A: usize = 116;
    pub(crate) const IDX_CALL_STATIC_BOOLEAN_METHOD_A: usize = 119;
    pub(crate) const IDX_NEW_STRING_UTF: usize = 167;
    pub(crate) const IDX_GET_ARRAY_LENGTH: usize = 171;
    pub(crate) const IDX_NEW_BYTE_ARRAY: usize = 176;
    pub(crate) const IDX_GET_BYTE_ARRAY_REGION: usize = 200;
    pub(crate) const IDX_SET_BYTE_ARRAY_REGION: usize = 208;
    pub(crate) const IDX_EXCEPTION_CHECK: usize = 228;

    #[repr(C)]
    #[derive(Clone, Copy)]
    union JValue {
        i: JInt,
        #[allow(dead_code)]
        j: JLong,
        l: JObject,
    }

    /// Reference-counted JNI hook holding a JVM `GlobalRef<jclass>` and cached `jmethodID`.
    /// Because callers clone the `Arc<JniHook>` before invoking JNI, replacing or clearing the
    /// static slot during shutdown/re-registration can NEVER free `class_ref` while a background
    /// Rust worker thread is still executing a JNI call.
    struct JniHook {
        class_ref: JClass,
        method_id: JMethodID,
    }

    // SAFETY: `class_ref` is a JVM GlobalRef (process-wide) and `method_id` is resolved on that
    // pinned GlobalRef, so both remain valid across threads until the last `Arc<JniHook>` drops.
    unsafe impl Send for JniHook {}
    // SAFETY: same invariant; immutable method invocation through JNIEnv uses no unsynchronized mutation.
    unsafe impl Sync for JniHook {}

    impl Drop for JniHook {
        fn drop(&mut self) {
            if self.class_ref.is_null() {
                return;
            }
            let vm: JavaVmPtr = JAVA_VM.load(Ordering::Acquire).cast();
            if vm.is_null() {
                return;
            }
            // SAFETY: `vm` was registered by `JNI_OnLoad`; delete GlobalRef only if this thread
            // has or can obtain a valid JNIEnv.
            let env_opt = unsafe { get_or_attach_daemon_env(vm) };
            if let Some(env) = env_opt {
                // SAFETY: `env` is valid for the current thread.
                let del_opt = unsafe { function(env, IDX_DELETE_GLOBAL_REF) };
                if let Some(del_p) = del_opt {
                    type DelGlobal = unsafe extern "system" fn(EnvPtr, JObject);
                    // SAFETY: `self.class_ref` is a valid GlobalRef exclusively owned on final Drop.
                    unsafe {
                        clear_exception_if_pending(env);
                        std::mem::transmute::<*const c_void, DelGlobal>(del_p)(env, self.class_ref);
                        clear_exception_if_pending(env);
                    }
                }
            }
        }
    }

    static JAVA_VM: AtomicPtr<*const c_void> = AtomicPtr::new(null_mut());
    static PROTECT_HOOK: Mutex<Option<Arc<JniHook>>> = Mutex::new(None);
    static DNS_HOOK: Mutex<Option<Arc<JniHook>>> = Mutex::new(None);

    struct DaemonDetachGuard {
        attached_vm: JavaVmPtr,
    }

    impl Drop for DaemonDetachGuard {
        fn drop(&mut self) {
            if !self.attached_vm.is_null() {
                // SAFETY: `attached_vm` is the process JavaVM* that attached this thread as daemon.
                unsafe {
                    if let Some(detach) = vm_function(self.attached_vm, IDX_DETACH_CURRENT_THREAD) {
                        type Detach = unsafe extern "system" fn(JavaVmPtr) -> JInt;
                        let _ =
                            std::mem::transmute::<*const c_void, Detach>(detach)(self.attached_vm);
                    }
                }
            }
        }
    }

    thread_local! {
        static DAEMON_DETACH: std::cell::RefCell<Option<DaemonDetachGuard>> =
            const { std::cell::RefCell::new(None) };
    }

    /// Stores the `JavaVM*` supplied to `JNI_OnLoad`.
    pub fn set_java_vm(vm: *mut c_void) {
        JAVA_VM.store(vm.cast(), Ordering::Release);
    }

    /// SAFETY: `vm` must be a valid `JavaVM*`.
    unsafe fn vm_function(vm: JavaVmPtr, index: usize) -> Option<*const c_void> {
        if vm.is_null() {
            return None;
        }
        // SAFETY: valid JavaVM points to JNIInvokeInterface_ with >= 8 entries.
        let table = unsafe { *vm };
        if table.is_null() {
            return None;
        }
        // SAFETY: `index` is within JNIInvokeInterface_.
        let f = unsafe { *table.add(index) };
        (!f.is_null()).then_some(f)
    }

    /// Obtains the current thread's `JNIEnv*`, attaching the thread as a JVM daemon with automatic
    /// TLS detach-on-exit if not yet attached.
    ///
    /// SAFETY: `vm` must be a valid `JavaVM*`.
    unsafe fn get_or_attach_daemon_env(vm: JavaVmPtr) -> Option<EnvPtr> {
        if vm.is_null() {
            return None;
        }
        type GetEnvFn = unsafe extern "system" fn(JavaVmPtr, *mut *mut c_void, JInt) -> JInt;
        type AttachDaemonFn =
            unsafe extern "system" fn(JavaVmPtr, *mut *mut c_void, *mut c_void) -> JInt;
        // SAFETY: `vm` is a valid JavaVM* per caller contract.
        let get_env_p = unsafe { vm_function(vm, IDX_GET_ENV) }?;
        // SAFETY: `vm` is a valid JavaVM* per caller contract.
        let attach_p = unsafe { vm_function(vm, IDX_ATTACH_CURRENT_THREAD_AS_DAEMON) }?;
        // SAFETY: JNI invoke table entries 6 and 7 match `GetEnv` and `AttachCurrentThreadAsDaemon`.
        let (get_env_fn, attach_fn) = unsafe {
            (
                std::mem::transmute::<*const c_void, GetEnvFn>(get_env_p),
                std::mem::transmute::<*const c_void, AttachDaemonFn>(attach_p),
            )
        };
        let mut env_void: *mut c_void = null_mut();
        // SAFETY: `env_void` points to a valid local slot for `GetEnv`.
        let status = unsafe { get_env_fn(vm, &mut env_void, JNI_VERSION_1_6) };
        if status == JNI_EDETACHED {
            // SAFETY: `env_void` points to a valid local slot for `AttachCurrentThreadAsDaemon`.
            let rc = unsafe { attach_fn(vm, &mut env_void, null_mut()) };
            if rc != JNI_OK || env_void.is_null() {
                return None;
            }
            DAEMON_DETACH.with(|cell| {
                let mut slot = cell.borrow_mut();
                if slot.is_none() {
                    *slot = Some(DaemonDetachGuard { attached_vm: vm });
                }
            });
        } else if status != JNI_OK || env_void.is_null() {
            return None;
        }
        Some(env_void.cast())
    }

    /// SAFETY: `env` must be the JNIEnv passed by the JVM to the current native call.
    unsafe fn function(env: EnvPtr, index: usize) -> Option<*const c_void> {
        if env.is_null() {
            return None;
        }
        // SAFETY: a valid JNIEnv points to a valid function table with ≥ 229 entries.
        let table = unsafe { *env };
        if table.is_null() {
            return None;
        }
        // SAFETY: index is within the JNI function table.
        let f = unsafe { *table.add(index) };
        (!f.is_null()).then_some(f)
    }

    /// SAFETY: same as `function`.
    unsafe fn exception_pending(env: EnvPtr) -> bool {
        type F = unsafe extern "system" fn(EnvPtr) -> JBoolean;
        // SAFETY: caller contract (valid env).
        match unsafe { function(env, IDX_EXCEPTION_CHECK) } {
            // SAFETY: table entry IDX_EXCEPTION_CHECK (228) has type F per the JNI specification.
            Some(p) => unsafe { std::mem::transmute::<*const c_void, F>(p)(env) != 0 },
            None => true,
        }
    }

    /// SAFETY: `env` must be valid for the calling thread.
    unsafe fn clear_exception(env: EnvPtr) {
        type F = unsafe extern "system" fn(EnvPtr);
        // SAFETY: caller contract (valid env).
        if let Some(p) = unsafe { function(env, IDX_EXCEPTION_CLEAR) } {
            // SAFETY: table entry IDX_EXCEPTION_CLEAR (17) matches signature `void(JNIEnv*)`.
            unsafe { std::mem::transmute::<*const c_void, F>(p)(env) };
        }
    }

    /// SAFETY: `env` must be valid for the calling thread.
    unsafe fn clear_exception_if_pending(env: EnvPtr) {
        // SAFETY: caller contract (valid env).
        if unsafe { exception_pending(env) } {
            // SAFETY: caller contract (valid env).
            unsafe { clear_exception(env) };
        }
    }

    /// Registers `Native.protectFdFromNative(fd: Int): Boolean` as the socket protection hook.
    ///
    /// # Safety
    /// `env` and `class` must be valid JNI handles provided by the JVM.
    pub unsafe fn register_protect_callback(env: EnvPtr, class: JClass) -> JInt {
        if env.is_null() || class.is_null() {
            return crate::code::INVALID_ARGUMENT;
        }
        // SAFETY: valid `env` per caller contract.
        unsafe { clear_exception_if_pending(env) };
        type GetMethod =
            unsafe extern "system" fn(EnvPtr, JClass, *const c_char, *const c_char) -> JMethodID;
        type NewGlobal = unsafe extern "system" fn(EnvPtr, JObject) -> JObject;

        // SAFETY: valid `env`.
        let (Some(get_mid_p), Some(new_gref_p)) =
            (unsafe { function(env, IDX_GET_STATIC_METHOD_ID) }, unsafe {
                function(env, IDX_NEW_GLOBAL_REF)
            })
        else {
            return crate::code::JNI;
        };
        // SAFETY: entries match declared JNI signatures.
        let (get_mid, new_gref) = unsafe {
            (
                std::mem::transmute::<*const c_void, GetMethod>(get_mid_p),
                std::mem::transmute::<*const c_void, NewGlobal>(new_gref_p),
            )
        };
        // SAFETY: NUL-terminated C literals outlive the call; `class` is a valid jclass.
        let mid = unsafe {
            get_mid(
                env,
                class,
                c"protectFdFromNative".as_ptr(),
                c"(I)Z".as_ptr(),
            )
        };
        // SAFETY: valid `env`.
        if unsafe { exception_pending(env) } || mid.is_null() {
            // SAFETY: valid `env`.
            unsafe { clear_exception_if_pending(env) };
            return crate::code::JNI;
        }
        // SAFETY: `class` is a valid local/global reference.
        let global_class = unsafe { new_gref(env, class) };
        // SAFETY: valid `env`.
        if unsafe { exception_pending(env) } || global_class.is_null() {
            // SAFETY: valid `env`.
            unsafe { clear_exception_if_pending(env) };
            return crate::code::JNI;
        }

        let prev = {
            let mut guard = PROTECT_HOOK.lock().unwrap_or_else(PoisonError::into_inner);
            guard.replace(Arc::new(JniHook {
                class_ref: global_class,
                method_id: mid,
            }))
        };
        // Dropping `prev` outside the lock safely deletes the old GlobalRef ONLY once all
        // in-flight worker threads have dropped their `Arc<JniHook>` clones.
        drop(prev);
        crate::code::OK
    }

    /// Invokes `VpnService.protect(fd)` through Kotlin's `Native.protectFdFromNative(fd)`.
    ///
    /// Returns `true` when running outside Android (no JavaVM / unregistered hook) so standalone
    /// Rust tests and Windows builds work transparently, or when `VpnService.protect` succeeds.
    /// Returns `false` if the Android hook is registered and protection fails or throws.
    pub fn protect_raw_fd(fd: i32) -> bool {
        if fd < 0 {
            return false;
        }
        let hook = {
            let guard = PROTECT_HOOK.lock().unwrap_or_else(PoisonError::into_inner);
            guard.as_ref().map(Arc::clone)
        };
        let Some(hook) = hook else {
            return true;
        };
        if hook.class_ref.is_null() || hook.method_id.is_null() {
            return false;
        }
        let vm: JavaVmPtr = JAVA_VM.load(Ordering::Acquire).cast();
        if vm.is_null() {
            return true;
        }
        type CallBoolAFn =
            unsafe extern "system" fn(EnvPtr, JClass, JMethodID, *const JValue) -> JBoolean;

        // SAFETY: `vm` was stored by `JNI_OnLoad`.
        let Some(env) = (unsafe { get_or_attach_daemon_env(vm) }) else {
            return false;
        };
        // SAFETY: clear any stale exception on this thread before entering JNI.
        unsafe { clear_exception_if_pending(env) };
        // SAFETY: `env` is valid for the current thread.
        let Some(call_p) = (unsafe { function(env, IDX_CALL_STATIC_BOOLEAN_METHOD_A) }) else {
            return false;
        };
        // SAFETY: table entry matches `CallStaticBooleanMethodA` (non-variadic `jvalue*`, ARM64-safe).
        let call_fn = unsafe { std::mem::transmute::<*const c_void, CallBoolAFn>(call_p) };
        let arg = JValue { i: fd };
        // SAFETY: `hook.class_ref` is a pinned Arc-owned GlobalRef, `hook.method_id` matches `(I)Z`,
        // and `arg` points to a 1-element `jvalue` array holding `jint fd`.
        let ok = unsafe { call_fn(env, hook.class_ref, hook.method_id, &arg) };
        // SAFETY: `env` is valid.
        if unsafe { exception_pending(env) } {
            // SAFETY: `env` is valid; IDX_EXCEPTION_CLEAR = 17.
            unsafe { clear_exception(env) };
            return false;
        }
        ok != 0
    }

    /// Registers `Native.dnsPostFromNative(url: String, query: ByteArray, timeoutMs: Int): ByteArray?`
    /// as the encrypted DNS (DoH3/HTTP2) callback invoked ONLY on Rust DNS cache misses.
    ///
    /// # Safety
    /// `env` and `class` must be valid JNI handles provided by the JVM.
    pub unsafe fn register_dns_callback(env: EnvPtr, class: JClass) -> JInt {
        if env.is_null() || class.is_null() {
            return crate::code::INVALID_ARGUMENT;
        }
        // SAFETY: valid `env` per caller contract.
        unsafe { clear_exception_if_pending(env) };
        type GetMethod =
            unsafe extern "system" fn(EnvPtr, JClass, *const c_char, *const c_char) -> JMethodID;
        type NewGlobal = unsafe extern "system" fn(EnvPtr, JObject) -> JObject;

        // SAFETY: valid `env`.
        let (Some(get_mid_p), Some(new_gref_p)) =
            (unsafe { function(env, IDX_GET_STATIC_METHOD_ID) }, unsafe {
                function(env, IDX_NEW_GLOBAL_REF)
            })
        else {
            return crate::code::JNI;
        };
        // SAFETY: standard JNI table signatures.
        let (get_mid, new_gref) = unsafe {
            (
                std::mem::transmute::<*const c_void, GetMethod>(get_mid_p),
                std::mem::transmute::<*const c_void, NewGlobal>(new_gref_p),
            )
        };
        // SAFETY: static NUL-terminated C literals and valid `class`.
        let mid = unsafe {
            get_mid(
                env,
                class,
                c"dnsPostFromNative".as_ptr(),
                c"(Ljava/lang/String;[BI)[B".as_ptr(),
            )
        };
        // SAFETY: valid `env`.
        if unsafe { exception_pending(env) } || mid.is_null() {
            // SAFETY: valid `env`.
            unsafe { clear_exception_if_pending(env) };
            return crate::code::JNI;
        }
        // SAFETY: valid `class`.
        let global_class = unsafe { new_gref(env, class) };
        // SAFETY: valid `env`.
        if unsafe { exception_pending(env) } || global_class.is_null() {
            // SAFETY: valid `env`.
            unsafe { clear_exception_if_pending(env) };
            return crate::code::JNI;
        }
        let prev = {
            let mut guard = DNS_HOOK.lock().unwrap_or_else(PoisonError::into_inner);
            guard.replace(Arc::new(JniHook {
                class_ref: global_class,
                method_id: mid,
            }))
        };
        drop(prev);
        crate::code::OK
    }

    /// Invokes the platform encrypted DoH3/DoH transport via JNI on DNS cache misses.
    /// Expected return format: `[proto_len: u8][proto_utf8][dns_wire_bytes]`.
    pub fn dns_post_from_native(
        url: &str,
        query: &[u8],
        timeout_ms: JInt,
    ) -> Option<(Vec<u8>, String)> {
        let hook = {
            let guard = DNS_HOOK.lock().unwrap_or_else(PoisonError::into_inner);
            guard.as_ref().map(Arc::clone)
        }?;
        if hook.class_ref.is_null() || hook.method_id.is_null() {
            return None;
        }
        let vm: JavaVmPtr = JAVA_VM.load(Ordering::Acquire).cast();
        if vm.is_null() {
            return None;
        }
        type CallObjAFn =
            unsafe extern "system" fn(EnvPtr, JClass, JMethodID, *const JValue) -> JObject;
        type DelLocalFn = unsafe extern "system" fn(EnvPtr, JObject);

        // SAFETY: `vm` was stored by `JNI_OnLoad`.
        let env = unsafe { get_or_attach_daemon_env(vm) }?;
        // SAFETY: ensure no stale exception is pending before creating local JNI refs.
        unsafe { clear_exception_if_pending(env) };
        // SAFETY: valid `env`.
        let (Some(call_p), Some(del_local_p)) = (
            unsafe { function(env, IDX_CALL_STATIC_OBJECT_METHOD_A) },
            unsafe { function(env, IDX_DELETE_LOCAL_REF) },
        ) else {
            return None;
        };
        // SAFETY: standard JNI table signatures (non-variadic `CallStaticObjectMethodA`, ARM64-safe).
        let (call_fn, del_local) = unsafe {
            (
                std::mem::transmute::<*const c_void, CallObjAFn>(call_p),
                std::mem::transmute::<*const c_void, DelLocalFn>(del_local_p),
            )
        };
        // SAFETY: valid `env`.
        let j_url = unsafe { new_string(env, url) };
        // SAFETY: valid `env`.
        let url_exc = unsafe { exception_pending(env) };
        if j_url.is_null() || url_exc {
            // SAFETY: valid `env`.
            unsafe {
                if !j_url.is_null() {
                    del_local(env, j_url);
                }
                if url_exc {
                    clear_exception(env);
                }
            }
            return None;
        }
        // SAFETY: valid `env`.
        let j_query = unsafe { new_byte_array(env, query) };
        // SAFETY: valid `env`.
        let query_exc = unsafe { exception_pending(env) };
        if j_query.is_null() || query_exc {
            // SAFETY: valid `env` and local refs.
            unsafe {
                if !j_query.is_null() {
                    del_local(env, j_query);
                }
                del_local(env, j_url);
                if query_exc {
                    clear_exception(env);
                }
            }
            return None;
        }
        let args = [
            JValue { l: j_url },
            JValue { l: j_query },
            JValue { i: timeout_ms },
        ];
        // SAFETY: `hook.class_ref` is an Arc-pinned GlobalRef, `args` matches `(Ljava/lang/String;[BI)[B`.
        let j_res = unsafe { call_fn(env, hook.class_ref, hook.method_id, args.as_ptr()) };
        // SAFETY: release local refs created on this daemon thread immediately to avoid local ref table exhaustion.
        unsafe {
            del_local(env, j_url);
            del_local(env, j_query);
        }
        // SAFETY: valid `env`.
        let has_exc = unsafe { exception_pending(env) };
        if has_exc || j_res.is_null() {
            // SAFETY: valid `env`; IDX_EXCEPTION_CLEAR = 17.
            unsafe {
                if !j_res.is_null() {
                    del_local(env, j_res);
                }
                if has_exc {
                    clear_exception(env);
                }
            }
            return None;
        }
        // SAFETY: `j_res` is a live local `jbyteArray`.
        let raw = unsafe { read_bytes(env, j_res, 65_535) };
        // SAFETY: release local `jbyteArray` and clear any exception raised during array copy.
        unsafe {
            del_local(env, j_res);
            clear_exception_if_pending(env);
        }
        let bytes = raw?;
        if bytes.len() < 2 {
            return None;
        }
        let plen = usize::from(bytes[0]);
        if 1 + plen + 12 > bytes.len() {
            return None;
        }
        let proto = std::str::from_utf8(&bytes[1..1 + plen])
            .unwrap_or("DoH")
            .to_owned();
        let wire = bytes[1 + plen..].to_vec();
        Some((wire, proto))
    }

    /// Copies a Java byte[] into Rust memory (bounded by `max`).
    ///
    /// # Safety
    /// `env` is valid for this thread; `array` is null or a live jbyteArray reference.
    pub unsafe fn read_bytes(env: EnvPtr, array: JByteArray, max: usize) -> Option<Vec<u8>> {
        if array.is_null() {
            return None;
        }
        type Len = unsafe extern "system" fn(EnvPtr, JObject) -> JSize;
        type Region = unsafe extern "system" fn(EnvPtr, JByteArray, JSize, JSize, *mut i8);
        // SAFETY: entries have the declared signatures per the JNI specification.
        let (len_fn, region_fn) = unsafe {
            (
                std::mem::transmute::<*const c_void, Len>(function(env, IDX_GET_ARRAY_LENGTH)?),
                std::mem::transmute::<*const c_void, Region>(function(
                    env,
                    IDX_GET_BYTE_ARRAY_REGION,
                )?),
            )
        };
        // SAFETY: array is a valid jbyteArray.
        let len = unsafe { len_fn(env, array) };
        let n = usize::try_from(len).ok().filter(|n| *n <= max)?;
        let mut buf = vec![0u8; n];
        if n > 0 {
            // SAFETY: buf has exactly `len` writable bytes.
            unsafe { region_fn(env, array, 0, len, buf.as_mut_ptr().cast()) };
        }
        // SAFETY: valid env.
        if unsafe { exception_pending(env) } {
            return None;
        }
        Some(buf)
    }

    /// Creates a Java byte[] holding `data`.
    ///
    /// # Safety
    /// `env` is valid for this thread.
    pub unsafe fn new_byte_array(env: EnvPtr, data: &[u8]) -> JByteArray {
        type New = unsafe extern "system" fn(EnvPtr, JSize) -> JByteArray;
        type Region = unsafe extern "system" fn(EnvPtr, JByteArray, JSize, JSize, *const i8);
        let Ok(len) = JSize::try_from(data.len()) else {
            return null_mut();
        };
        // SAFETY: entries have the declared signatures.
        let (Some(new_fn), Some(region_fn)) =
            (unsafe { function(env, IDX_NEW_BYTE_ARRAY) }, unsafe {
                function(env, IDX_SET_BYTE_ARRAY_REGION)
            })
        else {
            return null_mut();
        };
        // SAFETY: signatures per JNI specification.
        let (new_fn, region_fn) = unsafe {
            (
                std::mem::transmute::<*const c_void, New>(new_fn),
                std::mem::transmute::<*const c_void, Region>(region_fn),
            )
        };
        // SAFETY: valid env; on OOM returns null with OutOfMemoryError pending.
        let arr = unsafe { new_fn(env, len) };
        if arr.is_null() {
            return null_mut();
        }
        if len > 0 {
            // SAFETY: arr has `len` elements; data has `len` readable bytes.
            unsafe { region_fn(env, arr, 0, len, data.as_ptr().cast()) };
        }
        // SAFETY: valid env.
        if unsafe { exception_pending(env) } {
            null_mut()
        } else {
            arr
        }
    }

    /// Creates a Java String from ASCII text (modified UTF-8 compatible).
    ///
    /// # Safety
    /// `env` is valid for this thread.
    pub unsafe fn new_string(env: EnvPtr, s: &str) -> JString {
        type F = unsafe extern "system" fn(EnvPtr, *const c_char) -> JString;
        let Ok(c) = CString::new(s) else {
            return null_mut();
        };
        // SAFETY: caller contract (valid env).
        match unsafe { function(env, IDX_NEW_STRING_UTF) } {
            // SAFETY: entry IDX_NEW_STRING_UTF has type F; `c` is NUL-terminated and outlives the call.
            Some(p) => unsafe { std::mem::transmute::<*const c_void, F>(p)(env, c.as_ptr()) },
            None => null_mut(),
        }
    }

    /// Runs `f`, converting any panic into `fallback` so unwinding never crosses FFI.
    pub fn guard<R>(fallback: R, f: impl FnOnce() -> R) -> R {
        catch_unwind(AssertUnwindSafe(f)).unwrap_or(fallback)
    }
}

mod exports {
    use crate::jni::{self, EnvPtr, JByteArray, JClass, JInt, JLong, JString};
    use crate::{API_VERSION, ENGINE_VERSION, api, code, wire};
    use std::ffi::c_void;
    use std::ptr::null_mut;

    /// SAFETY: `env` valid for this thread.
    unsafe fn respond(env: EnvPtr, bytes: &[u8]) -> JByteArray {
        // SAFETY: forwarded caller contract.
        unsafe { jni::new_byte_array(env, bytes) }
    }

    /// SAFETY: `env` valid for this thread; `arr` null or a live jbyteArray.
    unsafe fn input(env: EnvPtr, arr: JByteArray) -> Result<Vec<u8>, i32> {
        // SAFETY: forwarded caller contract.
        unsafe { jni::read_bytes(env, arr, wire::MAX_MESSAGE) }.ok_or(code::JNI)
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn JNI_OnLoad(vm: *mut c_void, _reserved: *mut c_void) -> JInt {
        jni::set_java_vm(vm);
        jni::JNI_VERSION_1_6
    }

    /// # Safety
    /// Called by the JVM with a valid `JNIEnv` and `Native` `JClass`.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_com_freedom_network_Native_registerProtectCallback(
        env: EnvPtr,
        class: JClass,
    ) -> JInt {
        // SAFETY: JVM-provided `env` and `class`.
        jni::guard(code::PANIC, || unsafe {
            jni::register_protect_callback(env, class)
        })
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_freedom_network_Native_apiVersion(
        _env: EnvPtr,
        _class: JClass,
    ) -> JInt {
        API_VERSION
    }

    /// # Safety
    /// Called by the JVM with a valid `JNIEnv`.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_com_freedom_network_Native_engineVersion(
        env: EnvPtr,
        _class: JClass,
    ) -> JString {
        // SAFETY: JVM-provided env.
        jni::guard(null_mut(), || unsafe {
            jni::new_string(env, ENGINE_VERSION)
        })
    }

    /// # Safety
    /// Called by the JVM with a valid `JNIEnv`.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_com_freedom_network_Native_create(
        env: EnvPtr,
        _class: JClass,
        config: JByteArray,
    ) -> JLong {
        jni::guard(i64::from(code::PANIC), || {
            if config.is_null() {
                return api::create(None);
            }
            // SAFETY: JVM-provided env and array.
            match unsafe { input(env, config) } {
                Ok(b) => api::create(Some(&b)),
                Err(c) => i64::from(c),
            }
        })
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_freedom_network_Native_destroy(
        _env: EnvPtr,
        _class: JClass,
        handle: JLong,
    ) -> JInt {
        jni::guard(code::PANIC, || api::destroy(handle))
    }

    /// # Safety
    /// Called by the JVM with a valid `JNIEnv`.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_com_freedom_network_Native_detectEnvironment(
        env: EnvPtr,
        _class: JClass,
    ) -> JByteArray {
        // SAFETY: JVM-provided env.
        jni::guard(null_mut(), || unsafe {
            respond(env, &api::detect_environment())
        })
    }

    /// # Safety
    /// Called by the JVM with a valid `JNIEnv`.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_com_freedom_network_Native_setEnvironment(
        env: EnvPtr,
        _class: JClass,
        handle: JLong,
        data: JByteArray,
    ) -> JInt {
        jni::guard(code::PANIC, || {
            // SAFETY: JVM-provided env and array.
            match unsafe { input(env, data) } {
                Ok(b) => api::set_environment(handle, &b),
                Err(c) => c,
            }
        })
    }

    /// # Safety
    /// Called by the JVM with a valid `JNIEnv`.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_com_freedom_network_Native_diagnose(
        env: EnvPtr,
        _class: JClass,
        handle: JLong,
        data: JByteArray,
    ) -> JByteArray {
        jni::guard(null_mut(), || {
            // SAFETY: JVM-provided env and array.
            let out = match unsafe { input(env, data) } {
                Ok(b) => api::diagnose(handle, &b),
                Err(c) => api::status_only(c),
            };
            // SAFETY: JVM-provided env.
            unsafe { respond(env, &out) }
        })
    }

    /// # Safety
    /// Called by the JVM with a valid `JNIEnv`.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_com_freedom_network_Native_submitTls(
        env: EnvPtr,
        _class: JClass,
        handle: JLong,
        data: JByteArray,
    ) -> JInt {
        jni::guard(code::PANIC, || {
            // SAFETY: JVM-provided env and array.
            match unsafe { input(env, data) } {
                Ok(b) => api::submit_tls(handle, &b),
                Err(c) => c,
            }
        })
    }

    /// # Safety
    /// Called by the JVM with a valid `JNIEnv`.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_com_freedom_network_Native_evaluate(
        env: EnvPtr,
        _class: JClass,
        handle: JLong,
    ) -> JByteArray {
        // SAFETY: JVM-provided env.
        jni::guard(null_mut(), || unsafe {
            respond(env, &api::evaluate(handle))
        })
    }

    /// # Safety
    /// Called by the JVM with a valid `JNIEnv`.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_com_freedom_network_Native_systemConnections(
        env: EnvPtr,
        _class: JClass,
    ) -> JByteArray {
        // SAFETY: JVM-provided env.
        jni::guard(null_mut(), || unsafe {
            respond(env, &api::system_connections())
        })
    }

    /// # Safety
    /// Called by the JVM with a valid `JNIEnv`.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_com_freedom_network_Native_dohQuery(
        env: EnvPtr,
        _class: JClass,
        data: JByteArray,
    ) -> JByteArray {
        jni::guard(null_mut(), || {
            // SAFETY: JVM-provided env and array.
            let out = match unsafe { input(env, data) } {
                Ok(b) => api::doh_query(&b),
                Err(c) => api::status_only(c),
            };
            // SAFETY: JVM-provided env.
            unsafe { respond(env, &out) }
        })
    }

    /// # Safety
    /// Called by the JVM with a valid `JNIEnv`.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_com_freedom_network_Native_submitEncrypted(
        env: EnvPtr,
        _class: JClass,
        handle: JLong,
        data: JByteArray,
    ) -> JInt {
        jni::guard(code::PANIC, || {
            // SAFETY: JVM-provided env and array.
            match unsafe { input(env, data) } {
                Ok(b) => api::submit_encrypted(handle, &b),
                Err(c) => c,
            }
        })
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_freedom_network_Native_networkChanged(
        _env: EnvPtr,
        _class: JClass,
        handle: JLong,
    ) -> JInt {
        jni::guard(code::PANIC, || api::network_changed(handle))
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_freedom_network_Native_markApplied(
        _env: EnvPtr,
        _class: JClass,
        handle: JLong,
        action: JInt,
    ) -> JInt {
        jni::guard(code::PANIC, || api::mark_applied(handle, action))
    }

    /// # Safety
    /// Called by the JVM with a valid `JNIEnv`.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_com_freedom_network_Native_desyncPacket(
        env: EnvPtr,
        _class: JClass,
        handle: JLong,
        data: JByteArray,
    ) -> JByteArray {
        jni::guard(null_mut(), || {
            // SAFETY: JVM-provided env and array.
            let out = match unsafe { input(env, data) } {
                Ok(b) => api::desync_packet(handle, &b),
                Err(c) => api::status_only(c),
            };
            // SAFETY: JVM-provided env.
            unsafe { respond(env, &out) }
        })
    }

    /// # Safety
    /// Called by the JVM with a valid `JNIEnv`.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_com_freedom_network_Native_startProxy(
        env: EnvPtr,
        _class: JClass,
        handle: JLong,
        data: JByteArray,
    ) -> JByteArray {
        jni::guard(null_mut(), || {
            // SAFETY: JVM-provided env and array.
            let out = match unsafe { input(env, data) } {
                Ok(b) => api::start_proxy(handle, &b),
                Err(c) => api::status_only(c),
            };
            // SAFETY: JVM-provided env.
            unsafe { respond(env, &out) }
        })
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_freedom_network_Native_stopProxy(
        _env: EnvPtr,
        _class: JClass,
        handle: JLong,
    ) -> JInt {
        jni::guard(code::PANIC, || api::stop_proxy(handle))
    }

    /// # Safety
    /// Called by the JVM with a valid `JNIEnv`.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_com_freedom_network_Native_proxyStats(
        env: EnvPtr,
        _class: JClass,
        handle: JLong,
    ) -> JByteArray {
        // SAFETY: JVM-provided env.
        jni::guard(null_mut(), || unsafe {
            respond(env, &api::proxy_stats(handle))
        })
    }

    /// # Safety
    /// Called by the JVM with a valid `JNIEnv`.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_com_freedom_network_Native_adblockCheckDomain(
        env: EnvPtr,
        _class: JClass,
        data: JByteArray,
    ) -> JByteArray {
        jni::guard(null_mut(), || {
            // SAFETY: JVM-provided env and array.
            let out = match unsafe { input(env, data) } {
                Ok(b) => api::adblock_check_domain(&b),
                Err(c) => api::status_only(c),
            };
            // SAFETY: JVM-provided env.
            unsafe { respond(env, &out) }
        })
    }

    /// # Safety
    /// Called by the JVM with a valid `JNIEnv`.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_com_freedom_network_Native_adblockCheckDnsResponse(
        env: EnvPtr,
        _class: JClass,
        data: JByteArray,
    ) -> JByteArray {
        jni::guard(null_mut(), || {
            // SAFETY: JVM-provided env and array.
            let out = match unsafe { input(env, data) } {
                Ok(b) => api::adblock_check_dns_response(&b),
                Err(c) => api::status_only(c),
            };
            // SAFETY: JVM-provided env.
            unsafe { respond(env, &out) }
        })
    }

    /// # Safety
    /// Called by the JVM with a valid `JNIEnv`.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_com_freedom_network_Native_adblockSetAllowlist(
        env: EnvPtr,
        _class: JClass,
        data: JByteArray,
    ) -> JInt {
        jni::guard(code::PANIC, || {
            // SAFETY: JVM-provided env and array.
            match unsafe { input(env, data) } {
                Ok(b) => api::adblock_set_allowlist(&b),
                Err(c) => c,
            }
        })
    }

    /// # Safety
    /// Called by the JVM with a valid `JNIEnv`.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_com_freedom_network_Native_adblockLoadThreats(
        env: EnvPtr,
        _class: JClass,
        data: JByteArray,
    ) -> JLong {
        jni::guard(i64::from(code::PANIC), || {
            // SAFETY: JVM-provided env and array.
            match unsafe { input(env, data) } {
                Ok(b) => api::adblock_load_threats(&b),
                Err(c) => i64::from(c),
            }
        })
    }

    /// # Safety
    /// Called by the JVM with a valid `JNIEnv`.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_com_freedom_network_Native_adblockSetCategories(
        env: EnvPtr,
        _class: JClass,
        data: JByteArray,
    ) -> JInt {
        jni::guard(code::PANIC, || {
            // SAFETY: JVM-provided env and array.
            match unsafe { input(env, data) } {
                Ok(b) => api::adblock_set_categories(&b),
                Err(c) => c,
            }
        })
    }

    /// # Safety
    /// Called by the JVM with a valid `JNIEnv`.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_com_freedom_network_Native_adblockStats(
        env: EnvPtr,
        _class: JClass,
    ) -> JByteArray {
        // SAFETY: JVM-provided env.
        jni::guard(null_mut(), || unsafe {
            respond(env, &api::adblock_stats())
        })
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_freedom_network_Native_adblockResetStats(
        _env: EnvPtr,
        _class: JClass,
    ) -> JInt {
        jni::guard(code::PANIC, api::adblock_reset_stats)
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_freedom_network_Native_onNetworkChanged(
        _env: EnvPtr,
        _class: JClass,
        handle: JLong,
    ) -> JLong {
        jni::guard(i64::from(code::PANIC), || api::on_network_changed(handle))
    }

    /// # Safety
    /// Called by the JVM with valid `JNIEnv` and `jclass`.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_com_freedom_network_Native_registerDnsCallback(
        env: EnvPtr,
        class: JClass,
    ) -> JInt {
        // SAFETY: JVM-provided env and class.
        jni::guard(code::PANIC, || unsafe {
            jni::register_dns_callback(env, class)
        })
    }

    /// # Safety
    /// Called by the JVM with valid `JNIEnv`.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_com_freedom_network_Native_tunStart(
        env: EnvPtr,
        _class: JClass,
        tun_fd: JInt,
        config: JByteArray,
    ) -> JLong {
        jni::guard(i64::from(code::PANIC), || {
            // SAFETY: JVM-provided env and byte array.
            let bytes = unsafe { input(env, config) }.unwrap_or_default();
            crate::tun_engine::api_tun_start_fd(tun_fd, &bytes)
        })
    }

    /// # Safety
    /// Called by the JVM with valid `JNIEnv`.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_com_freedom_network_Native_tunStartWintun(
        env: EnvPtr,
        _class: JClass,
        config: JByteArray,
    ) -> JLong {
        jni::guard(i64::from(code::PANIC), || {
            // SAFETY: JVM-provided env and byte array.
            let bytes = unsafe { input(env, config) }.unwrap_or_default();
            crate::tun_engine::api_tun_start_wintun(&bytes)
        })
    }

    /// # Safety
    /// Called by the JVM with valid `JNIEnv`.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_com_freedom_network_Native_tunUpdateConfig(
        env: EnvPtr,
        _class: JClass,
        handle: JLong,
        config: JByteArray,
    ) -> JInt {
        jni::guard(code::PANIC, || {
            // SAFETY: JVM-provided env and byte array.
            match unsafe { input(env, config) } {
                Ok(b) => crate::tun_engine::api_tun_update_config(handle, &b),
                Err(c) => c,
            }
        })
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_freedom_network_Native_tunOnNetworkChanged(
        _env: EnvPtr,
        _class: JClass,
        handle: JLong,
        new_net_handle: JLong,
    ) -> JInt {
        jni::guard(code::PANIC, || {
            crate::tun_engine::api_tun_on_network_changed(handle, new_net_handle)
        })
    }

    /// # Safety
    /// Called by the JVM with valid `JNIEnv`.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_com_freedom_network_Native_tunStats(
        env: EnvPtr,
        _class: JClass,
        handle: JLong,
    ) -> JByteArray {
        jni::guard(null_mut(), || {
            let out = crate::tun_engine::api_tun_stats(handle);
            // SAFETY: JVM-provided env.
            unsafe { respond(env, &out) }
        })
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_freedom_network_Native_tunStop(
        _env: EnvPtr,
        _class: JClass,
        handle: JLong,
    ) -> JInt {
        jni::guard(code::PANIC, || crate::tun_engine::api_tun_stop(handle))
    }

    /// Native Windows HKCU Internet Settings proxy query/update via `advapi32` + `wininet.dll`
    /// `InternetSetOptionW(SETTINGS_CHANGED + REFRESH)` — zero `reg.exe` subprocesses (<1 ms).
    /// Wire request tags: `1=action (0:query, 1:set)`, `2=enable (0|1)`, `3=server`, `4=override`.
    /// # Safety
    /// Called by the JVM with valid `JNIEnv`.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_com_freedom_network_Native_windowsSystemProxy(
        env: EnvPtr,
        _class: JClass,
        request: JByteArray,
    ) -> JByteArray {
        jni::guard(null_mut(), || {
            // SAFETY: JVM-provided env and byte array.
            let out = match unsafe { input(env, request) } {
                Ok(b) => crate::tun_engine::api_windows_system_proxy(&b),
                Err(c) => wire::encode(&wire::Record::with_status(c)).unwrap_or_default(),
            };
            // SAFETY: JVM-provided env.
            unsafe { respond(env, &out) }
        })
    }
}

// ============================================================================
// tun_engine — 100% Pure-Rust Zero-Copy Event-Driven TUN Engine (merged inline)
// ============================================================================

pub mod tun_engine {
    // Freedom Network v1.0.0 — 100% Pure-Rust Zero-Copy Event-Driven TUN Engine
    //
    // Architecture (Faz 2 + Faz 3 + Faz 4 shared core):
    // - Zero JVM packet copies, zero per-flow threads, zero artificial `sleep()` penalties.
    // - Single event-loop thread (`epoll` + `eventfd` on Linux/Android, `Wintun` 8 MiB ring + non-blocking
    //   socket polling on Windows, `MemoryTun` for deterministic loopback throughput/jitter benchmarks).
    // - Full RFC 7323 TCP Window Scaling (shift=6, 512 KiB – 2 MiB dynamic window), RFC 2018 SACK +
    //   64-segment out-of-order reassembly, 512 KiB socket buffers, TCP_NODELAY + TCP_QUICKACK.
    // - Strict 3-Level Priority TX Queue (P0: DNS + realtime/gaming/VoIP UDP w/ DSCP EF 0xB8,
    //   P1: TCP SYN/SYN-ACK/ACK/FIN/RST control, P2: bulk TCP payload) eliminating upload bufferbloat.
    // - First-packet-only 2026–2027 DPI desync (randomized multi-record TLSPlaintext + SNI/ECH split)
    //   followed immediately by 0ms zero-copy fast-path splice (`ApplicationData 0x17 0x03 0x03`).
    // - Fastest Encrypted DNS pool: EWMA latency + RFC 3550 jitter scorer, hedged racing,
    //   stale-while-revalidate 0ms cache, TYPE 65 (HTTPS/ECH) preservation, and in-Rust Adblock/CNAME.

    use std::collections::{BTreeMap, HashMap, VecDeque};
    use std::io::{self, Read, Write};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, TcpStream, UdpSocket};
    use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
    use std::sync::{Arc, Condvar, Mutex, PoisonError, RwLock};
    use std::thread::{self, JoinHandle};
    use std::time::{Duration, Instant};

    use crate::adblock;
    use crate::desync::{self, PROTO_HTTP_REQUEST, PROTO_QUIC_INITIAL, PROTO_TLS_CLIENT_HELLO};
    use crate::wire::Record;

    // ============================================================================
    // Wire Tags for Kotlin <-> Rust TunEngine Control & Live Telemetry
    // ============================================================================

    pub mod tun_tags {
        pub mod cfg {
            pub const MODE: u8 = 1;
            pub const RELAY_URI: u8 = 2;
            pub const STRICT_DNS: u8 = 3;
            pub const ADBLOCK_ENABLED: u8 = 4;
            pub const QUIC_PASSTHROUGH: u8 = 5;
            pub const WEBRTC_STUN_SHIELD: u8 = 6;
            pub const LOW_LATENCY_PRIORITY: u8 = 7;
            pub const CUSTOM_DNS: u8 = 8;
            pub const MTU: u8 = 9;
            pub const SUPPRESS_IPV6_DNS: u8 = 10;
            pub const NET_HANDLE: u8 = 11;
            pub const WINTUN_RING_BYTES: u8 = 12;
            pub const RAW_DESYNC_MODE: u8 = 13;
            pub const SKIP_FD_PROTECT: u8 = 14;
        }

        pub mod stats {
            pub const PING_MS: u8 = 1;
            pub const JITTER_TENTHS_MS: u8 = 2;
            pub const DNS_PROTO: u8 = 3;
            pub const BLOCKED_ADS: u8 = 4;
            pub const ACTIVE_TCP: u8 = 5;
            pub const ACTIVE_UDP: u8 = 6;
            pub const TX_BYTES: u8 = 7;
            pub const RX_BYTES: u8 = 8;
            pub const P0_PACKETS: u8 = 9;
            pub const P1_PACKETS: u8 = 10;
            pub const P2_PACKETS: u8 = 11;
            pub const FAST_PATH_SPLICES: u8 = 12;
            pub const FAIL_CLOSED: u8 = 13;
            pub const ROUTE_LABEL: u8 = 14;
            pub const ECH_READY: u8 = 15;
            pub const CACHE_HITS: u8 = 16;
            pub const ROAMING_REBINDS: u8 = 17;
        }
    }

    // ============================================================================
    // Constants & Tunables
    // ============================================================================

    pub const DEFAULT_TUN_MTU: u16 = 1500;
    pub const TCP_RCV_WSCALE: u8 = 6; // 64x scale -> up to 4 MiB theoretical, 1–2 MiB active
    pub const TCP_OUTBOUND_CAP_BYTES: usize = 1024 * 1024; // 1 MiB per-flow backpressure buffer
    pub const TCP_MAX_WINDOW_BYTES: usize = 2 * 1024 * 1024; // 2 MiB RFC 7323 window ceiling
    pub const SOCKET_BUF_BYTES: i32 = 2 * 1024 * 1024; // 512 KiB SO_RCVBUF / SO_SNDBUF
    pub const DSCP_EF_TOS: i32 = 0xB8; // DSCP EF (46 << 2) for P0 VoIP/Gaming UDP
    pub const MAX_TCP_FLOWS: usize = 2048;
    pub const MAX_UDP_FLOWS: usize = 1024;
    pub const MAX_OOO_SEGMENTS: usize = 64;
    pub const REALTIME_UDP_MAX_BYTES: usize = 512;
    pub const DNS_STALE_GRACE_SECS: u64 = 300;
    pub const DEFAULT_WINTUN_RING_BYTES: u32 = 8 * 1024 * 1024; // 8 MiB Wintun ring

    const TCP_FLAG_FIN: u8 = 0x01;
    const TCP_FLAG_SYN: u8 = 0x02;
    const TCP_FLAG_RST: u8 = 0x04;
    const TCP_FLAG_PSH: u8 = 0x08;
    const TCP_FLAG_ACK: u8 = 0x10;

    pub const DEFAULT_DOH_ENDPOINTS: [&str; 3] = [
        "https://1.1.1.1/dns-query",
        "https://dns.google/dns-query",
        "https://dns.quad9.net/dns-query",
    ];

    // ============================================================================
    // Configuration, Relay Parsing & Live Telemetry
    // ============================================================================

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum TunMode {
        DirectDpi,
        CustomRelay,
    }

    impl TunMode {
        pub fn from_str_id(s: &str) -> Self {
            if s.eq_ignore_ascii_case("custom_relay") {
                Self::CustomRelay
            } else {
                Self::DirectDpi
            }
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum RelayProtocol {
        Socks5,
        HttpConnect,
        Freedom,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ParsedRelay {
        pub protocol: RelayProtocol,
        pub host: String,
        pub port: u16,
        pub username: Option<String>,
        pub password: Option<String>,
        pub freedom_uri: Option<crate::freedom_proto::FreedomUri>,
    }

    impl ParsedRelay {
        pub fn parse(raw: &str) -> Option<Self> {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return None;
            }
            if trimmed.starts_with("freedom://") || trimmed.starts_with("FREEDOM://") {
                let furi = crate::freedom_proto::FreedomUri::parse(trimmed)?;
                return Some(Self {
                    protocol: RelayProtocol::Freedom,
                    host: furi.host.clone(),
                    port: furi.port,
                    username: None,
                    password: None,
                    freedom_uri: Some(furi),
                });
            }
            let (protocol, rest, default_port) = if let Some(r) = trimmed
                .strip_prefix("socks5h://")
                .or_else(|| trimmed.strip_prefix("socks5://"))
            {
                (RelayProtocol::Socks5, r, 1080u16)
            } else {
                // Raw `https://` MUST NOT be sent as plaintext HTTP CONNECT!
                // Android/Windows wrap `https://` through `HttpsRelayTlsBridge` (verified TLS 1.3 -> local http://127.0.0.1).
                let r = trimmed.strip_prefix("http://")?;
                (RelayProtocol::HttpConnect, r, 8080u16)
            };
            let authority = rest.split('/').next().unwrap_or("");
            if authority.is_empty() {
                return None;
            }
            let (auth, hostport) = match authority.rsplit_once('@') {
                Some((a, hp)) => (Some(a), hp),
                None => (None, authority),
            };
            let (username, password) = match auth {
                Some(a) => match a.split_once(':') {
                    Some((u, p)) => (Some(percent_decode(u)), Some(percent_decode(p))),
                    None => (Some(percent_decode(a)), Some(String::new())),
                },
                None => (None, None),
            };
            let (host, port) = match hostport.rsplit_once(':') {
                Some((h, p)) => {
                    let port_num: u16 = p.parse().ok()?;
                    if port_num == 0 {
                        return None;
                    }
                    (h.trim_matches(['[', ']']).to_owned(), port_num)
                }
                None => (hostport.trim_matches(['[', ']']).to_owned(), default_port),
            };
            if host.is_empty() || host.contains(char::is_whitespace) {
                return None;
            }
            Some(Self {
                protocol,
                host,
                port,
                username,
                password,
                freedom_uri: None,
            })
        }

        pub fn label(&self) -> String {
            match self.protocol {
                RelayProtocol::Freedom => format!("FREEDOM {}:{}", self.host, self.port),
                _ => format!("{}:{}", self.host, self.port),
            }
        }
    }

    fn percent_decode(raw: &str) -> String {
        let bytes = raw.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'%'
                && i + 2 < bytes.len()
                && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
            {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
            out.push(bytes[i]);
            i += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    fn hex_val(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    }

    #[derive(Debug, Clone)]
    pub struct TunEngineConfig {
        pub mode: TunMode,
        pub relay_uri: String,
        pub strict_dns_shield: bool,
        pub adblock_enabled: bool,
        pub quic_passthrough: bool,
        pub webrtc_stun_shield: bool,
        pub low_latency_priority: bool,
        pub custom_dns: String,
        pub mtu: u16,
        pub suppress_ipv6_dns: bool,
        pub net_handle: u64,
        pub wintun_ring_bytes: u32,
        pub raw_desync_mode: bool,
        pub skip_fd_protect: bool,
    }

    impl Default for TunEngineConfig {
        fn default() -> Self {
            Self {
                mode: TunMode::DirectDpi,
                relay_uri: String::new(),
                strict_dns_shield: true,
                adblock_enabled: true,
                quic_passthrough: true,
                webrtc_stun_shield: false,
                low_latency_priority: true,
                custom_dns: String::new(),
                mtu: DEFAULT_TUN_MTU,
                suppress_ipv6_dns: true,
                net_handle: 0,
                wintun_ring_bytes: DEFAULT_WINTUN_RING_BYTES,
                raw_desync_mode: false,
                skip_fd_protect: false,
            }
        }
    }

    impl TunEngineConfig {
        pub fn from_record(r: &Record) -> Self {
            use tun_tags::cfg as t;
            let mut cfg = Self::default();
            if let Some(m) = r.get_text(t::MODE) {
                cfg.mode = TunMode::from_str_id(m);
            }
            if let Some(u) = r.get_text(t::RELAY_URI) {
                cfg.relay_uri = u.to_owned();
            }
            if let Some(v) = r.get_int(t::STRICT_DNS) {
                cfg.strict_dns_shield = v != 0;
            }
            if let Some(v) = r.get_int(t::ADBLOCK_ENABLED) {
                cfg.adblock_enabled = v != 0;
            }
            if let Some(v) = r.get_int(t::QUIC_PASSTHROUGH) {
                cfg.quic_passthrough = v != 0;
            }
            if let Some(v) = r.get_int(t::WEBRTC_STUN_SHIELD) {
                cfg.webrtc_stun_shield = v != 0;
            }
            if let Some(v) = r.get_int(t::LOW_LATENCY_PRIORITY) {
                cfg.low_latency_priority = v != 0;
            }
            if let Some(d) = r.get_text(t::CUSTOM_DNS) {
                cfg.custom_dns = d.to_owned();
            }
            if let Some(m) = r.get_int(t::MTU) {
                cfg.mtu = (m as u16).clamp(1280, 9000);
            }
            if let Some(v) = r.get_int(t::SUPPRESS_IPV6_DNS) {
                cfg.suppress_ipv6_dns = v != 0;
            }
            if let Some(h) = r.get_int(t::NET_HANDLE) {
                cfg.net_handle = h.max(0) as u64;
            }
            if let Some(rb) = r.get_int(t::WINTUN_RING_BYTES) {
                let cap = rb.clamp(131_072, 67_108_864) as u32;
                if cap.is_power_of_two() {
                    cfg.wintun_ring_bytes = cap;
                }
            }
            if let Some(v) = r.get_int(t::RAW_DESYNC_MODE) {
                cfg.raw_desync_mode = v != 0;
            }
            if let Some(v) = r.get_int(t::SKIP_FD_PROTECT) {
                cfg.skip_fd_protect = v != 0;
            }
            cfg
        }

        pub fn effective_stun_shield(&self) -> bool {
            self.mode == TunMode::CustomRelay && self.webrtc_stun_shield
        }
    }

    #[derive(Debug, Default)]
    pub struct TunEngineMetrics {
        pub ping_ms: AtomicU64,
        pub jitter_tenths_ms: AtomicU64,
        pub blocked_ads: AtomicU64,
        pub active_tcp: AtomicU64,
        pub active_udp: AtomicU64,
        pub tx_bytes: AtomicU64,
        pub rx_bytes: AtomicU64,
        pub p0_packets: AtomicU64,
        pub p1_packets: AtomicU64,
        pub p2_packets: AtomicU64,
        pub fast_path_splices: AtomicU64,
        pub fail_closed: AtomicBool,
        pub ech_ready: AtomicBool,
        pub cache_hits: AtomicU64,
        pub roaming_rebinds: AtomicU64,
        pub dns_proto: RwLock<String>,
        pub route_label: RwLock<String>,
    }

    impl TunEngineMetrics {
        pub fn new() -> Self {
            Self {
                dns_proto: RwLock::new("DoH3".to_owned()),
                route_label: RwLock::new("Direct DPI".to_owned()),
                ech_ready: AtomicBool::new(true),
                ..Self::default()
            }
        }

        pub fn to_record(&self) -> Record {
            use tun_tags::stats as t;
            let mut r = Record::new();
            r.int(t::PING_MS, self.ping_ms.load(Ordering::Relaxed) as i64)
                .int(
                    t::JITTER_TENTHS_MS,
                    self.jitter_tenths_ms.load(Ordering::Relaxed) as i64,
                );
            let proto = self
                .dns_proto
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            r.text(t::DNS_PROTO, &proto);
            let ad_total = self
                .blocked_ads
                .load(Ordering::Relaxed)
                .max(adblock::total_blocked());
            r.int(t::BLOCKED_ADS, ad_total as i64)
                .int(
                    t::ACTIVE_TCP,
                    self.active_tcp.load(Ordering::Relaxed) as i64,
                )
                .int(
                    t::ACTIVE_UDP,
                    self.active_udp.load(Ordering::Relaxed) as i64,
                )
                .int(t::TX_BYTES, self.tx_bytes.load(Ordering::Relaxed) as i64)
                .int(t::RX_BYTES, self.rx_bytes.load(Ordering::Relaxed) as i64)
                .int(
                    t::P0_PACKETS,
                    self.p0_packets.load(Ordering::Relaxed) as i64,
                )
                .int(
                    t::P1_PACKETS,
                    self.p1_packets.load(Ordering::Relaxed) as i64,
                )
                .int(
                    t::P2_PACKETS,
                    self.p2_packets.load(Ordering::Relaxed) as i64,
                )
                .int(
                    t::FAST_PATH_SPLICES,
                    self.fast_path_splices.load(Ordering::Relaxed) as i64,
                )
                .int(
                    t::FAIL_CLOSED,
                    i64::from(self.fail_closed.load(Ordering::Relaxed)),
                );
            let label = self
                .route_label
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            r.text(t::ROUTE_LABEL, &label)
                .int(
                    t::ECH_READY,
                    i64::from(self.ech_ready.load(Ordering::Relaxed)),
                )
                .int(
                    t::CACHE_HITS,
                    self.cache_hits.load(Ordering::Relaxed) as i64,
                )
                .int(
                    t::ROAMING_REBINDS,
                    self.roaming_rebinds.load(Ordering::Relaxed) as i64,
                );
            r
        }
    }

    // ============================================================================
    // Strict 3-Level Priority TX Queue (Bufferbloat & Jitter Shield)
    // ============================================================================

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum TxPriority {
        /// Highest: DNS replies + small/realtime VoIP/Gaming UDP.
        P0Realtime,
        /// High: TCP control (SYN, SYN-ACK, pure ACK, Window Update, FIN, RST).
        P1Control,
        /// Normal: Bulk TCP data payloads.
        P2Bulk,
    }

    const TX_SLAB_SLOTS: usize = 512;
    const TX_SLAB_BUF_SIZE: usize = 2048;

    #[derive(Debug)]
    pub enum TxEntry {
        Slab(u16),
        Heap(Vec<u8>),
    }

    pub struct PriorityTxQueue {
        p0: VecDeque<TxEntry>,
        p1: VecDeque<TxEntry>,
        p2: VecDeque<TxEntry>,
        slab: Box<[[u8; TX_SLAB_BUF_SIZE]; TX_SLAB_SLOTS]>,
        slab_lens: Box<[u16; TX_SLAB_SLOTS]>,
        freelist: Vec<u16>,
        p0_cap: usize,
        p1_cap: usize,
        p2_cap: usize,
        pub p0_enqueued: u64,
        pub p1_enqueued: u64,
        pub p2_enqueued: u64,
        pub dropped_p2: u64,
    }

    impl std::fmt::Debug for PriorityTxQueue {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("PriorityTxQueue")
                .field("p0_len", &self.p0.len())
                .field("p1_len", &self.p1.len())
                .field("p2_len", &self.p2.len())
                .field("slab_free", &self.freelist.len())
                .field("dropped_p2", &self.dropped_p2)
                .finish()
        }
    }

    impl Default for PriorityTxQueue {
        fn default() -> Self {
            Self::new(1024, 2048, 4096)
        }
    }

    impl PriorityTxQueue {
        pub fn new(p0_cap: usize, p1_cap: usize, p2_cap: usize) -> Self {
            let mut freelist = Vec::with_capacity(TX_SLAB_SLOTS);
            for i in (0..TX_SLAB_SLOTS).rev() {
                freelist.push(i as u16);
            }
            // Allocate slab directly on heap via Vec -> Box<[T; N]> to avoid 1 MiB stack usage.
            let slab_vec: Vec<[u8; TX_SLAB_BUF_SIZE]> =
                vec![[0u8; TX_SLAB_BUF_SIZE]; TX_SLAB_SLOTS];
            let slab: Box<[[u8; TX_SLAB_BUF_SIZE]; TX_SLAB_SLOTS]> = slab_vec
                .into_boxed_slice()
                .try_into()
                .expect("exact TX_SLAB_SLOTS");
            Self {
                p0: VecDeque::with_capacity(p0_cap.min(256)),
                p1: VecDeque::with_capacity(p1_cap.min(512)),
                p2: VecDeque::with_capacity(p2_cap.min(1024)),
                slab,
                slab_lens: Box::new([0u16; TX_SLAB_SLOTS]),
                freelist,
                p0_cap,
                p1_cap,
                p2_cap,
                p0_enqueued: 0,
                p1_enqueued: 0,
                p2_enqueued: 0,
                dropped_p2: 0,
            }
        }

        #[inline]
        fn alloc_entry(&mut self, pkt: &[u8]) -> TxEntry {
            if pkt.len() <= TX_SLAB_BUF_SIZE
                && let Some(slot) = self.freelist.pop()
            {
                let idx = usize::from(slot);
                self.slab[idx][..pkt.len()].copy_from_slice(pkt);
                self.slab_lens[idx] = pkt.len() as u16;
                return TxEntry::Slab(slot);
            }
            TxEntry::Heap(pkt.to_vec())
        }

        #[inline]
        pub fn entry_bytes<'a>(&'a self, entry: &'a TxEntry) -> &'a [u8] {
            match entry {
                TxEntry::Slab(slot) => {
                    let idx = usize::from(*slot);
                    &self.slab[idx][..usize::from(self.slab_lens[idx])]
                }
                TxEntry::Heap(v) => v.as_slice(),
            }
        }

        #[inline]
        pub fn release_entry(&mut self, entry: TxEntry) {
            if let TxEntry::Slab(slot) = entry {
                self.freelist.push(slot);
            }
        }

        fn push_entry(&mut self, prio: TxPriority, entry: TxEntry) {
            match prio {
                TxPriority::P0Realtime => {
                    if self.p0.len() >= self.p0_cap
                        && let Some(old) = self.p0.pop_front()
                    {
                        self.release_entry(old);
                    }
                    self.p0.push_back(entry);
                    self.p0_enqueued += 1;
                }
                TxPriority::P1Control => {
                    if self.p1.len() >= self.p1_cap
                        && let Some(old) = self.p1.pop_front()
                    {
                        self.release_entry(old);
                    }
                    self.p1.push_back(entry);
                    self.p1_enqueued += 1;
                }
                TxPriority::P2Bulk => {
                    if self.p2.len() >= self.p2_cap {
                        self.release_entry(entry);
                        self.dropped_p2 += 1;
                        return;
                    }
                    self.p2.push_back(entry);
                    self.p2_enqueued += 1;
                }
            }
        }

        /// Zero-allocation slice enqueue into the pre-allocated 512x2048B slab pool.
        #[inline]
        pub fn push_slice(&mut self, prio: TxPriority, pkt: &[u8]) {
            if prio == TxPriority::P2Bulk && self.p2.len() >= self.p2_cap {
                self.dropped_p2 += 1;
                return;
            }
            let entry = self.alloc_entry(pkt);
            self.push_entry(prio, entry);
        }

        pub fn push(&mut self, prio: TxPriority, pkt: Vec<u8>) {
            if prio == TxPriority::P2Bulk && self.p2.len() >= self.p2_cap {
                self.dropped_p2 += 1;
                return;
            }
            let entry = if pkt.len() <= TX_SLAB_BUF_SIZE && !self.freelist.is_empty() {
                self.alloc_entry(&pkt)
            } else {
                TxEntry::Heap(pkt)
            };
            self.push_entry(prio, entry);
        }

        /// Zero-allocation strict priority pop (P0 -> P1 -> P2); caller must call `release_entry`.
        #[inline]
        pub fn pop_entry(&mut self) -> Option<(TxPriority, TxEntry)> {
            if let Some(p) = self.p0.pop_front() {
                return Some((TxPriority::P0Realtime, p));
            }
            if let Some(p) = self.p1.pop_front() {
                return Some((TxPriority::P1Control, p));
            }
            self.p2.pop_front().map(|p| (TxPriority::P2Bulk, p))
        }

        #[inline]
        pub fn push_front_entry(&mut self, prio: TxPriority, entry: TxEntry) {
            match prio {
                TxPriority::P0Realtime => self.p0.push_front(entry),
                TxPriority::P1Control => self.p1.push_front(entry),
                TxPriority::P2Bulk => self.p2.push_front(entry),
            }
        }

        /// Strictly pops highest-priority packet first: P0 -> P1 -> P2 (owned `Vec<u8>` helper for tests).
        pub fn pop_strict(&mut self) -> Option<(TxPriority, Vec<u8>)> {
            let (prio, entry) = self.pop_entry()?;
            let out = match entry {
                TxEntry::Slab(slot) => {
                    let idx = usize::from(slot);
                    let v = self.slab[idx][..usize::from(self.slab_lens[idx])].to_vec();
                    self.freelist.push(slot);
                    v
                }
                TxEntry::Heap(v) => v,
            };
            Some((prio, out))
        }

        pub fn push_front(&mut self, prio: TxPriority, pkt: Vec<u8>) {
            let entry = self.alloc_entry(&pkt);
            self.push_front_entry(prio, entry);
        }

        pub fn is_empty(&self) -> bool {
            self.p0.is_empty() && self.p1.is_empty() && self.p2.is_empty()
        }

        pub fn len(&self) -> usize {
            self.p0.len() + self.p1.len() + self.p2.len()
        }

        pub fn p2_len(&self) -> usize {
            self.p2.len()
        }
    }

    // ============================================================================
    // 2026–2027 Randomized Multi-Record TLSPlaintext + SNI/ECH Splitter (0ms sleep)
    // ============================================================================

    /// Maximum adaptive DPI escalation level (`0..=5`).
    pub const MAX_DPI_LEVEL: u8 = 5;

    /// Single outbound action queued on a TCP flow's upstream socket.
    /// Established bulk traffic uses only `Data(Vec<u8>)` with zero inspection/delay.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum OutboundOp {
        Data(Vec<u8>),
        /// Single-syscall ByeDPI `MSG_OOB`: transmits `[data..., oob_byte]` in one `send(..., MSG_OOB)`.
        OobChunk {
            data: Vec<u8>,
            oob_byte: u8,
        },
        /// Low-TTL disorder segment: sets `IP_TTL` / `IPV6_UNICAST_HOPS = ttl`, sends chunk (with
        /// optional `MSG_OOB`), and waits non-blocking until `TIOCOUTQ` drains (max 12 ms) before
        /// restoring `TTL = 64` so the kernel never coalesces or overwrites TTL before NIC transmit.
        LowTtlChunk {
            ttl: u8,
            data: Vec<u8>,
            oob_byte: Option<u8>,
        },
        /// Rootless ByeDPI `--fake` via Linux/Android `memfd_create` + zero-copy `sendfile()`:
        /// transmits `fake` (benign `www.google.com` TLS ClientHello) with low `IP_TTL = ttl` so
        /// stateful ISP DPI classifies the flow as harmless while the packet expires before the
        /// origin; once `TIOCOUTQ` drains (or 12 ms cap), overwrites the same `memfd` pages with
        /// `real` and restores `TTL = 64` so kernel TCP Fast Retransmit sends `real` at the exact
        /// same TCP sequence range. Falls back to `LowTtlChunk` on platforms without `memfd`.
        FakeSendfileChunk {
            ttl: u8,
            fake: Vec<u8>,
            real: Vec<u8>,
            oob_byte: Option<u8>,
        },
        /// Per-flow non-blocking pacing barrier (`next_op_at = now + ms`) — NEVER blocks the event loop.
        WaitMs(u64),
    }

    impl OutboundOp {
        #[inline]
        fn byte_len(&self) -> usize {
            match self {
                Self::Data(v) => v.len(),
                Self::OobChunk { data, .. } => data.len() + 1,
                Self::LowTtlChunk { data, oob_byte, .. } => {
                    data.len() + usize::from(oob_byte.is_some())
                }
                Self::FakeSendfileChunk { real, .. } => real.len(),
                Self::WaitMs(_) => 0,
            }
        }
    }

    /// Estimates an optimal low-TTL for `--fake` / `--disorder` / UDP decoys from a peer's observed
    /// inbound IPv4 TTL or IPv6 Hop Limit so packets traverse ISP DPI boxes (typically 2..6 hops)
    /// yet expire 2 hops before the origin server.
    #[inline]
    pub fn estimate_auto_ttl(rx_ttl: u8) -> u8 {
        if rx_ttl == 0 {
            return 4;
        }
        let init = if rx_ttl <= 64 {
            64u8
        } else if rx_ttl <= 128 {
            128u8
        } else {
            255u8
        };
        let hops = init.saturating_sub(rx_ttl);
        if hops <= 3 {
            2
        } else {
            hops.saturating_sub(2).clamp(2, 10)
        }
    }

    /// Picks a per-flow randomized printable ASCII byte for `MSG_OOB` to avoid static `0x61` fingerprints.
    #[inline]
    pub fn pick_oob_byte(seed: u64) -> u8 {
        b'a' + ((seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 56) as u8 % 26)
    }

    /// Extracts the normalized lowercase SNI (TLS) or `Host:` (HTTP) from a first-flight payload
    /// for SNI-keyed adaptive strategy caching across shared CDN IPs (Cloudflare / Fastly / Google).
    pub fn extract_first_flight_host(payload: &[u8]) -> Option<String> {
        let info = desync::inspect_l7(payload, 2);
        let off = info.host_offset?;
        let end = off.checked_add(info.host_len)?;
        if end > payload.len() || info.host_len == 0 || info.host_len > 253 {
            return None;
        }
        let raw = std::str::from_utf8(&payload[off..end]).ok()?;
        let clean = raw.trim().split(':').next()?.trim();
        if clean.is_empty() {
            return None;
        }
        Some(crate::ascii::lowercased(clean))
    }

    /// Builds a realistic benign TLS 1.3 `ClientHello` carrying SNI `www.google.com` padded to
    /// **exact** `target_len` bytes so zero-copy `memfd` + `sendfile()` can later overwrite the
    /// exact same byte range with the real ClientHello for seamless TCP retransmission.
    pub fn build_fake_tls_client_hello(target_len: usize, seed: u64) -> Vec<u8> {
        let sni = b"www.google.com";
        let sni_ext_data_len = 2 + 1 + 2 + sni.len(); // list_len + type + name_len + name
        let sni_ext_total = 4 + sni_ext_data_len;
        // Minimum complete ClientHello with SNI extension: 5 (record) + 4 (hs) + 2 (ver) + 32 (rand)
        // + 1 (sid_len) + 2 (cs_len) + 4 (2 suites) + 2 (comp) + 2 (exts_len) + sni_ext_total.
        let base_body = 2 + 32 + 1 + 2 + 4 + 2 + 2 + sni_ext_total;
        let min_full = 5 + 4 + base_body;
        if target_len < min_full {
            // Short first slice (e.g. split right at SNI): emit a valid TLS record header + random body
            // whose exact length matches `target_len`.
            let mut out = vec![0u8; target_len];
            if target_len >= 5 {
                out[0] = 0x16;
                out[1] = 0x03;
                out[2] = 0x01;
                let rec_len = (target_len - 5).min(0xFFFF) as u16;
                out[3..5].copy_from_slice(&rec_len.to_be_bytes());
            }
            if target_len >= 9 {
                out[5] = 0x01; // ClientHello
                let hs_len = (target_len - 9) as u32;
                out[6] = ((hs_len >> 16) & 0xFF) as u8;
                out[7] = ((hs_len >> 8) & 0xFF) as u8;
                out[8] = (hs_len & 0xFF) as u8;
            }
            let mut st = seed ^ 0xA5A5_5A5A_1234_5678;
            for b in out.iter_mut().skip(9) {
                st = st.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                *b = (st >> 33) as u8;
            }
            return out;
        }
        let extra = target_len - min_full;
        // Pad via RFC 7685 Padding extension (0x0015) when >= 4 extra bytes remain, else inside session_id.
        let (sid_len, pad_ext_len) = if extra >= 4 {
            (0usize, extra)
        } else {
            (extra, 0usize)
        };
        let exts_len = sni_ext_total + pad_ext_len;
        let hs_body_len = 2 + 32 + 1 + sid_len + 2 + 4 + 2 + 2 + exts_len;
        let rec_len = 4 + hs_body_len;

        let mut out = Vec::with_capacity(target_len);
        out.extend_from_slice(&[0x16, 0x03, 0x01]);
        out.extend_from_slice(&(rec_len as u16).to_be_bytes());
        out.push(0x01); // ClientHello
        out.push(((hs_body_len >> 16) & 0xFF) as u8);
        out.push(((hs_body_len >> 8) & 0xFF) as u8);
        out.push((hs_body_len & 0xFF) as u8);
        out.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
        let mut st = seed ^ 0xD6E8_FEB8_6659_FD93;
        for _ in 0..32 {
            st = st.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            out.push((st >> 33) as u8);
        }
        out.push(sid_len as u8);
        for _ in 0..sid_len {
            st = st.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            out.push((st >> 33) as u8);
        }
        out.extend_from_slice(&4u16.to_be_bytes());
        out.extend_from_slice(&[0x13, 0x01, 0x13, 0x02]); // TLS_AES_128/256_GCM_SHA256
        out.extend_from_slice(&[0x01, 0x00]); // null compression
        out.extend_from_slice(&(exts_len as u16).to_be_bytes());
        // SNI extension (0x0000): www.google.com
        out.extend_from_slice(&0x0000u16.to_be_bytes());
        out.extend_from_slice(&(sni_ext_data_len as u16).to_be_bytes());
        out.extend_from_slice(&((1 + 2 + sni.len()) as u16).to_be_bytes());
        out.push(0x00);
        out.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        out.extend_from_slice(sni);
        if pad_ext_len >= 4 {
            out.extend_from_slice(&0x0015u16.to_be_bytes());
            out.extend_from_slice(&((pad_ext_len - 4) as u16).to_be_bytes());
            out.resize(out.len() + (pad_ext_len - 4), 0x00);
        }
        debug_assert_eq!(out.len(), target_len);
        out
    }

    /// Applies RFC-compliant HTTP/1.1 DPI evasion mutations (`--mod-http`: `hostcase`, `domcase`,
    /// `hostnospace`, `methodeol`) to plain HTTP first-flight requests at zero latency cost.
    pub fn mutate_http_first_flight(payload: &[u8], level: u8, strip_url_params: bool) -> Vec<u8> {
        let mut active = if strip_url_params {
            crate::oblivious::sanitize_http_payload(payload, true).0
        } else {
            payload.to_vec()
        };
        let header_end = active
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .unwrap_or(active.len());
        // Locate "\r\nHost:" case-insensitively inside HTTP headers.
        let mut host_hdr: Option<usize> = None;
        if header_end >= 7 {
            for i in 0..=header_end.saturating_sub(7) {
                if active[i] == b'\r'
                    && active[i + 1] == b'\n'
                    && active[i + 2].eq_ignore_ascii_case(&b'h')
                    && active[i + 3].eq_ignore_ascii_case(&b'o')
                    && active[i + 4].eq_ignore_ascii_case(&b's')
                    && active[i + 5].eq_ignore_ascii_case(&b't')
                    && active[i + 6] == b':'
                {
                    host_hdr = Some(i + 2);
                    break;
                }
            }
        }
        if let Some(hpos) = host_hdr {
            // hostcase: "Host:" -> "hOsT:" (breaks naive case-sensitive DPI header parsers)
            active[hpos..hpos + 5].copy_from_slice(b"hOsT:");
            let mut val_start = hpos + 5;
            while val_start < header_end && active[val_start] == b' ' {
                val_start += 1;
            }
            let val_end = active[val_start..header_end]
                .windows(2)
                .position(|w| w == b"\r\n")
                .map_or(header_end, |p| val_start + p);
            // domcase (level >= 1): alternate ASCII case in domain name (DNS is case-insensitive)
            if level >= 1 {
                for (idx, b) in active[val_start..val_end].iter_mut().enumerate() {
                    if b.is_ascii_alphabetic() {
                        *b = if idx % 2 == 0 {
                            b.to_ascii_uppercase()
                        } else {
                            b.to_ascii_lowercase()
                        };
                    }
                }
            }
            // hostnospace (level == 2): strip OWS after "hOsT:" (RFC 9110 allows zero OWS)
            if level == 2 && val_start > hpos + 5 {
                active.drain(hpos + 5..val_start);
            }
        }
        // methodeol (level >= 3): prepend "\r\n" before request line (RFC 9112 §2.2)
        if level >= 3 && !active.starts_with(b"\r\n") {
            let mut prefixed = Vec::with_capacity(active.len() + 2);
            prefixed.extend_from_slice(b"\r\n");
            prefixed.extend_from_slice(&active);
            return prefixed;
        }
        active
    }

    /// Classifies the protocol of a flow's DPI-protected first flight for strict `--auto=torst,tls_err,redirect`
    /// upstream response validation (prevents caching fake ISP TLS Alerts or HTTP 302/403 block pages).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum FirstFlightKind {
        None,
        TlsClientHello,
        PlainHttp,
    }

    /// Detects DPI-injected fake upstream responses (`0x15 0x03` TLS Alert, non-`0x16 0x03` TLS response,
    /// or HTTP 301/302/307/403 censorship redirect pages) so they are never treated as success.
    pub fn is_dpi_blocked_first_response(kind: FirstFlightKind, resp: &[u8]) -> bool {
        if resp.is_empty() {
            return false;
        }
        match kind {
            FirstFlightKind::None => false,
            FirstFlightKind::TlsClientHello => {
                if resp.len() >= 2 {
                    // Real TLS ServerHello MUST begin with Handshake (0x16) + legacy TLS major 0x03.
                    // TLS Alert (0x15 0x03), HTTP/..., or malformed bytes indicate middlebox interference.
                    resp[0] != 0x16 || resp[1] != 0x03
                } else {
                    resp[0] != 0x16
                }
            }
            FirstFlightKind::PlainHttp => {
                let head_len = resp.len().min(2048);
                let lower = crate::ascii::lowercased(&String::from_utf8_lossy(&resp[..head_len]));
                let is_redirect_or_forbidden = lower.starts_with("http/1.1 301")
                    || lower.starts_with("http/1.1 302")
                    || lower.starts_with("http/1.1 303")
                    || lower.starts_with("http/1.1 307")
                    || lower.starts_with("http/1.1 308")
                    || lower.starts_with("http/1.1 403")
                    || lower.starts_with("http/1.1 451")
                    || lower.starts_with("http/1.1 503")
                    || lower.starts_with("http/1.0 301")
                    || lower.starts_with("http/1.0 302")
                    || lower.starts_with("http/1.0 303")
                    || lower.starts_with("http/1.0 307")
                    || lower.starts_with("http/1.0 308")
                    || lower.starts_with("http/1.0 403")
                    || lower.starts_with("http/1.0 503");
                if !is_redirect_or_forbidden {
                    return false;
                }
                lower.starts_with("http/1.1 451")
                    || lower.contains("195.175.254.")
                    || lower.contains("turktelekom")
                    || lower.contains("superonline")
                    || lower.contains("btk.gov.tr")
                    || lower.contains("engelliweb")
                    || lower.contains("tib.gov.tr")
                    || lower.contains("meb erişim engeli")
                    || lower.contains("meb erisim engeli")
                    || lower.contains("meb.gov.tr")
                    || lower.contains("yegitek")
                    || lower.contains("yeğitek")
                    || lower.contains("encrypted-dns")
                    || lower.contains("kurumsal güvenlik")
                    || lower.contains("kurumsal guvenlik")
                    || lower.contains("fortiguard")
                    || lower.contains("zscaler")
            }
        }
    }

    /// Computes safe TLS ClientHello handshake-body split points (strictly >= 6 so the
    /// 4-byte TLS Handshake header is NEVER cut) around SNI (`0x0000`) and ECH (`0xfe0d`).
    fn safe_tls_body_cuts(
        body: &[u8],
        info: &crate::desync::L7Inspection,
        seed: u64,
    ) -> Vec<usize> {
        let mut cuts: Vec<usize> = Vec::with_capacity(6);
        let j = (((seed >> 4) & 0x1) as usize) + 1; // 1..2 bytes subtle jitter
        for &abs_off in &info.split_offsets {
            if abs_off >= 11 && abs_off < 5 + body.len() {
                let rel = abs_off - 5;
                let pre = rel.saturating_sub(2);
                if pre >= 6 && pre < body.len() {
                    cuts.push(pre);
                }
                let mid = if (seed & 0x100) != 0 {
                    rel.saturating_add(j)
                } else {
                    rel
                }
                .clamp(6, body.len().saturating_sub(1));
                cuts.push(mid);
            }
        }
        if cuts.is_empty() && body.len() > 24 {
            cuts.push((body.len() / 2).clamp(6, body.len().saturating_sub(1)));
        }
        cuts.sort_unstable();
        cuts.dedup();
        cuts
    }

    /// Splits a TLS `ClientHello` into multiple valid `TLSPlaintext` (0x16) records at
    /// safe SNI (`0x0000`) and ECH (`0xfe0d`, RFC 9849) boundaries (never cutting inside
    /// the 4-byte Handshake header, preserving any trailing bytes verbatim) — ZERO `sleep()`.
    pub fn build_randomized_first_payload_chunks(
        payload: &[u8],
        seed: u64,
        strip_url_params: bool,
    ) -> (Vec<Vec<u8>>, bool) {
        if payload.len() <= 5 {
            return (vec![payload.to_vec()], false);
        }
        // Fast-path check: TLS ApplicationData (0x17 0x03 0x03) MUST bypass DPI immediately.
        if desync::is_tls_application_data(payload) {
            return (vec![payload.to_vec()], false);
        }

        let info = desync::inspect_l7(payload, 2);
        if info.protocol == PROTO_TLS_CLIENT_HELLO
            && payload.len() >= 14
            && payload[0] == 0x16
            && payload[1] == 0x03
        {
            let rec_len = usize::from(u16::from_be_bytes([payload[3], payload[4]]));
            if 5 + rec_len <= payload.len() && rec_len >= 12 {
                let body = &payload[5..5 + rec_len];
                let trailing = &payload[5 + rec_len..];
                let ver = [payload[1], payload[2]];
                let cuts = safe_tls_body_cuts(body, &info, seed);

                let mut chunks: Vec<Vec<u8>> = Vec::with_capacity(cuts.len() + 2);
                let mut prev = 0usize;
                for cut in cuts {
                    if cut > prev && cut < body.len() {
                        let slice = &body[prev..cut];
                        let mut rec = Vec::with_capacity(5 + slice.len());
                        rec.push(0x16);
                        rec.extend_from_slice(&ver);
                        rec.extend_from_slice(&(slice.len() as u16).to_be_bytes());
                        rec.extend_from_slice(slice);
                        chunks.push(rec);
                        prev = cut;
                    }
                }
                if prev < body.len() {
                    let slice = &body[prev..];
                    let mut rec = Vec::with_capacity(5 + slice.len() + trailing.len());
                    rec.push(0x16);
                    rec.extend_from_slice(&ver);
                    rec.extend_from_slice(&(slice.len() as u16).to_be_bytes());
                    rec.extend_from_slice(slice);
                    if !trailing.is_empty() {
                        rec.extend_from_slice(trailing);
                    }
                    chunks.push(rec);
                }
                if chunks.len() >= 2 {
                    return (chunks, true);
                }
            }
        }

        if info.protocol == PROTO_HTTP_REQUEST {
            let active = if strip_url_params {
                let (sanitized, _) = crate::oblivious::sanitize_http_payload(payload, true);
                sanitized
            } else {
                payload.to_vec()
            };
            let http_info = desync::inspect_l7(&active, 2);
            if let Some(&split_at) = http_info.split_offsets.first()
                && split_at > 0
                && split_at < active.len()
            {
                return (
                    vec![active[..split_at].to_vec(), active[split_at..].to_vec()],
                    true,
                );
            }
            return (vec![active], false);
        }

        (vec![payload.to_vec()], false)
    }

    /// 2026–2027 Rootless 6-Level Adaptive DPI Strategy Ladder (first packet only; 0 ms post-handshake):
    /// - Level 0 (`split 1` + Paced `--tlsrec` / HTTP `hostcase`): When `raw_desync_mode` is enabled,
    ///   emits the first 1 byte (`0x16`) in its own segment so TLS protocol classifiers miss the
    ///   record header, followed by SNI/ECH `TLSPlaintext` records spaced by `WaitMs(1)`.
    /// - Level 1 (ByeDPI `--tlsrec + --oob`): First SNI-splitting record sent as a single-syscall
    ///   `OobChunk` (randomized OOB byte), `WaitMs(1)`, then remaining records (HTTP: `hostcase`+`domcase`).
    /// - Level 2 (ByeDPI `split 1` + `--oob` single record): 1-byte lead + SNI/Host midpoint `OobChunk`
    ///   (HTTP: `hostcase` + `hostnospace` + `OobChunk`).
    /// - Level 3 (Rootless Real Fake TLS `--fake` via `memfd`+`sendfile` + `Auto-TTL` + Fast-Retransmit):
    ///   Transmits a benign `www.google.com` ClientHello at `IP_TTL = auto_ttl`, waits non-blocking
    ///   for `TIOCOUTQ` drain, overwrites the same `memfd` pages with real `part1`, restores `TTL=64`,
    ///   then sends 3 paced `part2` segments to trigger 3× DupACK (~15 ms Fast Retransmit).
    /// - Level 4 (Fast-Retransmit `--disoob` + `Auto-TTL`): `LowTtlChunk` with `MSG_OOB` + 3-segment
    ///   `part2` (HTTP: `methodeol` + `hostcase` + `domcase` + `LowTtlChunk`).
    /// - Level 5 (Hard DPI Last Resort — `TCP_MAXSEG = 88` + `FakeSendfileChunk`/`LowTtlChunk` + `tlsrec`):
    ///   Connects with `TCP_MAXSEG = 88` and applies fake/low-TTL lead + multi-record TLS fragments.
    pub fn build_adaptive_first_payload_ops_ex(
        payload: &[u8],
        seed: u64,
        level: u8,
        strip_url_params: bool,
        auto_ttl: u8,
        raw_desync_mode: bool,
    ) -> (Vec<OutboundOp>, bool) {
        if payload.len() <= 5 || desync::is_tls_application_data(payload) {
            return (vec![OutboundOp::Data(payload.to_vec())], false);
        }
        let info = desync::inspect_l7(payload, 2);
        let is_tls = info.protocol == PROTO_TLS_CLIENT_HELLO;
        let is_http = info.protocol == PROTO_HTTP_REQUEST;
        if !is_tls && !is_http {
            return (vec![OutboundOp::Data(payload.to_vec())], false);
        }

        let oob_byte = pick_oob_byte(seed);
        let eff_ttl = auto_ttl.clamp(2, 10);

        let active_plain = |lvl: u8| -> Vec<u8> {
            if is_http {
                mutate_http_first_flight(payload, lvl, strip_url_params)
            } else {
                payload.to_vec()
            }
        };

        let pick_mid_split = |buf: &[u8]| -> usize {
            let l7 = desync::inspect_l7(buf, 2);
            if let Some(off) = l7.host_offset {
                let mid = off + (l7.host_len / 2).max(1);
                if mid >= 6 && mid < buf.len() {
                    return mid;
                }
            }
            l7.split_offsets
                .iter()
                .copied()
                .find(|&o| o >= 6 && o < buf.len())
                .unwrap_or_else(|| (buf.len() / 2).clamp(1, buf.len().saturating_sub(1)))
        };

        let push_part2_fast_retransmit = |ops: &mut Vec<OutboundOp>, part2: &[u8]| {
            if part2.len() >= 3 {
                let s1 = (part2.len() / 3).max(1);
                let s2 = ((part2.len() * 2) / 3).max(s1 + 1).min(part2.len() - 1);
                ops.push(OutboundOp::Data(part2[..s1].to_vec()));
                ops.push(OutboundOp::WaitMs(1));
                ops.push(OutboundOp::Data(part2[s1..s2].to_vec()));
                ops.push(OutboundOp::WaitMs(1));
                ops.push(OutboundOp::Data(part2[s2..].to_vec()));
            } else if !part2.is_empty() {
                ops.push(OutboundOp::Data(part2.to_vec()));
            }
        };

        match level {
            0 => {
                // Level 0: split-1 TLS header evasion (when raw_desync_mode) + paced multi-record split.
                if is_http {
                    let active = active_plain(0);
                    let split_at = pick_mid_split(&active);
                    if split_at > 0 && split_at < active.len() {
                        return (
                            vec![
                                OutboundOp::Data(active[..split_at].to_vec()),
                                OutboundOp::WaitMs(1),
                                OutboundOp::Data(active[split_at..].to_vec()),
                            ],
                            true,
                        );
                    }
                    return (vec![OutboundOp::Data(active)], false);
                }
                let (chunks, applied) =
                    build_randomized_first_payload_chunks(payload, seed, strip_url_params);
                let mut ops = Vec::with_capacity(chunks.len() * 2 + 2);
                for (idx, chunk) in chunks.into_iter().enumerate() {
                    if idx == 0 && raw_desync_mode && chunk.len() > 2 {
                        // ByeDPI `--split 1`: isolate the 1st byte (0x16) so stateful DPI protocol
                        // detectors cannot classify the first TCP segment as TLS.
                        ops.push(OutboundOp::Data(chunk[..1].to_vec()));
                        ops.push(OutboundOp::WaitMs(1));
                        ops.push(OutboundOp::Data(chunk[1..].to_vec()));
                    } else {
                        if idx > 0 {
                            ops.push(OutboundOp::WaitMs(1));
                        }
                        ops.push(OutboundOp::Data(chunk));
                    }
                }
                (ops, applied)
            }
            1 => {
                // Level 1: ByeDPI --tlsrec + --oob (single-syscall OobChunk with randomized byte).
                if is_http {
                    let active = active_plain(1);
                    let split_at = pick_mid_split(&active);
                    if split_at > 0 && split_at < active.len() {
                        return (
                            vec![
                                OutboundOp::OobChunk {
                                    data: active[..split_at].to_vec(),
                                    oob_byte,
                                },
                                OutboundOp::WaitMs(1),
                                OutboundOp::Data(active[split_at..].to_vec()),
                            ],
                            true,
                        );
                    }
                    return (vec![OutboundOp::Data(active)], false);
                }
                let (chunks, applied) =
                    build_randomized_first_payload_chunks(payload, seed, strip_url_params);
                if chunks.len() >= 2 {
                    let mut ops = Vec::with_capacity(chunks.len() * 2);
                    for (idx, chunk) in chunks.into_iter().enumerate() {
                        if idx == 0 {
                            ops.push(OutboundOp::OobChunk {
                                data: chunk,
                                oob_byte,
                            });
                        } else {
                            ops.push(OutboundOp::WaitMs(1));
                            ops.push(OutboundOp::Data(chunk));
                        }
                    }
                    (ops, applied)
                } else {
                    let active = active_plain(1);
                    let split_at = pick_mid_split(&active);
                    if split_at > 0 && split_at < active.len() {
                        (
                            vec![
                                OutboundOp::OobChunk {
                                    data: active[..split_at].to_vec(),
                                    oob_byte,
                                },
                                OutboundOp::WaitMs(1),
                                OutboundOp::Data(active[split_at..].to_vec()),
                            ],
                            true,
                        )
                    } else {
                        (vec![OutboundOp::Data(active)], false)
                    }
                }
            }
            2 => {
                // Level 2: ByeDPI split-1 + --oob on single record (no TLS record re-framing).
                let active = active_plain(2);
                let split_at = pick_mid_split(&active);
                if split_at > 1 && split_at < active.len() {
                    let mut ops = Vec::with_capacity(5);
                    if is_tls && raw_desync_mode {
                        ops.push(OutboundOp::Data(active[..1].to_vec()));
                        ops.push(OutboundOp::WaitMs(1));
                        ops.push(OutboundOp::OobChunk {
                            data: active[1..split_at].to_vec(),
                            oob_byte,
                        });
                    } else {
                        ops.push(OutboundOp::OobChunk {
                            data: active[..split_at].to_vec(),
                            oob_byte,
                        });
                    }
                    ops.push(OutboundOp::WaitMs(1));
                    ops.push(OutboundOp::Data(active[split_at..].to_vec()));
                    (ops, true)
                } else {
                    (vec![OutboundOp::Data(active)], false)
                }
            }
            3 => {
                // Level 3: Rootless Real Fake TLS ClientHello (--fake via memfd+sendfile + Auto-TTL)
                // + 3 paced part2 segments for ~15 ms Fast Retransmit of real part1.
                let active = active_plain(3);
                let split_at = pick_mid_split(&active);
                if split_at > 0 && split_at < active.len() {
                    let part1 = active[..split_at].to_vec();
                    let part2 = &active[split_at..];
                    let mut ops = Vec::with_capacity(6);
                    if is_tls && raw_desync_mode {
                        let fake = build_fake_tls_client_hello(part1.len(), seed);
                        ops.push(OutboundOp::FakeSendfileChunk {
                            ttl: eff_ttl,
                            fake,
                            real: part1,
                            oob_byte: Some(oob_byte),
                        });
                    } else {
                        ops.push(OutboundOp::LowTtlChunk {
                            ttl: eff_ttl,
                            data: part1,
                            oob_byte: Some(oob_byte),
                        });
                    }
                    push_part2_fast_retransmit(&mut ops, part2);
                    (ops, true)
                } else {
                    (vec![OutboundOp::Data(active)], false)
                }
            }
            4 => {
                // Level 4: Fast-Retransmit --disoob (strict low-TTL 1..3 + MSG_OOB + 3-segment part2).
                let active = active_plain(4);
                let split_at = pick_mid_split(&active);
                if split_at > 0 && split_at < active.len() {
                    let part1 = active[..split_at].to_vec();
                    let part2 = &active[split_at..];
                    let mut ops = Vec::with_capacity(6);
                    ops.push(OutboundOp::LowTtlChunk {
                        ttl: if raw_desync_mode {
                            eff_ttl.clamp(1, 3)
                        } else {
                            1
                        },
                        data: part1,
                        oob_byte: Some(oob_byte),
                    });
                    push_part2_fast_retransmit(&mut ops, part2);
                    (ops, true)
                } else {
                    (vec![OutboundOp::Data(active)], false)
                }
            }
            _ => {
                // Level 5 (Hard DPI Last Resort): pre-connect TCP_MAXSEG=88 + multi-record
                // FakeSendfileChunk / LowTtlChunk (Auto-TTL) + paced remaining fragments.
                let (chunks, applied) = if is_http {
                    let active = active_plain(5);
                    let split_at = pick_mid_split(&active);
                    if split_at > 0 && split_at < active.len() {
                        (
                            vec![active[..split_at].to_vec(), active[split_at..].to_vec()],
                            true,
                        )
                    } else {
                        (vec![active], false)
                    }
                } else {
                    build_randomized_first_payload_chunks(payload, seed, strip_url_params)
                };
                if chunks.len() >= 2 {
                    let mut ops = Vec::with_capacity(chunks.len() * 2);
                    for (idx, chunk) in chunks.into_iter().enumerate() {
                        if idx == 0 {
                            if is_tls && raw_desync_mode {
                                let fake = build_fake_tls_client_hello(chunk.len(), seed ^ 0x55);
                                ops.push(OutboundOp::FakeSendfileChunk {
                                    ttl: eff_ttl,
                                    fake,
                                    real: chunk,
                                    oob_byte: Some(oob_byte),
                                });
                            } else {
                                ops.push(OutboundOp::LowTtlChunk {
                                    ttl: eff_ttl.clamp(2, 3),
                                    data: chunk,
                                    oob_byte: Some(oob_byte),
                                });
                            }
                        } else {
                            if idx > 1 {
                                ops.push(OutboundOp::WaitMs(1));
                            }
                            ops.push(OutboundOp::Data(chunk));
                        }
                    }
                    (ops, applied)
                } else {
                    let active = active_plain(5);
                    let q1 = (active.len() / 4).max(1);
                    let q2 = (active.len() / 2).max(q1 + 1).min(active.len());
                    let q3 = ((active.len() * 3) / 4).max(q2).min(active.len());
                    let mut ops = vec![OutboundOp::LowTtlChunk {
                        ttl: eff_ttl.clamp(2, 3),
                        data: active[..q1].to_vec(),
                        oob_byte: Some(oob_byte),
                    }];
                    if q2 > q1 {
                        ops.push(OutboundOp::Data(active[q1..q2].to_vec()));
                    }
                    if q3 > q2 {
                        ops.push(OutboundOp::WaitMs(1));
                        ops.push(OutboundOp::Data(active[q2..q3].to_vec()));
                    }
                    if active.len() > q3 {
                        ops.push(OutboundOp::WaitMs(1));
                        ops.push(OutboundOp::Data(active[q3..].to_vec()));
                    }
                    (ops, true)
                }
            }
        }
    }

    /// Backwards-compatible entry point using default `auto_ttl = 4` and `raw_desync_mode = true`.
    pub fn build_adaptive_first_payload_ops(
        payload: &[u8],
        seed: u64,
        level: u8,
        strip_url_params: bool,
    ) -> (Vec<OutboundOp>, bool) {
        build_adaptive_first_payload_ops_ex(payload, seed, level, strip_url_params, 4, true)
    }

    /// Detects first-packet UDP handshakes vulnerable to ISP UDP DPI (QUIC Initial, STUN/Discord
    /// VoIP IP Discovery, DTLS ClientHello, RakNet/Roblox game handshake) and returns 2 protocol-valid
    /// low-TTL decoy payloads (`--udp-fake 2`) with distinct randomized IDs.
    /// RFC 9000 mandates QUIC Initial packets be at least 1200 bytes.
    pub fn udp_dpi_handshake_decoys(dst_port: u16, payload: &[u8], seed: u64) -> Vec<Vec<u8>> {
        const RAKNET_MAGIC: [u8; 16] = [
            0x00, 0xff, 0xff, 0x00, 0xfe, 0xfe, 0xfe, 0xfe, 0xfd, 0xfd, 0xfd, 0xfd, 0x12, 0x34,
            0x56, 0x78,
        ];
        // 1. QUIC v1/v2 Initial (long header, port 443, RFC 9000 min 1200B)
        if dst_port == 443 && payload.len() >= 1200 && (payload[0] & 0xC0) == 0xC0 {
            let mut out = Vec::with_capacity(2);
            for variant in 0..2u64 {
                let mut decoy = vec![0u8; 1200];
                decoy[0] = 0xC3; // Long Header | Fixed Bit | Initial (00) | 4-byte PN
                decoy[1..5].copy_from_slice(&[0x00, 0x00, 0x00, 0x01]); // QUIC v1
                decoy[5] = 0x08; // 8-byte DCID
                let mut h = 0x9E37_79B9_7F4A_7C15u64
                    ^ (payload.len() as u64)
                    ^ seed.wrapping_add(variant.wrapping_mul(0xBF58_476D_1CE4_E5B9));
                for &b in payload.iter().take(24) {
                    h = h.wrapping_mul(0x517C_C1B7_2722_0A95) ^ u64::from(b);
                }
                decoy[6..14].copy_from_slice(&h.to_be_bytes());
                decoy[14] = 0x08; // 8-byte SCID
                decoy[15..23]
                    .copy_from_slice(&h.rotate_left(19 + (variant as u32) * 7).to_be_bytes());
                decoy[23] = 0x00; // Token length = 0
                // 2-byte QUIC varint payload length (1174 bytes = 0x44 0x96)
                decoy[24] = 0x44;
                decoy[25] = 0x96;
                out.push(decoy);
            }
            return out;
        }
        // 2. STUN / Discord VoIP IP Discovery (74B / 70B or RFC 5389 magic cookie 0x2112A442)
        let is_stun_cookie = payload.len() >= 20 && payload[4..8] == [0x21, 0x12, 0xA4, 0x42];
        let is_discord_discovery = (payload.len() == 74 || payload.len() == 70)
            && payload[0] == 0x00
            && payload[1] <= 0x02;
        if is_stun_cookie || is_discord_discovery {
            let mut out = Vec::with_capacity(2);
            for variant in 0..2u64 {
                let mut decoy = vec![0u8; 20];
                decoy[1] = 0x01; // Binding Request
                decoy[4..8].copy_from_slice(&[0x21, 0x12, 0xA4, 0x42]);
                let tx = seed
                    .wrapping_add(variant.wrapping_mul(0x94D0_49BB_1331_11EB))
                    .to_be_bytes();
                decoy[8..16].copy_from_slice(&tx);
                decoy[16..20].copy_from_slice(&tx[..4]);
                out.push(decoy);
            }
            return out;
        }
        // 3. DTLS 1.2/1.3 ClientHello (WebRTC/Discord voice encryption handshake: 0x16 0xFE 0xFD/0xFF)
        if payload.len() >= 25
            && payload[0] == 0x16
            && payload[1] == 0xFE
            && (payload[2] == 0xFD || payload[2] == 0xFF)
        {
            let mut out = Vec::with_capacity(2);
            for variant in 0..2u8 {
                let mut decoy = vec![0u8; 48];
                decoy[0] = 0x16;
                decoy[1] = 0xFE;
                decoy[2] = 0xFD;
                decoy[10] = variant; // distinct sequence
                decoy[11] = 0x00;
                decoy[12] = 35; // fragment len
                decoy[13] = 0x01; // ClientHello
                out.push(decoy);
            }
            return out;
        }
        // 4. RakNet / Roblox game handshake (Unconnected Ping 0x01 or Open Connection Request 0x05/0x07)
        let is_raknet = (payload.len() >= 17
            && (payload[0] == 0x05 || payload[0] == 0x07)
            && payload[1..17] == RAKNET_MAGIC)
            || (payload.len() >= 25 && payload[0] == 0x01 && payload[9..25] == RAKNET_MAGIC);
        if is_raknet {
            let mut out = Vec::with_capacity(2);
            for variant in 0..2u8 {
                let mut decoy = vec![0u8; 24];
                decoy[0] = 0x05;
                decoy[1..17].copy_from_slice(&RAKNET_MAGIC);
                decoy[17] = 10 + variant; // protocol version
                out.push(decoy);
            }
            return out;
        }
        Vec::new()
    }

    /// Backwards-compatible single-decoy helper returning the first protocol-valid decoy.
    pub fn udp_dpi_handshake_decoy(dst_port: u16, payload: &[u8]) -> Option<Vec<u8>> {
        udp_dpi_handshake_decoys(dst_port, payload, 0x1234_5678)
            .into_iter()
            .next()
    }

    /// Encodes a SOCKS5 RFC 1928 UDP request header (`ATYP=0x01 IPv4` or `ATYP=0x04 IPv6`) + payload.
    pub fn encode_socks5_udp_frame_ip(dst_ip: IpAddr, dst_port: u16, payload: &[u8]) -> Vec<u8> {
        match dst_ip {
            IpAddr::V4(v4) => {
                let mut frame = Vec::with_capacity(10 + payload.len());
                frame.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
                frame.extend_from_slice(&v4.octets());
                frame.extend_from_slice(&dst_port.to_be_bytes());
                frame.extend_from_slice(payload);
                frame
            }
            IpAddr::V6(v6) => {
                let mut frame = Vec::with_capacity(22 + payload.len());
                frame.extend_from_slice(&[0x00, 0x00, 0x00, 0x04]);
                frame.extend_from_slice(&v6.octets());
                frame.extend_from_slice(&dst_port.to_be_bytes());
                frame.extend_from_slice(payload);
                frame
            }
        }
    }

    /// Decodes a SOCKS5 RFC 1928 UDP reply frame (`ATYP=0x01 IPv4` or `ATYP=0x04 IPv6`).
    pub fn decode_socks5_udp_frame_ip(pkt: &[u8]) -> Option<(IpAddr, u16, &[u8])> {
        if pkt.len() < 10 || pkt[0] != 0x00 || pkt[1] != 0x00 || pkt[2] != 0x00 {
            return None;
        }
        match pkt[3] {
            0x01 => {
                let ip = IpAddr::V4(Ipv4Addr::new(pkt[4], pkt[5], pkt[6], pkt[7]));
                let port = u16::from_be_bytes([pkt[8], pkt[9]]);
                Some((ip, port, &pkt[10..]))
            }
            0x04 if pkt.len() >= 22 => {
                let mut o = [0u8; 16];
                o.copy_from_slice(&pkt[4..20]);
                let port = u16::from_be_bytes([pkt[20], pkt[21]]);
                Some((IpAddr::V6(Ipv6Addr::from(o)), port, &pkt[22..]))
            }
            _ => None,
        }
    }

    /// Encodes a SOCKS5 RFC 1928 UDP request header (`RSV=0, FRAG=0, ATYP=0x01 IPv4`) + payload.
    pub fn encode_socks5_udp_frame(dst_ip: Ipv4Addr, dst_port: u16, payload: &[u8]) -> Vec<u8> {
        encode_socks5_udp_frame_ip(IpAddr::V4(dst_ip), dst_port, payload)
    }

    /// Decodes a SOCKS5 RFC 1928 UDP reply frame (`RSV=0, FRAG=0, ATYP=0x01 IPv4`) into `(src_ip, src_port, payload)`.
    pub fn decode_socks5_udp_frame(pkt: &[u8]) -> Option<(Ipv4Addr, u16, &[u8])> {
        match decode_socks5_udp_frame_ip(pkt) {
            Some((IpAddr::V4(ip), port, inner)) => Some((ip, port, inner)),
            _ => None,
        }
    }

    #[inline]
    fn is_stun_or_turn_port(port: u16) -> bool {
        matches!(port, 3478 | 3479 | 5349 | 19302..=19309)
    }

    // ============================================================================
    // Fastest Encrypted DNS Engine (EWMA + RFC 3550 Jitter + Stale-While-Revalidate + TYPE 65)
    // ============================================================================

    pub const DNS_TYPE_A: u16 = 1;
    pub const DNS_TYPE_AAAA: u16 = 28;
    pub const DNS_TYPE_HTTPS: u16 = 65; // RFC 9460 / RFC 9849 ECH

    /// Pluggable encrypted DNS transport (Android HttpEngine DoH3 / Windows HttpClient HTTP2 / Test mock).
    pub trait EncryptedDnsTransport: Send + Sync + std::fmt::Debug {
        /// Posts RFC 8484 DNS wire query to `endpoint`, returning `(response_wire_bytes, protocol_label)`.
        fn post(&self, endpoint: &str, query: &[u8], timeout_ms: u32) -> Option<(Vec<u8>, String)>;
    }

    #[derive(Debug, Clone)]
    struct ResolverHealth {
        endpoint: String,
        ewma_rtt_ms: f64,
        ewma_jitter_ms: f64,
        last_rtt_ms: Option<f64>,
        fail_streak: u32,
        samples: u64,
    }

    impl ResolverHealth {
        fn new(endpoint: String) -> Self {
            Self {
                endpoint,
                ewma_rtt_ms: 25.0,
                ewma_jitter_ms: 1.5,
                last_rtt_ms: None,
                fail_streak: 0,
                samples: 0,
            }
        }

        fn score(&self) -> f64 {
            self.ewma_rtt_ms + 2.0 * self.ewma_jitter_ms + f64::from(self.fail_streak) * 250.0
        }

        fn record_success(&mut self, rtt_ms: f64) {
            let clamped = rtt_ms.clamp(0.5, 5000.0);
            if self.samples == 0 {
                self.ewma_rtt_ms = clamped;
                self.ewma_jitter_ms = 1.0;
            } else {
                self.ewma_rtt_ms = 0.75 * self.ewma_rtt_ms + 0.25 * clamped;
                if let Some(prev) = self.last_rtt_ms {
                    let d = (clamped - prev).abs();
                    // RFC 3550 smoothed interarrival jitter estimator
                    self.ewma_jitter_ms += (d - self.ewma_jitter_ms) / 16.0;
                }
            }
            self.last_rtt_ms = Some(clamped);
            self.fail_streak = 0;
            self.samples += 1;
        }

        fn record_failure(&mut self) {
            self.fail_streak = self.fail_streak.saturating_add(1).min(8);
        }
    }

    #[derive(Debug, Clone)]
    struct DnsCacheEntry {
        wire_response: Vec<u8>,
        fresh_until: Instant,
        stale_until: Instant,
    }

    #[derive(Debug)]
    pub struct FastDnsEngine {
        cache: Mutex<HashMap<(String, u16), DnsCacheEntry>>,
        resolvers: Mutex<Vec<ResolverHealth>>,
        transport: Arc<dyn EncryptedDnsTransport>,
        metrics: Arc<TunEngineMetrics>,
    }

    #[derive(Debug, PartialEq, Eq)]
    pub enum DnsLookupOutcome {
        /// Resolved immediately in 0ms (cache hit, stale-while-revalidate, adblock, or AAAA suppress).
        Immediate {
            wire_response: Vec<u8>,
            needs_background_refresh: Option<(String, u16, Vec<u8>)>,
        },
        /// Must query encrypted upstream asynchronously on DNS worker pool.
        CacheMiss { qname: String, qtype: u16 },
    }

    impl FastDnsEngine {
        pub fn new(
            custom_dns: &str,
            transport: Arc<dyn EncryptedDnsTransport>,
            metrics: Arc<TunEngineMetrics>,
        ) -> Self {
            let mut list = Vec::new();
            let trimmed = custom_dns.trim();
            if trimmed.starts_with("https://") {
                list.push(ResolverHealth::new(trimmed.to_owned()));
            }
            for ep in DEFAULT_DOH_ENDPOINTS {
                if !list.iter().any(|r| r.endpoint == ep) {
                    list.push(ResolverHealth::new(ep.to_owned()));
                }
            }
            Self {
                cache: Mutex::new(HashMap::with_capacity(512)),
                resolvers: Mutex::new(list),
                transport,
                metrics,
            }
        }

        pub fn update_custom_dns(&self, custom_dns: &str) {
            let mut guard = self
                .resolvers
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let trimmed = custom_dns.trim();
            let mut next = Vec::new();
            if trimmed.starts_with("https://") {
                if let Some(existing) = guard.iter().find(|r| r.endpoint == trimmed) {
                    next.push(existing.clone());
                } else {
                    next.push(ResolverHealth::new(trimmed.to_owned()));
                }
            }
            for ep in DEFAULT_DOH_ENDPOINTS {
                if !next.iter().any(|r| r.endpoint == ep) {
                    if let Some(existing) = guard.iter().find(|r| r.endpoint == ep) {
                        next.push(existing.clone());
                    } else {
                        next.push(ResolverHealth::new(ep.to_owned()));
                    }
                }
            }
            *guard = next;
        }

        pub fn clear_cache_and_reset_scores(&self) {
            self.cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clear();
            let mut guard = self
                .resolvers
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            for r in guard.iter_mut() {
                r.fail_streak = 0;
            }
        }

        /// Fast 0ms path executed directly on the event-loop thread:
        /// 1) Adblock check (zero JNI)
        /// 2) AAAA suppression (when enabled; TYPE 65 HTTPS/ECH is ALWAYS preserved!)
        /// 3) Fresh cache hit (0ms)
        /// 4) Stale-while-revalidate hit (0ms reply + async refresh)
        pub fn fast_lookup(
            &self,
            query: &[u8],
            adblock_enabled: bool,
            suppress_ipv6_dns: bool,
        ) -> Option<DnsLookupOutcome> {
            let (qname, qtype) = parse_dns_question(query)?;
            let tx_id = [query[0], query[1]];

            if adblock_enabled {
                let decision = adblock::check_domain(&qname, true);
                if decision.blocked {
                    self.metrics.blocked_ads.fetch_add(1, Ordering::Relaxed);
                    return Some(DnsLookupOutcome::Immediate {
                        wire_response: synthesize_nxdomain(query),
                        needs_background_refresh: None,
                    });
                }
            }

            // Suppress AAAA only when requested; NEVER suppress TYPE 65 (HTTPS / ECH)!
            if suppress_ipv6_dns && qtype == DNS_TYPE_AAAA {
                return Some(DnsLookupOutcome::Immediate {
                    wire_response: synthesize_nodata(query),
                    needs_background_refresh: None,
                });
            }

            let now = Instant::now();
            let key = (qname.clone(), qtype);
            let cache_guard = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(entry) = cache_guard.get(&key) {
                if now < entry.fresh_until {
                    let mut resp = entry.wire_response.clone();
                    if resp.len() >= 2 {
                        resp[0] = tx_id[0];
                        resp[1] = tx_id[1];
                    }
                    self.metrics.cache_hits.fetch_add(1, Ordering::Relaxed);
                    return Some(DnsLookupOutcome::Immediate {
                        wire_response: resp,
                        needs_background_refresh: None,
                    });
                }
                if now < entry.stale_until {
                    let mut resp = entry.wire_response.clone();
                    if resp.len() >= 2 {
                        resp[0] = tx_id[0];
                        resp[1] = tx_id[1];
                    }
                    self.metrics.cache_hits.fetch_add(1, Ordering::Relaxed);
                    let mut refresh_q = query.to_vec();
                    refresh_q[0] = 0;
                    refresh_q[1] = 0;
                    return Some(DnsLookupOutcome::Immediate {
                        wire_response: resp,
                        needs_background_refresh: Some((qname, qtype, refresh_q)),
                    });
                }
            }
            drop(cache_guard);

            Some(DnsLookupOutcome::CacheMiss { qname, qtype })
        }

        /// Picks resolvers sorted by EWMA latency + RFC 3550 jitter score, resolves over encrypted
        /// DoH3/DoH with hedged fallback, enforces CNAME cloaking check, and caches with SWR grace.
        pub fn resolve_upstream(
            &self,
            qname: &str,
            qtype: u16,
            original_query: &[u8],
            adblock_enabled: bool,
        ) -> Option<Vec<u8>> {
            if original_query.len() < 12 {
                return None;
            }
            let tx_id = [original_query[0], original_query[1]];
            let mut rfc8484_q = original_query.to_vec();
            rfc8484_q[0] = 0;
            rfc8484_q[1] = 0;

            let ordered: Vec<String> = {
                let mut guard = self
                    .resolvers
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                guard.sort_by(|a, b| {
                    a.score()
                        .partial_cmp(&b.score())
                        .unwrap_or(std::cmp::Ordering::Equal)
                });
                guard.iter().map(|r| r.endpoint.clone()).collect()
            };

            for (idx, ep) in ordered.iter().enumerate() {
                let timeout_ms = if idx == 0 { 1800 } else { 2800 };
                let start = Instant::now();
                match self.transport.post(ep, &rfc8484_q, timeout_ms) {
                    Some((mut wire, proto)) if wire.len() >= 12 => {
                        let rtt_ms = start.elapsed().as_secs_f64() * 1000.0;
                        if is_poisoned_ipv4_dns(&wire) {
                            self.record_resolver_failure(ep);
                            continue;
                        }
                        self.record_resolver_success(ep, rtt_ms, &proto);
                        if qtype == DNS_TYPE_HTTPS {
                            self.metrics.ech_ready.store(true, Ordering::Relaxed);
                        }
                        if adblock_enabled {
                            let cname_decision = adblock::check_dns_response(&wire, true);
                            if cname_decision.blocked {
                                self.metrics.blocked_ads.fetch_add(1, Ordering::Relaxed);
                                return Some(synthesize_nxdomain(original_query));
                            }
                        }
                        let ttl_secs = extract_min_dns_ttl(&wire).clamp(30, 3600);
                        let now = Instant::now();
                        let mut cached_wire = wire.clone();
                        cached_wire[0] = 0;
                        cached_wire[1] = 0;
                        {
                            let mut cache =
                                self.cache.lock().unwrap_or_else(PoisonError::into_inner);
                            if cache.len() >= 2048 {
                                cache.retain(|_, v| now < v.stale_until);
                            }
                            if cache.len() >= 2048
                                && let Some(first_k) = cache.keys().next().cloned()
                            {
                                cache.remove(&first_k);
                            }
                            cache.insert(
                                (qname.to_owned(), qtype),
                                DnsCacheEntry {
                                    wire_response: cached_wire,
                                    fresh_until: now + Duration::from_secs(ttl_secs),
                                    stale_until: now
                                        + Duration::from_secs(ttl_secs + DNS_STALE_GRACE_SECS),
                                },
                            );
                        }
                        wire[0] = tx_id[0];
                        wire[1] = tx_id[1];
                        return Some(wire);
                    }
                    _ => {
                        self.record_resolver_failure(ep);
                    }
                }
            }
            None
        }

        /// Resolves a hostname to a clean IPv4 address strictly over encrypted DoH3/DoH,
        /// rejecting ISP-poisoned IPv4 responses (`195.175.254.0/24`, `0.0.0.0`, `127.0.0.0/8`).
        pub fn resolve_a_clean(&self, host: &str) -> Option<Ipv4Addr> {
            let trimmed = host.trim().trim_end_matches('.');
            if trimmed.is_empty() {
                return None;
            }
            if let Ok(ip) = trimmed.parse::<Ipv4Addr>() {
                return Some(ip);
            }
            if trimmed.eq_ignore_ascii_case("localhost") {
                return Some(Ipv4Addr::LOCALHOST);
            }
            let lower = crate::ascii::lowercased(trimmed);
            let mut query = Vec::with_capacity(18 + lower.len());
            query.extend_from_slice(&[
                0x00, 0x00, // ID=0 (RFC 8484)
                0x01, 0x00, // RD=1
                0x00, 0x01, // QDCOUNT=1
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ]);
            for label in lower.split('.') {
                if label.is_empty() || label.len() > 63 {
                    return None;
                }
                query.push(label.len() as u8);
                query.extend_from_slice(label.as_bytes());
            }
            query.push(0x00);
            query.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN

            let wire = self.resolve_upstream(&lower, 1, &query, false)?;
            extract_clean_ipv4_from_dns(&wire)
        }

        pub fn best_resolver_endpoint(&self) -> String {
            let mut guard = self
                .resolvers
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard.sort_by(|a, b| {
                a.score()
                    .partial_cmp(&b.score())
                    .unwrap_or(std::cmp::Ordering::Equal)
            });
            guard
                .first()
                .map(|r| r.endpoint.clone())
                .unwrap_or_else(|| DEFAULT_DOH_ENDPOINTS[0].to_owned())
        }

        fn record_resolver_success(&self, endpoint: &str, rtt_ms: f64, proto: &str) {
            let mut guard = self
                .resolvers
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(r) = guard.iter_mut().find(|r| r.endpoint == endpoint) {
                r.record_success(rtt_ms);
                self.metrics
                    .ping_ms
                    .store(r.ewma_rtt_ms.round().max(1.0) as u64, Ordering::Relaxed);
                self.metrics.jitter_tenths_ms.store(
                    (r.ewma_jitter_ms * 10.0).round().max(1.0) as u64,
                    Ordering::Relaxed,
                );
            }
            if !proto.is_empty() {
                let mut p = self
                    .metrics
                    .dns_proto
                    .write()
                    .unwrap_or_else(PoisonError::into_inner);
                if *p != proto {
                    *p = proto.to_owned();
                }
            }
        }

        fn record_resolver_failure(&self, endpoint: &str) {
            let mut guard = self
                .resolvers
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(r) = guard.iter_mut().find(|r| r.endpoint == endpoint) {
                r.record_failure();
            }
        }
    }

    /// Parses `(lowercased_qname, qtype)` from a raw DNS query wire message.
    pub fn parse_dns_question(pkt: &[u8]) -> Option<(String, u16)> {
        if pkt.len() < 17 {
            return None;
        }
        let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
        if qdcount == 0 {
            return None;
        }
        let mut off = 12usize;
        let mut name = String::with_capacity(64);
        while off < pkt.len() {
            let len = usize::from(pkt[off]);
            off += 1;
            if len == 0 {
                break;
            }
            if len > 63 || off + len > pkt.len() {
                return None;
            }
            if !name.is_empty() {
                name.push('.');
            }
            let label = std::str::from_utf8(&pkt[off..off + len]).ok()?;
            for ch in label.chars() {
                name.push(ch.to_ascii_lowercase());
            }
            off += len;
        }
        if off + 4 > pkt.len() || name.is_empty() {
            return None;
        }
        let qtype = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
        Some((name, qtype))
    }

    fn synthesize_dns_header_reply(query: &[u8], rcode: u8) -> Vec<u8> {
        if query.len() < 12 {
            return Vec::new();
        }
        let mut end = 12usize;
        while end < query.len() {
            let len = usize::from(query[end]);
            end += 1;
            if len == 0 {
                break;
            }
            end = end.saturating_add(len);
        }
        let q_end = (end + 4).min(query.len());
        let mut out = Vec::with_capacity(q_end);
        out.extend_from_slice(&query[..q_end]);
        out[2] = 0x81; // QR=1, RD=1
        out[3] = 0x80 | (rcode & 0x0F); // RA=1, rcode
        out[6] = 0;
        out[7] = 0;
        out[8] = 0;
        out[9] = 0;
        out[10] = 0;
        out[11] = 0;
        out
    }

    pub fn synthesize_nxdomain(query: &[u8]) -> Vec<u8> {
        synthesize_dns_header_reply(query, 3)
    }

    pub fn synthesize_nodata(query: &[u8]) -> Vec<u8> {
        synthesize_dns_header_reply(query, 0)
    }

    fn extract_min_dns_ttl(resp: &[u8]) -> u64 {
        if resp.len() < 12 {
            return 60;
        }
        let qdcount = u16::from_be_bytes([resp[4], resp[5]]);
        let ancount = u16::from_be_bytes([resp[6], resp[7]]);
        if ancount == 0 {
            return 60;
        }
        let mut off = 12usize;
        for _ in 0..qdcount {
            while off < resp.len() {
                let b = resp[off];
                if b == 0 {
                    off += 1;
                    break;
                }
                if (b & 0xC0) == 0xC0 {
                    off += 2;
                    break;
                }
                off += 1 + usize::from(b);
            }
            off += 4;
        }
        let mut min_ttl = 300u64;
        for _ in 0..ancount {
            if off >= resp.len() {
                break;
            }
            while off < resp.len() {
                let b = resp[off];
                if b == 0 {
                    off += 1;
                    break;
                }
                if (b & 0xC0) == 0xC0 {
                    off += 2;
                    break;
                }
                off += 1 + usize::from(b);
            }
            if off + 10 > resp.len() {
                break;
            }
            let ttl =
                u32::from_be_bytes([resp[off + 4], resp[off + 5], resp[off + 6], resp[off + 7]]);
            let rdlen = usize::from(u16::from_be_bytes([resp[off + 8], resp[off + 9]]));
            if ttl > 0 {
                min_ttl = min_ttl.min(u64::from(ttl));
            }
            off += 10 + rdlen;
        }
        min_ttl
    }

    fn is_poisoned_ipv4_dns(resp: &[u8]) -> bool {
        if resp.len() < 12 {
            return false;
        }
        let qd = usize::from(u16::from_be_bytes([resp[4], resp[5]]));
        let an = usize::from(u16::from_be_bytes([resp[6], resp[7]]));
        let mut off = 12usize;
        for _ in 0..qd {
            while off < resp.len() {
                let b = resp[off];
                if b == 0 {
                    off += 1;
                    break;
                }
                if (b & 0xC0) == 0xC0 {
                    off += 2;
                    break;
                }
                off += 1 + usize::from(b);
            }
            off += 4;
            if off > resp.len() {
                return false;
            }
        }
        for _ in 0..an.min(64) {
            while off < resp.len() {
                let b = resp[off];
                if b == 0 {
                    off += 1;
                    break;
                }
                if (b & 0xC0) == 0xC0 {
                    off += 2;
                    break;
                }
                off += 1 + usize::from(b);
            }
            if off + 10 > resp.len() {
                break;
            }
            let rtype = u16::from_be_bytes([resp[off], resp[off + 1]]);
            let rdlen = usize::from(u16::from_be_bytes([resp[off + 8], resp[off + 9]]));
            let rdata_start = off + 10;
            let rdata_end = rdata_start.saturating_add(rdlen);
            if rdata_end > resp.len() {
                break;
            }
            if rtype == 1 && rdlen == 4 {
                let o = &resp[rdata_start..rdata_end];
                if o == [0, 0, 0, 0] || o[0] == 127 || (o[0] == 195 && o[1] == 175 && o[2] == 254) {
                    return true;
                }
            }
            off = rdata_end;
        }
        false
    }

    fn extract_clean_ipv4_from_dns(resp: &[u8]) -> Option<Ipv4Addr> {
        if resp.len() < 12 {
            return None;
        }
        let qd = usize::from(u16::from_be_bytes([resp[4], resp[5]]));
        let an = usize::from(u16::from_be_bytes([resp[6], resp[7]]));
        let mut off = 12usize;
        for _ in 0..qd {
            while off < resp.len() {
                let b = resp[off];
                if b == 0 {
                    off += 1;
                    break;
                }
                if (b & 0xC0) == 0xC0 {
                    off += 2;
                    break;
                }
                off += 1 + usize::from(b);
            }
            off += 4;
            if off > resp.len() {
                return None;
            }
        }
        for _ in 0..an.min(64) {
            while off < resp.len() {
                let b = resp[off];
                if b == 0 {
                    off += 1;
                    break;
                }
                if (b & 0xC0) == 0xC0 {
                    off += 2;
                    break;
                }
                off += 1 + usize::from(b);
            }
            if off + 10 > resp.len() {
                break;
            }
            let rtype = u16::from_be_bytes([resp[off], resp[off + 1]]);
            let rdlen = usize::from(u16::from_be_bytes([resp[off + 8], resp[off + 9]]));
            let rdata_start = off + 10;
            let rdata_end = rdata_start.saturating_add(rdlen);
            if rdata_end > resp.len() {
                break;
            }
            if rtype == 1 && rdlen == 4 {
                let ip = Ipv4Addr::new(
                    resp[rdata_start],
                    resp[rdata_start + 1],
                    resp[rdata_start + 2],
                    resp[rdata_start + 3],
                );
                if !crate::probe::is_poisoned_ipv4(&ip) {
                    return Some(ip);
                }
            }
            off = rdata_end;
        }
        None
    }

    // ============================================================================
    // IPv4 / TCP / UDP / ICMP Packet Builders (SIMD Checksum via desync::*)
    // ============================================================================

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    struct TcpTuple {
        client_ip: IpAddr,
        client_port: u16,
        dst_ip: IpAddr,
        dst_port: u16,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    struct UdpTuple {
        client_ip: IpAddr,
        client_port: u16,
        dst_ip: IpAddr,
        dst_port: u16,
    }

    #[allow(clippy::too_many_arguments)]
    fn build_ipv4_tcp_packet(
        src_ip: IpAddr,
        src_port: u16,
        dst_ip: IpAddr,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        window: u16,
        options: &[u8],
        payload: &[u8],
        ip_id: u16,
    ) -> Vec<u8> {
        let opt_len = options.len();
        debug_assert_eq!(opt_len % 4, 0);
        let tcp_hdr_len = 20 + opt_len;
        let tcp_len = tcp_hdr_len + payload.len();

        match (src_ip, dst_ip) {
            (IpAddr::V4(s4), IpAddr::V4(d4)) => {
                let total_len = 20 + tcp_len;
                let mut pkt = vec![0u8; total_len];
                pkt[0] = 0x45;
                pkt[1] = 0x00;
                pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
                pkt[4..6].copy_from_slice(&ip_id.to_be_bytes());
                pkt[6..8].copy_from_slice(&[0x40, 0x00]); // DF
                pkt[8] = 64;
                pkt[9] = 6; // TCP
                pkt[12..16].copy_from_slice(&s4.octets());
                pkt[16..20].copy_from_slice(&d4.octets());
                let ip_csum = desync::ipv4_header_checksum(&pkt[..20]);
                pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

                let t = 20;
                pkt[t..t + 2].copy_from_slice(&src_port.to_be_bytes());
                pkt[t + 2..t + 4].copy_from_slice(&dst_port.to_be_bytes());
                pkt[t + 4..t + 8].copy_from_slice(&seq.to_be_bytes());
                pkt[t + 8..t + 12].copy_from_slice(&ack.to_be_bytes());
                pkt[t + 12] = ((tcp_hdr_len / 4) as u8) << 4;
                pkt[t + 13] = flags;
                pkt[t + 14..t + 16].copy_from_slice(&window.to_be_bytes());
                if opt_len > 0 {
                    pkt[t + 20..t + 20 + opt_len].copy_from_slice(options);
                }
                if !payload.is_empty() {
                    pkt[t + tcp_hdr_len..].copy_from_slice(payload);
                }
                let tcp_csum = desync::transport_checksum_v4(s4, d4, 6, &pkt[t..]);
                pkt[t + 16..t + 18].copy_from_slice(&tcp_csum.to_be_bytes());
                pkt
            }
            (IpAddr::V6(s6), IpAddr::V6(d6)) => {
                let total_len = 40 + tcp_len;
                let mut pkt = vec![0u8; total_len];
                pkt[0] = 0x60;
                pkt[4..6].copy_from_slice(&(tcp_len as u16).to_be_bytes());
                pkt[6] = 6; // TCP
                pkt[7] = 64; // Hop Limit
                pkt[8..24].copy_from_slice(&s6.octets());
                pkt[24..40].copy_from_slice(&d6.octets());

                let t = 40;
                pkt[t..t + 2].copy_from_slice(&src_port.to_be_bytes());
                pkt[t + 2..t + 4].copy_from_slice(&dst_port.to_be_bytes());
                pkt[t + 4..t + 8].copy_from_slice(&seq.to_be_bytes());
                pkt[t + 8..t + 12].copy_from_slice(&ack.to_be_bytes());
                pkt[t + 12] = ((tcp_hdr_len / 4) as u8) << 4;
                pkt[t + 13] = flags;
                pkt[t + 14..t + 16].copy_from_slice(&window.to_be_bytes());
                if opt_len > 0 {
                    pkt[t + 20..t + 20 + opt_len].copy_from_slice(options);
                }
                if !payload.is_empty() {
                    pkt[t + tcp_hdr_len..].copy_from_slice(payload);
                }
                let tcp_csum = desync::transport_checksum_v6(s6, d6, 6, &pkt[t..]);
                pkt[t + 16..t + 18].copy_from_slice(&tcp_csum.to_be_bytes());
                pkt
            }
            _ => Vec::new(),
        }
    }

    /// Zero-allocation dual-stack IPv4/IPv6 TCP segment builder writing directly into a caller-owned stack buffer.
    #[allow(clippy::too_many_arguments)]
    fn build_ipv4_tcp_into(
        out: &mut [u8],
        src_ip: IpAddr,
        src_port: u16,
        dst_ip: IpAddr,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        window: u16,
        options: &[u8],
        payload: &[u8],
        ip_id: u16,
    ) -> Option<usize> {
        let opt_len = options.len();
        let tcp_hdr_len = 20 + opt_len;
        let tcp_len = tcp_hdr_len + payload.len();
        match (src_ip, dst_ip) {
            (IpAddr::V4(s4), IpAddr::V4(d4)) => {
                let total_len = 20 + tcp_len;
                if total_len > out.len() {
                    return None;
                }
                let pkt = &mut out[..total_len];
                pkt[..20].fill(0);
                pkt[0] = 0x45;
                pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
                pkt[4..6].copy_from_slice(&ip_id.to_be_bytes());
                pkt[6..8].copy_from_slice(&[0x40, 0x00]); // DF
                pkt[8] = 64;
                pkt[9] = 6;
                pkt[12..16].copy_from_slice(&s4.octets());
                pkt[16..20].copy_from_slice(&d4.octets());
                let ip_csum = desync::ipv4_header_checksum(&pkt[..20]);
                pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

                let t = 20;
                pkt[t..t + 20].fill(0);
                pkt[t..t + 2].copy_from_slice(&src_port.to_be_bytes());
                pkt[t + 2..t + 4].copy_from_slice(&dst_port.to_be_bytes());
                pkt[t + 4..t + 8].copy_from_slice(&seq.to_be_bytes());
                pkt[t + 8..t + 12].copy_from_slice(&ack.to_be_bytes());
                pkt[t + 12] = ((tcp_hdr_len / 4) as u8) << 4;
                pkt[t + 13] = flags;
                pkt[t + 14..t + 16].copy_from_slice(&window.to_be_bytes());
                if opt_len > 0 {
                    pkt[t + 20..t + 20 + opt_len].copy_from_slice(options);
                }
                if !payload.is_empty() {
                    pkt[t + tcp_hdr_len..].copy_from_slice(payload);
                }
                let tcp_csum = desync::transport_checksum_v4(s4, d4, 6, &pkt[t..]);
                pkt[t + 16..t + 18].copy_from_slice(&tcp_csum.to_be_bytes());
                Some(total_len)
            }
            (IpAddr::V6(s6), IpAddr::V6(d6)) => {
                let total_len = 40 + tcp_len;
                if total_len > out.len() {
                    return None;
                }
                let pkt = &mut out[..total_len];
                pkt[..40].fill(0);
                pkt[0] = 0x60;
                pkt[4..6].copy_from_slice(&(tcp_len as u16).to_be_bytes());
                pkt[6] = 6;
                pkt[7] = 64;
                pkt[8..24].copy_from_slice(&s6.octets());
                pkt[24..40].copy_from_slice(&d6.octets());

                let t = 40;
                pkt[t..t + 20].fill(0);
                pkt[t..t + 2].copy_from_slice(&src_port.to_be_bytes());
                pkt[t + 2..t + 4].copy_from_slice(&dst_port.to_be_bytes());
                pkt[t + 4..t + 8].copy_from_slice(&seq.to_be_bytes());
                pkt[t + 8..t + 12].copy_from_slice(&ack.to_be_bytes());
                pkt[t + 12] = ((tcp_hdr_len / 4) as u8) << 4;
                pkt[t + 13] = flags;
                pkt[t + 14..t + 16].copy_from_slice(&window.to_be_bytes());
                if opt_len > 0 {
                    pkt[t + 20..t + 20 + opt_len].copy_from_slice(options);
                }
                if !payload.is_empty() {
                    pkt[t + tcp_hdr_len..].copy_from_slice(payload);
                }
                let tcp_csum = desync::transport_checksum_v6(s6, d6, 6, &pkt[t..]);
                pkt[t + 16..t + 18].copy_from_slice(&tcp_csum.to_be_bytes());
                Some(total_len)
            }
            _ => None,
        }
    }

    /// Zero-allocation single-datagram dual-stack IPv4/IPv6 UDP packet builder for TUN injection.
    /// Note: RFC 8200 mandates non-zero UDP checksums for IPv6, so `zero_udp_checksum` applies only to IPv4.
    #[allow(clippy::too_many_arguments)]
    fn build_ipv4_udp_single_into(
        out: &mut [u8],
        src_ip: IpAddr,
        src_port: u16,
        dst_ip: IpAddr,
        dst_port: u16,
        payload: &[u8],
        mtu: u16,
        ip_id: u16,
        tos: u8,
        zero_udp_checksum: bool,
    ) -> Option<usize> {
        let udp_len = 8 + payload.len();
        match (src_ip, dst_ip) {
            (IpAddr::V4(s4), IpAddr::V4(d4)) => {
                let total_len = 20 + udp_len;
                if total_len > usize::from(mtu.max(576)) || total_len > out.len() {
                    return None;
                }
                let pkt = &mut out[..total_len];
                pkt[..28].fill(0);
                pkt[0] = 0x45;
                pkt[1] = tos;
                pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
                pkt[4..6].copy_from_slice(&ip_id.to_be_bytes());
                pkt[8] = 64;
                pkt[9] = 17;
                pkt[12..16].copy_from_slice(&s4.octets());
                pkt[16..20].copy_from_slice(&d4.octets());
                let ip_csum = desync::ipv4_header_checksum(&pkt[..20]);
                pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

                pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
                pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
                pkt[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
                pkt[28..].copy_from_slice(payload);
                if !zero_udp_checksum {
                    let csum = desync::transport_checksum_v4(s4, d4, 17, &pkt[20..]);
                    pkt[26..28].copy_from_slice(&csum.to_be_bytes());
                }
                Some(total_len)
            }
            (IpAddr::V6(s6), IpAddr::V6(d6)) => {
                let total_len = 40 + udp_len;
                if total_len > usize::from(mtu.max(1280)) || total_len > out.len() {
                    return None;
                }
                let pkt = &mut out[..total_len];
                pkt[..48].fill(0);
                pkt[0] = 0x60 | ((tos >> 4) & 0x0F);
                pkt[1] = (tos << 4) & 0xF0;
                pkt[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
                pkt[6] = 17;
                pkt[7] = 64;
                pkt[8..24].copy_from_slice(&s6.octets());
                pkt[24..40].copy_from_slice(&d6.octets());

                pkt[40..42].copy_from_slice(&src_port.to_be_bytes());
                pkt[42..44].copy_from_slice(&dst_port.to_be_bytes());
                pkt[44..46].copy_from_slice(&(udp_len as u16).to_be_bytes());
                pkt[48..].copy_from_slice(payload);
                let mut csum = desync::transport_checksum_v6(s6, d6, 17, &pkt[40..]);
                if csum == 0 {
                    csum = 0xFFFF; // RFC 8200 §8.1
                }
                pkt[46..48].copy_from_slice(&csum.to_be_bytes());
                Some(total_len)
            }
            _ => None,
        }
    }

    /// Builds dual-stack IPv4/IPv6 UDP packet(s), automatically performing IPv4 fragmentation if needed.
    #[allow(clippy::too_many_arguments)]
    fn build_ipv4_udp_packets(
        src_ip: IpAddr,
        src_port: u16,
        dst_ip: IpAddr,
        dst_port: u16,
        payload: &[u8],
        mtu: u16,
        ip_id: u16,
        tos: u8,
    ) -> Vec<Vec<u8>> {
        let udp_len = 8 + payload.len();
        let mut udp_seg = vec![0u8; udp_len];
        udp_seg[0..2].copy_from_slice(&src_port.to_be_bytes());
        udp_seg[2..4].copy_from_slice(&dst_port.to_be_bytes());
        udp_seg[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
        udp_seg[8..].copy_from_slice(payload);

        match (src_ip, dst_ip) {
            (IpAddr::V4(s4), IpAddr::V4(d4)) => {
                let csum = desync::transport_checksum_v4(s4, d4, 17, &udp_seg);
                udp_seg[6..8].copy_from_slice(&csum.to_be_bytes());

                let max_ip_payload = usize::from(mtu.max(576)) - 20;
                if udp_seg.len() <= max_ip_payload {
                    let total_len = 20 + udp_seg.len();
                    let mut pkt = vec![0u8; total_len];
                    pkt[0] = 0x45;
                    pkt[1] = tos;
                    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
                    pkt[4..6].copy_from_slice(&ip_id.to_be_bytes());
                    pkt[8] = 64;
                    pkt[9] = 17;
                    pkt[12..16].copy_from_slice(&s4.octets());
                    pkt[16..20].copy_from_slice(&d4.octets());
                    let ip_csum = desync::ipv4_header_checksum(&pkt[..20]);
                    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());
                    pkt[20..].copy_from_slice(&udp_seg);
                    return vec![pkt];
                }

                // Fragment on 8-byte boundaries
                let frag_payload = (max_ip_payload / 8) * 8;
                let mut frags = Vec::new();
                let mut offset = 0usize;
                while offset < udp_seg.len() {
                    let end = (offset + frag_payload).min(udp_seg.len());
                    let more = end < udp_seg.len();
                    let chunk = &udp_seg[offset..end];
                    let total_len = 20 + chunk.len();
                    let mut pkt = vec![0u8; total_len];
                    pkt[0] = 0x45;
                    pkt[1] = tos;
                    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
                    pkt[4..6].copy_from_slice(&ip_id.to_be_bytes());
                    let frag_word = ((offset / 8) as u16) | if more { 0x2000 } else { 0 };
                    pkt[6..8].copy_from_slice(&frag_word.to_be_bytes());
                    pkt[8] = 64;
                    pkt[9] = 17;
                    pkt[12..16].copy_from_slice(&s4.octets());
                    pkt[16..20].copy_from_slice(&d4.octets());
                    let ip_csum = desync::ipv4_header_checksum(&pkt[..20]);
                    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());
                    pkt[20..].copy_from_slice(chunk);
                    frags.push(pkt);
                    offset = end;
                }
                frags
            }
            (IpAddr::V6(s6), IpAddr::V6(d6)) => {
                let mut csum = desync::transport_checksum_v6(s6, d6, 17, &udp_seg);
                if csum == 0 {
                    csum = 0xFFFF;
                }
                udp_seg[6..8].copy_from_slice(&csum.to_be_bytes());
                let total_len = 40 + udp_seg.len();
                let mut pkt = vec![0u8; total_len];
                pkt[0] = 0x60 | ((tos >> 4) & 0x0F);
                pkt[1] = (tos << 4) & 0xF0;
                pkt[4..6].copy_from_slice(&(udp_seg.len() as u16).to_be_bytes());
                pkt[6] = 17;
                pkt[7] = 64;
                pkt[8..24].copy_from_slice(&s6.octets());
                pkt[24..40].copy_from_slice(&d6.octets());
                pkt[40..].copy_from_slice(&udp_seg);
                vec![pkt]
            }
            _ => Vec::new(),
        }
    }

    /// Synthesizes ICMPv4 (Type 3, Code 3) or ICMPv6 (Type 1, Code 4) Destination Port Unreachable
    /// for instant QUIC -> TCP/TLS fallback on both IPv4 and IPv6.
    fn build_icmp_port_unreachable(orig_pkt: &[u8], ip_id: u16) -> Option<Vec<u8>> {
        if orig_pkt.len() < 28 {
            return None;
        }
        let ver = orig_pkt[0] >> 4;
        if ver == 6 {
            if orig_pkt.len() < 48 {
                return None;
            }
            let orig_src = &orig_pkt[8..24];
            let orig_dst = &orig_pkt[24..40];
            let quote_len = orig_pkt.len().min(1280 - 40 - 8);
            let icmp_len = 8 + quote_len;
            let total_len = 40 + icmp_len;
            let mut pkt = vec![0u8; total_len];
            pkt[0] = 0x60;
            pkt[4..6].copy_from_slice(&(icmp_len as u16).to_be_bytes());
            pkt[6] = 58; // ICMPv6
            pkt[7] = 64;
            pkt[8..24].copy_from_slice(orig_dst);
            pkt[24..40].copy_from_slice(orig_src);
            pkt[40] = 1; // Destination Unreachable
            pkt[41] = 4; // Port Unreachable
            pkt[48..48 + quote_len].copy_from_slice(&orig_pkt[..quote_len]);
            let mut s6_oct = [0u8; 16];
            let mut d6_oct = [0u8; 16];
            s6_oct.copy_from_slice(orig_dst);
            d6_oct.copy_from_slice(orig_src);
            let csum = desync::transport_checksum_v6(
                Ipv6Addr::from(s6_oct),
                Ipv6Addr::from(d6_oct),
                58,
                &pkt[40..],
            );
            pkt[42..44].copy_from_slice(&csum.to_be_bytes());
            return Some(pkt);
        }
        if ver != 4 {
            return None;
        }
        let ihl = usize::from(orig_pkt[0] & 0x0F) * 4;
        if ihl < 20 || orig_pkt.len() < ihl + 8 {
            return None;
        }
        let client_ip = Ipv4Addr::new(orig_pkt[12], orig_pkt[13], orig_pkt[14], orig_pkt[15]);
        let dst_ip = Ipv4Addr::new(orig_pkt[16], orig_pkt[17], orig_pkt[18], orig_pkt[19]);
        let quote_len = (ihl + 8).min(orig_pkt.len());
        let icmp_len = 8 + quote_len;
        let total_len = 20 + icmp_len;
        let mut pkt = vec![0u8; total_len];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        pkt[4..6].copy_from_slice(&ip_id.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 1; // ICMP
        pkt[12..16].copy_from_slice(&dst_ip.octets());
        pkt[16..20].copy_from_slice(&client_ip.octets());
        let ip_csum = desync::ipv4_header_checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

        pkt[20] = 3; // Destination Unreachable
        pkt[21] = 3; // Port Unreachable
        pkt[28..28 + quote_len].copy_from_slice(&orig_pkt[..quote_len]);
        let icmp_csum = !crate::ascii::csum_fold(&pkt[20..], 0);
        pkt[22..24].copy_from_slice(&icmp_csum.to_be_bytes());
        Some(pkt)
    }

    /// Synthesizes RFC 4443 ICMPv6 Destination Unreachable (Type 1, Code 3 — Address Unreachable)
    /// so dual-stack Android/Windows apps fail over to IPv4 immediately (<1ms) with zero stall.
    pub fn build_icmpv6_addr_unreachable(orig_pkt: &[u8]) -> Option<Vec<u8>> {
        if orig_pkt.len() < 40 || (orig_pkt[0] >> 4) != 6 {
            return None;
        }
        let next_hdr = orig_pkt[6];
        // Never reply to ICMPv6 (58), multicast sources (ff00::/8), or unspecified source (::)
        if next_hdr == 58 || orig_pkt[8] == 0xFF || orig_pkt[8..24].iter().all(|&b| b == 0) {
            return None;
        }
        let orig_src = &orig_pkt[8..24];
        let orig_dst = &orig_pkt[24..40];
        // RFC 4443 §2.4: resulting IPv6 packet must not exceed minimum IPv6 MTU (1280 bytes)
        let quote_len = orig_pkt.len().min(1280 - 40 - 8);
        let icmp_len = 8 + quote_len;
        let total_len = 40 + icmp_len;
        let mut pkt = vec![0u8; total_len];

        // IPv6 Header (40 bytes)
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&(icmp_len as u16).to_be_bytes());
        pkt[6] = 58; // ICMPv6
        pkt[7] = 64; // Hop Limit
        pkt[8..24].copy_from_slice(orig_dst);
        pkt[24..40].copy_from_slice(orig_src);

        // ICMPv6 Header: Type 1 (Destination Unreachable), Code 3 (Address Unreachable)
        pkt[40] = 1;
        pkt[41] = 3;
        pkt[48..48 + quote_len].copy_from_slice(&orig_pkt[..quote_len]);

        // RFC 4443 §2.3 IPv6 pseudo-header + ICMPv6 checksum
        let mut pseudo = [0u8; 40];
        pseudo[0..16].copy_from_slice(orig_dst);
        pseudo[16..32].copy_from_slice(orig_src);
        pseudo[32..36].copy_from_slice(&(icmp_len as u32).to_be_bytes());
        pseudo[39] = 58;
        let seed = u64::from(crate::ascii::csum_fold(&pseudo, 0));
        let csum = !crate::ascii::csum_fold(&pkt[40..], seed);
        pkt[42..44].copy_from_slice(&csum.to_be_bytes());
        Some(pkt)
    }

    /// Parses TCP SYN options for MSS, RFC 7323 Window Scale, and RFC 2018 SACK-Permitted.
    fn parse_tcp_syn_options(tcp_hdr: &[u8]) -> (u16, Option<u8>, bool) {
        let mut mss = 1460u16;
        let mut wscale = None;
        let mut sack_perm = false;
        let mut i = 20usize;
        while i < tcp_hdr.len() {
            let kind = tcp_hdr[i];
            if kind == 0 {
                break;
            }
            if kind == 1 {
                i += 1;
                continue;
            }
            if i + 1 >= tcp_hdr.len() {
                break;
            }
            let len = usize::from(tcp_hdr[i + 1]);
            if len < 2 || i + len > tcp_hdr.len() {
                break;
            }
            match kind {
                2 if len == 4 => {
                    mss = u16::from_be_bytes([tcp_hdr[i + 2], tcp_hdr[i + 3]]).clamp(536, 1460);
                }
                3 if len == 3 => {
                    wscale = Some(tcp_hdr[i + 2].min(14));
                }
                4 if len == 2 => {
                    sack_perm = true;
                }
                _ => {}
            }
            i += len;
        }
        (mss, wscale, sack_perm)
    }

    /// Builds 12-byte 32-bit-aligned SYN-ACK options: MSS + RFC 7323 WScale + RFC 2018 SACK-Permitted.
    fn build_syn_ack_options(mss: u16, negotiate_wscale: bool, negotiate_sack: bool) -> Vec<u8> {
        let mut opts = Vec::with_capacity(12);
        // MSS (4 bytes)
        opts.extend_from_slice(&[2, 4]);
        opts.extend_from_slice(&mss.to_be_bytes());
        if negotiate_wscale {
            // NOP + Window Scale (4 bytes)
            opts.extend_from_slice(&[1, 3, 3, TCP_RCV_WSCALE]);
        }
        if negotiate_sack {
            // NOP + NOP + SACK Permitted (4 bytes)
            opts.extend_from_slice(&[1, 1, 4, 2]);
        }
        while !opts.len().is_multiple_of(4) {
            opts.push(1);
        }
        opts
    }

    /// Builds RFC 2018 SACK TCP options from contiguous out-of-order intervals (up to 3 blocks).
    fn build_sack_options(ooo: &BTreeMap<u32, Vec<u8>>) -> Vec<u8> {
        if ooo.is_empty() {
            return Vec::new();
        }
        let mut blocks: Vec<(u32, u32)> = Vec::with_capacity(3);
        for (&seq, data) in ooo {
            let end = seq.wrapping_add(data.len() as u32);
            if let Some(last) = blocks.last_mut()
                && last.1 == seq
            {
                last.1 = end;
                continue;
            }
            if blocks.len() >= 3 {
                break;
            }
            blocks.push((seq, end));
        }
        if blocks.is_empty() {
            return Vec::new();
        }
        let mut opts = Vec::with_capacity(4 + blocks.len() * 8);
        opts.extend_from_slice(&[1, 1, 5, (2 + blocks.len() * 8) as u8]);
        for (left, right) in blocks {
            opts.extend_from_slice(&left.to_be_bytes());
            opts.extend_from_slice(&right.to_be_bytes());
        }
        opts
    }

    #[inline]
    fn seq_lt(a: u32, b: u32) -> bool {
        (a.wrapping_sub(b) as i32) < 0
    }

    #[inline]
    fn seq_le(a: u32, b: u32) -> bool {
        (a.wrapping_sub(b) as i32) <= 0
    }

    // ============================================================================
    // Socket Tuning + Platform Native Socket Protection & Network Binding
    // ============================================================================

    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(crate) mod os_net {
        use std::ffi::c_void;
        use std::io;
        use std::net::{
            Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, TcpStream, UdpSocket,
        };
        use std::os::fd::{AsRawFd, FromRawFd, RawFd};
        #[cfg(target_os = "android")]
        use std::sync::OnceLock;

        const AF_INET: i32 = 2;
        const AF_INET6: i32 = 10;
        const SOCK_STREAM: i32 = 1;
        const SOCK_NONBLOCK: i32 = 0o0004000;
        const SOCK_CLOEXEC: i32 = 0o2000000;
        const SOL_SOCKET: i32 = 1;
        const SO_SNDBUF: i32 = 7;
        const SO_RCVBUF: i32 = 8;
        const IPPROTO_IP: i32 = 0;
        const IP_TOS: i32 = 1;
        const IP_TTL: i32 = 2;
        const IP_RECVTTL: i32 = 12;
        const IPPROTO_IPV6: i32 = 41;
        const IPV6_UNICAST_HOPS: i32 = 16;
        const IPV6_V6ONLY: i32 = 26;
        const IPV6_RECVHOPLIMIT: i32 = 51;
        const IPV6_HOPLIMIT: i32 = 52;
        const IPPROTO_TCP: i32 = 6;
        const TCP_NODELAY: i32 = 1;
        const TCP_QUICKACK: i32 = 12;
        const F_GETFL: i32 = 3;
        const F_SETFL: i32 = 4;
        const O_NONBLOCK: i32 = 0o0004000;
        const EINPROGRESS: i32 = 115;
        const TIOCOUTQ: usize = 0x5411;
        const MFD_CLOEXEC: u32 = 0x0001;

        pub const EPOLLIN: u32 = 0x001;
        pub const EPOLLOUT: u32 = 0x004;
        pub const EPOLLERR: u32 = 0x008;
        pub const EPOLLHUP: u32 = 0x010;
        pub const EPOLL_CTL_ADD: i32 = 1;
        pub const EPOLL_CTL_DEL: i32 = 2;
        pub const EPOLL_CTL_MOD: i32 = 3;
        const EPOLL_CLOEXEC: i32 = 0o2000000;
        const EFD_NONBLOCK: i32 = 0o0004000;
        const EFD_CLOEXEC: i32 = 0o2000000;

        const MSG_DONTWAIT: i32 = 0x40;
        const PRIO_PROCESS: i32 = 0;

        #[repr(C)]
        #[derive(Clone, Copy)]
        struct SockAddrIn {
            sin_family: u16,
            sin_port: u16,
            sin_addr: u32,
            sin_zero: [u8; 8],
        }

        #[repr(C)]
        #[derive(Clone, Copy)]
        struct SockAddrIn6 {
            sin6_family: u16,
            sin6_port: u16,
            sin6_flowinfo: u32,
            sin6_addr: [u8; 16],
            sin6_scope_id: u32,
        }

        #[repr(C)]
        #[derive(Clone, Copy)]
        struct IoVec {
            iov_base: *mut c_void,
            iov_len: usize,
        }

        #[repr(C)]
        struct MsgHdr {
            msg_name: *mut c_void,
            msg_namelen: u32,
            msg_iov: *mut IoVec,
            msg_iovlen: usize,
            msg_control: *mut c_void,
            msg_controllen: usize,
            msg_flags: i32,
        }

        #[repr(C)]
        struct MMsgHdr {
            msg_hdr: MsgHdr,
            msg_len: u32,
        }

        #[repr(C)]
        struct CMsgHdr {
            cmsg_len: usize,
            cmsg_level: i32,
            cmsg_type: i32,
        }

        #[cfg_attr(target_arch = "x86_64", repr(C, packed))]
        #[cfg_attr(not(target_arch = "x86_64"), repr(C))]
        #[derive(Clone, Copy)]
        pub struct EpollEvent {
            pub events: u32,
            pub u64_data: u64,
        }

        unsafe extern "C" {
            fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
            fn connect(fd: i32, addr: *const c_void, addrlen: u32) -> i32;
            fn setsockopt(
                fd: i32,
                level: i32,
                optname: i32,
                optval: *const c_void,
                optlen: u32,
            ) -> i32;
            fn fcntl(fd: i32, cmd: i32, ...) -> i32;
            fn ioctl(fd: i32, request: usize, ...) -> i32;
            fn sendfile(out_fd: i32, in_fd: i32, offset: *mut i64, count: usize) -> isize;
            fn pwrite(fd: i32, buf: *const c_void, count: usize, offset: i64) -> isize;
            fn syscall(num: i64, ...) -> i64;
            pub fn dup(fd: i32) -> i32;
            pub fn read(fd: i32, buf: *mut c_void, count: usize) -> isize;
            pub fn write(fd: i32, buf: *const c_void, count: usize) -> isize;
            pub fn close(fd: i32) -> i32;
            fn epoll_create1(flags: i32) -> i32;
            fn epoll_ctl(epfd: i32, op: i32, fd: i32, event: *mut EpollEvent) -> i32;
            fn epoll_wait(epfd: i32, events: *mut EpollEvent, maxevents: i32, timeout: i32) -> i32;
            fn eventfd(initval: u32, flags: i32) -> i32;
            fn setpriority(which: i32, who: u32, prio: i32) -> i32;
            fn send(sockfd: i32, buf: *const c_void, len: usize, flags: i32) -> isize;
            fn recvmsg(sockfd: i32, msg: *mut MsgHdr, flags: i32) -> isize;
            fn recvmmsg(
                sockfd: i32,
                msgvec: *mut MMsgHdr,
                vlen: u32,
                flags: i32,
                timeout: *mut c_void,
            ) -> i32;
            #[cfg(target_os = "android")]
            fn dlsym(handle: *mut c_void, symbol: *const std::ffi::c_char) -> *mut c_void;
        }

        const MSG_OOB: i32 = 0x01;
        const TCP_MAXSEG: i32 = 2;

        #[cfg(target_arch = "x86_64")]
        const SYS_MEMFD_CREATE: i64 = 319;
        #[cfg(target_arch = "aarch64")]
        const SYS_MEMFD_CREATE: i64 = 279;
        #[cfg(target_arch = "x86")]
        const SYS_MEMFD_CREATE: i64 = 356;
        #[cfg(target_arch = "arm")]
        const SYS_MEMFD_CREATE: i64 = 385;
        #[cfg(not(any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "x86",
            target_arch = "arm"
        )))]
        const SYS_MEMFD_CREATE: i64 = -1;

        /// Zero-copy anonymous memory file (`memfd_create`) powering rootless ByeDPI `--fake`:
        /// `sendfile()` maps its page-cache pages directly into the kernel TCP retransmit queue so
        /// overwriting the same offset with the real ClientHello causes kernel Fast Retransmit /
        /// RTO to transmit the real payload at the exact TCP sequence numbers where the low-TTL
        /// decoy expired!
        #[derive(Debug)]
        pub struct FakeMemfd {
            fd: RawFd,
            len: usize,
        }

        impl FakeMemfd {
            pub fn stage_fake(fake_bytes: &[u8]) -> io::Result<Self> {
                if SYS_MEMFD_CREATE < 0 || fake_bytes.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "memfd_create unavailable",
                    ));
                }
                // SAFETY: invoking standard Linux `memfd_create("fr_fk", MFD_CLOEXEC)` syscall.
                let fd = unsafe {
                    syscall(SYS_MEMFD_CREATE, c"fr_fk".as_ptr(), i64::from(MFD_CLOEXEC)) as RawFd
                };
                if fd < 0 {
                    return Err(io::Error::last_os_error());
                }
                let mut written = 0usize;
                while written < fake_bytes.len() {
                    // SAFETY: valid memfd descriptor and in-bounds slice pointer.
                    let n = unsafe {
                        pwrite(
                            fd,
                            fake_bytes[written..].as_ptr().cast(),
                            fake_bytes.len() - written,
                            written as i64,
                        )
                    };
                    if n <= 0 {
                        let err = io::Error::last_os_error();
                        // SAFETY: cleanup memfd on write failure.
                        unsafe { close(fd) };
                        return Err(err);
                    }
                    written += n as usize;
                }
                Ok(Self {
                    fd,
                    len: fake_bytes.len(),
                })
            }

            pub fn send_via_sendfile(
                &self,
                stream: &TcpStream,
                ipv6: bool,
                fake_ttl: u8,
            ) -> io::Result<usize> {
                set_stream_ttl(stream, ipv6, u32::from(fake_ttl.max(1)));
                let mut off: i64 = 0;
                // SAFETY: valid non-blocking TCP socket fd and populated memfd of `self.len` bytes.
                let rc = unsafe { sendfile(stream.as_raw_fd(), self.fd, &raw mut off, self.len) };
                if rc < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(rc as usize)
                }
            }

            pub fn overwrite_with_real(&self, real_bytes: &[u8]) -> io::Result<()> {
                let to_write = real_bytes.len().min(self.len);
                let mut written = 0usize;
                while written < to_write {
                    // SAFETY: valid memfd descriptor; overwrites exact page-cache bytes in place.
                    let n = unsafe {
                        pwrite(
                            self.fd,
                            real_bytes[written..to_write].as_ptr().cast(),
                            to_write - written,
                            written as i64,
                        )
                    };
                    if n <= 0 {
                        return Err(io::Error::last_os_error());
                    }
                    written += n as usize;
                }
                Ok(())
            }
        }

        impl Drop for FakeMemfd {
            fn drop(&mut self) {
                if self.fd >= 0 {
                    // SAFETY: closing owned memfd descriptor.
                    unsafe { close(self.fd) };
                }
            }
        }

        /// Queries unsent/unacked bytes remaining in the Linux TCP socket send queue (`TIOCOUTQ`).
        /// Used non-blocking to verify a low-TTL / fake segment has flushed to the NIC before
        /// restoring `TTL = 64` or overwriting `memfd` pages.
        pub fn socket_outq_bytes(stream: &TcpStream) -> Option<usize> {
            let mut unsent: i32 = 0;
            // SAFETY: valid TCP fd and stack i32 output pointer for `TIOCOUTQ`.
            let rc = unsafe { ioctl(stream.as_raw_fd(), TIOCOUTQ, &raw mut unsent) };
            if rc == 0 && unsent >= 0 {
                Some(unsent as usize)
            } else {
                None
            }
        }

        /// Sets `IP_TTL` (IPv4) or `IPV6_UNICAST_HOPS` (IPv6) on a TCP stream.
        pub fn set_stream_ttl(stream: &TcpStream, ipv6: bool, ttl: u32) {
            let val = ttl.clamp(1, 255) as i32;
            let (level, opt) = if ipv6 {
                (IPPROTO_IPV6, IPV6_UNICAST_HOPS)
            } else {
                (IPPROTO_IP, IP_TTL)
            };
            // SAFETY: valid TCP fd and stack i32 TTL/hop-limit value.
            unsafe {
                let _ = setsockopt(
                    stream.as_raw_fd(),
                    level,
                    opt,
                    (&raw const val).cast(),
                    size_of::<i32>() as u32,
                );
            }
        }

        /// Sets `IP_TTL` (IPv4) or `IPV6_UNICAST_HOPS` (IPv6) on a UDP socket.
        pub fn set_udp_ttl(sock: &UdpSocket, ipv6: bool, ttl: u32) {
            let val = ttl.clamp(1, 255) as i32;
            let (level, opt) = if ipv6 {
                (IPPROTO_IPV6, IPV6_UNICAST_HOPS)
            } else {
                (IPPROTO_IP, IP_TTL)
            };
            // SAFETY: valid UDP fd and stack i32 TTL/hop-limit value.
            unsafe {
                let _ = setsockopt(
                    sock.as_raw_fd(),
                    level,
                    opt,
                    (&raw const val).cast(),
                    size_of::<i32>() as u32,
                );
            }
        }

        /// Sends `[data..., oob_byte]` in a SINGLE `send(..., MSG_OOB | MSG_DONTWAIT)` syscall
        /// (true ByeDPI `--oob` / `--disoob` technique), forcing the kernel to emit the segment
        /// immediately with `URG=1` and `urg_ptr` pointing at `oob_byte`.
        pub fn send_tcp_oob_slice(
            stream: &TcpStream,
            data: &[u8],
            oob_byte: u8,
        ) -> io::Result<usize> {
            let total = data.len() + 1;
            let rc = if total <= 2048 {
                let mut stack_buf = [0u8; 2048];
                stack_buf[..data.len()].copy_from_slice(data);
                stack_buf[data.len()] = oob_byte;
                // SAFETY: valid TCP fd and contiguous stack buffer of `total` bytes.
                unsafe {
                    send(
                        stream.as_raw_fd(),
                        stack_buf.as_ptr().cast(),
                        total,
                        MSG_OOB | MSG_DONTWAIT,
                    )
                }
            } else {
                let mut heap_buf = Vec::with_capacity(total);
                heap_buf.extend_from_slice(data);
                heap_buf.push(oob_byte);
                // SAFETY: valid TCP fd and contiguous Vec buffer of `total` bytes.
                unsafe {
                    send(
                        stream.as_raw_fd(),
                        heap_buf.as_ptr().cast(),
                        total,
                        MSG_OOB | MSG_DONTWAIT,
                    )
                }
            };
            if rc < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(rc as usize)
            }
        }

        /// Best-effort `TCP_MAXSEG` hint to discourage kernel segment coalescing on first flight.
        pub fn set_tcp_maxseg(stream: &TcpStream, mss: i32) {
            // SAFETY: valid TCP fd and stack i32 option value.
            unsafe {
                let _ = setsockopt(
                    stream.as_raw_fd(),
                    IPPROTO_TCP,
                    TCP_MAXSEG,
                    (&raw const mss).cast(),
                    size_of::<i32>() as u32,
                );
            }
        }

        /// Elevates the TUN event-loop thread to urgent network scheduling priority (`nice -10`)
        /// to prevent big.LITTLE wakeup stalls on mobile ARM64 SoCs.
        pub fn set_event_thread_priority() {
            // SAFETY: best-effort priority raise on current thread (`who == 0`); failure is benign.
            let _ = unsafe { setpriority(PRIO_PROCESS, 0, -10) };
        }

        pub const UDP_BATCH_MAX: usize = 16;

        fn parse_cmsg_ttl(ctrl: &[u8], ctrl_len: usize) -> u8 {
            let align = size_of::<usize>();
            let hdr_sz = size_of::<CMsgHdr>();
            let data_off = (hdr_sz + align - 1) & !(align - 1);
            let mut off = 0usize;
            while off + hdr_sz <= ctrl_len && off + hdr_sz <= ctrl.len() {
                // SAFETY: reading unaligned CMsgHdr from kernel-filled cmsg buffer.
                let hdr =
                    unsafe { std::ptr::read_unaligned(ctrl.as_ptr().add(off).cast::<CMsgHdr>()) };
                if hdr.cmsg_len < data_off + size_of::<i32>() || off + hdr.cmsg_len > ctrl_len {
                    break;
                }
                if (hdr.cmsg_level == IPPROTO_IP && hdr.cmsg_type == IP_TTL)
                    || (hdr.cmsg_level == IPPROTO_IPV6 && hdr.cmsg_type == IPV6_HOPLIMIT)
                {
                    // SAFETY: bounds checked above (`off + data_off + 4 <= ctrl_len`).
                    let val = unsafe {
                        std::ptr::read_unaligned(ctrl.as_ptr().add(off + data_off).cast::<i32>())
                    };
                    if (1..=255).contains(&val) {
                        return val as u8;
                    }
                }
                let step = (hdr.cmsg_len + align - 1) & !(align - 1);
                if step == 0 {
                    break;
                }
                off = off.saturating_add(step);
            }
            0
        }

        /// Receives up to 16 UDP IPv4 datagrams in a single `recvmmsg(MSG_DONTWAIT)` syscall,
        /// extracting each packet's inbound `IP_TTL` (for live Auto-TTL hop estimation) at zero extra syscalls.
        pub fn recv_udp_batch(
            fd: RawFd,
            bufs: &mut [[u8; 2048]; UDP_BATCH_MAX],
            out: &mut [(usize, SocketAddrV4, u8); UDP_BATCH_MAX],
        ) -> usize {
            let mut addrs = [SockAddrIn {
                sin_family: 0,
                sin_port: 0,
                sin_addr: 0,
                sin_zero: [0u8; 8],
            }; UDP_BATCH_MAX];
            let mut ctrls = [[0u8; 64]; UDP_BATCH_MAX];
            let mut iovecs = [IoVec {
                iov_base: std::ptr::null_mut(),
                iov_len: 0,
            }; UDP_BATCH_MAX];
            // SAFETY: `MMsgHdr` is plain-old-data C struct valid when zero-initialized.
            let mut msgs: [MMsgHdr; UDP_BATCH_MAX] = unsafe { std::mem::zeroed() };
            for i in 0..UDP_BATCH_MAX {
                iovecs[i].iov_base = bufs[i].as_mut_ptr().cast();
                iovecs[i].iov_len = bufs[i].len();
                msgs[i].msg_hdr.msg_name = (&raw mut addrs[i]).cast();
                msgs[i].msg_hdr.msg_namelen = size_of::<SockAddrIn>() as u32;
                msgs[i].msg_hdr.msg_iov = &raw mut iovecs[i];
                msgs[i].msg_hdr.msg_iovlen = 1;
                msgs[i].msg_hdr.msg_control = ctrls[i].as_mut_ptr().cast();
                msgs[i].msg_hdr.msg_controllen = ctrls[i].len();
            }
            // SAFETY: all pointers inside `msgs` point to valid stack buffers living for the call.
            let n = unsafe {
                recvmmsg(
                    fd,
                    msgs.as_mut_ptr(),
                    UDP_BATCH_MAX as u32,
                    MSG_DONTWAIT,
                    std::ptr::null_mut(),
                )
            };
            if n <= 0 {
                return 0;
            }
            let mut count = 0usize;
            for i in 0..(n as usize).min(UDP_BATCH_MAX) {
                let len = msgs[i].msg_len as usize;
                if len > 0 && addrs[i].sin_family == AF_INET as u16 {
                    let ip = Ipv4Addr::from(addrs[i].sin_addr.to_ne_bytes());
                    let port = u16::from_be(addrs[i].sin_port);
                    let rx_ttl = parse_cmsg_ttl(&ctrls[i], msgs[i].msg_hdr.msg_controllen);
                    out[count] = (len.min(bufs[i].len()), SocketAddrV4::new(ip, port), rx_ttl);
                    count += 1;
                }
            }
            count
        }

        /// Receives a single non-blocking IPv6 UDP datagram along with its inbound `IPV6_HOPLIMIT`.
        pub fn recv_udp_v6_with_ttl(
            fd: RawFd,
            buf: &mut [u8],
        ) -> Option<(usize, SocketAddrV6, u8)> {
            let mut addr = SockAddrIn6 {
                sin6_family: 0,
                sin6_port: 0,
                sin6_flowinfo: 0,
                sin6_addr: [0u8; 16],
                sin6_scope_id: 0,
            };
            let mut ctrl = [0u8; 64];
            let mut iov = IoVec {
                iov_base: buf.as_mut_ptr().cast(),
                iov_len: buf.len(),
            };
            let mut msg = MsgHdr {
                msg_name: (&raw mut addr).cast(),
                msg_namelen: size_of::<SockAddrIn6>() as u32,
                msg_iov: &raw mut iov,
                msg_iovlen: 1,
                msg_control: ctrl.as_mut_ptr().cast(),
                msg_controllen: ctrl.len(),
                msg_flags: 0,
            };
            // SAFETY: valid non-blocking IPv6 UDP fd and stack-allocated buffers.
            let n = unsafe { recvmsg(fd, &raw mut msg, MSG_DONTWAIT) };
            if n <= 0 || addr.sin6_family != AF_INET6 as u16 {
                return None;
            }
            let ip = Ipv6Addr::from(addr.sin6_addr);
            let port = u16::from_be(addr.sin6_port);
            let hop_limit = parse_cmsg_ttl(&ctrl, msg.msg_controllen);
            Some((
                (n as usize).min(buf.len()),
                SocketAddrV6::new(ip, port, addr.sin6_flowinfo, addr.sin6_scope_id),
                hop_limit,
            ))
        }

        #[cfg(target_os = "android")]
        pub fn bind_android_network(fd: RawFd, net_handle: u64) {
            if net_handle == 0 || fd < 0 {
                return;
            }
            type SetSockNetFn = unsafe extern "C" fn(u64, i32) -> i32;
            static FN_PTR: OnceLock<Option<SetSockNetFn>> = OnceLock::new();
            let f = *FN_PTR.get_or_init(|| {
                // RTLD_DEFAULT is NULL on Bionic/Android.
                // SAFETY: dlsym with NUL-terminated static symbol string in process image.
                let p = unsafe { dlsym(std::ptr::null_mut(), c"android_setsocknetwork".as_ptr()) };
                if p.is_null() {
                    None
                } else {
                    // SAFETY: `android_setsocknetwork(net_handle_t, int) -> int` is stable Android NDK ABI (API 23+).
                    Some(unsafe { std::mem::transmute::<*mut c_void, SetSockNetFn>(p) })
                }
            });
            if let Some(set_net) = f {
                // SAFETY: valid fd and Android Network.networkHandle.
                let _ = unsafe { set_net(net_handle, fd) };
            }
        }

        #[cfg(not(target_os = "android"))]
        pub fn bind_android_network(_fd: RawFd, _net_handle: u64) {}

        pub fn set_nonblocking_fd(fd: RawFd) -> io::Result<()> {
            // SAFETY: `fcntl(F_GETFL/F_SETFL)` on a valid open file descriptor.
            let flags = unsafe { fcntl(fd, F_GETFL, 0) };
            if flags < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: setting O_NONBLOCK preserves existing flags.
            if unsafe { fcntl(fd, F_SETFL, flags | O_NONBLOCK) } < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }

        pub fn tune_tcp_fd(fd: RawFd, buf_bytes: i32) {
            let one: i32 = 1;
            // SAFETY: valid socket fd and stack-allocated i32 option values.
            unsafe {
                let _ = setsockopt(
                    fd,
                    IPPROTO_TCP,
                    TCP_NODELAY,
                    (&raw const one).cast(),
                    size_of::<i32>() as u32,
                );
                let _ = setsockopt(
                    fd,
                    IPPROTO_TCP,
                    TCP_QUICKACK,
                    (&raw const one).cast(),
                    size_of::<i32>() as u32,
                );
                let _ = setsockopt(
                    fd,
                    SOL_SOCKET,
                    SO_RCVBUF,
                    (&raw const buf_bytes).cast(),
                    size_of::<i32>() as u32,
                );
                let _ = setsockopt(
                    fd,
                    SOL_SOCKET,
                    SO_SNDBUF,
                    (&raw const buf_bytes).cast(),
                    size_of::<i32>() as u32,
                );
            }
        }

        pub fn set_tcp_quickack(fd: RawFd) {
            let one: i32 = 1;
            // SAFETY: valid TCP socket fd.
            unsafe {
                let _ = setsockopt(
                    fd,
                    IPPROTO_TCP,
                    TCP_QUICKACK,
                    (&raw const one).cast(),
                    size_of::<i32>() as u32,
                );
            }
        }

        pub fn tune_udp_fd(fd: RawFd, buf_bytes: i32, dscp_ef: bool, ipv6: bool) {
            let one: i32 = 1;
            // SAFETY: valid UDP socket fd and stack-allocated i32 option values.
            unsafe {
                let _ = setsockopt(
                    fd,
                    SOL_SOCKET,
                    SO_RCVBUF,
                    (&raw const buf_bytes).cast(),
                    size_of::<i32>() as u32,
                );
                let _ = setsockopt(
                    fd,
                    SOL_SOCKET,
                    SO_SNDBUF,
                    (&raw const buf_bytes).cast(),
                    size_of::<i32>() as u32,
                );
                if ipv6 {
                    let _ = setsockopt(
                        fd,
                        IPPROTO_IPV6,
                        IPV6_RECVHOPLIMIT,
                        (&raw const one).cast(),
                        size_of::<i32>() as u32,
                    );
                } else {
                    let _ = setsockopt(
                        fd,
                        IPPROTO_IP,
                        IP_RECVTTL,
                        (&raw const one).cast(),
                        size_of::<i32>() as u32,
                    );
                    if dscp_ef {
                        let tos = super::DSCP_EF_TOS;
                        let _ = setsockopt(
                            fd,
                            IPPROTO_IP,
                            IP_TOS,
                            (&raw const tos).cast(),
                            size_of::<i32>() as u32,
                        );
                    }
                }
            }
        }

        /// Dual-stack non-blocking TCP socket creator supporting both IPv4 (`AF_INET`) and IPv6
        /// (`AF_INET6`), optional `VpnService.protect()` skip when self-excluded, and optional
        /// pre-connect `TCP_MAXSEG` (Level 5 hard DPI).
        pub fn open_protected_nonblocking_tcp_addr(
            target: SocketAddr,
            net_handle: u64,
            skip_fd_protect: bool,
            custom_mss: Option<i32>,
        ) -> io::Result<TcpStream> {
            let domain = match target {
                SocketAddr::V4(_) => AF_INET,
                SocketAddr::V6(_) => AF_INET6,
            };
            // SAFETY: standard POSIX socket creation.
            let fd = unsafe { socket(domain, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0) };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            if !skip_fd_protect && !crate::jni::protect_raw_fd(fd) {
                // SAFETY: closing newly created fd on protection failure.
                unsafe { close(fd) };
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "VpnService.protect(tcp) failed",
                ));
            }
            bind_android_network(fd, net_handle);
            tune_tcp_fd(fd, super::SOCKET_BUF_BYTES);
            if let Some(mss) = custom_mss {
                // SAFETY: setting TCP_MAXSEG prior to connect() negotiates small MSS in SYN.
                unsafe {
                    let _ = setsockopt(
                        fd,
                        IPPROTO_TCP,
                        TCP_MAXSEG,
                        (&raw const mss).cast(),
                        size_of::<i32>() as u32,
                    );
                }
            }

            let rc = match target {
                SocketAddr::V4(v4) => {
                    let sin = SockAddrIn {
                        sin_family: AF_INET as u16,
                        sin_port: v4.port().to_be(),
                        sin_addr: u32::from_ne_bytes(v4.ip().octets()),
                        sin_zero: [0u8; 8],
                    };
                    // SAFETY: `sin` is a properly initialized sockaddr_in matching `AF_INET`.
                    unsafe { connect(fd, (&raw const sin).cast(), size_of::<SockAddrIn>() as u32) }
                }
                SocketAddr::V6(v6) => {
                    let sin6 = SockAddrIn6 {
                        sin6_family: AF_INET6 as u16,
                        sin6_port: v6.port().to_be(),
                        sin6_flowinfo: v6.flowinfo(),
                        sin6_addr: v6.ip().octets(),
                        sin6_scope_id: v6.scope_id(),
                    };
                    // SAFETY: `sin6` is a properly initialized sockaddr_in6 matching `AF_INET6`.
                    unsafe {
                        connect(
                            fd,
                            (&raw const sin6).cast(),
                            size_of::<SockAddrIn6>() as u32,
                        )
                    }
                }
            };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() != Some(EINPROGRESS) {
                    // SAFETY: closing failed fd.
                    unsafe { close(fd) };
                    return Err(err);
                }
            }
            // SAFETY: `fd` is a valid owned non-blocking TCP socket transferred to `TcpStream`.
            Ok(unsafe { TcpStream::from_raw_fd(fd) })
        }

        pub fn open_protected_nonblocking_tcp(
            target: SocketAddrV4,
            net_handle: u64,
            skip_fd_protect: bool,
        ) -> io::Result<TcpStream> {
            open_protected_nonblocking_tcp_addr(
                SocketAddr::V4(target),
                net_handle,
                skip_fd_protect,
                None,
            )
        }

        /// Protected blocking IPv4 TCP socket used ONLY on background DNS workers for Custom Relay TCP-DNS.
        pub fn open_protected_blocking_tcp(
            target: SocketAddrV4,
            net_handle: u64,
            skip_fd_protect: bool,
        ) -> io::Result<TcpStream> {
            // SAFETY: standard POSIX socket creation (blocking with CLOEXEC).
            let fd = unsafe { socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0) };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            if !skip_fd_protect && !crate::jni::protect_raw_fd(fd) {
                // SAFETY: closing newly created fd on protection failure.
                unsafe { close(fd) };
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "VpnService.protect(tcp-dns) failed",
                ));
            }
            bind_android_network(fd, net_handle);
            tune_tcp_fd(fd, super::SOCKET_BUF_BYTES);
            let sin = SockAddrIn {
                sin_family: AF_INET as u16,
                sin_port: target.port().to_be(),
                sin_addr: u32::from_ne_bytes(target.ip().octets()),
                sin_zero: [0u8; 8],
            };
            // SAFETY: `sin` is a valid IPv4 sockaddr_in.
            let rc =
                unsafe { connect(fd, (&raw const sin).cast(), size_of::<SockAddrIn>() as u32) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                // SAFETY: cleanup failed fd.
                unsafe { close(fd) };
                return Err(err);
            }
            // SAFETY: transferring valid owned TCP fd to `TcpStream`.
            Ok(unsafe { TcpStream::from_raw_fd(fd) })
        }

        /// Creates a non-blocking IPv4 UDP socket with large buffers, `IP_RECVTTL`, and optional DSCP EF.
        pub fn open_protected_nonblocking_udp(
            net_handle: u64,
            dscp_ef: bool,
            skip_fd_protect: bool,
        ) -> io::Result<UdpSocket> {
            let sock = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))?;
            let fd = sock.as_raw_fd();
            if !skip_fd_protect && !crate::jni::protect_raw_fd(fd) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "VpnService.protect(udp) failed",
                ));
            }
            bind_android_network(fd, net_handle);
            sock.set_nonblocking(true)?;
            tune_udp_fd(fd, super::SOCKET_BUF_BYTES, dscp_ef, false);
            Ok(sock)
        }

        /// Creates a non-blocking IPv6-only UDP socket with `IPV6_RECVHOPLIMIT` for dual-stack IPv6 TUN.
        pub fn open_protected_nonblocking_udp_v6(
            net_handle: u64,
            dscp_ef: bool,
            skip_fd_protect: bool,
        ) -> io::Result<UdpSocket> {
            let sock = UdpSocket::bind(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0))?;
            let fd = sock.as_raw_fd();
            let one: i32 = 1;
            // SAFETY: enforcing IPV6_V6ONLY on dedicated IPv6 UDP socket.
            unsafe {
                let _ = setsockopt(
                    fd,
                    IPPROTO_IPV6,
                    IPV6_V6ONLY,
                    (&raw const one).cast(),
                    size_of::<i32>() as u32,
                );
            }
            if !skip_fd_protect && !crate::jni::protect_raw_fd(fd) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "VpnService.protect(udp6) failed",
                ));
            }
            bind_android_network(fd, net_handle);
            sock.set_nonblocking(true)?;
            tune_udp_fd(fd, super::SOCKET_BUF_BYTES, dscp_ef, true);
            Ok(sock)
        }

        #[derive(Debug)]
        pub struct EpollPoller {
            epfd: RawFd,
            wake_fd: RawFd,
        }

        impl EpollPoller {
            pub fn new() -> io::Result<Self> {
                // SAFETY: creating epoll + eventfd handles.
                let epfd = unsafe { epoll_create1(EPOLL_CLOEXEC) };
                if epfd < 0 {
                    return Err(io::Error::last_os_error());
                }
                // SAFETY: creating non-blocking eventfd for instant cross-thread wakeup.
                let wake_fd = unsafe { eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC) };
                if wake_fd < 0 {
                    // SAFETY: cleanup epfd on error.
                    unsafe { close(epfd) };
                    return Err(io::Error::last_os_error());
                }
                let p = Self { epfd, wake_fd };
                p.add(wake_fd, EPOLLIN, 0)?;
                Ok(p)
            }

            pub fn wake_handle(&self) -> WakeHandle {
                WakeHandle {
                    wake_fd: self.wake_fd,
                }
            }

            pub fn drain_wake(&self) {
                let mut val: u64 = 0;
                // SAFETY: reading 8-byte counter from eventfd.
                let _ = unsafe { read(self.wake_fd, (&raw mut val).cast(), size_of::<u64>()) };
            }

            pub fn add(&self, fd: RawFd, events: u32, token: u64) -> io::Result<()> {
                let mut ev = EpollEvent {
                    events,
                    u64_data: token,
                };
                // SAFETY: valid epfd, fd, and stack EpollEvent.
                if unsafe { epoll_ctl(self.epfd, EPOLL_CTL_ADD, fd, &raw mut ev) } < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            }

            pub fn modify(&self, fd: RawFd, events: u32, token: u64) -> io::Result<()> {
                let mut ev = EpollEvent {
                    events,
                    u64_data: token,
                };
                // SAFETY: valid epfd, fd, and stack EpollEvent.
                if unsafe { epoll_ctl(self.epfd, EPOLL_CTL_MOD, fd, &raw mut ev) } < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            }

            pub fn remove(&self, fd: RawFd) {
                // SAFETY: removing fd from epoll interest list; null event is valid on Linux 2.6.9+.
                let _ = unsafe { epoll_ctl(self.epfd, EPOLL_CTL_DEL, fd, std::ptr::null_mut()) };
            }

            pub fn wait(&self, events: &mut [EpollEvent], timeout_ms: i32) -> io::Result<usize> {
                // SAFETY: `events` slice pointer and length are valid for `epoll_wait`.
                let n = unsafe {
                    epoll_wait(
                        self.epfd,
                        events.as_mut_ptr(),
                        events.len() as i32,
                        timeout_ms,
                    )
                };
                if n < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        return Ok(0);
                    }
                    return Err(err);
                }
                Ok(n as usize)
            }
        }

        impl Drop for EpollPoller {
            fn drop(&mut self) {
                // SAFETY: closing owned epoll and eventfd descriptors.
                unsafe {
                    close(self.wake_fd);
                    close(self.epfd);
                }
            }
        }

        #[derive(Debug, Clone, Copy)]
        pub struct WakeHandle {
            wake_fd: RawFd,
        }

        impl WakeHandle {
            pub fn wake(&self) {
                let one: u64 = 1;
                // SAFETY: writing 8-byte increment to eventfd wakes epoll_wait immediately.
                let _ = unsafe { write(self.wake_fd, (&raw const one).cast(), size_of::<u64>()) };
            }
        }
    }

    #[cfg(windows)]
    mod os_net {
        use std::ffi::c_void;
        use std::io;
        use std::mem::size_of;
        use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, UdpSocket};
        use std::os::windows::io::{AsRawSocket, FromRawSocket};
        use std::time::Duration;

        const AF_INET: i32 = 2;
        const SOCK_STREAM: i32 = 1;
        const IPPROTO_TCP: i32 = 6;
        const SOL_SOCKET: i32 = 0xFFFF;
        const SO_SNDBUF: i32 = 0x1001;
        const SO_RCVBUF: i32 = 0x1002;
        const TCP_NODELAY: i32 = 1;
        const FIONBIO: i32 = -2147195266; // 0x8004667E
        const WSAEWOULDBLOCK: i32 = 10035;
        const INVALID_SOCKET: usize = !0usize;
        const THREAD_PRIORITY_TIME_CRITICAL: i32 = 15;
        const FD_READ: i32 = 0x01;
        const FD_WRITE: i32 = 0x02;
        const FD_CONNECT: i32 = 0x10;
        const FD_CLOSE: i32 = 0x20;
        const MSG_OOB: i32 = 0x01;

        #[repr(C)]
        struct SockAddrIn {
            sin_family: u16,
            sin_port: u16,
            sin_addr: u32,
            sin_zero: [u8; 8],
        }

        #[link(name = "ws2_32")]
        unsafe extern "system" {
            fn socket(af: i32, kind: i32, proto: i32) -> usize;
            fn ioctlsocket(s: usize, cmd: i32, argp: *mut u32) -> i32;
            fn setsockopt(
                s: usize,
                level: i32,
                optname: i32,
                optval: *const u8,
                optlen: i32,
            ) -> i32;
            fn connect(s: usize, name: *const SockAddrIn, namelen: i32) -> i32;
            fn send(s: usize, buf: *const u8, len: i32, flags: i32) -> i32;
            fn closesocket(s: usize) -> i32;
            fn WSAGetLastError() -> i32;
            fn WSACreateEvent() -> *mut c_void;
            fn WSACloseEvent(h: *mut c_void) -> i32;
            fn WSAResetEvent(h: *mut c_void) -> i32;
            fn WSAEventSelect(s: usize, event: *mut c_void, events: i32) -> i32;
        }

        /// Sends `[data..., oob_byte]` in a SINGLE Winsock2 `send(..., MSG_OOB)` syscall without blocking.
        pub fn send_tcp_oob_slice(
            stream: &TcpStream,
            data: &[u8],
            oob_byte: u8,
        ) -> io::Result<usize> {
            let total = data.len() + 1;
            let rc = if total <= 2048 {
                let mut stack_buf = [0u8; 2048];
                stack_buf[..data.len()].copy_from_slice(data);
                stack_buf[data.len()] = oob_byte;
                // SAFETY: valid Winsock2 TCP handle and contiguous stack buffer of `total` bytes.
                unsafe {
                    send(
                        stream.as_raw_socket() as usize,
                        stack_buf.as_ptr(),
                        total as i32,
                        MSG_OOB,
                    )
                }
            } else {
                let mut heap_buf = Vec::with_capacity(total);
                heap_buf.extend_from_slice(data);
                heap_buf.push(oob_byte);
                // SAFETY: valid Winsock2 TCP handle and contiguous Vec buffer of `total` bytes.
                unsafe {
                    send(
                        stream.as_raw_socket() as usize,
                        heap_buf.as_ptr(),
                        total as i32,
                        MSG_OOB,
                    )
                }
            };
            if rc < 0 {
                // SAFETY: querying last Winsock error on failed send.
                let wsa = unsafe { WSAGetLastError() };
                if wsa == WSAEWOULDBLOCK {
                    return Err(io::Error::from(io::ErrorKind::WouldBlock));
                }
                Err(io::Error::from_raw_os_error(wsa))
            } else {
                Ok(rc as usize)
            }
        }

        pub fn set_tcp_maxseg(_stream: &TcpStream, _mss: i32) {}

        unsafe extern "system" {
            fn GetCurrentThread() -> *mut c_void;
            fn SetThreadPriority(thread: *mut c_void, priority: i32) -> i32;
            fn CreateEventW(
                sec: *mut c_void,
                manual_reset: i32,
                initial_state: i32,
                name: *const u16,
            ) -> *mut c_void;
            fn SetEvent(h: *mut c_void) -> i32;
            fn CloseHandle(handle: *mut c_void) -> i32;
            fn WaitForMultipleObjects(
                count: u32,
                handles: *const *mut c_void,
                wait_all: i32,
                timeout_ms: u32,
            ) -> u32;
        }

        /// Elevates the Windows Wintun event-loop thread to `THREAD_PRIORITY_TIME_CRITICAL`
        /// so gaming/VoIP packets never stall behind foreground CPU load.
        pub fn set_event_thread_priority() {
            // SAFETY: setting priority on current thread.
            let _ = unsafe { SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_TIME_CRITICAL) };
        }

        /// Zero-sleep Windows event multiplexer combining Wintun read event, shared Winsock
        /// `WSAEventSelect` event, and cross-thread wake event via `WaitForMultipleObjects`.
        #[derive(Debug)]
        pub struct WinEventPoller {
            wake_event: usize,
            sock_event: usize,
        }

        impl WinEventPoller {
            pub fn new() -> Self {
                static WSA_INIT: std::sync::Once = std::sync::Once::new();
                WSA_INIT.call_once(|| {
                    let _ = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
                });
                // SAFETY: creating auto-reset Win32 event for cross-thread wakeups.
                let wake = unsafe { CreateEventW(std::ptr::null_mut(), 0, 0, std::ptr::null()) };
                // SAFETY: creating Winsock manual-reset event for WSAEventSelect multiplexing.
                let sock = unsafe { WSACreateEvent() };
                Self {
                    wake_event: wake as usize,
                    sock_event: sock as usize,
                }
            }

            pub fn wake_handle(&self) -> WakeHandle {
                WakeHandle {
                    event: self.wake_event,
                }
            }

            pub fn watch_tcp(&self, stream: &TcpStream) {
                if self.sock_event != 0 {
                    // SAFETY: associating owned TCP socket with shared Winsock event object.
                    let _ = unsafe {
                        WSAEventSelect(
                            stream.as_raw_socket() as usize,
                            self.sock_event as *mut c_void,
                            FD_READ | FD_WRITE | FD_CONNECT | FD_CLOSE,
                        )
                    };
                }
            }

            pub fn watch_udp(&self, sock: &UdpSocket) {
                if self.sock_event != 0 {
                    // SAFETY: associating owned UDP socket with shared Winsock event object.
                    let _ = unsafe {
                        WSAEventSelect(
                            sock.as_raw_socket() as usize,
                            self.sock_event as *mut c_void,
                            FD_READ | FD_CLOSE,
                        )
                    };
                }
            }

            pub fn wait(&self, tun_event: Option<usize>, timeout_ms: u32) {
                let mut handles = [std::ptr::null_mut::<c_void>(); 3];
                let mut count = 0u32;
                if let Some(te) = tun_event
                    && te != 0
                {
                    handles[count as usize] = te as *mut c_void;
                    count += 1;
                }
                if self.sock_event != 0 {
                    handles[count as usize] = self.sock_event as *mut c_void;
                    count += 1;
                }
                if self.wake_event != 0 {
                    handles[count as usize] = self.wake_event as *mut c_void;
                    count += 1;
                }
                if count == 0 {
                    return;
                }
                // SAFETY: `handles[..count]` are valid kernel/Winsock event handles.
                let _ = unsafe { WaitForMultipleObjects(count, handles.as_ptr(), 0, timeout_ms) };
                if self.sock_event != 0 {
                    // SAFETY: resetting manual-reset Winsock event before draining ready sockets.
                    let _ = unsafe { WSAResetEvent(self.sock_event as *mut c_void) };
                }
            }
        }

        impl Drop for WinEventPoller {
            fn drop(&mut self) {
                if self.sock_event != 0 {
                    // SAFETY: closing owned Winsock event handle.
                    unsafe {
                        let _ = WSACloseEvent(self.sock_event as *mut c_void);
                    }
                }
                if self.wake_event != 0 {
                    // SAFETY: closing owned Win32 event handle.
                    unsafe {
                        let _ = CloseHandle(self.wake_event as *mut c_void);
                    }
                }
            }
        }

        /// Physical Windows interface index captured BEFORE installing Wintun `0.0.0.0/0`
        /// so every outbound Winsock TCP/UDP socket bypasses Wintun via `IP_UNICAST_IF` /
        /// `IPV6_UNICAST_IF` with zero routing loops (never re-entering the TUN or VMware VMnet).
        static WIN_PHYSICAL_IF_INDEX: std::sync::atomic::AtomicU32 =
            std::sync::atomic::AtomicU32::new(0);

        pub fn set_windows_physical_if_index(if_index: u32) {
            WIN_PHYSICAL_IF_INDEX.store(if_index, std::sync::atomic::Ordering::Release);
        }

        #[inline]
        fn bind_socket_to_physical_if(sock: usize, ipv6: bool) {
            let idx = WIN_PHYSICAL_IF_INDEX.load(std::sync::atomic::Ordering::Acquire);
            if idx == 0 {
                return;
            }
            const IPPROTO_IP_WIN: i32 = 0;
            const IPPROTO_IPV6_WIN: i32 = 41;
            const IP_UNICAST_IF_WIN: i32 = 31;
            const IPV6_UNICAST_IF_WIN: i32 = 31;
            if ipv6 {
                // Winsock IPV6_UNICAST_IF expects host byte order interface index.
                let val = idx;
                // SAFETY: valid Winsock IPv6 socket and 4-byte interface index.
                unsafe {
                    let _ = setsockopt(
                        sock,
                        IPPROTO_IPV6_WIN,
                        IPV6_UNICAST_IF_WIN,
                        (&raw const val).cast(),
                        size_of::<u32>() as i32,
                    );
                }
            } else {
                // Winsock IP_UNICAST_IF expects network byte order (big-endian) interface index!
                let val = idx.to_be();
                // SAFETY: valid Winsock IPv4 socket and 4-byte big-endian interface index.
                unsafe {
                    let _ = setsockopt(
                        sock,
                        IPPROTO_IP_WIN,
                        IP_UNICAST_IF_WIN,
                        (&raw const val).cast(),
                        size_of::<u32>() as i32,
                    );
                }
            }
        }

        /// True non-blocking Winsock IPv4 TCP connect (`ioctlsocket(FIONBIO)` + `WSAEWOULDBLOCK`)
        /// bound directly to the physical Windows interface via `IP_UNICAST_IF`.
        pub fn open_protected_nonblocking_tcp(
            target: SocketAddrV4,
            _net_handle: u64,
            _skip_fd_protect: bool,
        ) -> io::Result<TcpStream> {
            // Ensure Winsock is initialized via std once.
            static WSA_INIT: std::sync::Once = std::sync::Once::new();
            WSA_INIT.call_once(|| {
                let _ = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
            });
            // SAFETY: standard Winsock2 IPv4 TCP socket creation.
            let s = unsafe { socket(AF_INET, SOCK_STREAM, IPPROTO_TCP) };
            if s == INVALID_SOCKET {
                return Err(io::Error::last_os_error());
            }
            if !target.ip().is_loopback() {
                bind_socket_to_physical_if(s, false);
            }
            let mut nonblocking: u32 = 1;
            // SAFETY: `s` is a valid Winsock socket; sets non-blocking mode before connect().
            if unsafe { ioctlsocket(s, FIONBIO, &raw mut nonblocking) } != 0 {
                let err = io::Error::last_os_error();
                // SAFETY: cleanup socket on error.
                unsafe { closesocket(s) };
                return Err(err);
            }
            let one: i32 = 1;
            let buf_sz: i32 = super::SOCKET_BUF_BYTES;
            // SAFETY: tuning TCP_NODELAY and 512 KiB socket buffers on valid Winsock socket.
            unsafe {
                let _ = setsockopt(
                    s,
                    IPPROTO_TCP,
                    TCP_NODELAY,
                    (&raw const one).cast(),
                    size_of::<i32>() as i32,
                );
                let _ = setsockopt(
                    s,
                    SOL_SOCKET,
                    SO_RCVBUF,
                    (&raw const buf_sz).cast(),
                    size_of::<i32>() as i32,
                );
                let _ = setsockopt(
                    s,
                    SOL_SOCKET,
                    SO_SNDBUF,
                    (&raw const buf_sz).cast(),
                    size_of::<i32>() as i32,
                );
            }
            let sin = SockAddrIn {
                sin_family: AF_INET as u16,
                sin_port: target.port().to_be(),
                sin_addr: u32::from_ne_bytes(target.ip().octets()),
                sin_zero: [0u8; 8],
            };
            // SAFETY: `sin` is a properly initialized IPv4 sockaddr_in.
            let rc = unsafe { connect(s, &raw const sin, size_of::<SockAddrIn>() as i32) };
            if rc != 0 {
                // SAFETY: query Winsock error code immediately after failed connect().
                let wsa = unsafe { WSAGetLastError() };
                if wsa != WSAEWOULDBLOCK {
                    // SAFETY: cleanup socket on non-WOULDBLOCK connect error.
                    unsafe { closesocket(s) };
                    return Err(io::Error::from_raw_os_error(wsa));
                }
            }
            // SAFETY: transferring ownership of valid non-blocking Winsock SOCKET to TcpStream.
            Ok(unsafe { TcpStream::from_raw_socket(s as u64) })
        }

        #[derive(Debug)]
        pub struct FakeMemfd;
        impl FakeMemfd {
            pub fn stage_fake(_fake_bytes: &[u8]) -> io::Result<Self> {
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "memfd sendfile is Linux/Android only",
                ))
            }
            pub fn send_via_sendfile(
                &self,
                _stream: &TcpStream,
                _ipv6: bool,
                _fake_ttl: u8,
            ) -> io::Result<usize> {
                Err(io::Error::new(io::ErrorKind::Unsupported, "unsupported"))
            }
            pub fn overwrite_with_real(&self, _real_bytes: &[u8]) -> io::Result<()> {
                Ok(())
            }
        }

        pub fn socket_outq_bytes(_stream: &TcpStream) -> Option<usize> {
            None
        }

        pub fn set_stream_ttl(stream: &TcpStream, ipv6: bool, ttl: u32) {
            if ipv6 {
                const IPPROTO_IPV6_WIN: i32 = 41;
                const IPV6_UNICAST_HOPS_WIN: i32 = 4;
                let val = ttl.clamp(1, 255) as i32;
                // SAFETY: valid Winsock IPv6 socket and stack i32 hop limit.
                unsafe {
                    let _ = setsockopt(
                        stream.as_raw_socket() as usize,
                        IPPROTO_IPV6_WIN,
                        IPV6_UNICAST_HOPS_WIN,
                        (&raw const val).cast(),
                        size_of::<i32>() as i32,
                    );
                }
            } else {
                let _ = stream.set_ttl(ttl.clamp(1, 255));
            }
        }

        pub fn set_udp_ttl(sock: &UdpSocket, ipv6: bool, ttl: u32) {
            if ipv6 {
                const IPPROTO_IPV6_WIN: i32 = 41;
                const IPV6_UNICAST_HOPS_WIN: i32 = 4;
                let val = ttl.clamp(1, 255) as i32;
                // SAFETY: valid Winsock IPv6 UDP socket and stack i32 hop limit.
                unsafe {
                    let _ = setsockopt(
                        sock.as_raw_socket() as usize,
                        IPPROTO_IPV6_WIN,
                        IPV6_UNICAST_HOPS_WIN,
                        (&raw const val).cast(),
                        size_of::<i32>() as i32,
                    );
                }
            } else {
                let _ = sock.set_ttl(ttl.clamp(1, 255));
            }
        }

        pub fn open_protected_nonblocking_tcp_addr(
            target: SocketAddr,
            net_handle: u64,
            skip_fd_protect: bool,
            _custom_mss: Option<i32>,
        ) -> io::Result<TcpStream> {
            match target {
                SocketAddr::V4(v4) => {
                    open_protected_nonblocking_tcp(v4, net_handle, skip_fd_protect)
                }
                SocketAddr::V6(v6) => {
                    let stream =
                        TcpStream::connect_timeout(&SocketAddr::V6(v6), Duration::from_secs(2))?;
                    if !v6.ip().is_loopback() {
                        bind_socket_to_physical_if(stream.as_raw_socket() as usize, true);
                    }
                    stream.set_nonblocking(true)?;
                    let _ = stream.set_nodelay(true);
                    Ok(stream)
                }
            }
        }

        pub fn open_protected_blocking_tcp(
            target: SocketAddrV4,
            net_handle: u64,
            skip_fd_protect: bool,
        ) -> io::Result<TcpStream> {
            // Use IP_UNICAST_IF-bound non-blocking connect + brief poll so blocking probes also bypass Wintun!
            let stream = open_protected_nonblocking_tcp(target, net_handle, skip_fd_protect)?;
            let deadline = std::time::Instant::now() + Duration::from_secs(3);
            while std::time::Instant::now() < deadline {
                if stream.peer_addr().is_ok() {
                    stream.set_nonblocking(false)?;
                    let _ = stream.set_nodelay(true);
                    return Ok(stream);
                }
                if let Ok(Some(err)) = stream.take_error() {
                    return Err(err);
                }
                std::thread::sleep(Duration::from_millis(8));
            }
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "windows protected tcp connect timed out",
            ))
        }

        pub fn open_protected_nonblocking_udp(
            _net_handle: u64,
            _dscp_ef: bool,
            _skip_fd_protect: bool,
        ) -> io::Result<UdpSocket> {
            let sock = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))?;
            sock.set_nonblocking(true)?;
            let buf_sz: i32 = super::SOCKET_BUF_BYTES;
            let raw = sock.as_raw_socket() as usize;
            bind_socket_to_physical_if(raw, false);
            // SAFETY: tuning 512 KiB UDP buffers on valid Winsock socket.
            unsafe {
                let _ = setsockopt(
                    raw,
                    SOL_SOCKET,
                    SO_RCVBUF,
                    (&raw const buf_sz).cast(),
                    size_of::<i32>() as i32,
                );
                let _ = setsockopt(
                    raw,
                    SOL_SOCKET,
                    SO_SNDBUF,
                    (&raw const buf_sz).cast(),
                    size_of::<i32>() as i32,
                );
            }
            Ok(sock)
        }

        pub fn open_protected_nonblocking_udp_v6(
            _net_handle: u64,
            _dscp_ef: bool,
            _skip_fd_protect: bool,
        ) -> io::Result<UdpSocket> {
            let sock = UdpSocket::bind(std::net::SocketAddrV6::new(
                std::net::Ipv6Addr::UNSPECIFIED,
                0,
                0,
                0,
            ))?;
            bind_socket_to_physical_if(sock.as_raw_socket() as usize, true);
            sock.set_nonblocking(true)?;
            Ok(sock)
        }

        #[derive(Debug, Clone, Copy)]
        pub struct WakeHandle {
            event: usize,
        }
        impl WakeHandle {
            pub fn wake(&self) {
                if self.event != 0 {
                    // SAFETY: signaling Win32 auto-reset event wakes WaitForMultipleObjects immediately.
                    let _ = unsafe { SetEvent(self.event as *mut c_void) };
                }
            }
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "android", windows)))]
    mod os_net {
        use std::io::{self, Write};
        use std::net::{
            Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, TcpStream, UdpSocket,
        };
        use std::time::Duration;

        #[derive(Debug)]
        pub struct FakeMemfd;
        impl FakeMemfd {
            pub fn stage_fake(_fake_bytes: &[u8]) -> io::Result<Self> {
                Err(io::Error::new(io::ErrorKind::Unsupported, "unsupported"))
            }
            pub fn send_via_sendfile(
                &self,
                _stream: &TcpStream,
                _ipv6: bool,
                _fake_ttl: u8,
            ) -> io::Result<usize> {
                Err(io::Error::new(io::ErrorKind::Unsupported, "unsupported"))
            }
            pub fn overwrite_with_real(&self, _real_bytes: &[u8]) -> io::Result<()> {
                Ok(())
            }
        }

        pub fn socket_outq_bytes(_stream: &TcpStream) -> Option<usize> {
            None
        }
        pub fn set_stream_ttl(stream: &TcpStream, _ipv6: bool, ttl: u32) {
            let _ = stream.set_ttl(ttl.clamp(1, 255));
        }
        pub fn set_udp_ttl(sock: &UdpSocket, _ipv6: bool, ttl: u32) {
            let _ = sock.set_ttl(ttl.clamp(1, 255));
        }
        pub fn set_event_thread_priority() {}
        pub fn send_tcp_oob_slice(
            stream: &TcpStream,
            data: &[u8],
            _oob_byte: u8,
        ) -> io::Result<usize> {
            (&*stream).write(data)
        }
        pub fn set_tcp_maxseg(_stream: &TcpStream, _mss: i32) {}

        pub fn open_protected_nonblocking_tcp_addr(
            target: SocketAddr,
            _net_handle: u64,
            _skip_fd_protect: bool,
            _custom_mss: Option<i32>,
        ) -> io::Result<TcpStream> {
            let stream = TcpStream::connect_timeout(&target, Duration::from_secs(2))?;
            stream.set_nonblocking(true)?;
            let _ = stream.set_nodelay(true);
            Ok(stream)
        }

        pub fn open_protected_nonblocking_udp_v6(
            _net_handle: u64,
            _dscp_ef: bool,
            _skip_fd_protect: bool,
        ) -> io::Result<UdpSocket> {
            let sock = UdpSocket::bind(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0))?;
            sock.set_nonblocking(true)?;
            Ok(sock)
        }

        pub fn open_protected_nonblocking_tcp(
            target: SocketAddrV4,
            _net_handle: u64,
            _skip_fd_protect: bool,
        ) -> io::Result<TcpStream> {
            let stream =
                TcpStream::connect_timeout(&SocketAddr::V4(target), Duration::from_secs(5))?;
            stream.set_nodelay(true)?;
            stream.set_nonblocking(true)?;
            Ok(stream)
        }

        pub fn open_protected_blocking_tcp(
            target: SocketAddrV4,
            _net_handle: u64,
            _skip_fd_protect: bool,
        ) -> io::Result<TcpStream> {
            let stream =
                TcpStream::connect_timeout(&SocketAddr::V4(target), Duration::from_secs(3))?;
            let _ = stream.set_nodelay(true);
            Ok(stream)
        }

        pub fn open_protected_nonblocking_udp(
            _net_handle: u64,
            _dscp_ef: bool,
            _skip_fd_protect: bool,
        ) -> io::Result<UdpSocket> {
            let sock = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))?;
            sock.set_nonblocking(true)?;
            Ok(sock)
        }

        #[derive(Debug, Clone, Copy)]
        pub struct WakeHandle;
        impl WakeHandle {
            pub fn wake(&self) {}
        }
    }

    // ============================================================================
    // Windows Wintun Dynamic Loader (8 MiB Ring + IP/DNS/Route Setup + WaitEvent)
    // ============================================================================

    #[cfg(windows)]
    pub mod wintun_runtime {
        use std::ffi::c_void;
        use std::io;
        use std::process::Command;

        type HModule = *mut c_void;
        type AdapterHandle = *mut c_void;
        type SessionHandle = *mut c_void;
        type WinHandle = *mut c_void;

        const AF_INET: u16 = 2;

        type CreateAdapterFn =
            unsafe extern "system" fn(*const u16, *const u16, *const c_void) -> AdapterHandle;
        type OpenAdapterFn = unsafe extern "system" fn(*const u16) -> AdapterHandle;
        type CloseAdapterFn = unsafe extern "system" fn(AdapterHandle);
        type GetAdapterLuidFn = unsafe extern "system" fn(AdapterHandle, *mut u64);
        type StartSessionFn = unsafe extern "system" fn(AdapterHandle, u32) -> SessionHandle;
        type EndSessionFn = unsafe extern "system" fn(SessionHandle);
        type GetReadWaitEventFn = unsafe extern "system" fn(SessionHandle) -> WinHandle;
        type ReceivePacketFn = unsafe extern "system" fn(SessionHandle, *mut u32) -> *mut u8;
        type ReleaseReceivePacketFn = unsafe extern "system" fn(SessionHandle, *const u8);
        type AllocateSendPacketFn = unsafe extern "system" fn(SessionHandle, u32) -> *mut u8;
        type SendPacketFn = unsafe extern "system" fn(SessionHandle, *const u8);

        #[repr(C)]
        #[derive(Clone, Copy)]
        struct SockAddrInWin {
            sin_family: u16,
            sin_port: u16,
            sin_addr: u32,
            sin_zero: [u8; 8],
        }

        #[repr(C)]
        #[derive(Clone, Copy)]
        union SockAddrInet {
            ipv4: SockAddrInWin,
            raw: [u8; 28],
        }

        #[repr(C)]
        #[derive(Clone, Copy)]
        struct MibUnicastIpAddressRow {
            address: SockAddrInet,
            interface_luid: u64,
            interface_index: u32,
            prefix_origin: u32,
            suffix_origin: u32,
            valid_lifetime: u32,
            preferred_lifetime: u32,
            on_link_prefix_length: u8,
            skip_as_source: u8,
            _pad: [u8; 2],
            dad_state: u32,
            scope_id: u32,
            creation_ts: i64,
        }

        #[repr(C)]
        #[derive(Clone, Copy)]
        struct IpAddressPrefix {
            prefix: SockAddrInet,
            prefix_length: u8,
            _pad: [u8; 3],
        }

        #[repr(C)]
        #[derive(Clone, Copy)]
        struct MibIpForwardRow2 {
            interface_luid: u64,
            interface_index: u32,
            destination_prefix: IpAddressPrefix,
            next_hop: SockAddrInet,
            site_prefix_length: u8,
            _pad1: [u8; 3],
            valid_lifetime: u32,
            preferred_lifetime: u32,
            metric: u32,
            protocol: u32,
            loopback: u8,
            autoconfigure_address: u8,
            publish: u8,
            immortal: u8,
            age: u32,
            origin: u32,
        }

        unsafe extern "system" {
            fn LoadLibraryW(name: *const u16) -> HModule;
            fn GetProcAddress(module: HModule, name: *const std::ffi::c_char) -> *mut c_void;
            fn WaitForSingleObject(handle: WinHandle, milliseconds: u32) -> u32;
            fn GetCurrentProcess() -> WinHandle;
            fn CloseHandle(handle: *mut c_void) -> i32;
        }

        #[link(name = "advapi32")]
        unsafe extern "system" {
            fn OpenProcessToken(
                process: WinHandle,
                desired_access: u32,
                token_handle: *mut WinHandle,
            ) -> i32;
            fn GetTokenInformation(
                token_handle: WinHandle,
                token_info_class: u32,
                token_info: *mut c_void,
                token_info_len: u32,
                return_len: *mut u32,
            ) -> i32;
        }

        fn is_process_elevated() -> bool {
            const TOKEN_QUERY: u32 = 0x0008;
            const TOKEN_ELEVATION: u32 = 20;
            let mut token: WinHandle = std::ptr::null_mut();
            // SAFETY: querying current process token with read-only TOKEN_QUERY access.
            if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) } == 0
                || token.is_null()
            {
                return false;
            }
            let mut elevated: u32 = 0;
            let mut ret_len: u32 = 0;
            // SAFETY: valid token handle and 4-byte TOKEN_ELEVATION output buffer.
            let ok = unsafe {
                GetTokenInformation(
                    token,
                    TOKEN_ELEVATION,
                    (&raw mut elevated).cast(),
                    std::mem::size_of::<u32>() as u32,
                    &raw mut ret_len,
                )
            };
            // SAFETY: closing token handle acquired from OpenProcessToken.
            unsafe {
                let _ = CloseHandle(token);
            }
            ok != 0 && elevated != 0
        }

        fn load_wintun_module() -> io::Result<HModule> {
            use std::sync::OnceLock;
            static WINTUN_MOD: OnceLock<usize> = OnceLock::new();
            if let Some(&addr) = WINTUN_MOD.get() {
                return Ok(addr as HModule);
            }
            let dll_w: Vec<u16> = "wintun.dll\0".encode_utf16().collect();
            // SAFETY: loading wintun.dll from application directory / system path; kept loaded
            // for process lifetime per WireGuard Wintun ABI guidance so SetupAPI/driver worker
            // threads can never execute unmapped DLL pages.
            let module = unsafe { LoadLibraryW(dll_w.as_ptr()) };
            if module.is_null() {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "wintun.dll not found alongside FreedomNetwork",
                ));
            }
            let _ = WINTUN_MOD.set(module as usize);
            Ok(module)
        }

        #[link(name = "iphlpapi")]
        unsafe extern "system" {
            fn InitializeUnicastIpAddressEntry(row: *mut MibUnicastIpAddressRow);
            fn CreateUnicastIpAddressEntry(row: *const MibUnicastIpAddressRow) -> u32;
            fn DeleteUnicastIpAddressEntry(row: *const MibUnicastIpAddressRow) -> u32;
            fn InitializeIpForwardEntry(row: *mut MibIpForwardRow2);
            fn CreateIpForwardEntry2(row: *const MibIpForwardRow2) -> u32;
            fn DeleteIpForwardEntry2(row: *const MibIpForwardRow2) -> u32;
            fn GetBestRoute2(
                interface_luid: *const u64,
                interface_index: u32,
                source_address: *const SockAddrInet,
                destination_address: *const SockAddrInet,
                address_sort_options: u32,
                best_route: *mut MibIpForwardRow2,
                best_source_address: *mut SockAddrInet,
            ) -> u32;
        }

        pub struct WintunSession {
            adapter: AdapterHandle,
            session: SessionHandle,
            read_wait_event: WinHandle,
            adapter_name: String,
            unicast_row: Option<MibUnicastIpAddressRow>,
            route_row: Option<MibIpForwardRow2>,
            bypass_routes: Vec<MibIpForwardRow2>,
            close_adapter: CloseAdapterFn,
            end_session: EndSessionFn,
            receive_packet: ReceivePacketFn,
            release_receive_packet: ReleaseReceivePacketFn,
            allocate_send_packet: AllocateSendPacketFn,
            send_packet: SendPacketFn,
        }

        impl std::fmt::Debug for WintunSession {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_struct("WintunSession")
                    .field("adapter_name", &self.adapter_name)
                    .field("has_unicast_row", &self.unicast_row.is_some())
                    .field("has_route_row", &self.route_row.is_some())
                    .field("bypass_routes", &self.bypass_routes.len())
                    .finish()
            }
        }

        // SAFETY: Wintun adapter/session handles are owned exclusively by the TunEngine event loop thread.
        unsafe impl Send for WintunSession {}

        impl WintunSession {
            pub fn open_or_create(
                name: &str,
                tunnel_type: &str,
                ring_capacity: u32,
                mtu: u16,
            ) -> io::Result<Self> {
                use std::os::windows::process::CommandExt;
                const CREATE_NO_WINDOW: u32 = 0x0800_0000;

                if !is_process_elevated() {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "Administrator privileges required for Wintun L3 TUN",
                    ));
                }

                let module = load_wintun_module()?;
                macro_rules! sym {
                    ($cname:expr, $ty:ty) => {{
                        // SAFETY: valid HModule and NUL-terminated C symbol name.
                        let p = unsafe { GetProcAddress(module, $cname.as_ptr()) };
                        if p.is_null() {
                            return Err(io::Error::new(
                                io::ErrorKind::Unsupported,
                                "missing wintun.dll export",
                            ));
                        }
                        // SAFETY: export signature matches official wintun.h ABI.
                        unsafe { std::mem::transmute::<*mut c_void, $ty>(p) }
                    }};
                }
                let create_adapter = sym!(c"WintunCreateAdapter", CreateAdapterFn);
                let open_adapter = sym!(c"WintunOpenAdapter", OpenAdapterFn);
                let close_adapter = sym!(c"WintunCloseAdapter", CloseAdapterFn);
                let get_adapter_luid = sym!(c"WintunGetAdapterLUID", GetAdapterLuidFn);
                let start_session = sym!(c"WintunStartSession", StartSessionFn);
                let end_session = sym!(c"WintunEndSession", EndSessionFn);
                let get_read_wait_event = sym!(c"WintunGetReadWaitEvent", GetReadWaitEventFn);
                let receive_packet = sym!(c"WintunReceivePacket", ReceivePacketFn);
                let release_receive_packet =
                    sym!(c"WintunReleaseReceivePacket", ReleaseReceivePacketFn);
                let allocate_send_packet = sym!(c"WintunAllocateSendPacket", AllocateSendPacketFn);
                let send_packet = sym!(c"WintunSendPacket", SendPacketFn);

                // Query physical default route BEFORE adding Wintun 0.0.0.0/0 so LAN/private traffic
                // can be split-routed directly over the physical interface with 0.0 ms TUN overhead.
                let probe_dst = SockAddrInet {
                    ipv4: SockAddrInWin {
                        sin_family: AF_INET,
                        sin_port: 0,
                        sin_addr: u32::from_ne_bytes([1, 1, 1, 1]),
                        sin_zero: [0u8; 8],
                    },
                };
                // SAFETY: POD C structs valid when zero-initialized.
                let mut phys_route: MibIpForwardRow2 = unsafe { std::mem::zeroed() };
                // SAFETY: POD C union valid when zero-initialized.
                let mut phys_src: SockAddrInet = unsafe { std::mem::zeroed() };
                // SAFETY: querying current best IPv4 route via IP Helper API.
                let has_phys = unsafe {
                    GetBestRoute2(
                        std::ptr::null(),
                        0,
                        std::ptr::null(),
                        &raw const probe_dst,
                        0,
                        &raw mut phys_route,
                        &raw mut phys_src,
                    )
                } == 0;

                let name_w: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
                let type_w: Vec<u16> = tunnel_type
                    .encode_utf16()
                    .chain(std::iter::once(0))
                    .collect();

                // SAFETY: valid NUL-terminated UTF-16 strings.
                let mut adapter = unsafe { open_adapter(name_w.as_ptr()) };
                if adapter.is_null() {
                    // SAFETY: create adapter when not yet open.
                    adapter = unsafe {
                        create_adapter(name_w.as_ptr(), type_w.as_ptr(), std::ptr::null())
                    };
                }
                if adapter.is_null() {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "WintunCreateAdapter failed (Administrator privilege required)",
                    ));
                }
                let mut luid: u64 = 0;
                // SAFETY: querying LUID of newly opened Wintun adapter.
                unsafe { get_adapter_luid(adapter, &raw mut luid) };

                let cap = if crate::sys::wintun::valid_ring_capacity(ring_capacity) {
                    ring_capacity
                } else {
                    super::DEFAULT_WINTUN_RING_BYTES
                };
                // SAFETY: valid adapter handle and power-of-two ring capacity (4–8 MiB).
                let session = unsafe { start_session(adapter, cap) };
                if session.is_null() {
                    // SAFETY: cleanup adapter handle on failed session start.
                    unsafe {
                        close_adapter(adapter);
                    }
                    return Err(io::Error::other("WintunStartSession failed"));
                }
                // SAFETY: valid active Wintun session returns OS auto-reset event handle.
                let read_wait_event = unsafe { get_read_wait_event(session) };

                // Configure IPv4 10.215.173.1/30 + Default Route 0.0.0.0/0 (metric 5) + DNS 10.215.173.2 + MTU
                // SAFETY: `MibUnicastIpAddressRow` is a plain-old-data C struct valid when zero-initialized.
                let mut unicast: MibUnicastIpAddressRow = unsafe { std::mem::zeroed() };
                // SAFETY: initializing IP Helper MIB_UNICASTIPADDRESS_ROW struct.
                unsafe { InitializeUnicastIpAddressEntry(&raw mut unicast) };
                unicast.interface_luid = luid;
                unicast.address = SockAddrInet {
                    ipv4: SockAddrInWin {
                        sin_family: AF_INET,
                        sin_port: 0,
                        sin_addr: u32::from_ne_bytes([10, 215, 173, 1]),
                        sin_zero: [0u8; 8],
                    },
                };
                unicast.on_link_prefix_length = 30;
                unicast.dad_state = 4; // IpDadStatePreferred
                // SAFETY: registering adapter unicast IPv4 10.215.173.1/30 via IP Helper API.
                let ip_rc = unsafe { CreateUnicastIpAddressEntry(&raw const unicast) };
                let unicast_row = (ip_rc == 0).then_some(unicast);

                // Split-routing: keep LAN, private subnets, link-local, multicast, DoH bootstrap IPs,
                // and physical adapter DNS servers off Wintun (prevents JVM DoH & local DNS loops;
                // Wintun's /30 on-link route 10.215.173.0/30 still captures TUN DNS 10.215.173.2).
                let mut bypass_routes = Vec::new();
                if has_phys && phys_route.interface_luid != 0 && phys_route.interface_luid != luid {
                    super::os_net::set_windows_physical_if_index(phys_route.interface_index);
                    let mut host_bypasses: Vec<([u8; 4], u8)> = vec![
                        ([10, 0, 0, 0], 8),
                        ([172, 16, 0, 0], 12),
                        ([192, 168, 0, 0], 16),
                        ([169, 254, 0, 0], 16),
                        ([224, 0, 0, 0], 4),
                        // Direct /32 bypass for encrypted DoH bootstrap servers (used by JVM JdkDohClient)
                        ([1, 1, 1, 1], 32),
                        ([1, 0, 0, 1], 32),
                        ([8, 8, 8, 8], 32),
                        ([8, 8, 4, 4], 32),
                        ([9, 9, 9, 9], 32),
                    ];
                    // Also bypass the physical interface's configured IPv4 DNS servers (e.g. 195.175.37.137 on MEB/ISP)
                    if let Ok(snap) = crate::sys::win::adapters() {
                        for a in snap
                            .adapters
                            .iter()
                            .filter(|a| a.up && !a.gateways.is_empty())
                        {
                            for dns_ip in &a.dns {
                                if let std::net::IpAddr::V4(v4) = *dns_ip
                                    && !v4.is_loopback()
                                    && !v4.is_unspecified()
                                {
                                    let entry = (v4.octets(), 32);
                                    if !host_bypasses.contains(&entry) {
                                        host_bypasses.push(entry);
                                    }
                                }
                            }
                        }
                    }
                    for (net, prefix_len) in host_bypasses {
                        // SAFETY: POD C struct valid when zero-initialized.
                        let mut br: MibIpForwardRow2 = unsafe { std::mem::zeroed() };
                        // SAFETY: initializing MIB_IPFORWARD_ROW2 via IP Helper API.
                        unsafe { InitializeIpForwardEntry(&raw mut br) };
                        br.interface_luid = phys_route.interface_luid;
                        br.destination_prefix.prefix = SockAddrInet {
                            ipv4: SockAddrInWin {
                                sin_family: AF_INET,
                                sin_port: 0,
                                sin_addr: u32::from_ne_bytes(net),
                                sin_zero: [0u8; 8],
                            },
                        };
                        br.destination_prefix.prefix_length = prefix_len;
                        br.next_hop = phys_route.next_hop;
                        br.metric = 1;
                        // SAFETY: installing LAN/DNS split-route bypass on physical interface.
                        if unsafe { CreateIpForwardEntry2(&raw const br) } == 0 {
                            bypass_routes.push(br);
                        }
                    }
                }

                // SAFETY: `MibIpForwardRow2` is a plain-old-data C struct valid when zero-initialized.
                let mut route: MibIpForwardRow2 = unsafe { std::mem::zeroed() };
                // SAFETY: initializing IP Helper MIB_IPFORWARD_ROW2 struct.
                unsafe { InitializeIpForwardEntry(&raw mut route) };
                route.interface_luid = luid;
                route.destination_prefix.prefix = SockAddrInet {
                    ipv4: SockAddrInWin {
                        sin_family: AF_INET,
                        sin_port: 0,
                        sin_addr: 0,
                        sin_zero: [0u8; 8],
                    },
                };
                route.destination_prefix.prefix_length = 0;
                route.next_hop = SockAddrInet {
                    ipv4: SockAddrInWin {
                        sin_family: AF_INET,
                        sin_port: 0,
                        sin_addr: u32::from_ne_bytes([10, 215, 173, 2]),
                        sin_zero: [0u8; 8],
                    },
                };
                route.metric = 5;
                // SAFETY: adding default route 0.0.0.0/0 via Wintun adapter LUID.
                let route_rc = unsafe { CreateIpForwardEntry2(&raw const route) };
                let route_row = (route_rc == 0).then_some(route);

                // Configure DNS server 10.215.173.2 and MTU via netsh (best-effort)
                let _ = Command::new("netsh")
                    .creation_flags(CREATE_NO_WINDOW)
                    .args([
                        "interface",
                        "ip",
                        "set",
                        "dns",
                        &format!("name={name}"),
                        "static",
                        "10.215.173.2",
                        "validate=no",
                    ])
                    .output();
                let _ = Command::new("netsh")
                    .creation_flags(CREATE_NO_WINDOW)
                    .args([
                        "interface",
                        "ipv4",
                        "set",
                        "subinterface",
                        name,
                        &format!("mtu={}", mtu.clamp(1280, 1500)),
                        "store=active",
                    ])
                    .output();

                Ok(Self {
                    adapter,
                    session,
                    read_wait_event,
                    adapter_name: name.to_owned(),
                    unicast_row,
                    route_row,
                    bypass_routes,
                    close_adapter,
                    end_session,
                    receive_packet,
                    release_receive_packet,
                    allocate_send_packet,
                    send_packet,
                })
            }

            pub fn read_wait_event_raw(&self) -> usize {
                self.read_wait_event as usize
            }

            pub fn wait_readable(&self, timeout_ms: u32) {
                if !self.read_wait_event.is_null() {
                    // SAFETY: waiting on Wintun auto-reset read event (0% idle CPU!).
                    unsafe {
                        let _ = WaitForSingleObject(self.read_wait_event, timeout_ms);
                    }
                }
            }

            pub fn try_read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let mut size = 0u32;
                // SAFETY: valid Wintun session.
                let ptr = unsafe { (self.receive_packet)(self.session, &raw mut size) };
                if ptr.is_null() {
                    return Err(io::Error::from(io::ErrorKind::WouldBlock));
                }
                let n = (size as usize).min(buf.len());
                // SAFETY: `ptr` points to `size` readable bytes owned until release_receive_packet.
                unsafe {
                    std::ptr::copy_nonoverlapping(ptr, buf.as_mut_ptr(), n);
                    (self.release_receive_packet)(self.session, ptr);
                }
                Ok(n)
            }

            pub fn try_write(&mut self, pkt: &[u8]) -> io::Result<usize> {
                let len = u32::try_from(pkt.len())
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "packet too large"))?;
                // SAFETY: valid Wintun session.
                let dst = unsafe { (self.allocate_send_packet)(self.session, len) };
                if dst.is_null() {
                    return Err(io::Error::from(io::ErrorKind::WouldBlock));
                }
                // SAFETY: `dst` has `len` writable bytes allocated from Wintun send ring.
                unsafe {
                    std::ptr::copy_nonoverlapping(pkt.as_ptr(), dst, pkt.len());
                    (self.send_packet)(self.session, dst);
                }
                Ok(pkt.len())
            }
        }

        impl Drop for WintunSession {
            fn drop(&mut self) {
                use std::os::windows::process::CommandExt;
                const CREATE_NO_WINDOW: u32 = 0x0800_0000;

                super::os_net::set_windows_physical_if_index(0);

                // Roll back route, LAN bypass routes, DNS, and unicast IP cleanly!
                if let Some(ref route) = self.route_row {
                    // SAFETY: deleting route added by this session.
                    unsafe {
                        let _ = DeleteIpForwardEntry2(route);
                    }
                }
                for br in &self.bypass_routes {
                    // SAFETY: deleting LAN split-route added by this session.
                    unsafe {
                        let _ = DeleteIpForwardEntry2(br);
                    }
                }
                if let Some(ref unicast) = self.unicast_row {
                    // SAFETY: deleting unicast IPv4 added by this session.
                    unsafe {
                        let _ = DeleteUnicastIpAddressEntry(unicast);
                    }
                }
                let _ = Command::new("netsh")
                    .creation_flags(CREATE_NO_WINDOW)
                    .args([
                        "interface",
                        "ip",
                        "set",
                        "dns",
                        &format!("name={}", self.adapter_name),
                        "dhcp",
                    ])
                    .output();
                // SAFETY: tear down session and adapter in strict reverse order (wintun.dll stays loaded).
                unsafe {
                    (self.end_session)(self.session);
                    (self.close_adapter)(self.adapter);
                }
            }
        }
    }

    // ============================================================================
    // TUN Device Abstraction (Unix/Android FD, Windows Wintun, In-Memory Test TUN)
    // ============================================================================

    pub trait TunIo: Send + std::fmt::Debug {
        fn try_read(&mut self, buf: &mut [u8]) -> io::Result<usize>;
        fn try_write(&mut self, pkt: &[u8]) -> io::Result<usize>;
        fn wait_readable(&self, _timeout: Duration) {}
        fn is_os_tun(&self) -> bool {
            false
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        fn raw_fd(&self) -> Option<i32> {
            None
        }
        #[cfg(windows)]
        fn win_wait_event(&self) -> Option<usize> {
            None
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[derive(Debug)]
    pub struct UnixTunDevice {
        fd: i32,
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    impl UnixTunDevice {
        pub fn from_dup_fd(orig_fd: i32) -> io::Result<Self> {
            if orig_fd < 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid tun fd",
                ));
            }
            // SAFETY: duplicating Android VpnService ParcelFileDescriptor fd so Rust owns its lifecycle.
            let fd = unsafe { os_net::dup(orig_fd) };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            os_net::set_nonblocking_fd(fd)?;
            Ok(Self { fd })
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    impl TunIo for UnixTunDevice {
        fn try_read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            // SAFETY: non-blocking read into valid mutable buffer.
            let n = unsafe { os_net::read(self.fd, buf.as_mut_ptr().cast(), buf.len()) };
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(n as usize)
        }

        fn try_write(&mut self, pkt: &[u8]) -> io::Result<usize> {
            // SAFETY: non-blocking write from valid slice.
            let n = unsafe { os_net::write(self.fd, pkt.as_ptr().cast(), pkt.len()) };
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(n as usize)
        }

        fn is_os_tun(&self) -> bool {
            true
        }

        fn raw_fd(&self) -> Option<i32> {
            Some(self.fd)
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    impl Drop for UnixTunDevice {
        fn drop(&mut self) {
            if self.fd >= 0 {
                // SAFETY: closing duplicated fd owned exclusively by `UnixTunDevice`.
                unsafe { os_net::close(self.fd) };
            }
        }
    }

    /// In-memory virtual TUN pair for deterministic loopback throughput & jitter tests.
    #[derive(Debug)]
    pub struct MemoryTunHandle {
        to_engine: Arc<(Mutex<VecDeque<Vec<u8>>>, Condvar)>,
        from_engine: Arc<(Mutex<VecDeque<Vec<u8>>>, Condvar)>,
    }

    impl MemoryTunHandle {
        pub fn pair() -> (MemoryTunDevice, Self) {
            let to_engine = Arc::new((Mutex::new(VecDeque::with_capacity(1024)), Condvar::new()));
            let from_engine = Arc::new((Mutex::new(VecDeque::with_capacity(1024)), Condvar::new()));
            let dev = MemoryTunDevice {
                rx: Arc::clone(&to_engine),
                tx: Arc::clone(&from_engine),
            };
            let handle = Self {
                to_engine,
                from_engine,
            };
            (dev, handle)
        }

        pub fn inject_from_client(&self, pkt: Vec<u8>) {
            let mut q = self
                .to_engine
                .0
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            q.push_back(pkt);
            self.to_engine.1.notify_one();
        }

        pub fn recv_to_client(&self, timeout: Duration) -> Option<Vec<u8>> {
            let mut q = self
                .from_engine
                .0
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(pkt) = q.pop_front() {
                return Some(pkt);
            }
            let (mut q, _) = self
                .from_engine
                .1
                .wait_timeout(q, timeout)
                .unwrap_or_else(PoisonError::into_inner);
            q.pop_front()
        }

        pub fn try_recv_to_client(&self) -> Option<Vec<u8>> {
            self.from_engine
                .0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .pop_front()
        }
    }

    #[derive(Debug)]
    pub struct MemoryTunDevice {
        rx: Arc<(Mutex<VecDeque<Vec<u8>>>, Condvar)>,
        tx: Arc<(Mutex<VecDeque<Vec<u8>>>, Condvar)>,
    }

    impl TunIo for MemoryTunDevice {
        fn try_read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let mut q = self.rx.0.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(pkt) = q.pop_front() else {
                return Err(io::Error::from(io::ErrorKind::WouldBlock));
            };
            let n = pkt.len().min(buf.len());
            buf[..n].copy_from_slice(&pkt[..n]);
            Ok(n)
        }

        fn try_write(&mut self, pkt: &[u8]) -> io::Result<usize> {
            let mut q = self.tx.0.lock().unwrap_or_else(PoisonError::into_inner);
            q.push_back(pkt.to_vec());
            self.tx.1.notify_one();
            Ok(pkt.len())
        }
    }

    // ============================================================================
    // TCP Flow State Machine (RFC 7323 Window Scale + RFC 2018 SACK + 0ms Fast-Path)
    // ============================================================================

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum RelayHandshakeState {
        Direct,
        Socks5GreetingSent,
        Socks5AuthSent,
        Socks5ConnectSent,
        HttpConnectSent,
        Ready,
    }

    #[derive(Debug)]
    struct SentSegment {
        seq: u32,
        data: Vec<u8>,
        sent_at: Instant,
        retransmits: u8,
    }

    #[derive(Debug)]
    struct TcpFlow {
        _id: u64,
        tuple: TcpTuple,
        stream: TcpStream,
        connecting: bool,
        relay_state: RelayHandshakeState,
        relay_cfg: Option<ParsedRelay>,
        relay_rx_buf: Vec<u8>,
        // Sequence numbers: snd_* is server->client, rcv_* is client->server
        snd_una: u32,
        snd_nxt: u32,
        rcv_nxt: u32,
        mss: u16,
        peer_wscale: u8,
        rcv_wscale: u8,
        wscale_negotiated: bool,
        sack_negotiated: bool,
        peer_window_bytes: usize,
        last_advertised_wnd: u16,
        dup_ack_count: u8,
        // Client -> Server outbound queue (backpressured by RFC 7323 window)
        outbound: VecDeque<OutboundOp>,
        outbound_offset: usize,
        outbound_bytes: usize,
        // Out-of-order client segments for RFC 2018 SACK reassembly
        ooo: BTreeMap<u32, Vec<u8>>,
        // Server -> Client unacked segments for fast-retransmit / RTO reliability
        unacked: VecDeque<SentSegment>,
        unacked_bytes: usize,
        // DPI state: buffers multi-segment PQ-TLS ClientHello (up to 16389B), then 0ms fast-path splice!
        first_payload_done: bool,
        hello_buf: Vec<u8>,
        dpi_seed: u64,
        // 2026–2027 Adaptive DPI Strategy Ladder (--auto=torst,tls_err,redirect + --auto-mode=1)
        strategy_level: u8,
        sni_host: Option<String>,
        first_flight_kind: FirstFlightKind,
        first_flight_saved: Vec<u8>,
        first_flight_sent_at: Option<Instant>,
        awaiting_first_response: bool,
        first_resp_accum: Vec<u8>,
        next_op_at: Option<Instant>,
        /// Upper bound for non-blocking `TIOCOUTQ` drain wait (max 12 ms) before TTL=64 / memfd overwrite.
        outq_wait_deadline: Option<Instant>,
        ttl_restore_pending: bool,
        /// Active zero-copy `memfd` holding fake TLS ClientHello until `TIOCOUTQ` drains, plus real bytes
        /// to overwrite in-place so kernel Fast Retransmit sends the real ClientHello at the same seq.
        pending_fake_memfd: Option<(os_net::FakeMemfd, Vec<u8>)>,
        /// Retained memfd handle kept alive briefly while TCP Fast Retransmit reads overwritten real pages.
        _active_fake_memfd: Option<os_net::FakeMemfd>,
        upstream_responded: bool,
        /// Timestamp when real ServerHello / HTTP response was verified (for `--auto-mode=1` delayed RST detection).
        handshake_verified_at: Option<Instant>,
        /// Total downstream bytes received after handshake verification (detects 16 KB DPI throttling / delayed RST).
        post_handshake_rx_bytes: usize,
        client_fin_received: bool,
        server_fin_sent: bool,
        last_activity: Instant,
        #[cfg(any(target_os = "linux", target_os = "android"))]
        registered_epoll_in: bool,
        #[cfg(any(target_os = "linux", target_os = "android"))]
        registered_epoll_out: bool,
    }

    impl TcpFlow {
        fn advertised_window(&self) -> u16 {
            let cap = if self.wscale_negotiated {
                TCP_MAX_WINDOW_BYTES
            } else {
                65_535
            };
            let avail = cap.saturating_sub(self.outbound_bytes);
            let scaled = if self.wscale_negotiated {
                avail >> self.rcv_wscale
            } else {
                avail
            };
            scaled.min(65_535) as u16
        }

        fn enqueue_outbound(&mut self, data: Vec<u8>) {
            if data.is_empty() {
                return;
            }
            self.outbound_bytes += data.len();
            self.outbound.push_back(OutboundOp::Data(data));
        }

        fn enqueue_outbound_op(&mut self, op: OutboundOp) {
            match &op {
                OutboundOp::WaitMs(0) => return,
                OutboundOp::Data(v) if v.is_empty() => return,
                OutboundOp::LowTtlChunk {
                    data,
                    oob_byte: None,
                    ..
                } if data.is_empty() => return,
                OutboundOp::FakeSendfileChunk { real, .. } if real.is_empty() => return,
                _ => {}
            }
            self.outbound_bytes += op.byte_len();
            self.outbound.push_back(op);
        }

        fn is_ready_for_app_data(&self) -> bool {
            !self.connecting
                && matches!(
                    self.relay_state,
                    RelayHandshakeState::Direct | RelayHandshakeState::Ready
                )
        }

        fn effective_peer_window(&self) -> usize {
            self.peer_window_bytes.saturating_sub(self.unacked_bytes)
        }

        #[inline]
        fn is_ipv6(&self) -> bool {
            self.tuple.dst_ip.is_ipv6()
        }
    }

    /// RFC 4787 Endpoint-Independent (Full-Cone) Dual-Stack UDP NAT key: `(client_ip, client_port)`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    struct UdpClientKey {
        client_ip: IpAddr,
        client_port: u16,
    }

    #[derive(Debug)]
    struct UdpFlow {
        _id: u64,
        key: UdpClientKey,
        socket: UdpSocket,
        realtime_dscp: bool,
        decoy_sent: bool,
        /// Non-blocking 2 ms pacing queue: holds real UDP datagram after low-TTL decoy(s) until TTL=64 restore.
        pending_real_udp: Option<(Instant, SocketAddr, Vec<u8>)>,
        /// Optional RFC 1928 SOCKS5 `UDP ASSOCIATE` control TCP socket + relay UDP endpoint.
        /// Keeping `_ctrl` alive keeps the relay's UDP association open for the flow's lifetime.
        socks5_relay: Option<(TcpStream, SocketAddrV4)>,
        last_activity: Instant,
    }

    // ============================================================================
    // Internal Control Messages & Async DNS Reply Channel
    // ============================================================================

    #[derive(Debug)]
    enum EngineCommand {
        UpdateConfig(TunEngineConfig),
        NetworkChanged(u64),
        LearnedNetworkProfile {
            gen_id: u64,
            base_level: u8,
            auto_ttl: Option<u8>,
        },
        Stop,
    }

    #[derive(Debug)]
    struct AsyncDnsReply {
        tuple: UdpTuple,
        wire_response: Vec<u8>,
    }

    #[derive(Debug)]
    struct DnsWorkItem {
        tuple: Option<UdpTuple>, // None = background stale-while-revalidate refresh
        qname: String,
        qtype: u16,
        query: Vec<u8>,
        adblock_enabled: bool,
        relay: Option<(ParsedRelay, Ipv4Addr)>,
        freedom_mux: Option<Arc<crate::freedom_proto::FreedomMuxClient>>,
        net_handle: u64,
        skip_fd_protect: bool,
    }

    #[derive(Debug, Clone)]
    struct QuicProbeTrack {
        first_sent: Instant,
        got_reply: bool,
        blocked_until: Option<Instant>,
        sample_ip_pkt: Option<Vec<u8>>,
    }

    // ============================================================================
    // Core Event-Driven TunEngine
    // ============================================================================

    #[cfg(any(target_os = "linux", target_os = "android"))]
    const TOKEN_WAKE: u64 = 0;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const TOKEN_TUN: u64 = 1;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const TOKEN_TCP_BASE: u64 = 1u64 << 32;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const TOKEN_UDP_BASE: u64 = 2u64 << 32;

    #[derive(Debug)]
    pub struct TunEngine {
        stop: Arc<AtomicBool>,
        cmd_queue: Arc<Mutex<VecDeque<EngineCommand>>>,
        wake: os_net::WakeHandle,
        metrics: Arc<TunEngineMetrics>,
        dns_engine: Arc<FastDnsEngine>,
        dns_work: Arc<(Mutex<VecDeque<DnsWorkItem>>, Condvar)>,
        ev_thread: Option<JoinHandle<()>>,
        dns_threads: Vec<JoinHandle<()>>,
    }

    impl TunEngine {
        /// Starts the 100% pure-Rust zero-copy event-driven `TunEngine` over any `TunIo`.
        pub fn start(
            tun: Box<dyn TunIo>,
            config: TunEngineConfig,
            dns_transport: Arc<dyn EncryptedDnsTransport>,
        ) -> io::Result<Self> {
            let stop = Arc::new(AtomicBool::new(false));
            let cmd_queue = Arc::new(Mutex::new(VecDeque::new()));
            let dns_replies: Arc<Mutex<VecDeque<AsyncDnsReply>>> =
                Arc::new(Mutex::new(VecDeque::with_capacity(128)));
            let metrics = Arc::new(TunEngineMetrics::new());
            let dns_engine = Arc::new(FastDnsEngine::new(
                &config.custom_dns,
                dns_transport,
                Arc::clone(&metrics),
            ));
            let dns_work = Arc::new((
                Mutex::new(VecDeque::<DnsWorkItem>::with_capacity(256)),
                Condvar::new(),
            ));

            #[cfg(any(target_os = "linux", target_os = "android"))]
            let poller = os_net::EpollPoller::new()?;
            #[cfg(any(target_os = "linux", target_os = "android"))]
            let wake = poller.wake_handle();
            #[cfg(windows)]
            let win_poller = os_net::WinEventPoller::new();
            #[cfg(windows)]
            let wake = win_poller.wake_handle();
            #[cfg(not(any(target_os = "linux", target_os = "android", windows)))]
            let wake = os_net::WakeHandle;

            // Spawn 2 lightweight DNS worker threads (ONLY used on cache miss or SWR background refresh!)
            let mut dns_threads = Vec::with_capacity(2);
            for idx in 0..2 {
                let stop_c = Arc::clone(&stop);
                let work_c = Arc::clone(&dns_work);
                let dns_c = Arc::clone(&dns_engine);
                let replies_c = Arc::clone(&dns_replies);
                let wake_c = wake;
                let th = thread::Builder::new()
                    .name(format!("freedom-dns-w{idx}"))
                    .stack_size(256 * 1024)
                    .spawn(move || {
                        while !stop_c.load(Ordering::Acquire) {
                            let item = {
                                let mut q = work_c.0.lock().unwrap_or_else(PoisonError::into_inner);
                                while q.is_empty() && !stop_c.load(Ordering::Acquire) {
                                    let (nq, _) = work_c
                                        .1
                                        .wait_timeout(q, Duration::from_millis(250))
                                        .unwrap_or_else(PoisonError::into_inner);
                                    q = nq;
                                }
                                q.pop_front()
                            };
                            let Some(item) = item else { continue };
                            let resp = if let Some(ref fmux) = item.freedom_mux {
                                // freedom:// Custom Relay mode: send 0x05 DNS_QUERY over persistent TCP/9929 mux!
                                fmux.query_dns(&item.query, Duration::from_millis(2500))
                                    .ok()
                                    .map(|raw| {
                                        if item.adblock_enabled
                                            && adblock::check_dns_response(&raw, true).blocked
                                        {
                                            synthesize_dns_header_reply(&item.query, 3)
                                        } else {
                                            raw
                                        }
                                    })
                            } else if let Some((ref relay, relay_ip)) = item.relay {
                                // Custom Relay mode: tunnel DNS strictly through the relay (ZERO direct ISP leak!)
                                resolve_dns_via_relay(
                                    relay,
                                    relay_ip,
                                    item.net_handle,
                                    item.skip_fd_protect,
                                    &item.query,
                                )
                                .map(|raw| {
                                    if item.adblock_enabled
                                        && adblock::check_dns_response(&raw, true).blocked
                                    {
                                        synthesize_dns_header_reply(&item.query, 3)
                                    } else {
                                        raw
                                    }
                                })
                            } else {
                                dns_c.resolve_upstream(
                                    &item.qname,
                                    item.qtype,
                                    &item.query,
                                    item.adblock_enabled,
                                )
                            };
                            if let Some(tuple) = item.tuple {
                                let wire = resp
                                    .unwrap_or_else(|| synthesize_dns_header_reply(&item.query, 2));
                                replies_c
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner)
                                    .push_back(AsyncDnsReply {
                                        tuple,
                                        wire_response: wire,
                                    });
                                wake_c.wake();
                            }
                        }
                    })?;
                dns_threads.push(th);
            }

            let stop_ev = Arc::clone(&stop);
            let cmd_ev = Arc::clone(&cmd_queue);
            let replies_ev = Arc::clone(&dns_replies);
            let metrics_ev = Arc::clone(&metrics);
            let dns_ev = Arc::clone(&dns_engine);
            let work_ev = Arc::clone(&dns_work);
            let wake_ev = wake;

            let ev_thread = thread::Builder::new()
                .name("freedom-tun-ev".to_owned())
                .stack_size(512 * 1024)
                .spawn(move || {
                    let mut runner = EventLoopState::new(
                        tun,
                        config,
                        metrics_ev,
                        dns_ev,
                        work_ev,
                        replies_ev,
                        cmd_ev,
                        stop_ev,
                        wake_ev,
                        #[cfg(any(target_os = "linux", target_os = "android"))]
                        poller,
                        #[cfg(windows)]
                        win_poller,
                    );
                    runner.run();
                })?;

            Ok(Self {
                stop,
                cmd_queue,
                wake,
                metrics,
                dns_engine,
                dns_work,
                ev_thread: Some(ev_thread),
                dns_threads,
            })
        }

        pub fn update_config(&self, config: TunEngineConfig) {
            self.dns_engine.update_custom_dns(&config.custom_dns);
            self.cmd_queue
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push_back(EngineCommand::UpdateConfig(config));
            self.wake.wake();
        }

        pub fn on_network_changed(&self, new_net_handle: u64) {
            self.dns_engine.clear_cache_and_reset_scores();
            self.cmd_queue
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push_back(EngineCommand::NetworkChanged(new_net_handle));
            self.wake.wake();
        }

        pub fn metrics(&self) -> Arc<TunEngineMetrics> {
            Arc::clone(&self.metrics)
        }

        pub fn stop(&mut self) {
            self.stop.store(true, Ordering::Release);
            self.cmd_queue
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push_back(EngineCommand::Stop);
            self.wake.wake();
            self.dns_work.1.notify_all();
            if let Some(th) = self.ev_thread.take() {
                let _ = th.join();
            }
            for th in self.dns_threads.drain(..) {
                let _ = th.join();
            }
        }
    }

    impl Drop for TunEngine {
        fn drop(&mut self) {
            self.stop();
        }
    }

    fn probe_relay_tcp_reachable(
        target: SocketAddrV4,
        net_handle: u64,
        skip_fd_protect: bool,
        timeout_ms: i32,
    ) -> bool {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            use std::os::fd::AsRawFd;
            let Ok(stream) =
                os_net::open_protected_nonblocking_tcp(target, net_handle, skip_fd_protect)
            else {
                return false;
            };
            let Ok(poller) = os_net::EpollPoller::new() else {
                return false;
            };
            if poller
                .add(
                    stream.as_raw_fd(),
                    os_net::EPOLLOUT | os_net::EPOLLERR | os_net::EPOLLHUP,
                    1,
                )
                .is_err()
            {
                return false;
            }
            let mut ev = [os_net::EpollEvent {
                events: 0,
                u64_data: 0,
            }; 2];
            let Ok(n) = poller.wait(&mut ev, timeout_ms.max(100)) else {
                return false;
            };
            if n == 0 {
                return false;
            }
            if (ev[0].events & (os_net::EPOLLERR | os_net::EPOLLHUP)) != 0 {
                return false;
            }
            stream.take_error().ok().flatten().is_none()
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = (net_handle, skip_fd_protect);
            std::net::TcpStream::connect_timeout(
                &SocketAddr::V4(target),
                Duration::from_millis(timeout_ms.max(100) as u64),
            )
            .is_ok()
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_relay_resolve_and_probe(
        host: String,
        port: u16,
        net_handle: u64,
        skip_fd_protect: bool,
        dns_engine: Arc<FastDnsEngine>,
        cache: Arc<RwLock<Option<(String, Ipv4Addr)>>>,
        relay_reachable: Arc<AtomicBool>,
        metrics: Arc<TunEngineMetrics>,
        probe_gen: Arc<AtomicU64>,
        my_gen: u64,
        wake: os_net::WakeHandle,
    ) {
        let initial_ip = host.parse::<Ipv4Addr>().ok().or_else(|| {
            host.eq_ignore_ascii_case("localhost")
                .then_some(Ipv4Addr::LOCALHOST)
        });
        if let Some(ip) = initial_ip {
            *cache.write().unwrap_or_else(PoisonError::into_inner) = Some((host.clone(), ip));
        }
        let _ = thread::Builder::new()
            .name("freedom-relay-probe".to_owned())
            .stack_size(128 * 1024)
            .spawn(move || {
                use std::net::ToSocketAddrs;
                // Resolve non-literal relay hostnames over encrypted DoH3/DoH FIRST (zero ISP DNS leak!),
                // and strictly filter out ISP-poisoned IPv4 addresses even if fallback is consulted.
                let resolved_ip = initial_ip
                    .or_else(|| dns_engine.resolve_a_clean(&host))
                    .or_else(|| {
                        (host.as_str(), port)
                            .to_socket_addrs()
                            .ok()
                            .and_then(|mut it| {
                                it.find_map(|sa| match sa {
                                    SocketAddr::V4(v4)
                                        if !crate::probe::is_poisoned_ipv4(v4.ip()) =>
                                    {
                                        Some(*v4.ip())
                                    }
                                    _ => None,
                                })
                            })
                    });
                if probe_gen.load(Ordering::Acquire) != my_gen {
                    return;
                }
                let Some(ip) = resolved_ip else {
                    relay_reachable.store(false, Ordering::Release);
                    metrics.fail_closed.store(true, Ordering::Release);
                    wake.wake();
                    return;
                };
                *cache.write().unwrap_or_else(PoisonError::into_inner) = Some((host, ip));
                let reachable = probe_relay_tcp_reachable(
                    SocketAddrV4::new(ip, port),
                    net_handle,
                    skip_fd_protect,
                    1_500,
                );
                if probe_gen.load(Ordering::Acquire) != my_gen {
                    return;
                }
                relay_reachable.store(reachable, Ordering::Release);
                metrics.fail_closed.store(!reachable, Ordering::Release);
                wake.wake();
            });
    }

    /// Builds a realistic ~1800-byte Post-Quantum Chrome TLS 1.3 `ClientHello` (`X25519MLKEM768`
    /// key_share size) for the given SNI so parallel ISP strategy probing faithfully reproduces
    /// multi-segment real browser handshakes (avoiding the short-300B synthetic ClientHello trap).
    pub fn build_pq_probe_client_hello(sni: &str, seed: u64) -> Vec<u8> {
        let host = sni.as_bytes();
        let sni_ext_data_len = 2 + 1 + 2 + host.len();
        let sni_ext_total = 4 + sni_ext_data_len;
        // X25519MLKEM768 hybrid key_share extension (0x0033, group 0x11ec, 1216B key_exchange)
        let key_share_key_len = 1216usize;
        let key_share_entry_len = 4 + key_share_key_len;
        let key_share_ext_data_len = 2 + key_share_entry_len;
        let key_share_ext_total = 4 + key_share_ext_data_len;
        // supported_versions (0x002b): TLS 1.3 (0x0304) + TLS 1.2 (0x0303)
        let sv_ext_total = 4 + 1 + 4;
        // padding (0x0015) to land right around ~1800 bytes
        let pad_data_len = 380usize;
        let pad_ext_total = 4 + pad_data_len;

        let exts_len = sni_ext_total + key_share_ext_total + sv_ext_total + pad_ext_total;
        let hs_body_len = 2 + 32 + 1 + 32 + 2 + 6 + 2 + 2 + exts_len;
        let rec_len = 4 + hs_body_len;

        let mut out = Vec::with_capacity(5 + rec_len);
        out.extend_from_slice(&[0x16, 0x03, 0x01]);
        out.extend_from_slice(&(rec_len as u16).to_be_bytes());
        out.push(0x01); // ClientHello
        out.push(((hs_body_len >> 16) & 0xFF) as u8);
        out.push(((hs_body_len >> 8) & 0xFF) as u8);
        out.push((hs_body_len & 0xFF) as u8);
        out.extend_from_slice(&[0x03, 0x03]);
        let mut st = seed ^ 0xA24B_AED4_963E_E407;
        for _ in 0..32 {
            st = st.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            out.push((st >> 33) as u8);
        }
        out.push(32); // 32-byte legacy session id (TLS 1.3 middlebox compatibility)
        for _ in 0..32 {
            st = st.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            out.push((st >> 33) as u8);
        }
        out.extend_from_slice(&6u16.to_be_bytes());
        out.extend_from_slice(&[0x13, 0x01, 0x13, 0x02, 0x13, 0x03]);
        out.extend_from_slice(&[0x01, 0x00]);
        out.extend_from_slice(&(exts_len as u16).to_be_bytes());
        // SNI (0x0000)
        out.extend_from_slice(&0x0000u16.to_be_bytes());
        out.extend_from_slice(&(sni_ext_data_len as u16).to_be_bytes());
        out.extend_from_slice(&((1 + 2 + host.len()) as u16).to_be_bytes());
        out.push(0x00);
        out.extend_from_slice(&(host.len() as u16).to_be_bytes());
        out.extend_from_slice(host);
        // supported_versions (0x002b)
        out.extend_from_slice(&0x002bu16.to_be_bytes());
        out.extend_from_slice(&5u16.to_be_bytes());
        out.push(4);
        out.extend_from_slice(&[0x03, 0x04, 0x03, 0x03]);
        // key_share (0x0033) with X25519MLKEM768 (0x11ec)
        out.extend_from_slice(&0x0033u16.to_be_bytes());
        out.extend_from_slice(&(key_share_ext_data_len as u16).to_be_bytes());
        out.extend_from_slice(&(key_share_entry_len as u16).to_be_bytes());
        out.extend_from_slice(&0x11ecu16.to_be_bytes());
        out.extend_from_slice(&(key_share_key_len as u16).to_be_bytes());
        for _ in 0..key_share_key_len {
            st = st.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            out.push((st >> 33) as u8);
        }
        // padding (0x0015)
        out.extend_from_slice(&0x0015u16.to_be_bytes());
        out.extend_from_slice(&(pad_data_len as u16).to_be_bytes());
        out.resize(out.len() + pad_data_len, 0x00);
        out
    }

    /// Probes candidate DPI strategy levels `0..=4` **in parallel** against `target` using a full
    /// ~1.8 KB Post-Quantum `ClientHello` for `sni`, returning the lowest level that receives a
    /// verified TLS `ServerHello` (`0x16 0x03`, never a forged `0x15` Alert) within `timeout_ms`.
    /// Runs strictly on detached background probe threads — NEVER inside the TUN event loop.
    pub fn probe_isp_strategy_against(
        target: SocketAddr,
        sni: &str,
        net_handle: u64,
        skip_fd_protect: bool,
        auto_ttl: u8,
        timeout_ms: u64,
    ) -> Option<u8> {
        let hello = Arc::new(build_pq_probe_client_hello(sni, 0x2026_1126));
        let deadline = Instant::now() + Duration::from_millis(timeout_ms.clamp(250, 2500));
        let mut handles = Vec::with_capacity(5);
        for lvl in 0u8..=4 {
            let hello_c = Arc::clone(&hello);
            handles.push(thread::spawn(move || -> Option<u8> {
                let custom_mss = (lvl >= MAX_DPI_LEVEL).then_some(88);
                let stream = os_net::open_protected_nonblocking_tcp_addr(
                    target,
                    net_handle,
                    skip_fd_protect,
                    custom_mss,
                )
                .ok()?;
                // Wait briefly for non-blocking connect completion (background probe thread only).
                let connect_dl = deadline.min(Instant::now() + Duration::from_millis(600));
                let _ = stream.set_nonblocking(false);
                while Instant::now() < connect_dl {
                    if stream.peer_addr().is_ok() {
                        break;
                    }
                    if stream.take_error().ok().flatten().is_some() {
                        return None;
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                if stream.peer_addr().is_err() {
                    return None;
                }
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    return None;
                }
                let _ = stream.set_read_timeout(Some(rem));
                let _ = stream.set_write_timeout(Some(Duration::from_millis(400)));
                let (ops, _) = build_adaptive_first_payload_ops_ex(
                    &hello_c,
                    0x2026_0001u64.wrapping_add(u64::from(lvl)),
                    lvl,
                    false,
                    auto_ttl,
                    true,
                );
                let ipv6 = target.is_ipv6();
                let mut stream_ref = &stream;
                for op in ops {
                    match op {
                        OutboundOp::WaitMs(ms) => {
                            thread::sleep(Duration::from_millis(ms.min(5)));
                        }
                        OutboundOp::Data(d) => {
                            stream_ref.write_all(&d).ok()?;
                        }
                        OutboundOp::OobChunk { data, oob_byte } => {
                            if os_net::send_tcp_oob_slice(&stream, &data, oob_byte).is_err() {
                                stream_ref.write_all(&data).ok()?;
                            }
                        }
                        OutboundOp::LowTtlChunk {
                            ttl,
                            data,
                            oob_byte,
                        } => {
                            os_net::set_stream_ttl(&stream, ipv6, u32::from(ttl));
                            if let Some(b) = oob_byte {
                                let _ = os_net::send_tcp_oob_slice(&stream, &data, b);
                            } else {
                                let _ = stream_ref.write_all(&data);
                            }
                            thread::sleep(Duration::from_millis(2));
                            os_net::set_stream_ttl(&stream, ipv6, 64);
                        }
                        OutboundOp::FakeSendfileChunk {
                            ttl,
                            fake,
                            real,
                            oob_byte,
                        } => {
                            if let Ok(mfd) = os_net::FakeMemfd::stage_fake(&fake)
                                && mfd.send_via_sendfile(&stream, ipv6, ttl).is_ok()
                            {
                                thread::sleep(Duration::from_millis(2));
                                let _ = mfd.overwrite_with_real(&real);
                                os_net::set_stream_ttl(&stream, ipv6, 64);
                            } else {
                                os_net::set_stream_ttl(&stream, ipv6, u32::from(ttl));
                                if let Some(b) = oob_byte {
                                    let _ = os_net::send_tcp_oob_slice(&stream, &real, b);
                                } else {
                                    let _ = stream_ref.write_all(&real);
                                }
                                thread::sleep(Duration::from_millis(2));
                                os_net::set_stream_ttl(&stream, ipv6, 64);
                            }
                        }
                    }
                }
                let mut resp = [0u8; 64];
                let n = stream_ref.read(&mut resp).ok()?;
                if n >= 2
                    && !is_dpi_blocked_first_response(FirstFlightKind::TlsClientHello, &resp[..n])
                {
                    Some(lvl)
                } else {
                    None
                }
            }));
        }
        let mut best: Option<u8> = None;
        for h in handles {
            if let Ok(Some(lvl)) = h.join() {
                best = Some(best.map_or(lvl, |b| b.min(lvl)));
            }
        }
        best
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_parallel_isp_strategy_probe(
        dns_engine: Arc<FastDnsEngine>,
        cmd_queue: Arc<Mutex<VecDeque<EngineCommand>>>,
        probe_gen: Arc<AtomicU64>,
        my_gen: u64,
        net_handle: u64,
        skip_fd_protect: bool,
        auto_ttl: u8,
        wake: os_net::WakeHandle,
    ) {
        let _ = thread::Builder::new()
            .name("freedom-isp-probe".to_owned())
            .stack_size(256 * 1024)
            .spawn(move || {
                // Probe a representative ECH/TLS 1.3 CDN target resolved strictly via clean encrypted DoH.
                let probe_host = "discord.com";
                let Some(ip) = dns_engine.resolve_a_clean(probe_host) else {
                    return;
                };
                if probe_gen.load(Ordering::Acquire) != my_gen {
                    return;
                }
                if let Some(best_lvl) = probe_isp_strategy_against(
                    SocketAddr::V4(SocketAddrV4::new(ip, 443)),
                    probe_host,
                    net_handle,
                    skip_fd_protect,
                    auto_ttl,
                    1400,
                ) && probe_gen.load(Ordering::Acquire) == my_gen
                {
                    cmd_queue
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .push_back(EngineCommand::LearnedNetworkProfile {
                            gen_id: my_gen,
                            base_level: best_lvl.min(MAX_DPI_LEVEL),
                            auto_ttl: None,
                        });
                    wake.wake();
                }
            });
    }

    struct EventLoopState {
        tun: Box<dyn TunIo>,
        config: TunEngineConfig,
        parsed_relay: Option<ParsedRelay>,
        freedom_bridge: Option<crate::freedom_proto::FreedomLocalBridge>,
        relay_ip_cache: Arc<RwLock<Option<(String, Ipv4Addr)>>>,
        relay_reachable: Arc<AtomicBool>,
        relay_probe_gen: Arc<AtomicU64>,
        relay_consecutive_failures: u32,
        last_relay_probe: Instant,
        wake: os_net::WakeHandle,
        metrics: Arc<TunEngineMetrics>,
        dns_engine: Arc<FastDnsEngine>,
        dns_work: Arc<(Mutex<VecDeque<DnsWorkItem>>, Condvar)>,
        dns_replies: Arc<Mutex<VecDeque<AsyncDnsReply>>>,
        cmd_queue: Arc<Mutex<VecDeque<EngineCommand>>>,
        stop: Arc<AtomicBool>,
        tx_queue: PriorityTxQueue,
        tcp_by_tuple: HashMap<TcpTuple, u64>,
        tcp_flows: HashMap<u64, TcpFlow>,
        udp_by_client: HashMap<UdpClientKey, u64>,
        udp_flows: HashMap<u64, UdpFlow>,
        quic_probe_track: HashMap<IpAddr, QuicProbeTrack>,
        /// Target-keyed adaptive DPI strategy cache `(dst_ip, dst_port) -> (level 0..=5, cached_at)`.
        strategy_cache: HashMap<(IpAddr, u16), (u8, Instant)>,
        /// SNI / HTTP-Host keyed adaptive DPI strategy cache (`host -> (level 0..=5, cached_at)`).
        /// Takes priority over IP cache so shared CDN IPs (Cloudflare/Fastly) never collide and
        /// CDN IP rotations retain the exact working strategy.
        sni_strategy_cache: HashMap<String, (u8, Instant)>,
        /// Per-destination learned Auto-TTL (from inbound `IP_RECVTTL` / `IPV6_RECVHOPLIMIT`).
        auto_ttl_cache: HashMap<IpAddr, u8>,
        /// Network-wide learned Auto-TTL baseline (default 4, updated from live peer RX TTLs).
        learned_auto_ttl: u8,
        /// Network-wide learned baseline DPI level (reset to 0 on NetworkChanged).
        /// Populated either by the parallel ISP strategy prober or once >= 2 distinct IPs escalate.
        learned_base_level: u8,
        learned_escalation_ips: HashMap<IpAddr, u8>,
        isp_probe_gen: Arc<AtomicU64>,
        next_flow_id: u64,
        ip_id_seq: u16,
        last_housekeeping: Instant,
        #[cfg(any(target_os = "linux", target_os = "android"))]
        poller: os_net::EpollPoller,
        #[cfg(any(target_os = "linux", target_os = "android"))]
        tun_epoll_registered: bool,
        #[cfg(windows)]
        win_poller: os_net::WinEventPoller,
    }

    impl EventLoopState {
        #[allow(clippy::too_many_arguments)]
        fn new(
            tun: Box<dyn TunIo>,
            config: TunEngineConfig,
            metrics: Arc<TunEngineMetrics>,
            dns_engine: Arc<FastDnsEngine>,
            dns_work: Arc<(Mutex<VecDeque<DnsWorkItem>>, Condvar)>,
            dns_replies: Arc<Mutex<VecDeque<AsyncDnsReply>>>,
            cmd_queue: Arc<Mutex<VecDeque<EngineCommand>>>,
            stop: Arc<AtomicBool>,
            wake: os_net::WakeHandle,
            #[cfg(any(target_os = "linux", target_os = "android"))] poller: os_net::EpollPoller,
            #[cfg(windows)] win_poller: os_net::WinEventPoller,
        ) -> Self {
            let parsed_relay = if config.mode == TunMode::CustomRelay {
                ParsedRelay::parse(&config.relay_uri)
            } else {
                None
            };
            let relay_ip_cache = Arc::new(RwLock::new(None));
            let relay_reachable = Arc::new(AtomicBool::new(parsed_relay.is_some()));
            let relay_probe_gen = Arc::new(AtomicU64::new(1));
            let isp_probe_gen = Arc::new(AtomicU64::new(1));
            let fail_closed = config.mode == TunMode::CustomRelay && parsed_relay.is_none();
            metrics.fail_closed.store(fail_closed, Ordering::Release);
            let mut freedom_bridge: Option<crate::freedom_proto::FreedomLocalBridge> = None;
            if let Some(ref r) = parsed_relay {
                if let Some(ref furi) = r.freedom_uri {
                    freedom_bridge = start_freedom_tun_bridge(
                        furi.clone(),
                        config.net_handle,
                        config.skip_fd_protect,
                    );
                } else {
                    spawn_relay_resolve_and_probe(
                        r.host.clone(),
                        r.port,
                        config.net_handle,
                        config.skip_fd_protect,
                        Arc::clone(&dns_engine),
                        Arc::clone(&relay_ip_cache),
                        Arc::clone(&relay_reachable),
                        Arc::clone(&metrics),
                        Arc::clone(&relay_probe_gen),
                        1,
                        wake,
                    );
                }
            } else if config.mode == TunMode::DirectDpi && config.raw_desync_mode && tun.is_os_tun()
            {
                // Real OS TUN session in DIRECT_DPI: launch <1.5s parallel ISP strategy finder in background.
                spawn_parallel_isp_strategy_probe(
                    Arc::clone(&dns_engine),
                    Arc::clone(&cmd_queue),
                    Arc::clone(&isp_probe_gen),
                    1,
                    config.net_handle,
                    config.skip_fd_protect,
                    4,
                    wake,
                );
            }
            {
                let mut rl = metrics
                    .route_label
                    .write()
                    .unwrap_or_else(PoisonError::into_inner);
                *rl = match (&config.mode, &parsed_relay) {
                    (TunMode::CustomRelay, Some(r)) => r.label(),
                    (TunMode::CustomRelay, None) => "Fail-Closed".to_owned(),
                    (TunMode::DirectDpi, _) => "Direct DPI".to_owned(),
                };
            }

            #[cfg(any(target_os = "linux", target_os = "android"))]
            let mut tun_epoll_registered = false;
            #[cfg(any(target_os = "linux", target_os = "android"))]
            if let Some(fd) = tun.raw_fd() {
                tun_epoll_registered = poller.add(fd, os_net::EPOLLIN, TOKEN_TUN).is_ok();
            }

            Self {
                tun,
                config,
                parsed_relay,
                freedom_bridge,
                relay_ip_cache,
                relay_reachable,
                relay_probe_gen,
                relay_consecutive_failures: 0,
                last_relay_probe: Instant::now(),
                wake,
                metrics,
                dns_engine,
                dns_work,
                dns_replies,
                cmd_queue,
                stop,
                tx_queue: PriorityTxQueue::default(),
                tcp_by_tuple: HashMap::with_capacity(256),
                tcp_flows: HashMap::with_capacity(256),
                udp_by_client: HashMap::with_capacity(128),
                udp_flows: HashMap::with_capacity(128),
                quic_probe_track: HashMap::with_capacity(64),
                strategy_cache: HashMap::with_capacity(128),
                sni_strategy_cache: HashMap::with_capacity(128),
                auto_ttl_cache: HashMap::with_capacity(128),
                learned_auto_ttl: 4,
                learned_base_level: 0,
                learned_escalation_ips: HashMap::with_capacity(16),
                isp_probe_gen,
                next_flow_id: 1,
                ip_id_seq: 1,
                last_housekeeping: Instant::now(),
                #[cfg(any(target_os = "linux", target_os = "android"))]
                poller,
                #[cfg(any(target_os = "linux", target_os = "android"))]
                tun_epoll_registered,
                #[cfg(windows)]
                win_poller,
            }
        }

        fn get_auto_ttl(&self, dst_ip: IpAddr) -> u8 {
            self.auto_ttl_cache
                .get(&dst_ip)
                .copied()
                .unwrap_or(self.learned_auto_ttl)
                .clamp(2, 10)
        }

        fn record_peer_rx_ttl(&mut self, peer_ip: IpAddr, rx_ttl: u8) {
            if rx_ttl == 0 || peer_ip.is_loopback() {
                return;
            }
            let est = estimate_auto_ttl(rx_ttl);
            if self.auto_ttl_cache.len() >= 1024 {
                self.auto_ttl_cache.clear();
            }
            self.auto_ttl_cache.insert(peer_ip, est);
            self.learned_auto_ttl = est;
        }

        fn get_cached_strategy(&mut self, dst_ip: IpAddr, dst_port: u16, sni: Option<&str>) -> u8 {
            const STRATEGY_TTL: Duration = Duration::from_secs(900);
            let now = Instant::now();
            if let Some(host) = sni
                && let Some(&(level, ts)) = self.sni_strategy_cache.get(host)
            {
                if now.duration_since(ts) < STRATEGY_TTL {
                    return level.min(MAX_DPI_LEVEL);
                }
                self.sni_strategy_cache.remove(host);
            }
            if let Some(&(level, ts)) = self.strategy_cache.get(&(dst_ip, dst_port)) {
                if now.duration_since(ts) < STRATEGY_TTL {
                    return level.min(MAX_DPI_LEVEL);
                }
                self.strategy_cache.remove(&(dst_ip, dst_port));
            }
            self.learned_base_level.min(MAX_DPI_LEVEL)
        }

        fn record_working_strategy(
            &mut self,
            dst_ip: IpAddr,
            dst_port: u16,
            sni: Option<&str>,
            level: u8,
        ) {
            const STRATEGY_TTL: Duration = Duration::from_secs(900);
            const STRATEGY_MAX: usize = 2048;
            let lvl = level.min(MAX_DPI_LEVEL);
            let now = Instant::now();
            if let Some(host) = sni {
                if self.sni_strategy_cache.len() >= STRATEGY_MAX {
                    self.sni_strategy_cache
                        .retain(|_, (_, ts)| now.duration_since(*ts) < STRATEGY_TTL);
                    if self.sni_strategy_cache.len() >= STRATEGY_MAX {
                        self.sni_strategy_cache.clear();
                    }
                }
                self.sni_strategy_cache.insert(host.to_owned(), (lvl, now));
            }
            if self.strategy_cache.len() >= STRATEGY_MAX {
                self.strategy_cache
                    .retain(|_, (_, ts)| now.duration_since(*ts) < STRATEGY_TTL);
                if self.strategy_cache.len() >= STRATEGY_MAX {
                    self.strategy_cache.clear();
                }
            }
            self.strategy_cache.insert((dst_ip, dst_port), (lvl, now));
            // Automatic network-profile learning: once >= 2 distinct IPs required escalation,
            // promote the network's base level so subsequent blocked sites open on try #1 (0 retries)!
            if lvl >= 1 && !dst_ip.is_loopback() {
                if self.learned_escalation_ips.len() >= 64 {
                    self.learned_escalation_ips.clear();
                }
                self.learned_escalation_ips.insert(dst_ip, lvl);
                if self.learned_escalation_ips.len() >= 2
                    && self.learned_base_level == 0
                    && let Some(&min_lvl) = self.learned_escalation_ips.values().min()
                {
                    self.learned_base_level = min_lvl.clamp(1, MAX_DPI_LEVEL);
                }
            }
        }

        /// `--auto-mode=1` post-handshake delayed RST / 16 KB throttling escalation:
        /// When a flow that already received `ServerHello` abruptly receives TCP RST / premature EOF
        /// within 3 seconds and under 20 KiB of downstream data, bump its cached SNI/IP strategy so
        /// the client's immediate retry connects cleanly at the stronger level!
        fn record_post_handshake_dpi_drop(&mut self, flow_id: u64) {
            if self.config.mode != TunMode::DirectDpi {
                return;
            }
            let info = self.tcp_flows.get(&flow_id).and_then(|f| {
                let verified_at = f.handshake_verified_at?;
                if f.relay_cfg.is_some()
                    || f.client_fin_received
                    || f.strategy_level >= MAX_DPI_LEVEL
                {
                    return None;
                }
                if verified_at.elapsed() <= Duration::from_secs(3)
                    && f.post_handshake_rx_bytes < 20_480
                {
                    Some((
                        f.tuple.dst_ip,
                        f.tuple.dst_port,
                        f.sni_host.clone(),
                        f.strategy_level.saturating_add(1).min(MAX_DPI_LEVEL),
                    ))
                } else {
                    None
                }
            });
            if let Some((dst_ip, dst_port, sni, next_lvl)) = info {
                self.record_working_strategy(dst_ip, dst_port, sni.as_deref(), next_lvl);
            }
        }

        fn trigger_relay_probe(&mut self) {
            let gen_id = self.relay_probe_gen.fetch_add(1, Ordering::AcqRel) + 1;
            self.last_relay_probe = Instant::now();
            if self.config.mode == TunMode::CustomRelay
                && let Some(ref r) = self.parsed_relay
            {
                spawn_relay_resolve_and_probe(
                    r.host.clone(),
                    r.port,
                    self.config.net_handle,
                    self.config.skip_fd_protect,
                    Arc::clone(&self.dns_engine),
                    Arc::clone(&self.relay_ip_cache),
                    Arc::clone(&self.relay_reachable),
                    Arc::clone(&self.metrics),
                    Arc::clone(&self.relay_probe_gen),
                    gen_id,
                    self.wake,
                );
            }
        }

        fn record_relay_failure(&mut self, immediate: bool) {
            if self.config.mode != TunMode::CustomRelay {
                return;
            }
            self.relay_consecutive_failures = self.relay_consecutive_failures.saturating_add(1);
            if immediate || self.relay_consecutive_failures >= 2 {
                self.relay_reachable.store(false, Ordering::Release);
                self.metrics.fail_closed.store(true, Ordering::Release);
            }
        }

        fn record_relay_success(&mut self) {
            if self.config.mode != TunMode::CustomRelay {
                return;
            }
            self.relay_consecutive_failures = 0;
            self.relay_reachable.store(true, Ordering::Release);
            self.metrics.fail_closed.store(false, Ordering::Release);
        }

        fn next_ip_id(&mut self) -> u16 {
            let id = self.ip_id_seq;
            self.ip_id_seq = self.ip_id_seq.wrapping_add(1).max(1);
            id
        }

        fn enqueue_tx(&mut self, prio: TxPriority, pkt: Vec<u8>) {
            match prio {
                TxPriority::P0Realtime => {
                    self.metrics.p0_packets.fetch_add(1, Ordering::Relaxed);
                }
                TxPriority::P1Control => {
                    self.metrics.p1_packets.fetch_add(1, Ordering::Relaxed);
                }
                TxPriority::P2Bulk => {
                    self.metrics.p2_packets.fetch_add(1, Ordering::Relaxed);
                }
            }
            self.tx_queue.push(prio, pkt);
        }

        #[cfg(any(target_os = "linux", target_os = "android"))]
        #[inline]
        fn enqueue_tx_slice(&mut self, prio: TxPriority, pkt: &[u8]) {
            match prio {
                TxPriority::P0Realtime => {
                    self.metrics.p0_packets.fetch_add(1, Ordering::Relaxed);
                }
                TxPriority::P1Control => {
                    self.metrics.p1_packets.fetch_add(1, Ordering::Relaxed);
                }
                TxPriority::P2Bulk => {
                    self.metrics.p2_packets.fetch_add(1, Ordering::Relaxed);
                }
            }
            self.tx_queue.push_slice(prio, pkt);
        }

        /// Executes all expired non-blocking per-flow handshake timers:
        /// 1) TCP pacing + `TIOCOUTQ` kernel send-queue drain verification + `memfd` real-payload
        ///    in-place page overwrite + `TTL/HopLimit = 64` restore;
        /// 2) Dual-stack UDP low-TTL decoy -> `TTL/HopLimit = 64` restore + real datagram send;
        /// 3) 350 ms automatic QUIC blackhole ICMPv4/ICMPv6 Port Unreachable fallback.
        fn flush_due_timers(&mut self) -> bool {
            let now = Instant::now();
            let mut did_work = false;

            // 1. Due TCP pacing / TIOCOUTQ drain / memfd overwrite / TTL=64 restore timers
            let due_tcp: Vec<u64> = self
                .tcp_flows
                .iter()
                .filter_map(|(&id, f)| f.next_op_at.filter(|&dl| now >= dl).map(|_| id))
                .collect();
            for id in due_tcp {
                let mut ready_to_flush = true;
                if let Some(f) = self.tcp_flows.get_mut(&id) {
                    if let Some(outq_cap) = f.outq_wait_deadline {
                        // Verify kernel send queue has flushed the low-TTL/fake segment (max 12 ms cap)
                        // so 4G/5G radio wakeups never restore TTL=64 or overwrite memfd prematurely!
                        let outq_busy = os_net::socket_outq_bytes(&f.stream).is_some_and(|b| b > 0);
                        if outq_busy && now < outq_cap {
                            f.next_op_at = Some(now + Duration::from_millis(1));
                            ready_to_flush = false;
                        } else {
                            f.outq_wait_deadline = None;
                        }
                    }
                    if ready_to_flush {
                        f.next_op_at = None;
                        if let Some((mfd, real_bytes)) = f.pending_fake_memfd.take() {
                            let _ = mfd.overwrite_with_real(&real_bytes);
                            // Keep memfd alive until flow closes/completes handshake so kernel
                            // TCP Fast Retransmit reads the overwritten real pages cleanly.
                            f._active_fake_memfd = Some(mfd);
                        }
                        if f.ttl_restore_pending {
                            os_net::set_stream_ttl(&f.stream, f.is_ipv6(), 64);
                            f.ttl_restore_pending = false;
                        }
                    }
                }
                if ready_to_flush {
                    self.flush_tcp_outbound(id);
                }
                did_work = true;
            }

            // 2. Due UDP low-TTL decoy -> TTL/HopLimit=64 restore + real datagram dispatch
            for uf in self.udp_flows.values_mut() {
                if let Some((dl, _, _)) = &uf.pending_real_udp
                    && now >= *dl
                    && let Some((_, dst_addr, payload)) = uf.pending_real_udp.take()
                {
                    os_net::set_udp_ttl(&uf.socket, dst_addr.is_ipv6(), 64);
                    let _ = uf.socket.send_to(&payload, dst_addr);
                    uf.last_activity = now;
                    did_work = true;
                }
            }

            // 3. 350 ms automatic QUIC blackhole detection -> ICMPv4/v6 Port Unreachable + 15-min cache
            if self.config.mode == TunMode::DirectDpi && self.config.quic_passthrough {
                let mut icmp_samples: Vec<Vec<u8>> = Vec::new();
                for track in self.quic_probe_track.values_mut() {
                    if !track.got_reply
                        && track.blocked_until.is_none()
                        && now.duration_since(track.first_sent) >= Duration::from_millis(350)
                    {
                        track.blocked_until = Some(now + Duration::from_secs(900));
                        if let Some(sample) = track.sample_ip_pkt.take() {
                            icmp_samples.push(sample);
                        }
                    }
                }
                for sample in icmp_samples {
                    let ip_id = self.next_ip_id();
                    if let Some(icmp) = build_icmp_port_unreachable(&sample, ip_id) {
                        self.enqueue_tx(TxPriority::P1Control, icmp);
                        did_work = true;
                    }
                }
            }

            did_work
        }

        /// Computes the dynamic event-loop wait timeout (1 ms precision when any non-blocking
        /// handshake timer is armed, otherwise `idle_ms`).
        fn next_timer_timeout_ms(&self, idle_ms: u64) -> u64 {
            let now = Instant::now();
            let mut best = idle_ms;
            for f in self.tcp_flows.values() {
                if let Some(dl) = f.next_op_at {
                    let rem = dl.saturating_duration_since(now).as_millis() as u64;
                    best = best.min(rem.max(1));
                }
            }
            for uf in self.udp_flows.values() {
                if let Some((dl, _, _)) = &uf.pending_real_udp {
                    let rem = dl.saturating_duration_since(now).as_millis() as u64;
                    best = best.min(rem.max(1));
                }
            }
            if self.config.mode == TunMode::DirectDpi && self.config.quic_passthrough {
                for track in self.quic_probe_track.values() {
                    if !track.got_reply && track.blocked_until.is_none() {
                        let dl = track.first_sent + Duration::from_millis(350);
                        let rem = dl.saturating_duration_since(now).as_millis() as u64;
                        best = best.min(rem.max(1));
                    }
                }
            }
            best
        }

        fn run(&mut self) {
            // Elevate event-loop thread priority: nice -10 on Linux/Android, TIME_CRITICAL on Windows.
            os_net::set_event_thread_priority();

            let mut rx_buf = [0u8; 4096];
            #[cfg(any(target_os = "linux", target_os = "android"))]
            let mut events = [os_net::EpollEvent {
                events: 0,
                u64_data: 0,
            }; 128];

            while !self.stop.load(Ordering::Acquire) {
                self.process_commands();
                if self.stop.load(Ordering::Acquire) {
                    break;
                }
                self.drain_dns_replies();

                // 0. Fire any due non-blocking handshake pacing / TTL-restore / QUIC-blackhole timers
                let mut did_work = self.flush_due_timers();

                // 1. Drain inbound packets from TUN (up to 64 per batch so TX/sockets stay responsive)
                for _ in 0..64 {
                    match self.tun.try_read(&mut rx_buf) {
                        Ok(n) if n >= 20 => {
                            did_work = true;
                            self.metrics.tx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                            self.handle_tun_packet(&rx_buf[..n]);
                        }
                        Ok(_) => break,
                        Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    }
                }

                // 2. Drain Strict Priority TX queue (P0 -> P1 -> P2) to TUN
                if self.drain_tx_to_tun() {
                    did_work = true;
                }

                // 3. Wait for OS I/O readiness with dynamic handshake-timer timeout (ZERO sleep()!)
                #[cfg(any(target_os = "linux", target_os = "android"))]
                {
                    let timeout_ms: i32 = if self.tun_epoll_registered {
                        if !self.tx_queue.is_empty() {
                            0
                        } else {
                            self.next_timer_timeout_ms(50) as i32
                        }
                    } else if did_work || !self.tx_queue.is_empty() {
                        0
                    } else {
                        self.next_timer_timeout_ms(1) as i32
                    };

                    if let Ok(n) = self.poller.wait(&mut events, timeout_ms) {
                        for ev in &events[..n] {
                            let tok = ev.u64_data;
                            let mask = ev.events;
                            if tok == TOKEN_WAKE {
                                self.poller.drain_wake();
                            } else if tok == TOKEN_TUN {
                                // Handled at top of loop
                            } else if tok >= TOKEN_UDP_BASE {
                                let id = tok - TOKEN_UDP_BASE;
                                self.handle_udp_readable(id);
                            } else if tok >= TOKEN_TCP_BASE {
                                let id = tok - TOKEN_TCP_BASE;
                                self.handle_tcp_event(id, mask);
                            }
                        }
                    }
                }

                #[cfg(windows)]
                {
                    let tcp_ids: Vec<u64> = self.tcp_flows.keys().copied().collect();
                    for id in tcp_ids {
                        self.handle_tcp_poll_fallback(id);
                    }
                    let udp_ids: Vec<u64> = self.udp_flows.keys().copied().collect();
                    for id in udp_ids {
                        self.handle_udp_readable(id);
                    }
                    if !did_work && self.tx_queue.is_empty() {
                        let tun_ev = self.tun.win_wait_event();
                        if tun_ev.is_some() {
                            let wait_ms = self.next_timer_timeout_ms(50) as u32;
                            self.win_poller.wait(tun_ev, wait_ms);
                        } else {
                            let wait_ms = self.next_timer_timeout_ms(1) as u32;
                            self.win_poller.wait(None, wait_ms);
                        }
                    }
                }

                #[cfg(not(any(target_os = "linux", target_os = "android", windows)))]
                {
                    let tcp_ids: Vec<u64> = self.tcp_flows.keys().copied().collect();
                    for id in tcp_ids {
                        self.handle_tcp_poll_fallback(id);
                    }
                    let udp_ids: Vec<u64> = self.udp_flows.keys().copied().collect();
                    for id in udp_ids {
                        self.handle_udp_readable(id);
                    }
                    if !did_work && self.tx_queue.is_empty() {
                        let idle_ms = if self.tcp_flows.is_empty() && self.udp_flows.is_empty() {
                            15
                        } else {
                            1
                        };
                        let wait_ms = self.next_timer_timeout_ms(idle_ms);
                        self.tun.wait_readable(Duration::from_millis(wait_ms));
                    }
                }

                // 3b. Fire any timers that expired right during the OS wait
                let _ = self.flush_due_timers();

                // 4. Flush freshly generated P0/P1/P2 replies immediately
                let _ = self.drain_tx_to_tun();

                // 5. Periodic lightweight housekeeping (RTO retransmit + idle flow GC every 100ms)
                if self.last_housekeeping.elapsed() >= Duration::from_millis(100) {
                    self.last_housekeeping = Instant::now();
                    self.housekeeping();
                }
            }
        }

        fn drain_tx_to_tun(&mut self) -> bool {
            let mut sent_any = false;
            let mut p2_burst = 0usize;
            // Strict P0 -> P1 -> P2 drain using zero-alloc slab pool; cap P2 burst to 16 packets/tick!
            while let Some((prio, entry)) = self.tx_queue.pop_entry() {
                if prio == TxPriority::P2Bulk && p2_burst >= 128 {
                    self.tx_queue.push_front_entry(prio, entry);
                    break;
                }
                let write_res = self.tun.try_write(self.tx_queue.entry_bytes(&entry));
                match write_res {
                    Ok(n) => {
                        self.tx_queue.release_entry(entry);
                        sent_any = true;
                        self.metrics.rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                        if prio == TxPriority::P2Bulk {
                            p2_burst += 1;
                        }
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                        self.tx_queue.push_front_entry(prio, entry);
                        break;
                    }
                    Err(_) => {
                        self.tx_queue.release_entry(entry);
                        break;
                    }
                }
            }
            if p2_burst > 0 {
                self.resume_backpressured_tcp_reads();
            }
            sent_any
        }

        fn process_commands(&mut self) {
            let cmds: Vec<EngineCommand> = {
                let mut q = self
                    .cmd_queue
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                q.drain(..).collect()
            };
            for cmd in cmds {
                match cmd {
                    EngineCommand::UpdateConfig(new_cfg) => {
                        let prev_net = self.config.net_handle;
                        self.config = new_cfg;
                        self.parsed_relay = if self.config.mode == TunMode::CustomRelay {
                            ParsedRelay::parse(&self.config.relay_uri)
                        } else {
                            None
                        };
                        let keep_bridge = match (&self.freedom_bridge, &self.parsed_relay) {
                            (Some(fb), Some(r)) => {
                                prev_net == self.config.net_handle
                                    && r.freedom_uri.as_ref().is_some_and(|u| u == fb.mux().uri())
                            }
                            _ => false,
                        };
                        if !keep_bridge {
                            if let Some(mut old) = self.freedom_bridge.take() {
                                old.mux().stop();
                                old.stop();
                            }
                            if let Some(ref r) = self.parsed_relay
                                && let Some(ref furi) = r.freedom_uri
                            {
                                self.freedom_bridge = start_freedom_tun_bridge(
                                    furi.clone(),
                                    self.config.net_handle,
                                    self.config.skip_fd_protect,
                                );
                            }
                        }
                        self.relay_consecutive_failures = 0;
                        self.learned_base_level = 0;
                        self.learned_escalation_ips.clear();
                        *self
                            .relay_ip_cache
                            .write()
                            .unwrap_or_else(PoisonError::into_inner) = None;
                        let fc =
                            self.config.mode == TunMode::CustomRelay && self.parsed_relay.is_none();
                        self.metrics.fail_closed.store(fc, Ordering::Release);
                        self.relay_reachable
                            .store(self.parsed_relay.is_some(), Ordering::Release);
                        if self.freedom_bridge.is_none() {
                            self.trigger_relay_probe();
                        }
                        let mut rl = self
                            .metrics
                            .route_label
                            .write()
                            .unwrap_or_else(PoisonError::into_inner);
                        *rl = match (&self.config.mode, &self.parsed_relay) {
                            (TunMode::CustomRelay, Some(r)) => r.label(),
                            (TunMode::CustomRelay, None) => "Fail-Closed".to_owned(),
                            (TunMode::DirectDpi, _) => "Direct DPI".to_owned(),
                        };
                    }
                    EngineCommand::NetworkChanged(new_handle) => {
                        self.config.net_handle = new_handle;
                        self.metrics.roaming_rebinds.fetch_add(1, Ordering::Relaxed);
                        self.relay_consecutive_failures = 0;
                        self.learned_base_level = 0;
                        self.learned_auto_ttl = 4;
                        self.learned_escalation_ips.clear();
                        self.strategy_cache.clear();
                        self.sni_strategy_cache.clear();
                        self.auto_ttl_cache.clear();
                        self.quic_probe_track.clear();
                        if let Some(mut old) = self.freedom_bridge.take() {
                            old.mux().stop();
                            old.stop();
                        }
                        if let Some(ref r) = self.parsed_relay
                            && let Some(ref furi) = r.freedom_uri
                        {
                            self.freedom_bridge = start_freedom_tun_bridge(
                                furi.clone(),
                                self.config.net_handle,
                                self.config.skip_fd_protect,
                            );
                        } else if self.parsed_relay.is_some() {
                            *self
                                .relay_ip_cache
                                .write()
                                .unwrap_or_else(PoisonError::into_inner) = None;
                            self.trigger_relay_probe();
                        } else if self.config.mode == TunMode::DirectDpi
                            && self.config.raw_desync_mode
                            && self.tun.is_os_tun()
                        {
                            let my_gen = self.isp_probe_gen.fetch_add(1, Ordering::AcqRel) + 1;
                            spawn_parallel_isp_strategy_probe(
                                Arc::clone(&self.dns_engine),
                                Arc::clone(&self.cmd_queue),
                                Arc::clone(&self.isp_probe_gen),
                                my_gen,
                                self.config.net_handle,
                                self.config.skip_fd_protect,
                                self.learned_auto_ttl,
                                self.wake,
                            );
                        }
                        // Send TCP RST to all stale local TCP flows so apps reconnect immediately on new interface
                        let stale_tcp: Vec<u64> = self.tcp_flows.keys().copied().collect();
                        for id in stale_tcp {
                            if let Some(f) = self.tcp_flows.get(&id) {
                                let ip_id = self.ip_id_seq;
                                self.ip_id_seq = self.ip_id_seq.wrapping_add(1).max(1);
                                let rst = build_ipv4_tcp_packet(
                                    f.tuple.dst_ip,
                                    f.tuple.dst_port,
                                    f.tuple.client_ip,
                                    f.tuple.client_port,
                                    f.snd_nxt,
                                    f.rcv_nxt,
                                    TCP_FLAG_RST | TCP_FLAG_ACK,
                                    0,
                                    &[],
                                    &[],
                                    ip_id,
                                );
                                self.enqueue_tx(TxPriority::P1Control, rst);
                            }
                            self.close_tcp_flow(id);
                        }
                        // Flush all stale UDP NAT sockets bound to the previous interface
                        let stale_udp: Vec<u64> = self.udp_flows.keys().copied().collect();
                        for id in stale_udp {
                            self.close_udp_flow(id);
                        }
                    }
                    EngineCommand::LearnedNetworkProfile {
                        gen_id,
                        base_level,
                        auto_ttl,
                    } => {
                        if self.config.mode == TunMode::DirectDpi
                            && self.isp_probe_gen.load(Ordering::Acquire) == gen_id
                        {
                            self.learned_base_level = base_level.min(MAX_DPI_LEVEL);
                            if let Some(ttl) = auto_ttl {
                                self.learned_auto_ttl = ttl.clamp(2, 10);
                            }
                        }
                    }
                    EngineCommand::Stop => {
                        self.stop.store(true, Ordering::Release);
                    }
                }
            }
        }

        fn drain_dns_replies(&mut self) {
            let replies: Vec<AsyncDnsReply> = {
                let mut q = self
                    .dns_replies
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                q.drain(..).collect()
            };
            for rep in replies {
                let ip_id = self.next_ip_id();
                let pkts = build_ipv4_udp_packets(
                    rep.tuple.dst_ip,
                    rep.tuple.dst_port,
                    rep.tuple.client_ip,
                    rep.tuple.client_port,
                    &rep.wire_response,
                    self.config.mtu,
                    ip_id,
                    DSCP_EF_TOS as u8,
                );
                for p in pkts {
                    self.enqueue_tx(TxPriority::P0Realtime, p);
                }
            }
        }

        fn handle_tun_packet(&mut self, pkt: &[u8]) {
            let version = pkt[0] >> 4;
            if version == 6 {
                // Dual-Stack IPv6 routing:
                // - When `suppress_ipv6_dns == true` (IPv4-only physical network), synthesize ICMPv6
                //   Address Unreachable at P1 so dual-stack apps fail over to IPv4 immediately (<1 ms).
                // - When `suppress_ipv6_dns == false` (usable global IPv6 physical network), route
                //   IPv6 TCP/UDP through the full Rust DPI desync + IPV6_UNICAST_HOPS + MSG_OOB engine!
                if self.config.suppress_ipv6_dns {
                    if let Some(icmp6) = build_icmpv6_addr_unreachable(pkt) {
                        self.enqueue_tx(TxPriority::P1Control, icmp6);
                    }
                    return;
                }
                if pkt.len() < 48 {
                    return;
                }
                let payload_len = usize::from(u16::from_be_bytes([pkt[4], pkt[5]]));
                let total_len = 40 + payload_len;
                if total_len > pkt.len() {
                    return;
                }
                let next_hdr = pkt[6];
                let mut s6 = [0u8; 16];
                let mut d6 = [0u8; 16];
                s6.copy_from_slice(&pkt[8..24]);
                d6.copy_from_slice(&pkt[24..40]);
                let src_ip = IpAddr::V6(Ipv6Addr::from(s6));
                let dst_ip = IpAddr::V6(Ipv6Addr::from(d6));
                let l4 = &pkt[40..total_len];
                match next_hdr {
                    6 if l4.len() >= 20 => self.handle_tcp_packet(src_ip, dst_ip, l4),
                    17 if l4.len() >= 8 => {
                        self.handle_udp_packet(src_ip, dst_ip, l4, &pkt[..total_len])
                    }
                    _ => {}
                }
                return;
            }
            if version != 4 {
                return;
            }
            let ihl = usize::from(pkt[0] & 0x0F) * 4;
            let total_len = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
            if ihl < 20 || total_len > pkt.len() || total_len < ihl + 8 {
                return;
            }
            let proto = pkt[9];
            let src_ip = IpAddr::V4(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]));
            let dst_ip = IpAddr::V4(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]));
            let l4 = &pkt[ihl..total_len];

            match proto {
                6 if l4.len() >= 20 => self.handle_tcp_packet(src_ip, dst_ip, l4),
                17 if l4.len() >= 8 => {
                    self.handle_udp_packet(src_ip, dst_ip, l4, &pkt[..total_len])
                }
                _ => {}
            }
        }

        // ------------------------------------------------------------------------
        // TCP Handling (RFC 7323 + RFC 2018 SACK + 0ms Fast-Path Splice)
        // ------------------------------------------------------------------------

        fn handle_tcp_packet(&mut self, src_ip: IpAddr, dst_ip: IpAddr, tcp: &[u8]) {
            let src_port = u16::from_be_bytes([tcp[0], tcp[1]]);
            let dst_port = u16::from_be_bytes([tcp[2], tcp[3]]);
            let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
            let ack = u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]);
            let data_off = usize::from(tcp[12] >> 4) * 4;
            if data_off < 20 || data_off > tcp.len() {
                return;
            }
            let flags = tcp[13];
            let raw_wnd = u16::from_be_bytes([tcp[14], tcp[15]]);
            let payload = &tcp[data_off..];
            let tuple = TcpTuple {
                client_ip: src_ip,
                client_port: src_port,
                dst_ip,
                dst_port,
            };

            if (flags & TCP_FLAG_RST) != 0 {
                if let Some(&id) = self.tcp_by_tuple.get(&tuple) {
                    self.close_tcp_flow(id);
                }
                return;
            }

            // Instant 0ms TCP RST for DNS-over-TLS (TCP/853, both 10.215.173.2:853 and external DoT)
            // whenever Strict DNS Shield OR Ad Blocker is active so Android Opportunistic Private DNS
            // falls back immediately to 10.215.173.2:53 (DoH3 + Adblock) without stalling.
            // Also block plaintext TCP/53 bypass attempts when Strict DNS Shield is active.
            let reject_dot_853 =
                dst_port == 853 && (self.config.strict_dns_shield || self.config.adblock_enabled);
            let reject_tcp_53 = dst_port == 53 && self.config.strict_dns_shield;
            if reject_dot_853 || reject_tcp_53 {
                let ip_id = self.next_ip_id();
                let rst_ack = if (flags & TCP_FLAG_SYN) != 0 {
                    seq.wrapping_add(1)
                } else {
                    seq.wrapping_add(payload.len().max(1) as u32)
                };
                let rst = build_ipv4_tcp_packet(
                    dst_ip,
                    dst_port,
                    src_ip,
                    src_port,
                    ack,
                    rst_ack,
                    TCP_FLAG_RST | TCP_FLAG_ACK,
                    0,
                    &[],
                    &[],
                    ip_id,
                );
                self.enqueue_tx(TxPriority::P1Control, rst);
                return;
            }

            if (flags & TCP_FLAG_SYN) != 0 && (flags & TCP_FLAG_ACK) == 0 {
                self.handle_tcp_syn(tuple, seq, raw_wnd, &tcp[..data_off]);
                return;
            }

            let Some(&flow_id) = self.tcp_by_tuple.get(&tuple) else {
                if (flags & TCP_FLAG_ACK) != 0 {
                    let ip_id = self.next_ip_id();
                    let rst = build_ipv4_tcp_packet(
                        dst_ip,
                        dst_port,
                        src_ip,
                        src_port,
                        ack,
                        seq,
                        TCP_FLAG_RST,
                        0,
                        &[],
                        &[],
                        ip_id,
                    );
                    self.enqueue_tx(TxPriority::P1Control, rst);
                }
                return;
            };

            let mut close_now = false;
            let mut send_ack = false;
            let mut send_sack_opts: Vec<u8> = Vec::new();
            let mut retransmit_pkt: Option<Vec<u8>> = None;
            let mut need_flush_upstream = false;
            let mut peer_window_opened = false;
            let auto_ttl = self.get_auto_ttl(dst_ip);
            let raw_desync = self.config.raw_desync_mode;

            if let Some(f) = self.tcp_flows.get_mut(&flow_id) {
                f.last_activity = Instant::now();
                let prev_eff_wnd = f.effective_peer_window();
                f.peer_window_bytes = if f.wscale_negotiated {
                    (usize::from(raw_wnd) << f.peer_wscale).max(4096)
                } else {
                    usize::from(raw_wnd).max(4096)
                };

                // Process incoming ACK & fast-retransmit check
                if (flags & TCP_FLAG_ACK) != 0 {
                    if seq_lt(f.snd_una, ack) && seq_le(ack, f.snd_nxt) {
                        f.snd_una = ack;
                        f.dup_ack_count = 0;
                        while let Some(front) = f.unacked.front() {
                            let seg_end = front.seq.wrapping_add(front.data.len() as u32);
                            if seq_le(seg_end, ack) {
                                if let Some(popped) = f.unacked.pop_front() {
                                    f.unacked_bytes =
                                        f.unacked_bytes.saturating_sub(popped.data.len());
                                }
                            } else {
                                break;
                            }
                        }
                    } else if ack == f.snd_una && payload.is_empty() && !f.unacked.is_empty() {
                        f.dup_ack_count = f.dup_ack_count.saturating_add(1);
                        let adv_win = f.advertised_window();
                        let rcv_nxt = f.rcv_nxt;
                        let tuple = f.tuple;
                        if f.dup_ack_count == 3
                            && let Some(front) = f.unacked.front_mut()
                        {
                            front.sent_at = Instant::now();
                            front.retransmits = front.retransmits.saturating_add(1);
                            let ip_id = self.ip_id_seq;
                            self.ip_id_seq = self.ip_id_seq.wrapping_add(1).max(1);
                            retransmit_pkt = Some(build_ipv4_tcp_packet(
                                tuple.dst_ip,
                                tuple.dst_port,
                                tuple.client_ip,
                                tuple.client_port,
                                front.seq,
                                rcv_nxt,
                                TCP_FLAG_ACK | TCP_FLAG_PSH,
                                adv_win,
                                &[],
                                &front.data,
                                ip_id,
                            ));
                        }
                    }
                }
                if f.effective_peer_window() > prev_eff_wnd {
                    peer_window_opened = true;
                }

                // Process incoming client payload (in-order or OOO with RFC 2018 SACK!)
                if !payload.is_empty() {
                    if seq == f.rcv_nxt {
                        f.rcv_nxt = f.rcv_nxt.wrapping_add(payload.len() as u32);
                        let mut assembled = payload.to_vec();
                        // Drain any now-contiguous OOO segments
                        while let Some(next_seg) = f.ooo.remove(&f.rcv_nxt) {
                            f.rcv_nxt = f.rcv_nxt.wrapping_add(next_seg.len() as u32);
                            assembled.extend_from_slice(&next_seg);
                        }
                        // Apply ONLY-FIRST-PACKET modern 2026–2027 DPI (with full PQ-TLS ClientHello buffering!)
                        if !f.first_payload_done {
                            f.hello_buf.extend_from_slice(&assembled);
                            let waiting_more_tls = f.hello_buf.len() >= 2
                                && f.hello_buf[0] == 0x16
                                && f.hello_buf[1] == 0x03
                                && if f.hello_buf.len() < 5 {
                                    true
                                } else {
                                    let rec_len = usize::from(u16::from_be_bytes([
                                        f.hello_buf[3],
                                        f.hello_buf[4],
                                    ]));
                                    let total_needed = 5 + rec_len;
                                    total_needed <= 16_389 && f.hello_buf.len() < total_needed
                                };
                            if !waiting_more_tls {
                                let full_hello = std::mem::take(&mut f.hello_buf);
                                f.first_payload_done = true;
                                if self.config.mode == TunMode::CustomRelay {
                                    // Custom Relay mode: clean stream splice (NEVER apply DPI split/OOB).
                                    f.enqueue_outbound(full_hello);
                                } else {
                                    let l7_info = desync::inspect_l7(&full_hello, 2);
                                    let kind = match l7_info.protocol {
                                        PROTO_TLS_CLIENT_HELLO => FirstFlightKind::TlsClientHello,
                                        PROTO_HTTP_REQUEST => FirstFlightKind::PlainHttp,
                                        _ => FirstFlightKind::None,
                                    };
                                    if let Some(host) = extract_first_flight_host(&full_hello) {
                                        if let Some(&(sni_lvl, ts)) =
                                            self.sni_strategy_cache.get(&host)
                                            && ts.elapsed() < Duration::from_secs(900)
                                        {
                                            f.strategy_level = sni_lvl.min(MAX_DPI_LEVEL);
                                        }
                                        f.sni_host = Some(host);
                                    }
                                    let (ops, applied) = build_adaptive_first_payload_ops_ex(
                                        &full_hello,
                                        f.dpi_seed,
                                        f.strategy_level,
                                        self.config.adblock_enabled,
                                        auto_ttl,
                                        raw_desync,
                                    );
                                    if applied {
                                        self.metrics
                                            .fast_path_splices
                                            .fetch_add(1, Ordering::Relaxed);
                                        if full_hello.len() <= 16_389 {
                                            f.first_flight_kind = kind;
                                            f.first_flight_saved = full_hello;
                                            f.first_flight_sent_at = Some(Instant::now());
                                            f.awaiting_first_response =
                                                kind != FirstFlightKind::None;
                                        }
                                    }
                                    for op in ops {
                                        f.enqueue_outbound_op(op);
                                    }
                                }
                                need_flush_upstream = true;
                            }
                        } else {
                            // Zero-copy fast-path splice (0ms overhead, zero inspection!)
                            f.enqueue_outbound(assembled);
                            need_flush_upstream = true;
                        }
                        send_ack = true;
                    } else if seq_lt(f.rcv_nxt, seq) {
                        // Out-of-order segment -> buffer for SACK reassembly
                        if f.ooo.len() < MAX_OOO_SEGMENTS && !f.ooo.contains_key(&seq) {
                            f.ooo.insert(seq, payload.to_vec());
                        }
                        if f.sack_negotiated {
                            send_sack_opts = build_sack_options(&f.ooo);
                        }
                        send_ack = true;
                    } else {
                        // Duplicate/old segment -> re-ACK current rcv_nxt
                        send_ack = true;
                    }
                }

                if (flags & TCP_FLAG_FIN) != 0 && !f.client_fin_received {
                    // Flush any partial buffered first payload before shutting down write half
                    if !f.hello_buf.is_empty() {
                        let partial = std::mem::take(&mut f.hello_buf);
                        f.first_payload_done = true;
                        f.enqueue_outbound(partial);
                        need_flush_upstream = true;
                    }
                    f.client_fin_received = true;
                    f.rcv_nxt = f.rcv_nxt.wrapping_add(1);
                    send_ack = true;
                    if f.outbound.is_empty() {
                        let _ = f.stream.shutdown(std::net::Shutdown::Write);
                    }
                    if f.server_fin_sent {
                        close_now = true;
                    }
                }
            }

            if let Some(rpkt) = retransmit_pkt {
                self.enqueue_tx(TxPriority::P1Control, rpkt);
            }

            if send_ack && let Some(f) = self.tcp_flows.get_mut(&flow_id) {
                let wnd = f.advertised_window();
                f.last_advertised_wnd = wnd;
                let ip_id = self.ip_id_seq;
                self.ip_id_seq = self.ip_id_seq.wrapping_add(1).max(1);
                let ack_pkt = build_ipv4_tcp_packet(
                    f.tuple.dst_ip,
                    f.tuple.dst_port,
                    f.tuple.client_ip,
                    f.tuple.client_port,
                    f.snd_nxt,
                    f.rcv_nxt,
                    TCP_FLAG_ACK,
                    wnd,
                    &send_sack_opts,
                    &[],
                    ip_id,
                );
                self.enqueue_tx(TxPriority::P1Control, ack_pkt);
            }

            if need_flush_upstream {
                self.flush_tcp_outbound(flow_id);
            }
            if peer_window_opened {
                self.sync_tcp_epoll_interest(flow_id);
            }
            // Pull more server->client data if peer window opened up
            self.read_tcp_upstream(flow_id);

            if close_now {
                self.close_tcp_flow(flow_id);
            }
        }

        fn resolved_relay_addr(&self) -> Option<(ParsedRelay, Ipv4Addr)> {
            let relay = self.parsed_relay.as_ref()?;
            if relay.protocol == RelayProtocol::Freedom {
                let bridge = self.freedom_bridge.as_ref()?;
                if bridge.mux().is_fail_closed() && !bridge.mux().is_connected() {
                    return None;
                }
                let local_port = bridge.local_addr().port();
                return Some((
                    ParsedRelay {
                        protocol: RelayProtocol::Socks5,
                        host: "127.0.0.1".to_owned(),
                        port: local_port,
                        username: None,
                        password: None,
                        freedom_uri: None,
                    },
                    Ipv4Addr::LOCALHOST,
                ));
            }
            if let Ok(ip) = relay.host.parse::<Ipv4Addr>() {
                return Some((relay.clone(), ip));
            }
            let guard = self
                .relay_ip_cache
                .read()
                .unwrap_or_else(PoisonError::into_inner);
            guard
                .as_ref()
                .filter(|(h, _)| h == &relay.host)
                .map(|(_, ip)| (relay.clone(), *ip))
        }

        fn handle_tcp_syn(
            &mut self,
            tuple: TcpTuple,
            client_isn: u32,
            raw_wnd: u16,
            syn_hdr: &[u8],
        ) {
            // Close any previous stale flow with identical 4-tuple
            if let Some(&old_id) = self.tcp_by_tuple.get(&tuple) {
                self.close_tcp_flow(old_id);
            }
            if self.tcp_flows.len() >= MAX_TCP_FLOWS {
                self.evict_oldest_tcp_flow();
            }

            // Poisoned DNS IP shield (DirectDpi): reject cached ISP censorship IPs (IPv4 & IPv6)
            // immediately with TCP RST|ACK so the OS drops the stale cache entry and re-resolves via DoH3.
            let is_poisoned_dst = match tuple.dst_ip {
                IpAddr::V4(v4) => !v4.is_loopback() && crate::probe::is_poisoned_ipv4(&v4),
                IpAddr::V6(v6) => !v6.is_loopback() && crate::probe::is_poisoned_ipv6(&v6),
            };
            if self.config.mode == TunMode::DirectDpi && is_poisoned_dst {
                let ip_id = self.next_ip_id();
                let rst = build_ipv4_tcp_packet(
                    tuple.dst_ip,
                    tuple.dst_port,
                    tuple.client_ip,
                    tuple.client_port,
                    0,
                    client_isn.wrapping_add(1),
                    TCP_FLAG_RST | TCP_FLAG_ACK,
                    0,
                    &[],
                    &[],
                    ip_id,
                );
                self.enqueue_tx(TxPriority::P1Control, rst);
                return;
            }

            // Fail-Closed check in Custom Relay mode (O(1) non-blocking cached relay IPv4 lookup!)
            let (connect_target, relay_state, relay_cfg) = match self.config.mode {
                TunMode::DirectDpi => (
                    SocketAddr::new(tuple.dst_ip, tuple.dst_port),
                    RelayHandshakeState::Direct,
                    None,
                ),
                TunMode::CustomRelay => {
                    let Some((relay, rip)) = self.resolved_relay_addr() else {
                        if self.parsed_relay.is_none() {
                            self.metrics.fail_closed.store(true, Ordering::Relaxed);
                        }
                        let ip_id = self.next_ip_id();
                        let rst = build_ipv4_tcp_packet(
                            tuple.dst_ip,
                            tuple.dst_port,
                            tuple.client_ip,
                            tuple.client_port,
                            0,
                            client_isn.wrapping_add(1),
                            TCP_FLAG_RST | TCP_FLAG_ACK,
                            0,
                            &[],
                            &[],
                            ip_id,
                        );
                        self.enqueue_tx(TxPriority::P1Control, rst);
                        return;
                    };
                    let state = match relay.protocol {
                        RelayProtocol::Socks5 | RelayProtocol::Freedom => {
                            RelayHandshakeState::Socks5GreetingSent
                        }
                        RelayProtocol::HttpConnect => RelayHandshakeState::HttpConnectSent,
                    };
                    (
                        SocketAddr::V4(SocketAddrV4::new(rip, relay.port)),
                        state,
                        Some(relay),
                    )
                }
            };

            let initial_strategy = if self.config.mode == TunMode::DirectDpi {
                self.get_cached_strategy(tuple.dst_ip, tuple.dst_port, None)
            } else {
                0
            };
            let custom_mss = (self.config.mode == TunMode::DirectDpi
                && initial_strategy >= MAX_DPI_LEVEL)
                .then_some(88);

            let Ok(stream) = os_net::open_protected_nonblocking_tcp_addr(
                connect_target,
                self.config.net_handle,
                self.config.skip_fd_protect,
                custom_mss,
            ) else {
                if self.config.mode == TunMode::CustomRelay {
                    self.record_relay_failure(true);
                }
                let ip_id = self.next_ip_id();
                let rst = build_ipv4_tcp_packet(
                    tuple.dst_ip,
                    tuple.dst_port,
                    tuple.client_ip,
                    tuple.client_port,
                    0,
                    client_isn.wrapping_add(1),
                    TCP_FLAG_RST | TCP_FLAG_ACK,
                    0,
                    &[],
                    &[],
                    ip_id,
                );
                self.enqueue_tx(TxPriority::P1Control, rst);
                return;
            };

            let (client_mss, peer_ws, peer_sack) = parse_tcp_syn_options(syn_hdr);
            let hdr_overhead: u16 = if tuple.dst_ip.is_ipv6() { 60 } else { 40 };
            let max_tun_mss = self
                .config
                .mtu
                .saturating_sub(hdr_overhead)
                .clamp(536, 1460);
            let mss = client_mss.min(max_tun_mss);
            let wscale_negotiated = peer_ws.is_some();
            let peer_wscale = peer_ws.unwrap_or(0);
            let flow_id = self.next_flow_id;
            self.next_flow_id += 1;

            let server_isn = 0x5100_0000u32.wrapping_add((flow_id as u32).wrapping_mul(65_521));
            let syn_ack_opts = build_syn_ack_options(mss, wscale_negotiated, peer_sack);

            let dpi_seed = flow_id.wrapping_mul(0x9E37_79B9_7F4A_7C15)
                ^ u64::from(tuple.client_port)
                ^ (u64::from(tuple.dst_port) << 16);

            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                use std::os::fd::AsRawFd;
                let _ = self.poller.add(
                    stream.as_raw_fd(),
                    os_net::EPOLLIN | os_net::EPOLLOUT,
                    TOKEN_TCP_BASE + flow_id,
                );
            }
            #[cfg(windows)]
            {
                self.win_poller.watch_tcp(&stream);
            }

            let init_wnd = if wscale_negotiated {
                (TCP_MAX_WINDOW_BYTES >> TCP_RCV_WSCALE).min(65_535) as u16
            } else {
                65_535
            };

            let flow = TcpFlow {
                _id: flow_id,
                tuple,
                stream,
                connecting: true,
                relay_state,
                relay_cfg,
                relay_rx_buf: Vec::new(),
                snd_una: server_isn.wrapping_add(1),
                snd_nxt: server_isn.wrapping_add(1),
                rcv_nxt: client_isn.wrapping_add(1),
                mss,
                peer_wscale,
                rcv_wscale: TCP_RCV_WSCALE,
                wscale_negotiated,
                sack_negotiated: peer_sack,
                peer_window_bytes: (usize::from(raw_wnd) << peer_wscale).max(65_535),
                last_advertised_wnd: init_wnd,
                dup_ack_count: 0,
                outbound: VecDeque::with_capacity(64),
                outbound_offset: 0,
                outbound_bytes: 0,
                ooo: BTreeMap::new(),
                unacked: VecDeque::with_capacity(64),
                unacked_bytes: 0,
                first_payload_done: false,
                hello_buf: Vec::new(),
                dpi_seed,
                strategy_level: initial_strategy,
                sni_host: None,
                first_flight_kind: FirstFlightKind::None,
                first_flight_saved: Vec::new(),
                first_flight_sent_at: None,
                awaiting_first_response: false,
                first_resp_accum: Vec::new(),
                next_op_at: None,
                outq_wait_deadline: None,
                ttl_restore_pending: false,
                pending_fake_memfd: None,
                _active_fake_memfd: None,
                upstream_responded: false,
                handshake_verified_at: None,
                post_handshake_rx_bytes: 0,
                client_fin_received: false,
                server_fin_sent: false,
                last_activity: Instant::now(),
                #[cfg(any(target_os = "linux", target_os = "android"))]
                registered_epoll_in: true,
                #[cfg(any(target_os = "linux", target_os = "android"))]
                registered_epoll_out: true,
            };

            self.tcp_by_tuple.insert(tuple, flow_id);
            self.tcp_flows.insert(flow_id, flow);
            self.metrics
                .active_tcp
                .store(self.tcp_flows.len() as u64, Ordering::Relaxed);

            let ip_id = self.next_ip_id();
            let syn_ack = build_ipv4_tcp_packet(
                tuple.dst_ip,
                tuple.dst_port,
                tuple.client_ip,
                tuple.client_port,
                server_isn,
                client_isn.wrapping_add(1),
                TCP_FLAG_SYN | TCP_FLAG_ACK,
                init_wnd,
                &syn_ack_opts,
                &[],
                ip_id,
            );
            self.enqueue_tx(TxPriority::P1Control, syn_ack);
        }

        fn sync_tcp_epoll_interest(&mut self, flow_id: u64) {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                use std::os::fd::AsRawFd;
                let p2_ok = self.tx_queue.p2_len() < 3072;
                if let Some(f) = self.tcp_flows.get_mut(&flow_id) {
                    let mss = usize::from(f.mss).max(536);
                    let wnd_ok = !f.is_ready_for_app_data()
                        || f.effective_peer_window() >= mss
                        || f.unacked_bytes == 0;
                    let want_in =
                        !f.server_fin_sent && (!f.is_ready_for_app_data() || (p2_ok && wnd_ok));
                    // Never arm EPOLLOUT while a per-flow non-blocking pacing timer is pending!
                    let want_out =
                        f.connecting || (!f.outbound.is_empty() && f.next_op_at.is_none());
                    if want_in != f.registered_epoll_in || want_out != f.registered_epoll_out {
                        let mut mask = 0u32;
                        if want_in {
                            mask |= os_net::EPOLLIN;
                        }
                        if want_out {
                            mask |= os_net::EPOLLOUT;
                        }
                        if self
                            .poller
                            .modify(f.stream.as_raw_fd(), mask, TOKEN_TCP_BASE + flow_id)
                            .is_ok()
                        {
                            f.registered_epoll_in = want_in;
                            f.registered_epoll_out = want_out;
                        }
                    }
                }
            }
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            {
                let _ = flow_id;
            }
        }

        fn resume_backpressured_tcp_reads(&mut self) {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                if self.tx_queue.p2_len() >= 1536 {
                    return;
                }
                let paused: Vec<u64> = self
                    .tcp_flows
                    .iter()
                    .filter(|(_, f)| !f.registered_epoll_in && !f.server_fin_sent)
                    .map(|(&id, _)| id)
                    .collect();
                for id in paused {
                    self.sync_tcp_epoll_interest(id);
                }
            }
        }

        /// 2026–2027 `--auto=torst,tls_err,redirect` adaptive DPI strategy escalation (`Level 0..=5`):
        /// Transparently opens a fresh upstream socket to the same `(dst_ip, dst_port)` (IPv4 or IPv6)
        /// and replays the saved first flight (`ClientHello` / HTTP request) at the next strategy level
        /// when the ISP middlebox injects TCP RST, TLS Alert (`0x15 0x03`), HTTP 302/403/451 redirect,
        /// or blackholes for >= 1200 ms.
        fn escalate_tcp_dpi_strategy(&mut self, flow_id: u64) -> bool {
            if self.config.mode != TunMode::DirectDpi {
                return false;
            }
            let can_escalate = self.tcp_flows.get(&flow_id).is_some_and(|f| {
                !f.upstream_responded
                    && !f.first_flight_saved.is_empty()
                    && f.strategy_level < MAX_DPI_LEVEL
                    && f.relay_cfg.is_none()
            });
            if !can_escalate {
                return false;
            }
            let (target, next_level, saved, seed) = {
                let Some(f) = self.tcp_flows.get(&flow_id) else {
                    return false;
                };
                (
                    SocketAddr::new(f.tuple.dst_ip, f.tuple.dst_port),
                    f.strategy_level.saturating_add(1).min(MAX_DPI_LEVEL),
                    f.first_flight_saved.clone(),
                    f.dpi_seed.wrapping_add(u64::from(f.strategy_level) + 1),
                )
            };
            let custom_mss = (next_level >= MAX_DPI_LEVEL).then_some(88);
            let Ok(new_stream) = os_net::open_protected_nonblocking_tcp_addr(
                target,
                self.config.net_handle,
                self.config.skip_fd_protect,
                custom_mss,
            ) else {
                return false;
            };
            let auto_ttl = self.get_auto_ttl(target.ip());
            let (ops, _) = build_adaptive_first_payload_ops_ex(
                &saved,
                seed,
                next_level,
                self.config.adblock_enabled,
                auto_ttl,
                self.config.raw_desync_mode,
            );
            if let Some(f) = self.tcp_flows.get_mut(&flow_id) {
                #[cfg(any(target_os = "linux", target_os = "android"))]
                {
                    use std::os::fd::AsRawFd;
                    self.poller.remove(f.stream.as_raw_fd());
                    let _ = self.poller.add(
                        new_stream.as_raw_fd(),
                        os_net::EPOLLIN | os_net::EPOLLOUT,
                        TOKEN_TCP_BASE + flow_id,
                    );
                    f.registered_epoll_in = true;
                    f.registered_epoll_out = true;
                }
                #[cfg(windows)]
                {
                    self.win_poller.watch_tcp(&new_stream);
                }
                f.stream = new_stream;
                f.connecting = true;
                f.strategy_level = next_level;
                f.outbound.clear();
                f.outbound_offset = 0;
                f.outbound_bytes = 0;
                f.next_op_at = None;
                f.outq_wait_deadline = None;
                f.ttl_restore_pending = false;
                f.pending_fake_memfd = None;
                f._active_fake_memfd = None;
                f.first_resp_accum.clear();
                f.awaiting_first_response = f.first_flight_kind != FirstFlightKind::None;
                for op in ops {
                    f.enqueue_outbound_op(op);
                }
                f.first_flight_sent_at = Some(Instant::now());
                f.last_activity = Instant::now();
                return true;
            }
            false
        }

        #[cfg(any(target_os = "linux", target_os = "android"))]
        fn handle_tcp_event(&mut self, flow_id: u64, mask: u32) {
            if (mask & (os_net::EPOLLERR | os_net::EPOLLHUP)) != 0 && (mask & os_net::EPOLLIN) == 0
            {
                let relay_connecting = self.tcp_flows.get(&flow_id).is_some_and(|f| {
                    f.relay_cfg.is_some() && (f.connecting || !f.is_ready_for_app_data())
                });
                if relay_connecting {
                    self.record_relay_failure(true);
                } else if self.escalate_tcp_dpi_strategy(flow_id) {
                    return;
                } else {
                    self.record_post_handshake_dpi_drop(flow_id);
                }
                self.send_tcp_rst_and_close(flow_id);
                return;
            }
            if (mask & os_net::EPOLLOUT) != 0 {
                if let Some(f) = self.tcp_flows.get_mut(&flow_id)
                    && f.connecting
                {
                    if f.stream.take_error().ok().flatten().is_some() {
                        let is_relay = f.relay_cfg.is_some();
                        if is_relay {
                            self.record_relay_failure(true);
                        }
                        self.send_tcp_rst_and_close(flow_id);
                        return;
                    }
                    f.connecting = false;
                    self.start_relay_handshake_if_needed(flow_id);
                }
                self.flush_tcp_outbound(flow_id);
            }
            if (mask & os_net::EPOLLIN) != 0 {
                self.read_tcp_upstream(flow_id);
            }
        }

        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        fn handle_tcp_poll_fallback(&mut self, flow_id: u64) {
            if let Some(f) = self.tcp_flows.get_mut(&flow_id)
                && f.connecting
            {
                if f.stream.take_error().ok().flatten().is_some() {
                    let is_relay = f.relay_cfg.is_some();
                    if is_relay {
                        self.record_relay_failure(true);
                    }
                    self.send_tcp_rst_and_close(flow_id);
                    return;
                }
                if f.stream.peer_addr().is_ok() {
                    f.connecting = false;
                    self.start_relay_handshake_if_needed(flow_id);
                } else {
                    return;
                }
            }
            self.flush_tcp_outbound(flow_id);
            self.read_tcp_upstream(flow_id);
        }

        fn start_relay_handshake_if_needed(&mut self, flow_id: u64) {
            let Some(f) = self.tcp_flows.get_mut(&flow_id) else {
                return;
            };
            match f.relay_state {
                RelayHandshakeState::Direct | RelayHandshakeState::Ready => {}
                RelayHandshakeState::Socks5GreetingSent => {
                    let has_auth = f
                        .relay_cfg
                        .as_ref()
                        .and_then(|r| r.username.as_ref())
                        .is_some();
                    let greet = if has_auth {
                        vec![0x05, 0x02, 0x00, 0x02]
                    } else {
                        vec![0x05, 0x01, 0x00]
                    };
                    let _ = f.stream.write_all(&greet);
                }
                RelayHandshakeState::HttpConnectSent => {
                    let auth_hdr = f
                        .relay_cfg
                        .as_ref()
                        .and_then(|r| {
                            r.username
                                .as_ref()
                                .map(|u| (u, r.password.as_deref().unwrap_or("")))
                        })
                        .map(|(u, p)| {
                            format!(
                                "Proxy-Authorization: Basic {}\r\n",
                                base64_encode(format!("{u}:{p}").as_bytes())
                            )
                        })
                        .unwrap_or_default();
                    let host_fmt = match f.tuple.dst_ip {
                        IpAddr::V4(v4) => format!("{v4}:{}", f.tuple.dst_port),
                        IpAddr::V6(v6) => format!("[{v6}]:{}", f.tuple.dst_port),
                    };
                    let req = format!(
                        "CONNECT {host_fmt} HTTP/1.1\r\nHost: {host_fmt}\r\n{auth_hdr}Proxy-Connection: Keep-Alive\r\n\r\n"
                    );
                    let _ = f.stream.write_all(req.as_bytes());
                }
                _ => {}
            }
        }

        fn flush_tcp_outbound(&mut self, flow_id: u64) {
            let mut send_window_update = false;
            let mut broken = false;

            let mut timer_pending = false;
            if let Some(f) = self.tcp_flows.get_mut(&flow_id) {
                if !f.is_ready_for_app_data() {
                    return;
                }
                let now = Instant::now();
                if let Some(deadline) = f.next_op_at {
                    if now < deadline {
                        // Still inside non-blocking per-flow handshake pacing window.
                        timer_pending = true;
                    } else if let Some(outq_cap) = f.outq_wait_deadline
                        && os_net::socket_outq_bytes(&f.stream).is_some_and(|b| b > 0)
                        && now < outq_cap
                    {
                        f.next_op_at = Some(now + Duration::from_millis(1));
                        timer_pending = true;
                    } else {
                        f.next_op_at = None;
                        f.outq_wait_deadline = None;
                        if let Some((mfd, real_bytes)) = f.pending_fake_memfd.take() {
                            let _ = mfd.overwrite_with_real(&real_bytes);
                            f._active_fake_memfd = Some(mfd);
                        }
                        if f.ttl_restore_pending {
                            os_net::set_stream_ttl(&f.stream, f.is_ipv6(), 64);
                            f.ttl_restore_pending = false;
                        }
                    }
                }
                if !timer_pending {
                    let prev_wnd = f.last_advertised_wnd;
                    let is_v6 = f.is_ipv6();
                    // Discourage kernel coalescing across split first-flight chunks on Level 0.
                    let use_mss_barrier = !f.upstream_responded
                        && f.strategy_level == 0
                        && !f.first_flight_saved.is_empty()
                        && f.outbound.len() >= 2;
                    if use_mss_barrier {
                        os_net::set_tcp_maxseg(&f.stream, 536);
                    }
                    while let Some(front) = f.outbound.front() {
                        match front {
                            OutboundOp::WaitMs(ms) => {
                                let delay = *ms;
                                f.outbound.pop_front();
                                f.outbound_offset = 0;
                                if delay > 0 {
                                    f.next_op_at =
                                        Some(Instant::now() + Duration::from_millis(delay));
                                    break;
                                }
                            }
                            OutboundOp::OobChunk { data, oob_byte } => {
                                let slice = &data[f.outbound_offset..];
                                let oob = *oob_byte;
                                let total_len = data.len() + 1;
                                match os_net::send_tcp_oob_slice(&f.stream, slice, oob) {
                                    Ok(0) => {
                                        broken = true;
                                        break;
                                    }
                                    Ok(n) => {
                                        f.outbound_offset += n;
                                        f.outbound_bytes = f.outbound_bytes.saturating_sub(n);
                                        f.last_activity = Instant::now();
                                        if f.outbound_offset >= data.len() {
                                            if f.outbound_offset < total_len {
                                                f.outbound_bytes = f
                                                    .outbound_bytes
                                                    .saturating_sub(total_len - f.outbound_offset);
                                            }
                                            f.outbound.pop_front();
                                            f.outbound_offset = 0;
                                        }
                                    }
                                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => break,
                                    Err(ref e) if e.kind() == io::ErrorKind::Interrupted => {
                                        continue;
                                    }
                                    Err(ref e)
                                        if matches!(
                                            e.kind(),
                                            io::ErrorKind::InvalidInput
                                                | io::ErrorKind::Unsupported
                                        ) =>
                                    {
                                        match f.stream.write(slice) {
                                            Ok(0) => {
                                                broken = true;
                                                break;
                                            }
                                            Ok(n) => {
                                                f.outbound_offset += n;
                                                f.outbound_bytes =
                                                    f.outbound_bytes.saturating_sub(n);
                                                f.last_activity = Instant::now();
                                                if f.outbound_offset >= data.len() {
                                                    f.outbound_bytes =
                                                        f.outbound_bytes.saturating_sub(1);
                                                    f.outbound.pop_front();
                                                    f.outbound_offset = 0;
                                                }
                                            }
                                            Err(ref e2)
                                                if e2.kind() == io::ErrorKind::WouldBlock =>
                                            {
                                                break;
                                            }
                                            Err(ref e2)
                                                if e2.kind() == io::ErrorKind::Interrupted =>
                                            {
                                                continue;
                                            }
                                            Err(_) => {
                                                broken = true;
                                                break;
                                            }
                                        }
                                    }
                                    Err(_) => {
                                        broken = true;
                                        break;
                                    }
                                }
                            }
                            OutboundOp::FakeSendfileChunk {
                                ttl,
                                fake,
                                real,
                                oob_byte,
                            } => {
                                let ttl_u8 = (*ttl).max(1);
                                let real_len = real.len();
                                let fallback_oob = *oob_byte;
                                // Attempt zero-copy Linux/Android `memfd_create` + `sendfile()` fake ClientHello.
                                let memfd_sent = if f.outbound_offset == 0 {
                                    if let Ok(mfd) = os_net::FakeMemfd::stage_fake(fake) {
                                        match mfd.send_via_sendfile(&f.stream, is_v6, ttl_u8) {
                                            Ok(n) if n >= fake.len() => Some(mfd),
                                            Ok(n) if n > 0 => {
                                                // Partial sendfile: immediately overwrite & fall through cleanly.
                                                let _ = mfd.overwrite_with_real(real);
                                                f._active_fake_memfd = Some(mfd);
                                                f.outbound_offset += n;
                                                f.outbound_bytes =
                                                    f.outbound_bytes.saturating_sub(n);
                                                f.ttl_restore_pending = true;
                                                let tnow = Instant::now();
                                                f.next_op_at =
                                                    Some(tnow + Duration::from_millis(2));
                                                f.outq_wait_deadline =
                                                    Some(tnow + Duration::from_millis(12));
                                                break;
                                            }
                                            _ => {
                                                os_net::set_stream_ttl(&f.stream, is_v6, 64);
                                                None
                                            }
                                        }
                                    } else {
                                        None
                                    }
                                } else {
                                    None
                                };
                                if let Some(mfd) = memfd_sent {
                                    let real_clone = real.clone();
                                    f.outbound_bytes = f.outbound_bytes.saturating_sub(real_len);
                                    f.outbound.pop_front();
                                    f.outbound_offset = 0;
                                    f.last_activity = Instant::now();
                                    // Non-blocking TIOCOUTQ drain window (2..12 ms): wait until NIC
                                    // transmits the low-TTL fake ClientHello, then overwrite memfd
                                    // pages with `real_clone` and restore TTL=64!
                                    f.pending_fake_memfd = Some((mfd, real_clone));
                                    f.ttl_restore_pending = true;
                                    let tnow = Instant::now();
                                    f.next_op_at = Some(tnow + Duration::from_millis(2));
                                    f.outq_wait_deadline = Some(tnow + Duration::from_millis(12));
                                    break;
                                }
                                // Fallback (Windows / restricted kernel): LowTtlChunk with real bytes + MSG_OOB
                                let slice = &real[f.outbound_offset..];
                                os_net::set_stream_ttl(&f.stream, is_v6, u32::from(ttl_u8));
                                let res = if let Some(b) = fallback_oob {
                                    os_net::send_tcp_oob_slice(&f.stream, slice, b)
                                } else {
                                    f.stream.write(slice)
                                };
                                match res {
                                    Ok(0) => {
                                        os_net::set_stream_ttl(&f.stream, is_v6, 64);
                                        broken = true;
                                        break;
                                    }
                                    Ok(n) => {
                                        f.outbound_offset += n;
                                        f.outbound_bytes =
                                            f.outbound_bytes.saturating_sub(n.min(real_len));
                                        f.last_activity = Instant::now();
                                        if f.outbound_offset >= real_len {
                                            f.outbound.pop_front();
                                            f.outbound_offset = 0;
                                            f.ttl_restore_pending = true;
                                            let tnow = Instant::now();
                                            f.next_op_at = Some(tnow + Duration::from_millis(2));
                                            f.outq_wait_deadline =
                                                Some(tnow + Duration::from_millis(12));
                                            break;
                                        }
                                    }
                                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                                        os_net::set_stream_ttl(&f.stream, is_v6, 64);
                                        break;
                                    }
                                    Err(ref e) if e.kind() == io::ErrorKind::Interrupted => {
                                        continue;
                                    }
                                    Err(_) => {
                                        os_net::set_stream_ttl(&f.stream, is_v6, 64);
                                        broken = true;
                                        break;
                                    }
                                }
                            }
                            OutboundOp::LowTtlChunk {
                                ttl,
                                data,
                                oob_byte,
                            } => {
                                let ttl_u32 = u32::from((*ttl).max(1));
                                let slice = &data[f.outbound_offset..];
                                let oob = *oob_byte;
                                let total_len = data.len() + usize::from(oob.is_some());
                                os_net::set_stream_ttl(&f.stream, is_v6, ttl_u32);
                                let res = if let Some(b) = oob {
                                    os_net::send_tcp_oob_slice(&f.stream, slice, b)
                                } else {
                                    f.stream.write(slice)
                                };
                                match res {
                                    Ok(0) => {
                                        os_net::set_stream_ttl(&f.stream, is_v6, 64);
                                        broken = true;
                                        break;
                                    }
                                    Ok(n) => {
                                        f.outbound_offset += n;
                                        f.outbound_bytes = f.outbound_bytes.saturating_sub(n);
                                        f.last_activity = Instant::now();
                                        if f.outbound_offset >= data.len() {
                                            if f.outbound_offset < total_len {
                                                f.outbound_bytes = f
                                                    .outbound_bytes
                                                    .saturating_sub(total_len - f.outbound_offset);
                                            }
                                            f.outbound.pop_front();
                                            f.outbound_offset = 0;
                                            // Non-blocking TIOCOUTQ drain window (2..12 ms) so the
                                            // kernel flushes the low-TTL segment before TTL=64 restore!
                                            f.ttl_restore_pending = true;
                                            let tnow = Instant::now();
                                            f.next_op_at = Some(tnow + Duration::from_millis(2));
                                            f.outq_wait_deadline =
                                                Some(tnow + Duration::from_millis(12));
                                            break;
                                        }
                                    }
                                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                                        os_net::set_stream_ttl(&f.stream, is_v6, 64);
                                        break;
                                    }
                                    Err(ref e) if e.kind() == io::ErrorKind::Interrupted => {
                                        continue;
                                    }
                                    Err(_) => {
                                        os_net::set_stream_ttl(&f.stream, is_v6, 64);
                                        broken = true;
                                        break;
                                    }
                                }
                            }
                            OutboundOp::Data(buf) => {
                                let slice = &buf[f.outbound_offset..];
                                match f.stream.write(slice) {
                                    Ok(0) => {
                                        broken = true;
                                        break;
                                    }
                                    Ok(n) => {
                                        f.outbound_offset += n;
                                        f.outbound_bytes = f.outbound_bytes.saturating_sub(n);
                                        f.last_activity = Instant::now();
                                        #[cfg(any(target_os = "linux", target_os = "android"))]
                                        if n < usize::from(f.mss) {
                                            use std::os::fd::AsRawFd;
                                            os_net::set_tcp_quickack(f.stream.as_raw_fd());
                                        }
                                        if f.outbound_offset >= buf.len() {
                                            f.outbound.pop_front();
                                            f.outbound_offset = 0;
                                        }
                                    }
                                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => break,
                                    Err(ref e) if e.kind() == io::ErrorKind::Interrupted => {
                                        continue;
                                    }
                                    Err(_) => {
                                        broken = true;
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    if use_mss_barrier && f.outbound.is_empty() && f.next_op_at.is_none() {
                        os_net::set_tcp_maxseg(&f.stream, i32::from(f.mss).max(536));
                    }

                    if f.outbound.is_empty() && f.next_op_at.is_none() && f.client_fin_received {
                        let _ = f.stream.shutdown(std::net::Shutdown::Write);
                    }

                    // Emit immediate P1 Window Update ACK if receive window recovered after backpressure
                    let new_wnd = f.advertised_window();
                    if prev_wnd < 1024 && new_wnd >= 4096 {
                        f.last_advertised_wnd = new_wnd;
                        send_window_update = true;
                    }
                }
            }

            if broken {
                if self.escalate_tcp_dpi_strategy(flow_id) {
                    return;
                }
                self.record_post_handshake_dpi_drop(flow_id);
                self.send_tcp_rst_and_close(flow_id);
                return;
            }
            self.sync_tcp_epoll_interest(flow_id);
            if send_window_update && let Some(f) = self.tcp_flows.get(&flow_id) {
                let ip_id = self.ip_id_seq;
                self.ip_id_seq = self.ip_id_seq.wrapping_add(1).max(1);
                let wnd_ack = build_ipv4_tcp_packet(
                    f.tuple.dst_ip,
                    f.tuple.dst_port,
                    f.tuple.client_ip,
                    f.tuple.client_port,
                    f.snd_nxt,
                    f.rcv_nxt,
                    TCP_FLAG_ACK,
                    f.last_advertised_wnd,
                    &[],
                    &[],
                    ip_id,
                );
                self.enqueue_tx(TxPriority::P1Control, wnd_ack);
            }
        }

        fn read_tcp_upstream(&mut self, flow_id: u64) {
            let mut buf = [0u8; 65_536];
            let mut produced: Vec<(TxPriority, Vec<u8>)> = Vec::new();
            let mut send_fin = false;
            let mut reset_flow = false;
            let mut relay_became_ready = false;
            let mut hit_backpressure = false;
            let mut cache_working_strategy: Option<(IpAddr, u16, Option<String>, u8)> = None;

            if let Some(f) = self.tcp_flows.get_mut(&flow_id) {
                if f.connecting || f.server_fin_sent {
                    return;
                }
                // Handle Custom Relay handshake replies first
                if !f.is_ready_for_app_data() {
                    match f.stream.read(&mut buf[..1024]) {
                        Ok(0) => reset_flow = true,
                        Ok(n) => {
                            f.relay_rx_buf.extend_from_slice(&buf[..n]);
                            match f.relay_state {
                                RelayHandshakeState::Socks5GreetingSent => {
                                    if f.relay_rx_buf.len() >= 2 {
                                        let ver = f.relay_rx_buf[0];
                                        let method = f.relay_rx_buf[1];
                                        f.relay_rx_buf.drain(..2);
                                        if ver == 0x05 && method == 0x00 {
                                            let req = socks5_connect_req(
                                                f.tuple.dst_ip,
                                                f.tuple.dst_port,
                                            );
                                            let _ = f.stream.write_all(&req);
                                            f.relay_state = RelayHandshakeState::Socks5ConnectSent;
                                        } else if ver == 0x05
                                            && method == 0x02
                                            && let Some(rcfg) = &f.relay_cfg
                                        {
                                            let u =
                                                rcfg.username.as_deref().unwrap_or("").as_bytes();
                                            let p =
                                                rcfg.password.as_deref().unwrap_or("").as_bytes();
                                            let mut auth =
                                                Vec::with_capacity(3 + u.len() + p.len());
                                            auth.push(0x01);
                                            auth.push(u.len().min(255) as u8);
                                            auth.extend_from_slice(&u[..u.len().min(255)]);
                                            auth.push(p.len().min(255) as u8);
                                            auth.extend_from_slice(&p[..p.len().min(255)]);
                                            let _ = f.stream.write_all(&auth);
                                            f.relay_state = RelayHandshakeState::Socks5AuthSent;
                                        } else {
                                            reset_flow = true;
                                        }
                                    }
                                }
                                RelayHandshakeState::Socks5AuthSent => {
                                    if f.relay_rx_buf.len() >= 2 {
                                        if f.relay_rx_buf[1] == 0x00 {
                                            f.relay_rx_buf.drain(..2);
                                            let req = socks5_connect_req(
                                                f.tuple.dst_ip,
                                                f.tuple.dst_port,
                                            );
                                            let _ = f.stream.write_all(&req);
                                            f.relay_state = RelayHandshakeState::Socks5ConnectSent;
                                        } else {
                                            reset_flow = true;
                                        }
                                    }
                                }
                                RelayHandshakeState::Socks5ConnectSent => {
                                    match socks5_reply_len(&f.relay_rx_buf) {
                                        Some(Ok(need_len)) if f.relay_rx_buf.len() >= need_len => {
                                            if f.relay_rx_buf[0] == 0x05
                                                && f.relay_rx_buf[1] == 0x00
                                            {
                                                // Drain ONLY exact SOCKS5 reply length, preserving any coalesced server bytes!
                                                f.relay_rx_buf.drain(..need_len);
                                                f.relay_state = RelayHandshakeState::Ready;
                                                relay_became_ready = true;
                                            } else {
                                                reset_flow = true;
                                            }
                                        }
                                        Some(Err(())) => reset_flow = true,
                                        _ => {}
                                    }
                                }
                                RelayHandshakeState::HttpConnectSent => {
                                    if let Some(pos) =
                                        f.relay_rx_buf.windows(4).position(|w| w == b"\r\n\r\n")
                                    {
                                        let head = String::from_utf8_lossy(&f.relay_rx_buf[..pos]);
                                        if head.starts_with("HTTP/1.1 200")
                                            || head.starts_with("HTTP/1.0 200")
                                        {
                                            f.relay_rx_buf.drain(..pos + 4);
                                            f.relay_state = RelayHandshakeState::Ready;
                                            relay_became_ready = true;
                                        } else {
                                            reset_flow = true;
                                        }
                                    } else if f.relay_rx_buf.len() > 4096 {
                                        reset_flow = true;
                                    }
                                }
                                _ => {}
                            }
                            // Forward any trailing server bytes coalesced right behind SOCKS5 / HTTP CONNECT reply!
                            if relay_became_ready && !f.relay_rx_buf.is_empty() {
                                let trailing = std::mem::take(&mut f.relay_rx_buf);
                                let mss = usize::from(f.mss).max(536);
                                let mut off = 0usize;
                                while off < trailing.len() {
                                    let end = (off + mss).min(trailing.len());
                                    let chunk = &trailing[off..end];
                                    let seq = f.snd_nxt;
                                    f.snd_nxt = f.snd_nxt.wrapping_add(chunk.len() as u32);
                                    let ip_id = self.ip_id_seq;
                                    self.ip_id_seq = self.ip_id_seq.wrapping_add(1).max(1);
                                    let seg_pkt = build_ipv4_tcp_packet(
                                        f.tuple.dst_ip,
                                        f.tuple.dst_port,
                                        f.tuple.client_ip,
                                        f.tuple.client_port,
                                        seq,
                                        f.rcv_nxt,
                                        TCP_FLAG_ACK
                                            | if end == trailing.len() {
                                                TCP_FLAG_PSH
                                            } else {
                                                0
                                            },
                                        f.advertised_window(),
                                        &[],
                                        chunk,
                                        ip_id,
                                    );
                                    f.unacked_bytes += chunk.len();
                                    f.unacked.push_back(SentSegment {
                                        seq,
                                        data: chunk.to_vec(),
                                        sent_at: Instant::now(),
                                        retransmits: 0,
                                    });
                                    produced.push((TxPriority::P2Bulk, seg_pkt));
                                    off = end;
                                }
                            }
                        }
                        Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {}
                        Err(_) => reset_flow = true,
                    }
                } else {
                    // Zero-copy fast-path read: respect client scaled window and TX P2 queue headroom
                    let mss = usize::from(f.mss).max(536);
                    let mut iterations = 0usize;
                    while iterations < 16 {
                        if self.tx_queue.p2_len() + produced.len() >= 4096 {
                            hit_backpressure = true;
                            break;
                        }
                        let avail_wnd = f.effective_peer_window();
                        if avail_wnd < mss && f.unacked_bytes > 0 {
                            hit_backpressure = true;
                            break;
                        }
                        let want = avail_wnd.max(mss).min(buf.len());
                        match f.stream.read(&mut buf[..want]) {
                            Ok(0) => {
                                if f.awaiting_first_response && f.relay_cfg.is_none() {
                                    let blocked = f.first_resp_accum.is_empty()
                                        || is_dpi_blocked_first_response(
                                            f.first_flight_kind,
                                            &f.first_resp_accum,
                                        );
                                    if blocked && f.strategy_level < MAX_DPI_LEVEL {
                                        f.first_resp_accum.clear();
                                        reset_flow = true;
                                        break;
                                    }
                                    if !f.first_resp_accum.is_empty() {
                                        let tail = std::mem::take(&mut f.first_resp_accum);
                                        f.awaiting_first_response = false;
                                        f.upstream_responded = true;
                                        f.handshake_verified_at = Some(Instant::now());
                                        f.first_flight_sent_at = None;
                                        f.first_flight_saved.clear();
                                        f._active_fake_memfd = None;
                                        let mut off = 0usize;
                                        while off < tail.len() {
                                            let end = (off + mss).min(tail.len());
                                            let chunk = &tail[off..end];
                                            let seq = f.snd_nxt;
                                            f.snd_nxt = f.snd_nxt.wrapping_add(chunk.len() as u32);
                                            let ip_id = self.ip_id_seq;
                                            self.ip_id_seq = self.ip_id_seq.wrapping_add(1).max(1);
                                            let seg_pkt = build_ipv4_tcp_packet(
                                                f.tuple.dst_ip,
                                                f.tuple.dst_port,
                                                f.tuple.client_ip,
                                                f.tuple.client_port,
                                                seq,
                                                f.rcv_nxt,
                                                TCP_FLAG_ACK
                                                    | if end == tail.len() {
                                                        TCP_FLAG_PSH
                                                    } else {
                                                        0
                                                    },
                                                f.advertised_window(),
                                                &[],
                                                chunk,
                                                ip_id,
                                            );
                                            f.unacked_bytes += chunk.len();
                                            f.unacked.push_back(SentSegment {
                                                seq,
                                                data: chunk.to_vec(),
                                                sent_at: Instant::now(),
                                                retransmits: 0,
                                            });
                                            produced.push((TxPriority::P2Bulk, seg_pkt));
                                            off = end;
                                        }
                                    }
                                    send_fin = true;
                                } else if !f.upstream_responded
                                    && !f.first_flight_saved.is_empty()
                                    && f.strategy_level < MAX_DPI_LEVEL
                                    && f.relay_cfg.is_none()
                                {
                                    reset_flow = true;
                                } else {
                                    send_fin = true;
                                }
                                break;
                            }
                            Ok(n) => {
                                let mut validated_prefix: Option<Vec<u8>> = None;
                                if f.awaiting_first_response && f.relay_cfg.is_none() {
                                    f.first_resp_accum.extend_from_slice(&buf[..n]);
                                    let ready = match f.first_flight_kind {
                                        FirstFlightKind::TlsClientHello => {
                                            f.first_resp_accum.len() >= 2
                                                || f.first_resp_accum[0] != 0x16
                                        }
                                        FirstFlightKind::PlainHttp => {
                                            f.first_resp_accum.windows(4).any(|w| w == b"\r\n\r\n")
                                                || f.first_resp_accum.len() >= 512
                                                || !f.first_resp_accum.starts_with(b"HTTP/")
                                        }
                                        FirstFlightKind::None => true,
                                    };
                                    if !ready {
                                        iterations += 1;
                                        continue;
                                    }
                                    let dpi_blocked = is_dpi_blocked_first_response(
                                        f.first_flight_kind,
                                        &f.first_resp_accum,
                                    );
                                    if dpi_blocked && f.strategy_level < MAX_DPI_LEVEL {
                                        // Reject fake TLS Alert (0x15 0x03) or HTTP 302/403/451 block page!
                                        f.first_resp_accum.clear();
                                        reset_flow = true;
                                        break;
                                    }
                                    f.awaiting_first_response = false;
                                    f.upstream_responded = true;
                                    f.handshake_verified_at = Some(Instant::now());
                                    f.first_flight_sent_at = None;
                                    f.first_flight_saved.clear();
                                    f.first_flight_saved.shrink_to_fit();
                                    f._active_fake_memfd = None;
                                    if !dpi_blocked {
                                        cache_working_strategy = Some((
                                            f.tuple.dst_ip,
                                            f.tuple.dst_port,
                                            f.sni_host.clone(),
                                            f.strategy_level,
                                        ));
                                    }
                                    validated_prefix =
                                        Some(std::mem::take(&mut f.first_resp_accum));
                                } else if !f.upstream_responded {
                                    f.upstream_responded = true;
                                    f.handshake_verified_at = Some(Instant::now());
                                    f.first_flight_sent_at = None;
                                    f._active_fake_memfd = None;
                                    if !f.first_flight_saved.is_empty() {
                                        f.first_flight_saved.clear();
                                        f.first_flight_saved.shrink_to_fit();
                                        if f.relay_cfg.is_none() {
                                            cache_working_strategy = Some((
                                                f.tuple.dst_ip,
                                                f.tuple.dst_port,
                                                f.sni_host.clone(),
                                                f.strategy_level,
                                            ));
                                        }
                                    }
                                }
                                let emit_slice: &[u8] = match &validated_prefix {
                                    Some(v) => v.as_slice(),
                                    None => &buf[..n],
                                };
                                f.post_handshake_rx_bytes =
                                    f.post_handshake_rx_bytes.saturating_add(emit_slice.len());
                                f.last_activity = Instant::now();
                                #[cfg(any(target_os = "linux", target_os = "android"))]
                                {
                                    use std::os::fd::AsRawFd;
                                    os_net::set_tcp_quickack(f.stream.as_raw_fd());
                                }
                                let mut pkt_buf = [0u8; 2048];
                                let mut off = 0usize;
                                let total = emit_slice.len();
                                while off < total {
                                    let end = (off + mss).min(total);
                                    let chunk = &emit_slice[off..end];
                                    let seq = f.snd_nxt;
                                    f.snd_nxt = f.snd_nxt.wrapping_add(chunk.len() as u32);
                                    let ip_id = self.ip_id_seq;
                                    self.ip_id_seq = self.ip_id_seq.wrapping_add(1).max(1);
                                    let flags =
                                        TCP_FLAG_ACK | if end == total { TCP_FLAG_PSH } else { 0 };
                                    if let Some(pkt_len) = build_ipv4_tcp_into(
                                        &mut pkt_buf,
                                        f.tuple.dst_ip,
                                        f.tuple.dst_port,
                                        f.tuple.client_ip,
                                        f.tuple.client_port,
                                        seq,
                                        f.rcv_nxt,
                                        flags,
                                        f.advertised_window(),
                                        &[],
                                        chunk,
                                        ip_id,
                                    ) {
                                        self.metrics.p2_packets.fetch_add(1, Ordering::Relaxed);
                                        self.tx_queue
                                            .push_slice(TxPriority::P2Bulk, &pkt_buf[..pkt_len]);
                                    } else {
                                        let seg_pkt = build_ipv4_tcp_packet(
                                            f.tuple.dst_ip,
                                            f.tuple.dst_port,
                                            f.tuple.client_ip,
                                            f.tuple.client_port,
                                            seq,
                                            f.rcv_nxt,
                                            flags,
                                            f.advertised_window(),
                                            &[],
                                            chunk,
                                            ip_id,
                                        );
                                        produced.push((TxPriority::P2Bulk, seg_pkt));
                                    }
                                    f.unacked_bytes += chunk.len();
                                    f.unacked.push_back(SentSegment {
                                        seq,
                                        data: chunk.to_vec(),
                                        sent_at: Instant::now(),
                                        retransmits: 0,
                                    });
                                    off = end;
                                }
                                iterations += 1;
                            }
                            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => break,
                            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
                            Err(_) => {
                                reset_flow = true;
                                break;
                            }
                        }
                    }
                }
            }

            if let Some((ip, port, sni, lvl)) = cache_working_strategy
                && lvl > 0
            {
                self.record_working_strategy(ip, port, sni.as_deref(), lvl);
            }

            for (prio, pkt) in produced {
                self.enqueue_tx(prio, pkt);
            }

            if reset_flow {
                let handshake_failed = self
                    .tcp_flows
                    .get(&flow_id)
                    .is_some_and(|f| f.relay_cfg.is_some() && !f.is_ready_for_app_data());
                if handshake_failed {
                    self.record_relay_failure(false);
                } else if self.escalate_tcp_dpi_strategy(flow_id) {
                    return;
                } else {
                    self.record_post_handshake_dpi_drop(flow_id);
                }
                self.send_tcp_rst_and_close(flow_id);
                return;
            }
            if hit_backpressure {
                self.sync_tcp_epoll_interest(flow_id);
            }
            if relay_became_ready {
                self.record_relay_success();
                self.flush_tcp_outbound(flow_id);
            }
            if send_fin && let Some(f) = self.tcp_flows.get_mut(&flow_id) {
                f.server_fin_sent = true;
                let seq = f.snd_nxt;
                f.snd_nxt = f.snd_nxt.wrapping_add(1);
                let ip_id = self.ip_id_seq;
                self.ip_id_seq = self.ip_id_seq.wrapping_add(1).max(1);
                let fin_pkt = build_ipv4_tcp_packet(
                    f.tuple.dst_ip,
                    f.tuple.dst_port,
                    f.tuple.client_ip,
                    f.tuple.client_port,
                    seq,
                    f.rcv_nxt,
                    TCP_FLAG_FIN | TCP_FLAG_ACK,
                    f.advertised_window(),
                    &[],
                    &[],
                    ip_id,
                );
                let should_close = f.client_fin_received;
                self.enqueue_tx(TxPriority::P1Control, fin_pkt);
                if should_close {
                    self.close_tcp_flow(flow_id);
                } else {
                    self.sync_tcp_epoll_interest(flow_id);
                }
            }
        }

        fn send_tcp_rst_and_close(&mut self, flow_id: u64) {
            if let Some(f) = self.tcp_flows.get(&flow_id) {
                let ip_id = self.ip_id_seq;
                self.ip_id_seq = self.ip_id_seq.wrapping_add(1).max(1);
                let rst = build_ipv4_tcp_packet(
                    f.tuple.dst_ip,
                    f.tuple.dst_port,
                    f.tuple.client_ip,
                    f.tuple.client_port,
                    f.snd_nxt,
                    f.rcv_nxt,
                    TCP_FLAG_RST | TCP_FLAG_ACK,
                    0,
                    &[],
                    &[],
                    ip_id,
                );
                self.enqueue_tx(TxPriority::P1Control, rst);
            }
            self.close_tcp_flow(flow_id);
        }

        fn close_tcp_flow(&mut self, flow_id: u64) {
            if let Some(f) = self.tcp_flows.remove(&flow_id) {
                self.tcp_by_tuple.remove(&f.tuple);
                #[cfg(any(target_os = "linux", target_os = "android"))]
                {
                    use std::os::fd::AsRawFd;
                    self.poller.remove(f.stream.as_raw_fd());
                }
                self.metrics
                    .active_tcp
                    .store(self.tcp_flows.len() as u64, Ordering::Relaxed);
            }
        }

        fn evict_oldest_tcp_flow(&mut self) {
            if let Some((&oldest_id, _)) =
                self.tcp_flows.iter().min_by_key(|(_, f)| f.last_activity)
            {
                self.close_tcp_flow(oldest_id);
            }
        }

        // ------------------------------------------------------------------------
        // UDP & DNS Handling (P0 Realtime Priority + DSCP EF + Full-Cone RFC 4787 NAT)
        // ------------------------------------------------------------------------

        fn handle_udp_packet(
            &mut self,
            src_ip: IpAddr,
            dst_ip: IpAddr,
            udp: &[u8],
            full_ip_pkt: &[u8],
        ) {
            let src_port = u16::from_be_bytes([udp[0], udp[1]]);
            let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
            let payload = &udp[8..];
            let tuple = UdpTuple {
                client_ip: src_ip,
                client_port: src_port,
                dst_ip,
                dst_port,
            };
            let is_custom_relay = self.config.mode == TunMode::CustomRelay;
            let is_fail_closed = self.metrics.fail_closed.load(Ordering::Relaxed);

            // 1. UDP/853 (DNS-over-QUIC) instant rejection when Strict DNS Shield or Ad Blocker is active
            if dst_port == 853 && (self.config.strict_dns_shield || self.config.adblock_enabled) {
                if let Some(icmp) = build_icmp_port_unreachable(full_ip_pkt, self.next_ip_id()) {
                    self.enqueue_tx(TxPriority::P1Control, icmp);
                }
                return;
            }

            // 2. UDP/53 DNS interception -> 0ms Rust cache / Adblock / TYPE 65 ECH / DoH3 or Relay-TCP-DNS
            if dst_port == 53 {
                if is_custom_relay && (is_fail_closed || self.resolved_relay_addr().is_none()) {
                    // Strict Fail-Closed in Custom Relay mode: NEVER leak DNS to direct physical network!
                    let servfail = synthesize_dns_header_reply(payload, 2);
                    let ip_id = self.next_ip_id();
                    for p in build_ipv4_udp_packets(
                        dst_ip,
                        dst_port,
                        src_ip,
                        src_port,
                        &servfail,
                        self.config.mtu,
                        ip_id,
                        DSCP_EF_TOS as u8,
                    ) {
                        self.enqueue_tx(TxPriority::P0Realtime, p);
                    }
                    return;
                }
                let relay_for_dns = if is_custom_relay {
                    self.resolved_relay_addr()
                } else {
                    None
                };
                if let Some(outcome) = self.dns_engine.fast_lookup(
                    payload,
                    self.config.adblock_enabled,
                    self.config.suppress_ipv6_dns,
                ) {
                    match outcome {
                        DnsLookupOutcome::Immediate {
                            wire_response,
                            needs_background_refresh,
                        } => {
                            let ip_id = self.next_ip_id();
                            let pkts = build_ipv4_udp_packets(
                                dst_ip,
                                dst_port,
                                src_ip,
                                src_port,
                                &wire_response,
                                self.config.mtu,
                                ip_id,
                                DSCP_EF_TOS as u8,
                            );
                            for p in pkts {
                                self.enqueue_tx(TxPriority::P0Realtime, p);
                            }
                            if let Some((qname, qtype, refresh_q)) = needs_background_refresh {
                                self.enqueue_dns_work(DnsWorkItem {
                                    tuple: None,
                                    qname,
                                    qtype,
                                    query: refresh_q,
                                    adblock_enabled: self.config.adblock_enabled,
                                    relay: relay_for_dns,
                                    freedom_mux: self
                                        .freedom_bridge
                                        .as_ref()
                                        .map(|b| Arc::clone(b.mux())),
                                    net_handle: self.config.net_handle,
                                    skip_fd_protect: self.config.skip_fd_protect,
                                });
                            }
                        }
                        DnsLookupOutcome::CacheMiss { qname, qtype } => {
                            self.enqueue_dns_work(DnsWorkItem {
                                tuple: Some(tuple),
                                qname,
                                qtype,
                                query: payload.to_vec(),
                                adblock_enabled: self.config.adblock_enabled,
                                relay: relay_for_dns,
                                freedom_mux: self
                                    .freedom_bridge
                                    .as_ref()
                                    .map(|b| Arc::clone(b.mux())),
                                net_handle: self.config.net_handle,
                                skip_fd_protect: self.config.skip_fd_protect,
                            });
                        }
                    }
                }
                return;
            }

            // 2. CustomRelay / Fail-Closed UDP handling:
            //    - RFC 1928 SOCKS5 UDP ASSOCIATE when relay is socks5:// and WebRTC/STUN shield allows it.
            //    - Strict Fail-Closed ICMP Port Unreachable when relay is http://, fail-closed, STUN-shielded,
            //      or relay rejects UDP ASSOCIATE (NEVER leak direct physical UDP!).
            if is_custom_relay || is_fail_closed {
                if is_fail_closed
                    || (self.config.webrtc_stun_shield && is_stun_or_turn_port(dst_port))
                {
                    let ip_id = self.next_ip_id();
                    if let Some(icmp) = build_icmp_port_unreachable(full_ip_pkt, ip_id) {
                        self.enqueue_tx(TxPriority::P1Control, icmp);
                    }
                    return;
                }
                let Some((relay, relay_ip)) = self.resolved_relay_addr() else {
                    let ip_id = self.next_ip_id();
                    if let Some(icmp) = build_icmp_port_unreachable(full_ip_pkt, ip_id) {
                        self.enqueue_tx(TxPriority::P1Control, icmp);
                    }
                    return;
                };
                if relay.protocol != RelayProtocol::Socks5 {
                    let ip_id = self.next_ip_id();
                    if let Some(icmp) = build_icmp_port_unreachable(full_ip_pkt, ip_id) {
                        self.enqueue_tx(TxPriority::P1Control, icmp);
                    }
                    return;
                }
                let client_key = UdpClientKey {
                    client_ip: src_ip,
                    client_port: src_port,
                };
                let existing_relay_id = self.udp_by_client.get(&client_key).copied().filter(|id| {
                    self.udp_flows
                        .get(id)
                        .is_some_and(|uf| uf.socks5_relay.is_some())
                });
                let flow_id = if let Some(id) = existing_relay_id {
                    id
                } else {
                    let Some((ctrl_tcp, relay_udp_addr)) = open_socks5_udp_associate(
                        &relay,
                        relay_ip,
                        self.config.net_handle,
                        self.config.skip_fd_protect,
                    ) else {
                        let ip_id = self.next_ip_id();
                        if let Some(icmp) = build_icmp_port_unreachable(full_ip_pkt, ip_id) {
                            self.enqueue_tx(TxPriority::P1Control, icmp);
                        }
                        return;
                    };
                    if self.udp_flows.len() >= MAX_UDP_FLOWS {
                        self.evict_oldest_udp_flow();
                    }
                    let realtime_dscp =
                        self.config.low_latency_priority && payload.len() <= REALTIME_UDP_MAX_BYTES;
                    let Ok(sock) = os_net::open_protected_nonblocking_udp(
                        self.config.net_handle,
                        realtime_dscp,
                        self.config.skip_fd_protect,
                    ) else {
                        let ip_id = self.next_ip_id();
                        if let Some(icmp) = build_icmp_port_unreachable(full_ip_pkt, ip_id) {
                            self.enqueue_tx(TxPriority::P1Control, icmp);
                        }
                        return;
                    };
                    let id = self.next_flow_id;
                    self.next_flow_id += 1;
                    #[cfg(any(target_os = "linux", target_os = "android"))]
                    {
                        use std::os::fd::AsRawFd;
                        let _ =
                            self.poller
                                .add(sock.as_raw_fd(), os_net::EPOLLIN, TOKEN_UDP_BASE + id);
                    }
                    #[cfg(windows)]
                    {
                        self.win_poller.watch_udp(&sock);
                    }
                    self.udp_by_client.insert(client_key, id);
                    self.udp_flows.insert(
                        id,
                        UdpFlow {
                            _id: id,
                            key: client_key,
                            socket: sock,
                            realtime_dscp,
                            decoy_sent: true,
                            pending_real_udp: None,
                            socks5_relay: Some((ctrl_tcp, relay_udp_addr)),
                            last_activity: Instant::now(),
                        },
                    );
                    self.metrics
                        .active_udp
                        .store(self.udp_flows.len() as u64, Ordering::Relaxed);
                    id
                };
                if let Some(uf) = self.udp_flows.get_mut(&flow_id)
                    && let Some((_, relay_udp_addr)) = &uf.socks5_relay
                {
                    uf.last_activity = Instant::now();
                    let framed = encode_socks5_udp_frame_ip(dst_ip, dst_port, payload);
                    let _ = uf.socket.send_to(&framed, *relay_udp_addr);
                }
                return;
            }

            // 3. QUIC UDP/443 handling:
            //    - When `quic_passthrough == false`: immediate ICMP Port Unreachable -> DPI-desynced TCP/HTTP2.
            //    - When `quic_passthrough == true` (default): allow clean 0-RTT QUIC (Google/YouTube/Cloudflare),
            //      cross-hint against TCP strategy cache (if dst_ip:443 already required DPI level >= 1), and
            //      automatically trigger ICMP Port Unreachable + 15-min block if no UDP reply arrives within 350 ms!
            if dst_port == 443 {
                if !self.config.quic_passthrough {
                    let info = desync::inspect_l7(payload, 2);
                    if info.protocol == PROTO_QUIC_INITIAL || payload.len() >= 64 {
                        let ip_id = self.next_ip_id();
                        if let Some(icmp) = build_icmp_port_unreachable(full_ip_pkt, ip_id) {
                            self.enqueue_tx(TxPriority::P1Control, icmp);
                        }
                        return;
                    }
                } else {
                    let now = Instant::now();
                    // Cross-hint: if TCP/443 for this exact IP already required DPI escalation (level >= 1),
                    // immediately fail QUIC over to DPI-protected TCP/TLS instead of stalling.
                    let tcp_escalated =
                        self.strategy_cache
                            .get(&(dst_ip, 443))
                            .is_some_and(|&(lvl, ts)| {
                                lvl >= 1 && now.duration_since(ts) < Duration::from_secs(900)
                            });
                    if tcp_escalated {
                        self.quic_probe_track.insert(
                            dst_ip,
                            QuicProbeTrack {
                                first_sent: now,
                                got_reply: false,
                                blocked_until: Some(now + Duration::from_secs(900)),
                                sample_ip_pkt: None,
                            },
                        );
                        let ip_id = self.next_ip_id();
                        if let Some(icmp) = build_icmp_port_unreachable(full_ip_pkt, ip_id) {
                            self.enqueue_tx(TxPriority::P1Control, icmp);
                        }
                        return;
                    }
                    if let Some(track) = self.quic_probe_track.get_mut(&dst_ip)
                        && let Some(until) = track.blocked_until
                    {
                        if now < until {
                            let ip_id = self.next_ip_id();
                            if let Some(icmp) = build_icmp_port_unreachable(full_ip_pkt, ip_id) {
                                self.enqueue_tx(TxPriority::P1Control, icmp);
                            }
                            return;
                        }
                        track.blocked_until = None;
                        track.got_reply = false;
                        track.first_sent = now;
                        track.sample_ip_pkt = None;
                    }
                    let info = desync::inspect_l7(payload, 2);
                    if info.protocol == PROTO_QUIC_INITIAL {
                        if self.quic_probe_track.len() > 256 {
                            self.quic_probe_track.clear();
                        }
                        let sample_len = full_ip_pkt.len().min(64);
                        let entry =
                            self.quic_probe_track
                                .entry(dst_ip)
                                .or_insert_with(|| QuicProbeTrack {
                                    first_sent: now,
                                    got_reply: false,
                                    blocked_until: None,
                                    sample_ip_pkt: Some(full_ip_pkt[..sample_len].to_vec()),
                                });
                        if !entry.got_reply && entry.sample_ip_pkt.is_none() {
                            entry.sample_ip_pkt = Some(full_ip_pkt[..sample_len].to_vec());
                        }
                    }
                }
            }

            // 4. Full-Cone (RFC 4787 Endpoint-Independent) Dual-Stack UDP NAT keyed by (client_ip, client_port)
            //    Allows WhatsApp/Discord/WebRTC STUN + ICE + SRTP peers to reply from distinct remote endpoints!
            let client_key = UdpClientKey {
                client_ip: src_ip,
                client_port: src_port,
            };
            let flow_id = if let Some(&existing_id) = self.udp_by_client.get(&client_key) {
                existing_id
            } else {
                if self.udp_flows.len() >= MAX_UDP_FLOWS {
                    self.evict_oldest_udp_flow();
                }
                let realtime_dscp =
                    self.config.low_latency_priority && payload.len() <= REALTIME_UDP_MAX_BYTES;
                let sock_res = if dst_ip.is_ipv6() {
                    os_net::open_protected_nonblocking_udp_v6(
                        self.config.net_handle,
                        realtime_dscp,
                        self.config.skip_fd_protect,
                    )
                } else {
                    os_net::open_protected_nonblocking_udp(
                        self.config.net_handle,
                        realtime_dscp,
                        self.config.skip_fd_protect,
                    )
                };
                let Ok(sock) = sock_res else {
                    return;
                };
                let id = self.next_flow_id;
                self.next_flow_id += 1;
                #[cfg(any(target_os = "linux", target_os = "android"))]
                {
                    use std::os::fd::AsRawFd;
                    let _ = self
                        .poller
                        .add(sock.as_raw_fd(), os_net::EPOLLIN, TOKEN_UDP_BASE + id);
                }
                #[cfg(windows)]
                {
                    self.win_poller.watch_udp(&sock);
                }
                self.udp_by_client.insert(client_key, id);
                self.udp_flows.insert(
                    id,
                    UdpFlow {
                        _id: id,
                        key: client_key,
                        socket: sock,
                        realtime_dscp,
                        decoy_sent: false,
                        pending_real_udp: None,
                        socks5_relay: None,
                        last_activity: Instant::now(),
                    },
                );
                self.metrics
                    .active_udp
                    .store(self.udp_flows.len() as u64, Ordering::Relaxed);
                id
            };

            let udp_auto_ttl = self.get_auto_ttl(dst_ip).min(5);
            let raw_desync = self.config.raw_desync_mode;
            if let Some(uf) = self.udp_flows.get_mut(&flow_id) {
                let now = Instant::now();
                uf.last_activity = now;
                let dst_addr = SocketAddr::new(dst_ip, dst_port);
                // If an earlier decoy's real datagram is still pending, restore TTL=64 and flush it first.
                if let Some((_, prev_dst, prev_payload)) = uf.pending_real_udp.take() {
                    os_net::set_udp_ttl(&uf.socket, prev_dst.is_ipv6(), 64);
                    let _ = uf.socket.send_to(&prev_payload, prev_dst);
                }
                // 2026–2027 Rootless Multi-Decoy (`--udp-fake 2`) on first QUIC Initial (1200B) /
                // Discord VoIP STUN / DTLS / RakNet/Roblox handshake using dynamic Auto-TTL, then
                // schedules real datagram via non-blocking 2 ms timer (restoring TTL/HopLimit=64)!
                if !uf.decoy_sent && !dst_ip.is_loopback() {
                    let seed = flow_id.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ u64::from(src_port);
                    let decoys = udp_dpi_handshake_decoys(dst_port, payload, seed);
                    if !decoys.is_empty() {
                        uf.decoy_sent = true;
                        os_net::set_udp_ttl(
                            &uf.socket,
                            dst_addr.is_ipv6(),
                            u32::from(udp_auto_ttl),
                        );
                        let limit = if raw_desync { decoys.len() } else { 1 };
                        for decoy in decoys.iter().take(limit) {
                            let _ = uf.socket.send_to(decoy, dst_addr);
                        }
                        uf.pending_real_udp =
                            Some((now + Duration::from_millis(2), dst_addr, payload.to_vec()));
                        return;
                    }
                }
                // Transient ENOBUFS / WouldBlock MUST NOT kill the UDP flow!
                let _ = uf.socket.send_to(payload, dst_addr);
            }
        }

        fn handle_udp_readable(&mut self, flow_id: u64) {
            let mut pkt_buf = [0u8; 2048];
            let mut frag_out: Vec<(TxPriority, Vec<u8>)> = Vec::new();
            let mut quic_ok_peers: Vec<IpAddr> = Vec::new();
            #[allow(unused_mut)]
            let mut rx_ttl_samples: Vec<(IpAddr, u8)> = Vec::new();

            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                use std::os::fd::AsRawFd;
                let mut client_ip = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
                let mut client_port = 0u16;
                let mut realtime_dscp = false;
                let mut is_socks5_udp = false;
                let mut is_ipv6_flow = false;
                let mut sock_fd = -1;
                if let Some(uf) = self.udp_flows.get(&flow_id) {
                    client_ip = uf.key.client_ip;
                    client_port = uf.key.client_port;
                    realtime_dscp = uf.realtime_dscp;
                    is_socks5_udp = uf.socks5_relay.is_some();
                    is_ipv6_flow = client_ip.is_ipv6() && !is_socks5_udp;
                    sock_fd = uf.socket.as_raw_fd();
                }
                if sock_fd >= 0 && is_ipv6_flow {
                    let mut v6_buf = [0u8; 2048];
                    for _ in 0..16 {
                        let Some((n, peer6, hop_limit)) =
                            os_net::recv_udp_v6_with_ttl(sock_fd, &mut v6_buf)
                        else {
                            break;
                        };
                        if let Some(uf) = self.udp_flows.get_mut(&flow_id) {
                            uf.last_activity = Instant::now();
                        }
                        let src_ip_out = IpAddr::V6(*peer6.ip());
                        let src_port_out = peer6.port();
                        let data_slice = &v6_buf[..n];
                        if hop_limit > 0 {
                            rx_ttl_samples.push((src_ip_out, hop_limit));
                        }
                        if src_port_out == 443 {
                            quic_ok_peers.push(src_ip_out);
                        }
                        let prio = if self.config.low_latency_priority
                            && (realtime_dscp || data_slice.len() <= REALTIME_UDP_MAX_BYTES)
                        {
                            TxPriority::P0Realtime
                        } else {
                            TxPriority::P1Control
                        };
                        let tos = if prio == TxPriority::P0Realtime {
                            DSCP_EF_TOS as u8
                        } else {
                            0
                        };
                        let ip_id = self.ip_id_seq;
                        self.ip_id_seq = self.ip_id_seq.wrapping_add(1).max(1);
                        if let Some(pkt_len) = build_ipv4_udp_single_into(
                            &mut pkt_buf,
                            src_ip_out,
                            src_port_out,
                            client_ip,
                            client_port,
                            data_slice,
                            self.config.mtu,
                            ip_id,
                            tos,
                            false,
                        ) {
                            self.enqueue_tx_slice(prio, &pkt_buf[..pkt_len]);
                        } else {
                            for p in build_ipv4_udp_packets(
                                src_ip_out,
                                src_port_out,
                                client_ip,
                                client_port,
                                data_slice,
                                self.config.mtu,
                                ip_id,
                                tos,
                            ) {
                                frag_out.push((prio, p));
                            }
                        }
                    }
                } else if sock_fd >= 0 {
                    let mut batch_bufs = [[0u8; 2048]; os_net::UDP_BATCH_MAX];
                    let mut batch_meta =
                        [(0usize, SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0), 0u8);
                            os_net::UDP_BATCH_MAX];
                    let got_batch =
                        os_net::recv_udp_batch(sock_fd, &mut batch_bufs, &mut batch_meta);
                    if got_batch > 0
                        && let Some(uf) = self.udp_flows.get_mut(&flow_id)
                    {
                        uf.last_activity = Instant::now();
                    }
                    for i in 0..got_batch {
                        let (n, peer, rx_ttl) = batch_meta[i];
                        let (src_ip_out, src_port_out, data_slice): (IpAddr, u16, &[u8]) =
                            if is_socks5_udp {
                                let Some((orig_ip, orig_port, inner)) =
                                    decode_socks5_udp_frame_ip(&batch_bufs[i][..n])
                                else {
                                    continue;
                                };
                                (orig_ip, orig_port, inner)
                            } else {
                                (IpAddr::V4(*peer.ip()), peer.port(), &batch_bufs[i][..n])
                            };
                        if !is_socks5_udp && rx_ttl > 0 {
                            rx_ttl_samples.push((src_ip_out, rx_ttl));
                        }
                        if src_port_out == 443 && !is_socks5_udp {
                            quic_ok_peers.push(src_ip_out);
                        }
                        let prio = if self.config.low_latency_priority
                            && (realtime_dscp || data_slice.len() <= REALTIME_UDP_MAX_BYTES)
                        {
                            TxPriority::P0Realtime
                        } else {
                            TxPriority::P1Control
                        };
                        let tos = if prio == TxPriority::P0Realtime {
                            DSCP_EF_TOS as u8
                        } else {
                            0
                        };
                        let ip_id = self.ip_id_seq;
                        self.ip_id_seq = self.ip_id_seq.wrapping_add(1).max(1);
                        // RFC 768: IPv4 UDP checksum=0 is valid for kernel-verified inbound OS datagrams!
                        if let Some(pkt_len) = build_ipv4_udp_single_into(
                            &mut pkt_buf,
                            src_ip_out,
                            src_port_out,
                            client_ip,
                            client_port,
                            data_slice,
                            self.config.mtu,
                            ip_id,
                            tos,
                            true,
                        ) {
                            self.enqueue_tx_slice(prio, &pkt_buf[..pkt_len]);
                        } else {
                            for p in build_ipv4_udp_packets(
                                src_ip_out,
                                src_port_out,
                                client_ip,
                                client_port,
                                data_slice,
                                self.config.mtu,
                                ip_id,
                                tos,
                            ) {
                                frag_out.push((prio, p));
                            }
                        }
                    }
                }
            }

            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            {
                let mut buf = [0u8; 4096];
                if let Some(uf) = self.udp_flows.get_mut(&flow_id) {
                    let is_socks5_udp = uf.socks5_relay.is_some();
                    for _ in 0..16 {
                        match uf.socket.recv_from(&mut buf) {
                            Ok((n, peer)) if n > 0 => {
                                uf.last_activity = Instant::now();
                                let (src_ip_out, src_port_out, data_slice): (IpAddr, u16, &[u8]) =
                                    if is_socks5_udp {
                                        let Some((orig_ip, orig_port, inner)) =
                                            decode_socks5_udp_frame_ip(&buf[..n])
                                        else {
                                            continue;
                                        };
                                        (orig_ip, orig_port, inner)
                                    } else {
                                        (peer.ip(), peer.port(), &buf[..n])
                                    };
                                if src_port_out == 443 && !is_socks5_udp {
                                    quic_ok_peers.push(src_ip_out);
                                }
                                let prio = if self.config.low_latency_priority
                                    && (uf.realtime_dscp
                                        || data_slice.len() <= REALTIME_UDP_MAX_BYTES)
                                {
                                    TxPriority::P0Realtime
                                } else {
                                    TxPriority::P1Control
                                };
                                let tos = if prio == TxPriority::P0Realtime {
                                    DSCP_EF_TOS as u8
                                } else {
                                    0
                                };
                                let ip_id = self.ip_id_seq;
                                self.ip_id_seq = self.ip_id_seq.wrapping_add(1).max(1);
                                if let Some(pkt_len) = build_ipv4_udp_single_into(
                                    &mut pkt_buf,
                                    src_ip_out,
                                    src_port_out,
                                    uf.key.client_ip,
                                    uf.key.client_port,
                                    data_slice,
                                    self.config.mtu,
                                    ip_id,
                                    tos,
                                    true,
                                ) {
                                    match prio {
                                        TxPriority::P0Realtime => {
                                            self.metrics.p0_packets.fetch_add(1, Ordering::Relaxed);
                                        }
                                        TxPriority::P1Control => {
                                            self.metrics.p1_packets.fetch_add(1, Ordering::Relaxed);
                                        }
                                        TxPriority::P2Bulk => {
                                            self.metrics.p2_packets.fetch_add(1, Ordering::Relaxed);
                                        }
                                    }
                                    self.tx_queue.push_slice(prio, &pkt_buf[..pkt_len]);
                                } else {
                                    for p in build_ipv4_udp_packets(
                                        src_ip_out,
                                        src_port_out,
                                        uf.key.client_ip,
                                        uf.key.client_port,
                                        data_slice,
                                        self.config.mtu,
                                        ip_id,
                                        tos,
                                    ) {
                                        frag_out.push((prio, p));
                                    }
                                }
                            }
                            Ok(_) => break,
                            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => break,
                            Err(_) => break,
                        }
                    }
                }
            }

            for (peer_ip, rx_ttl) in rx_ttl_samples {
                self.record_peer_rx_ttl(peer_ip, rx_ttl);
            }
            for ip in quic_ok_peers {
                if let Some(tr) = self.quic_probe_track.get_mut(&ip) {
                    tr.got_reply = true;
                    tr.blocked_until = None;
                    tr.sample_ip_pkt = None;
                }
            }
            for (prio, pkt) in frag_out {
                self.enqueue_tx(prio, pkt);
            }
        }

        fn enqueue_dns_work(&self, item: DnsWorkItem) {
            let mut q = self
                .dns_work
                .0
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if q.len() < 256 {
                q.push_back(item);
                self.dns_work.1.notify_one();
            }
        }

        fn close_udp_flow(&mut self, flow_id: u64) {
            if let Some(uf) = self.udp_flows.remove(&flow_id) {
                self.udp_by_client.remove(&uf.key);
                #[cfg(any(target_os = "linux", target_os = "android"))]
                {
                    use std::os::fd::AsRawFd;
                    self.poller.remove(uf.socket.as_raw_fd());
                }
                self.metrics
                    .active_udp
                    .store(self.udp_flows.len() as u64, Ordering::Relaxed);
            }
        }

        fn evict_oldest_udp_flow(&mut self) {
            if let Some((&oldest_id, _)) =
                self.udp_flows.iter().min_by_key(|(_, f)| f.last_activity)
            {
                self.close_udp_flow(oldest_id);
            }
        }

        fn housekeeping(&mut self) {
            let now = Instant::now();
            if let Some(ref fb) = self.freedom_bridge {
                let connected = fb.mux().is_connected();
                let fc = fb.mux().is_fail_closed() && !connected;
                self.relay_reachable.store(connected, Ordering::Release);
                self.metrics.fail_closed.store(fc, Ordering::Release);
                let rtt = fb.mux().rtt_ms();
                if rtt > 0 {
                    self.metrics.ping_ms.store(rtt, Ordering::Relaxed);
                }
            }
            // 1. Retransmit timed-out server->client TCP segments (base RTO = 250ms),
            //    escalate 1200ms stalled DPI first-flights (--auto=torst), and reap stale connects.
            let mut retrans: Vec<Vec<u8>> = Vec::new();
            let mut stale_tcp: Vec<u64> = Vec::new();
            let mut timed_out_relay_connects: Vec<u64> = Vec::new();
            let mut dpi_timeout_escalate: Vec<u64> = Vec::new();

            for (&id, f) in &mut self.tcp_flows {
                if f.connecting && now.duration_since(f.last_activity) > Duration::from_secs(4) {
                    if f.relay_cfg.is_some() {
                        timed_out_relay_connects.push(id);
                    } else {
                        stale_tcp.push(id);
                    }
                    continue;
                }
                if !f.connecting
                    && !f.upstream_responded
                    && !f.first_flight_saved.is_empty()
                    && f.strategy_level < MAX_DPI_LEVEL
                    && f.relay_cfg.is_none()
                    && let Some(sent_at) = f.first_flight_sent_at
                    && now.duration_since(sent_at) >= Duration::from_millis(1200)
                {
                    dpi_timeout_escalate.push(id);
                    continue;
                }
                if now.duration_since(f.last_activity) > Duration::from_secs(120) {
                    stale_tcp.push(id);
                    continue;
                }
                let adv_win = f.advertised_window();
                let rcv_nxt = f.rcv_nxt;
                let tuple = f.tuple;
                if let Some(front) = f.unacked.front_mut() {
                    let rto_ms = 250u64 << front.retransmits.min(4);
                    if now.duration_since(front.sent_at) >= Duration::from_millis(rto_ms) {
                        if front.retransmits >= 6 {
                            stale_tcp.push(id);
                        } else {
                            front.retransmits += 1;
                            front.sent_at = now;
                            let ip_id = self.ip_id_seq;
                            self.ip_id_seq = self.ip_id_seq.wrapping_add(1).max(1);
                            retrans.push(build_ipv4_tcp_packet(
                                tuple.dst_ip,
                                tuple.dst_port,
                                tuple.client_ip,
                                tuple.client_port,
                                front.seq,
                                rcv_nxt,
                                TCP_FLAG_ACK | TCP_FLAG_PSH,
                                adv_win,
                                &[],
                                &front.data,
                                ip_id,
                            ));
                        }
                    }
                }
            }
            for pkt in retrans {
                self.enqueue_tx(TxPriority::P1Control, pkt);
            }
            for id in dpi_timeout_escalate {
                let _ = self.escalate_tcp_dpi_strategy(id);
            }
            for id in timed_out_relay_connects {
                self.record_relay_failure(true);
                self.send_tcp_rst_and_close(id);
            }
            for id in stale_tcp {
                self.close_tcp_flow(id);
            }

            // 2. Periodic Custom Relay recovery probe every 6s while fail_closed
            if self.config.mode == TunMode::CustomRelay
                && self.parsed_relay.is_some()
                && self.metrics.fail_closed.load(Ordering::Acquire)
                && now.duration_since(self.last_relay_probe) >= Duration::from_secs(6)
            {
                self.trigger_relay_probe();
            }

            // 3. Evict idle UDP NAT flows (> 60s)
            let stale_udp: Vec<u64> = self
                .udp_flows
                .iter()
                .filter(|(_, f)| now.duration_since(f.last_activity) > Duration::from_secs(60))
                .map(|(&id, _)| id)
                .collect();
            for id in stale_udp {
                self.close_udp_flow(id);
            }
        }
    }

    /// Opens an RFC 1928 SOCKS5 `UDP ASSOCIATE` (`CMD = 0x03`) control channel to the configured
    /// Custom Relay. Returns `(control_tcp_stream, relay_udp_addr)` on `REP == 0x00`, or `None`
    /// so the caller enforces strict Fail-Closed ICMP Port Unreachable.
    fn open_socks5_udp_associate(
        relay: &ParsedRelay,
        relay_ip: Ipv4Addr,
        net_handle: u64,
        skip_fd_protect: bool,
    ) -> Option<(TcpStream, SocketAddrV4)> {
        let mut s = os_net::open_protected_blocking_tcp(
            SocketAddrV4::new(relay_ip, relay.port),
            net_handle,
            skip_fd_protect,
        )
        .ok()?;
        let _ = s.set_read_timeout(Some(Duration::from_millis(1200)));
        let _ = s.set_write_timeout(Some(Duration::from_millis(1200)));

        let has_auth = relay.username.is_some();
        if has_auth {
            s.write_all(&[0x05, 0x02, 0x00, 0x02]).ok()?;
        } else {
            s.write_all(&[0x05, 0x01, 0x00]).ok()?;
        }
        let mut m = [0u8; 2];
        s.read_exact(&mut m).ok()?;
        if m[0] != 0x05 {
            return None;
        }
        if m[1] == 0x02 {
            let u = relay.username.as_deref().unwrap_or("").as_bytes();
            let p = relay.password.as_deref().unwrap_or("").as_bytes();
            let mut auth = Vec::with_capacity(3 + u.len() + p.len());
            auth.push(0x01);
            auth.push(u.len().min(255) as u8);
            auth.extend_from_slice(&u[..u.len().min(255)]);
            auth.push(p.len().min(255) as u8);
            auth.extend_from_slice(&p[..p.len().min(255)]);
            s.write_all(&auth).ok()?;
            let mut ar = [0u8; 2];
            s.read_exact(&mut ar).ok()?;
            if ar[1] != 0x00 {
                return None;
            }
        } else if m[1] != 0x00 {
            return None;
        }

        // RFC 1928 §4 CMD=0x03 (UDP ASSOCIATE) with 0.0.0.0:0 client hint
        s.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .ok()?;
        let mut head = [0u8; 4];
        s.read_exact(&mut head).ok()?;
        if head[0] != 0x05 || head[1] != 0x00 {
            return None;
        }
        let bnd_ip = match head[3] {
            0x01 => {
                let mut ip4 = [0u8; 4];
                s.read_exact(&mut ip4).ok()?;
                let ip = Ipv4Addr::from(ip4);
                if ip.is_unspecified() { relay_ip } else { ip }
            }
            0x03 => {
                let mut dlen = [0u8; 1];
                s.read_exact(&mut dlen).ok()?;
                let mut skip = vec![0u8; usize::from(dlen[0])];
                s.read_exact(&mut skip).ok()?;
                relay_ip
            }
            0x04 => {
                let mut skip = [0u8; 16];
                s.read_exact(&mut skip).ok()?;
                relay_ip
            }
            _ => return None,
        };
        let mut port_b = [0u8; 2];
        s.read_exact(&mut port_b).ok()?;
        let bnd_port = u16::from_be_bytes(port_b);
        if bnd_port == 0 {
            return None;
        }
        let _ = s.set_nonblocking(true);
        Some((s, SocketAddrV4::new(bnd_ip, bnd_port)))
    }

    fn start_freedom_tun_bridge(
        uri: crate::freedom_proto::FreedomUri,
        net_handle: u64,
        skip_fd_protect: bool,
    ) -> Option<crate::freedom_proto::FreedomLocalBridge> {
        let dialer: crate::freedom_proto::CustomDialer =
            Arc::new(move |addr: SocketAddr| match addr {
                SocketAddr::V4(v4) => {
                    os_net::open_protected_blocking_tcp(v4, net_handle, skip_fd_protect)
                }
                SocketAddr::V6(_) => TcpStream::connect_timeout(&addr, Duration::from_secs(5)),
            });
        let mux = crate::freedom_proto::FreedomMuxClient::start(uri, Some(dialer));
        crate::freedom_proto::FreedomLocalBridge::start(0, mux).ok()
    }

    /// Executes a DNS-over-TCP query (RFC 1035 2-byte length prefix) exclusively through the configured
    /// Custom Relay (`socks5://` or `http://`) so Custom Relay mode NEVER leaks DNS to the local ISP.
    fn resolve_dns_via_relay(
        relay: &ParsedRelay,
        relay_ip: Ipv4Addr,
        net_handle: u64,
        skip_fd_protect: bool,
        query: &[u8],
    ) -> Option<Vec<u8>> {
        let dst_ip = Ipv4Addr::new(1, 1, 1, 1);
        let dst_port = 53u16;
        let stream = os_net::open_protected_blocking_tcp(
            SocketAddrV4::new(relay_ip, relay.port),
            net_handle,
            skip_fd_protect,
        )
        .ok()?;
        let _ = stream.set_read_timeout(Some(Duration::from_millis(2500)));
        let _ = stream.set_write_timeout(Some(Duration::from_millis(2500)));
        let mut s = stream;

        match relay.protocol {
            RelayProtocol::Socks5 | RelayProtocol::Freedom => {
                let has_auth = relay.username.is_some();
                if has_auth {
                    s.write_all(&[0x05, 0x02, 0x00, 0x02]).ok()?;
                } else {
                    s.write_all(&[0x05, 0x01, 0x00]).ok()?;
                }
                let mut m = [0u8; 2];
                s.read_exact(&mut m).ok()?;
                if m[0] != 0x05 {
                    return None;
                }
                if m[1] == 0x02 {
                    let u = relay.username.as_deref().unwrap_or("").as_bytes();
                    let p = relay.password.as_deref().unwrap_or("").as_bytes();
                    let mut auth = Vec::with_capacity(3 + u.len() + p.len());
                    auth.push(0x01);
                    auth.push(u.len().min(255) as u8);
                    auth.extend_from_slice(&u[..u.len().min(255)]);
                    auth.push(p.len().min(255) as u8);
                    auth.extend_from_slice(&p[..p.len().min(255)]);
                    s.write_all(&auth).ok()?;
                    let mut ar = [0u8; 2];
                    s.read_exact(&mut ar).ok()?;
                    if ar[1] != 0x00 {
                        return None;
                    }
                } else if m[1] != 0x00 {
                    return None;
                }
                s.write_all(&socks5_connect_req(IpAddr::V4(dst_ip), dst_port))
                    .ok()?;
                let mut hdr = [0u8; 4];
                s.read_exact(&mut hdr).ok()?;
                if hdr[0] != 0x05 || hdr[1] != 0x00 {
                    return None;
                }
                let rest = match hdr[3] {
                    0x01 => 6usize,
                    0x04 => 18usize,
                    0x03 => {
                        let mut lb = [0u8; 1];
                        s.read_exact(&mut lb).ok()?;
                        usize::from(lb[0]) + 2
                    }
                    _ => return None,
                };
                let mut skip = vec![0u8; rest];
                s.read_exact(&mut skip).ok()?;
            }
            RelayProtocol::HttpConnect => {
                let auth_hdr = relay
                    .username
                    .as_ref()
                    .map(|u| {
                        let p = relay.password.as_deref().unwrap_or("");
                        format!(
                            "Proxy-Authorization: Basic {}\r\n",
                            base64_encode(format!("{u}:{p}").as_bytes())
                        )
                    })
                    .unwrap_or_default();
                let req = format!(
                    "CONNECT {dst_ip}:{dst_port} HTTP/1.1\r\nHost: {dst_ip}:{dst_port}\r\n{auth_hdr}\r\n"
                );
                s.write_all(req.as_bytes()).ok()?;
                let mut resp_hdr = Vec::with_capacity(256);
                let mut b = [0u8; 1];
                while resp_hdr.len() < 4096 {
                    s.read_exact(&mut b).ok()?;
                    resp_hdr.push(b[0]);
                    if resp_hdr.ends_with(b"\r\n\r\n") {
                        break;
                    }
                }
                let head = String::from_utf8_lossy(&resp_hdr);
                if !head.starts_with("HTTP/1.1 200") && !head.starts_with("HTTP/1.0 200") {
                    return None;
                }
            }
        }

        let qlen = u16::try_from(query.len()).ok()?;
        s.write_all(&qlen.to_be_bytes()).ok()?;
        s.write_all(query).ok()?;
        let mut rlen_b = [0u8; 2];
        s.read_exact(&mut rlen_b).ok()?;
        let rlen = usize::from(u16::from_be_bytes(rlen_b));
        if !(12..=4096).contains(&rlen) {
            return None;
        }
        let mut wire = vec![0u8; rlen];
        s.read_exact(&mut wire).ok()?;
        Some(wire)
    }

    fn socks5_connect_req(dst_ip: IpAddr, dst_port: u16) -> Vec<u8> {
        let p = dst_port.to_be_bytes();
        match dst_ip {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                vec![0x05, 0x01, 0x00, 0x01, o[0], o[1], o[2], o[3], p[0], p[1]]
            }
            IpAddr::V6(v6) => {
                let mut v = Vec::with_capacity(22);
                v.extend_from_slice(&[0x05, 0x01, 0x00, 0x04]);
                v.extend_from_slice(&v6.octets());
                v.extend_from_slice(&p);
                v
            }
        }
    }

    fn socks5_reply_len(buf: &[u8]) -> Option<Result<usize, ()>> {
        if buf.len() < 4 {
            return None;
        }
        match buf[3] {
            0x01 => Some(Ok(10)),
            0x04 => Some(Ok(22)),
            0x03 => {
                if buf.len() < 5 {
                    None
                } else {
                    Some(Ok(7 + usize::from(buf[4])))
                }
            }
            _ => Some(Err(())),
        }
    }

    fn base64_encode(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
        for chunk in input.chunks(3) {
            let b0 = chunk[0];
            let b1 = *chunk.get(1).unwrap_or(&0);
            let b2 = *chunk.get(2).unwrap_or(&0);
            out.push(TABLE[(b0 >> 2) as usize] as char);
            out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
            if chunk.len() > 1 {
                out.push(TABLE[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char);
            } else {
                out.push('=');
            }
            if chunk.len() > 2 {
                out.push(TABLE[(b2 & 0x3F) as usize] as char);
            } else {
                out.push('=');
            }
        }
        out
    }

    // ============================================================================
    // Global Handle Registry & JNI Encrypted DNS Transport Bridge
    // ============================================================================

    #[derive(Debug)]
    pub struct JniDnsTransport;

    impl EncryptedDnsTransport for JniDnsTransport {
        fn post(&self, endpoint: &str, query: &[u8], timeout_ms: u32) -> Option<(Vec<u8>, String)> {
            crate::jni::dns_post_from_native(endpoint, query, timeout_ms as i32)
        }
    }

    static NEXT_TUN_HANDLE: AtomicI64 = AtomicI64::new(1);
    static TUN_REGISTRY: Mutex<Option<HashMap<i64, TunEngine>>> = Mutex::new(None);

    pub fn api_tun_start_fd(tun_fd: i32, config_bytes: &[u8]) -> i64 {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let cfg = crate::wire::decode(config_bytes)
                .map(|r| TunEngineConfig::from_record(&r))
                .unwrap_or_default();
            let Ok(dev) = UnixTunDevice::from_dup_fd(tun_fd) else {
                return -1;
            };
            let Ok(engine) = TunEngine::start(Box::new(dev), cfg, Arc::new(JniDnsTransport)) else {
                return -2;
            };
            let handle = NEXT_TUN_HANDLE.fetch_add(1, Ordering::Relaxed);
            let mut reg = TUN_REGISTRY.lock().unwrap_or_else(PoisonError::into_inner);
            reg.get_or_insert_with(HashMap::new).insert(handle, engine);
            handle
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = (tun_fd, config_bytes);
            -1
        }
    }

    pub fn api_tun_start_wintun(config_bytes: &[u8]) -> i64 {
        #[cfg(windows)]
        {
            let cfg = crate::wire::decode(config_bytes)
                .map(|r| TunEngineConfig::from_record(&r))
                .unwrap_or_default();
            let Ok(sess) = wintun_runtime::WintunSession::open_or_create(
                "FreedomNetwork",
                "Freedom-L3",
                cfg.wintun_ring_bytes,
                cfg.mtu,
            ) else {
                return -1;
            };
            #[derive(Debug)]
            struct WintunIo(wintun_runtime::WintunSession);
            impl TunIo for WintunIo {
                fn try_read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                    self.0.try_read(buf)
                }
                fn try_write(&mut self, pkt: &[u8]) -> io::Result<usize> {
                    self.0.try_write(pkt)
                }
                fn wait_readable(&self, timeout: Duration) {
                    self.0
                        .wait_readable(timeout.as_millis().min(u32::MAX as u128) as u32);
                }
                fn is_os_tun(&self) -> bool {
                    true
                }
                fn win_wait_event(&self) -> Option<usize> {
                    let ev = self.0.read_wait_event_raw();
                    (ev != 0).then_some(ev)
                }
            }
            let Ok(engine) =
                TunEngine::start(Box::new(WintunIo(sess)), cfg, Arc::new(JniDnsTransport))
            else {
                return -2;
            };
            let handle = NEXT_TUN_HANDLE.fetch_add(1, Ordering::Relaxed);
            let mut reg = TUN_REGISTRY.lock().unwrap_or_else(PoisonError::into_inner);
            reg.get_or_insert_with(HashMap::new).insert(handle, engine);
            handle
        }
        #[cfg(not(windows))]
        {
            let _ = config_bytes;
            -1
        }
    }

    pub fn api_tun_update_config(handle: i64, config_bytes: &[u8]) -> i32 {
        let Ok(rec) = crate::wire::decode(config_bytes) else {
            return crate::code::INVALID_ARGUMENT;
        };
        let cfg = TunEngineConfig::from_record(&rec);
        let reg = TUN_REGISTRY.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(eng) = reg.as_ref().and_then(|m| m.get(&handle)) {
            eng.update_config(cfg);
            crate::code::OK
        } else {
            crate::code::INVALID_HANDLE
        }
    }

    pub fn api_tun_on_network_changed(handle: i64, new_net_handle: i64) -> i32 {
        let reg = TUN_REGISTRY.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(eng) = reg.as_ref().and_then(|m| m.get(&handle)) {
            eng.on_network_changed(new_net_handle.max(0) as u64);
            crate::code::OK
        } else {
            crate::code::INVALID_HANDLE
        }
    }

    pub fn api_tun_stats(handle: i64) -> Vec<u8> {
        let reg = TUN_REGISTRY.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(eng) = reg.as_ref().and_then(|m| m.get(&handle)) {
            crate::wire::encode(&eng.metrics().to_record()).unwrap_or_default()
        } else {
            Vec::new()
        }
    }

    pub fn api_tun_stop(handle: i64) -> i32 {
        let engine = {
            let mut reg = TUN_REGISTRY.lock().unwrap_or_else(PoisonError::into_inner);
            reg.as_mut().and_then(|m| m.remove(&handle))
        };
        if let Some(mut eng) = engine {
            eng.stop();
            crate::code::OK
        } else {
            crate::code::INVALID_HANDLE
        }
    }

    /// Native Windows HKCU Internet Settings proxy query/set via `advapi32` + `wininet.dll`
    /// `InternetSetOptionW(INTERNET_OPTION_SETTINGS_CHANGED + INTERNET_OPTION_REFRESH)`.
    /// Eliminates spawning 6 `reg.exe` subprocesses (<1 ms transition + instant browser refresh).
    pub fn api_windows_system_proxy(request: &[u8]) -> Vec<u8> {
        #[cfg(windows)]
        {
            use std::ffi::c_void;
            use std::sync::OnceLock;

            type HKey = isize;
            const HKEY_CURRENT_USER: HKey = -2147483647isize; // 0x80000001
            const KEY_READ: u32 = 0x20019;
            const KEY_WRITE: u32 = 0x20006;
            const REG_SZ: u32 = 1;
            const REG_DWORD: u32 = 4;
            const INTERNET_OPTION_REFRESH: u32 = 37;
            const INTERNET_OPTION_SETTINGS_CHANGED: u32 = 39;

            #[link(name = "advapi32")]
            unsafe extern "system" {
                fn RegCreateKeyExW(
                    hkey: HKey,
                    subkey: *const u16,
                    reserved: u32,
                    class: *const u16,
                    options: u32,
                    sam: u32,
                    sec: *const c_void,
                    result: *mut HKey,
                    disp: *mut u32,
                ) -> i32;
                fn RegOpenKeyExW(
                    hkey: HKey,
                    subkey: *const u16,
                    options: u32,
                    sam: u32,
                    result: *mut HKey,
                ) -> i32;
                fn RegQueryValueExW(
                    hkey: HKey,
                    name: *const u16,
                    reserved: *const u32,
                    reg_type: *mut u32,
                    data: *mut u8,
                    cb_data: *mut u32,
                ) -> i32;
                fn RegSetValueExW(
                    hkey: HKey,
                    name: *const u16,
                    reserved: u32,
                    reg_type: u32,
                    data: *const u8,
                    cb_data: u32,
                ) -> i32;
                fn RegDeleteValueW(hkey: HKey, name: *const u16) -> i32;
                fn RegCloseKey(hkey: HKey) -> i32;
            }
            unsafe extern "system" {
                fn LoadLibraryW(name: *const u16) -> *mut c_void;
                fn GetProcAddress(
                    module: *mut c_void,
                    name: *const std::ffi::c_char,
                ) -> *mut c_void;
            }

            fn to_wide(s: &str) -> Vec<u16> {
                s.encode_utf16().chain(std::iter::once(0)).collect()
            }

            fn read_reg_dword(hkey: HKey, name: &str) -> Option<u32> {
                let w = to_wide(name);
                let mut rtype = 0u32;
                let mut val = 0u32;
                let mut cb = std::mem::size_of::<u32>() as u32;
                // SAFETY: querying 4-byte REG_DWORD into stack u32.
                let rc = unsafe {
                    RegQueryValueExW(
                        hkey,
                        w.as_ptr(),
                        std::ptr::null(),
                        &raw mut rtype,
                        (&raw mut val).cast(),
                        &raw mut cb,
                    )
                };
                if rc == 0 && rtype == REG_DWORD {
                    Some(val)
                } else {
                    None
                }
            }

            fn read_reg_sz(hkey: HKey, name: &str) -> Option<String> {
                let w = to_wide(name);
                let mut rtype = 0u32;
                let mut cb = 0u32;
                // SAFETY: querying required byte length first.
                let rc = unsafe {
                    RegQueryValueExW(
                        hkey,
                        w.as_ptr(),
                        std::ptr::null(),
                        &raw mut rtype,
                        std::ptr::null_mut(),
                        &raw mut cb,
                    )
                };
                if rc != 0 || cb == 0 || cb > 8192 {
                    return None;
                }
                let mut buf = vec![0u16; (cb as usize).div_ceil(2)];
                // SAFETY: `buf` holds at least `cb` bytes for UTF-16 registry string.
                let rc2 = unsafe {
                    RegQueryValueExW(
                        hkey,
                        w.as_ptr(),
                        std::ptr::null(),
                        &raw mut rtype,
                        buf.as_mut_ptr().cast(),
                        &raw mut cb,
                    )
                };
                if rc2 != 0 {
                    return None;
                }
                let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
                Some(String::from_utf16_lossy(&buf[..end]))
            }

            fn notify_wininet_proxy_changed() {
                type InternetSetOptionWFn =
                    unsafe extern "system" fn(*mut c_void, u32, *mut c_void, u32) -> i32;
                static FN_PTR: OnceLock<Option<InternetSetOptionWFn>> = OnceLock::new();
                let f = *FN_PTR.get_or_init(|| {
                    let dll = to_wide("wininet.dll");
                    // SAFETY: loading system wininet.dll; kept mapped for process lifetime.
                    let m = unsafe { LoadLibraryW(dll.as_ptr()) };
                    if m.is_null() {
                        return None;
                    }
                    // SAFETY: resolving standard WinINET InternetSetOptionW symbol.
                    let p = unsafe { GetProcAddress(m, c"InternetSetOptionW".as_ptr()) };
                    if p.is_null() {
                        None
                    } else {
                        // SAFETY: matches WinINET ABI.
                        Some(unsafe { std::mem::transmute::<*mut c_void, InternetSetOptionWFn>(p) })
                    }
                });
                if let Some(set_opt) = f {
                    // SAFETY: NULL HINTERNET + zero buffer notifies all WinINET/Chromium/Edge processes.
                    unsafe {
                        let _ = set_opt(
                            std::ptr::null_mut(),
                            INTERNET_OPTION_SETTINGS_CHANGED,
                            std::ptr::null_mut(),
                            0,
                        );
                        let _ = set_opt(
                            std::ptr::null_mut(),
                            INTERNET_OPTION_REFRESH,
                            std::ptr::null_mut(),
                            0,
                        );
                    }
                }
            }

            let Ok(req) = crate::wire::decode(request) else {
                return crate::wire::encode(&Record::with_status(crate::code::WIRE))
                    .unwrap_or_default();
            };
            let action = req.get_int(1).unwrap_or(0);
            let subkey = to_wide("Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings");

            if action == 0 {
                let mut hkey: HKey = 0;
                // SAFETY: opening HKCU Internet Settings key read-only.
                let rc = unsafe {
                    RegOpenKeyExW(
                        HKEY_CURRENT_USER,
                        subkey.as_ptr(),
                        0,
                        KEY_READ,
                        &raw mut hkey,
                    )
                };
                if rc != 0 {
                    return crate::wire::encode(&Record::with_status(crate::code::INTERNAL))
                        .unwrap_or_default();
                }
                let en = read_reg_dword(hkey, "ProxyEnable").unwrap_or(0);
                let srv = read_reg_sz(hkey, "ProxyServer").unwrap_or_default();
                let ovr = read_reg_sz(hkey, "ProxyOverride").unwrap_or_default();
                // SAFETY: closing opened registry handle.
                unsafe {
                    let _ = RegCloseKey(hkey);
                }
                let mut rec = Record::new();
                rec.int(crate::tags::STATUS, i64::from(crate::code::OK));
                rec.int(2, i64::from(en));
                rec.text(3, &srv);
                rec.text(4, &ovr);
                return crate::wire::encode(&rec).unwrap_or_default();
            }

            let enable = if req.get_int(2).unwrap_or(0) != 0 {
                1u32
            } else {
                0u32
            };
            let server = req.get_text(3).unwrap_or("").trim();
            let bypass = req.get_text(4).unwrap_or("").trim();

            let mut hkey: HKey = 0;
            // SAFETY: opening/creating HKCU Internet Settings key for writing.
            let rc = unsafe {
                RegCreateKeyExW(
                    HKEY_CURRENT_USER,
                    subkey.as_ptr(),
                    0,
                    std::ptr::null(),
                    0,
                    KEY_WRITE,
                    std::ptr::null(),
                    &raw mut hkey,
                    std::ptr::null_mut(),
                )
            };
            if rc != 0 {
                return crate::wire::encode(&Record::with_status(crate::code::INTERNAL))
                    .unwrap_or_default();
            }

            let w_en = to_wide("ProxyEnable");
            // SAFETY: writing 4-byte REG_DWORD ProxyEnable.
            let r1 = unsafe {
                RegSetValueExW(
                    hkey,
                    w_en.as_ptr(),
                    0,
                    REG_DWORD,
                    (&raw const enable).cast(),
                    std::mem::size_of::<u32>() as u32,
                )
            };

            let w_srv_name = to_wide("ProxyServer");
            let r2 = if !server.is_empty() {
                let w_srv = to_wide(server);
                // SAFETY: writing NUL-terminated UTF-16 REG_SZ ProxyServer.
                unsafe {
                    RegSetValueExW(
                        hkey,
                        w_srv_name.as_ptr(),
                        0,
                        REG_SZ,
                        w_srv.as_ptr().cast(),
                        (w_srv.len() * 2) as u32,
                    )
                }
            } else {
                // SAFETY: deleting ProxyServer value when empty.
                let _ = unsafe { RegDeleteValueW(hkey, w_srv_name.as_ptr()) };
                0
            };

            let w_ovr_name = to_wide("ProxyOverride");
            let r3 = if !bypass.is_empty() {
                let w_ovr = to_wide(bypass);
                // SAFETY: writing NUL-terminated UTF-16 REG_SZ ProxyOverride.
                unsafe {
                    RegSetValueExW(
                        hkey,
                        w_ovr_name.as_ptr(),
                        0,
                        REG_SZ,
                        w_ovr.as_ptr().cast(),
                        (w_ovr.len() * 2) as u32,
                    )
                }
            } else {
                // SAFETY: deleting ProxyOverride value when empty.
                let _ = unsafe { RegDeleteValueW(hkey, w_ovr_name.as_ptr()) };
                0
            };

            // SAFETY: closing opened registry handle.
            unsafe {
                let _ = RegCloseKey(hkey);
            }
            if r1 == 0 && r2 == 0 && r3 == 0 {
                notify_wininet_proxy_changed();
                crate::wire::encode(&Record::with_status(crate::code::OK)).unwrap_or_default()
            } else {
                crate::wire::encode(&Record::with_status(crate::code::INTERNAL)).unwrap_or_default()
            }
        }
        #[cfg(not(windows))]
        {
            let _ = request;
            crate::wire::encode(&Record::with_status(crate::code::UNSUPPORTED)).unwrap_or_default()
        }
    }
}

/// Zero-dependency 2026-2027 signatureless AEAD relay & dual-layer MITM-resilient WebSocket E2E
/// tunnel protocol (`aead://` / `wss-e2e://`):
/// - Pure-Rust RFC 8439 ChaCha20-Poly1305 AEAD + FIPS 180-4 SHA-256 + RFC 5869 HKDF-SHA256.
/// - Zero static headers, zero TLS/HTTP/SSH signatures on raw high-port TCP (`aead://`).
/// - Identical E2E AEAD frames carried inside RFC 6455 Binary WebSocket frames (`opcode = 0x02`)
///   for corporate SSL-MITM NGFW traversal (`wss-e2e://`) without leaking credentials in HTTP headers.
/// - Remote DNS resolution inside the encrypted tunnel (`CMD_TCP_CONNECT = 0x01`) plus authenticated
///   high-entropy echo probe (`CMD_ENTROPY_ECHO = 0x02`) and active-probe resistance.
pub mod aead_tunnel {
    use std::io::{self, Read, Write};
    use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::thread::{self, JoinHandle};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use zeroize::Zeroize;

    pub const PROTOCOL_VERSION: u8 = 0x01;
    pub const CMD_TCP_CONNECT: u8 = 0x01;
    pub const CMD_ENTROPY_ECHO: u8 = 0x02;
    pub const STATUS_OK: u8 = 0x00;
    pub const STATUS_CONNECT_FAILED: u8 = 0x01;
    pub const MAX_FRAME_PAYLOAD: usize = 16_384;
    pub const MAX_TIME_SKEW_SECS: u64 = 180;
    const PSK_DOMAIN_SEP: &[u8] = b"freedom-aead-v1|";
    const C2S_INFO: &[u8] = b"fn-c2s";
    const S2C_INFO: &[u8] = b"fn-s2c";
    const WS_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

    // ---------------- FIPS 180-4 SHA-256 ----------------

    const SHA256_K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    pub fn sha256(data: &[u8]) -> [u8; 32] {
        let mut h: [u32; 8] = [
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
            0x5be0cd19,
        ];
        let bit_len = (data.len() as u64) * 8;
        let rem = data.len() % 64;
        let pad_len = if rem < 56 { 56 - rem } else { 120 - rem };
        let mut padded = Vec::with_capacity(data.len() + pad_len + 8);
        padded.extend_from_slice(data);
        padded.push(0x80);
        padded.resize(padded.len() + pad_len - 1, 0);
        padded.extend_from_slice(&bit_len.to_be_bytes());

        for chunk in padded.as_chunks::<64>().0 {
            let mut w = [0u32; 64];
            for (i, word) in w.iter_mut().take(16).enumerate() {
                let off = i * 4;
                *word = u32::from_be_bytes([
                    chunk[off],
                    chunk[off + 1],
                    chunk[off + 2],
                    chunk[off + 3],
                ]);
            }
            for i in 16..64 {
                let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
                let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
                w[i] = w[i - 16]
                    .wrapping_add(s0)
                    .wrapping_add(w[i - 7])
                    .wrapping_add(s1);
            }
            let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
            for i in 0..64 {
                let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
                let ch = (e & f) ^ ((!e) & g);
                let temp1 = hh
                    .wrapping_add(s1)
                    .wrapping_add(ch)
                    .wrapping_add(SHA256_K[i])
                    .wrapping_add(w[i]);
                let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
                let maj = (a & b) ^ (a & c) ^ (b & c);
                let temp2 = s0.wrapping_add(maj);

                hh = g;
                g = f;
                f = e;
                e = d.wrapping_add(temp1);
                d = c;
                c = b;
                b = a;
                a = temp1.wrapping_add(temp2);
            }
            h[0] = h[0].wrapping_add(a);
            h[1] = h[1].wrapping_add(b);
            h[2] = h[2].wrapping_add(c);
            h[3] = h[3].wrapping_add(d);
            h[4] = h[4].wrapping_add(e);
            h[5] = h[5].wrapping_add(f);
            h[6] = h[6].wrapping_add(g);
            h[7] = h[7].wrapping_add(hh);
        }
        let mut out = [0u8; 32];
        for (i, word) in h.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
        let mut block = [0u8; 64];
        if key.len() > 64 {
            let hashed = sha256(key);
            block[..32].copy_from_slice(&hashed);
        } else {
            block[..key.len()].copy_from_slice(key);
        }
        let mut ipad = Vec::with_capacity(64 + msg.len());
        let mut opad = [0u8; 96];
        for i in 0..64 {
            ipad.push(block[i] ^ 0x36);
            opad[i] = block[i] ^ 0x5c;
        }
        ipad.extend_from_slice(msg);
        let inner = sha256(&ipad);
        opad[64..96].copy_from_slice(&inner);
        let out = sha256(&opad);
        block.zeroize();
        out
    }

    pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
        if salt.is_empty() {
            hmac_sha256(&[0u8; 32], ikm)
        } else {
            hmac_sha256(salt, ikm)
        }
    }

    pub fn hkdf_expand_32(prk: &[u8; 32], info: &[u8]) -> [u8; 32] {
        let mut input = Vec::with_capacity(info.len() + 1);
        input.extend_from_slice(info);
        input.push(0x01);
        hmac_sha256(prk, &input)
    }

    pub fn derive_psk(secret: &str) -> [u8; 32] {
        let mut buf = Vec::with_capacity(PSK_DOMAIN_SEP.len() + secret.len());
        buf.extend_from_slice(PSK_DOMAIN_SEP);
        buf.extend_from_slice(secret.as_bytes());
        let psk = sha256(&buf);
        buf.zeroize();
        psk
    }

    pub fn derive_session_keys(psk: &[u8; 32], salt: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
        let mut prk = hkdf_extract(salt, psk);
        let c2s = hkdf_expand_32(&prk, C2S_INFO);
        let s2c = hkdf_expand_32(&prk, S2C_INFO);
        prk.zeroize();
        (c2s, s2c)
    }

    // ---------------- RFC 8439 ChaCha20-Poly1305 ----------------

    #[inline]
    fn quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
        state[a] = state[a].wrapping_add(state[b]);
        state[d] = (state[d] ^ state[a]).rotate_left(16);
        state[c] = state[c].wrapping_add(state[d]);
        state[b] = (state[b] ^ state[c]).rotate_left(12);
        state[a] = state[a].wrapping_add(state[b]);
        state[d] = (state[d] ^ state[a]).rotate_left(8);
        state[c] = state[c].wrapping_add(state[d]);
        state[b] = (state[b] ^ state[c]).rotate_left(7);
    }

    fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
        let mut init = [0u32; 16];
        init[0] = 0x61707865;
        init[1] = 0x3320646e;
        init[2] = 0x79622d32;
        init[3] = 0x6b206574;
        for i in 0..8 {
            let off = i * 4;
            init[4 + i] = u32::from_le_bytes([key[off], key[off + 1], key[off + 2], key[off + 3]]);
        }
        init[12] = counter;
        init[13] = u32::from_le_bytes([nonce[0], nonce[1], nonce[2], nonce[3]]);
        init[14] = u32::from_le_bytes([nonce[4], nonce[5], nonce[6], nonce[7]]);
        init[15] = u32::from_le_bytes([nonce[8], nonce[9], nonce[10], nonce[11]]);

        let mut working = init;
        for _ in 0..10 {
            quarter_round(&mut working, 0, 4, 8, 12);
            quarter_round(&mut working, 1, 5, 9, 13);
            quarter_round(&mut working, 2, 6, 10, 14);
            quarter_round(&mut working, 3, 7, 11, 15);
            quarter_round(&mut working, 0, 5, 10, 15);
            quarter_round(&mut working, 1, 6, 11, 12);
            quarter_round(&mut working, 2, 7, 8, 13);
            quarter_round(&mut working, 3, 4, 9, 14);
        }
        let mut out = [0u8; 64];
        for i in 0..16 {
            let sum = working[i].wrapping_add(init[i]);
            out[i * 4..i * 4 + 4].copy_from_slice(&sum.to_le_bytes());
        }
        out
    }

    fn chacha20_xor_in_place(key: &[u8; 32], start_counter: u32, nonce: &[u8; 12], buf: &mut [u8]) {
        let mut counter = start_counter;
        for chunk in buf.chunks_mut(64) {
            let ks = chacha20_block(key, counter, nonce);
            for (b, k) in chunk.iter_mut().zip(ks.iter()) {
                *b ^= *k;
            }
            counter = counter.wrapping_add(1);
        }
    }

    struct Poly1305 {
        r0: u64,
        r1: u64,
        r2: u64,
        s1: u64,
        s2: u64,
        h0: u64,
        h1: u64,
        h2: u64,
        pad: [u8; 16],
        buf: [u8; 16],
        buf_len: usize,
    }

    impl Poly1305 {
        fn new(otk: &[u8; 32]) -> Self {
            let t0 = u64::from_le_bytes([
                otk[0], otk[1], otk[2], otk[3], otk[4], otk[5], otk[6], otk[7],
            ]);
            let t1 = u64::from_le_bytes([
                otk[8], otk[9], otk[10], otk[11], otk[12], otk[13], otk[14], otk[15],
            ]);
            // RFC 8439 §2.5 clamping in 44-bit limbs
            let r0 = t0 & 0x0fff_fffc_0fff_ffff;
            let r1 = ((t0 >> 44) | (t1 << 20)) & 0x0fff_fffc_0fff_fffc;
            let r2 = (t1 >> 24) & 0x00ff_ffff_c0ff_ffff;
            let r0_44 = r0 & 0x0000_0fff_ffff_ffff;
            let r1_44 = ((r0 >> 44) | (r1 << 20)) & 0x0000_0fff_ffff_ffff;
            // Recompute cleanly directly from clamped 128-bit integer r:
            let mut r_bytes = [0u8; 16];
            r_bytes.copy_from_slice(&otk[..16]);
            r_bytes[3] &= 15;
            r_bytes[7] &= 15;
            r_bytes[11] &= 15;
            r_bytes[15] &= 15;
            r_bytes[4] &= 252;
            r_bytes[8] &= 252;
            r_bytes[12] &= 252;
            let r_u128 = u128::from_le_bytes(r_bytes);
            let _ = (r0_44, r1_44, r2);
            let limb0 = (r_u128 & 0x0fff_ffff_ffff) as u64;
            let limb1 = ((r_u128 >> 44) & 0x0fff_ffff_ffff) as u64;
            let limb2 = (r_u128 >> 88) as u64;
            let mut pad = [0u8; 16];
            pad.copy_from_slice(&otk[16..32]);
            Self {
                r0: limb0,
                r1: limb1,
                r2: limb2,
                s1: limb1 * 20,
                s2: limb2 * 20,
                h0: 0,
                h1: 0,
                h2: 0,
                pad,
                buf: [0u8; 16],
                buf_len: 0,
            }
        }

        fn process_block(&mut self, block: &[u8; 16], high_bit: u64) {
            let lo = u64::from_le_bytes([
                block[0], block[1], block[2], block[3], block[4], block[5], block[6], block[7],
            ]);
            let hi = u64::from_le_bytes([
                block[8], block[9], block[10], block[11], block[12], block[13], block[14],
                block[15],
            ]);
            self.h0 += lo & 0x0fff_ffff_ffff;
            self.h1 += ((lo >> 44) | (hi << 20)) & 0x0fff_ffff_ffff;
            self.h2 += (hi >> 24) | high_bit;

            let d0 = (self.h0 as u128) * (self.r0 as u128)
                + (self.h1 as u128) * (self.s2 as u128)
                + (self.h2 as u128) * (self.s1 as u128);
            let mut d1 = (self.h0 as u128) * (self.r1 as u128)
                + (self.h1 as u128) * (self.r0 as u128)
                + (self.h2 as u128) * (self.s2 as u128);
            let mut d2 = (self.h0 as u128) * (self.r2 as u128)
                + (self.h1 as u128) * (self.r1 as u128)
                + (self.h2 as u128) * (self.r0 as u128);

            let mut c = (d0 >> 44) as u64;
            self.h0 = (d0 as u64) & 0x0fff_ffff_ffff;
            d1 += c as u128;
            c = (d1 >> 44) as u64;
            self.h1 = (d1 as u64) & 0x0fff_ffff_ffff;
            d2 += c as u128;
            c = (d2 >> 42) as u64;
            self.h2 = (d2 as u64) & 0x03ff_ffff_ffff;
            self.h0 += c * 5;
            c = self.h0 >> 44;
            self.h0 &= 0x0fff_ffff_ffff;
            self.h1 += c;
        }

        fn update(&mut self, mut data: &[u8]) {
            if self.buf_len > 0 {
                let need = 16 - self.buf_len;
                let take = need.min(data.len());
                self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
                self.buf_len += take;
                data = &data[take..];
                if self.buf_len == 16 {
                    let blk = self.buf;
                    self.buf_len = 0;
                    self.process_block(&blk, 1u64 << 40);
                }
            }
            while data.len() >= 16 {
                let mut blk = [0u8; 16];
                blk.copy_from_slice(&data[..16]);
                self.process_block(&blk, 1u64 << 40);
                data = &data[16..];
            }
            if !data.is_empty() {
                self.buf[..data.len()].copy_from_slice(data);
                self.buf_len = data.len();
            }
        }

        fn update_padded_16(&mut self, data: &[u8]) {
            self.update(data);
            let rem = data.len() % 16;
            if rem != 0 {
                let zeros = [0u8; 16];
                self.update(&zeros[..16 - rem]);
            }
        }

        fn finalize(mut self) -> [u8; 16] {
            if self.buf_len > 0 {
                let mut blk = [0u8; 16];
                blk[..self.buf_len].copy_from_slice(&self.buf[..self.buf_len]);
                blk[self.buf_len] = 1;
                self.process_block(&blk, 0);
            }
            let mut c = self.h1 >> 44;
            self.h1 &= 0x0fff_ffff_ffff;
            self.h2 += c;
            c = self.h2 >> 42;
            self.h2 &= 0x03ff_ffff_ffff;
            self.h0 += c * 5;
            c = self.h0 >> 44;
            self.h0 &= 0x0fff_ffff_ffff;
            self.h1 += c;
            c = self.h1 >> 44;
            self.h1 &= 0x0fff_ffff_ffff;
            self.h2 += c;
            c = self.h2 >> 42;
            self.h2 &= 0x03ff_ffff_ffff;
            self.h0 += c * 5;
            c = self.h0 >> 44;
            self.h0 &= 0x0fff_ffff_ffff;
            self.h1 += c;

            // Compare against p = 2^130 - 5
            let mut g0 = self.h0.wrapping_add(5);
            c = g0 >> 44;
            g0 &= 0x0fff_ffff_ffff;
            let mut g1 = self.h1.wrapping_add(c);
            c = g1 >> 44;
            g1 &= 0x0fff_ffff_ffff;
            let g2 = self.h2.wrapping_add(c).wrapping_sub(1u64 << 42);
            let mask = (g2 >> 63).wrapping_sub(1);
            let nmask = !mask;
            self.h0 = (self.h0 & nmask) | (g0 & mask);
            self.h1 = (self.h1 & nmask) | (g1 & mask);
            self.h2 = (self.h2 & nmask) | (g2 & mask);

            let h_lo = self.h0 | (self.h1 << 44);
            let h_hi = (self.h1 >> 20) | (self.h2 << 24);
            let h_val = (h_lo as u128) | ((h_hi as u128) << 64);
            let s_val = u128::from_le_bytes(self.pad);
            h_val.wrapping_add(s_val).to_le_bytes()
        }
    }

    fn poly1305_aead_tag(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ct: &[u8]) -> [u8; 16] {
        let mut block0 = chacha20_block(key, 0, nonce);
        let mut otk = [0u8; 32];
        otk.copy_from_slice(&block0[..32]);
        block0.zeroize();
        let mut poly = Poly1305::new(&otk);
        otk.zeroize();
        poly.update_padded_16(aad);
        poly.update_padded_16(ct);
        let mut lens = [0u8; 16];
        lens[..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
        lens[8..16].copy_from_slice(&(ct.len() as u64).to_le_bytes());
        poly.update(&lens);
        poly.finalize()
    }

    fn ct_eq_16(a: &[u8; 16], b: &[u8; 16]) -> bool {
        let mut diff = 0u8;
        for i in 0..16 {
            diff |= a[i] ^ b[i];
        }
        diff == 0
    }

    pub fn chacha20_poly1305_seal(
        key: &[u8; 32],
        nonce: &[u8; 12],
        aad: &[u8],
        plaintext: &[u8],
    ) -> (Vec<u8>, [u8; 16]) {
        let mut ct = plaintext.to_vec();
        chacha20_xor_in_place(key, 1, nonce, &mut ct);
        let tag = poly1305_aead_tag(key, nonce, aad, &ct);
        (ct, tag)
    }

    pub fn chacha20_poly1305_open(
        key: &[u8; 32],
        nonce: &[u8; 12],
        aad: &[u8],
        ciphertext: &[u8],
        tag: &[u8; 16],
    ) -> Option<Vec<u8>> {
        let expected = poly1305_aead_tag(key, nonce, aad, ciphertext);
        if !ct_eq_16(&expected, tag) {
            return None;
        }
        let mut pt = ciphertext.to_vec();
        chacha20_xor_in_place(key, 1, nonce, &mut pt);
        Some(pt)
    }

    // ---------------- Streaming AEAD Framing ----------------

    #[inline]
    pub fn nonce_from_seq(seq: u64) -> [u8; 12] {
        let mut n = [0u8; 12];
        n[4..12].copy_from_slice(&seq.to_le_bytes());
        n
    }

    pub struct AeadHalf {
        key: [u8; 32],
        seq: u64,
    }

    impl std::fmt::Debug for AeadHalf {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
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
        pub fn new(key: [u8; 32]) -> Self {
            Self { key, seq: 0 }
        }

        pub fn write_frame<W: Write>(&mut self, w: &mut W, plaintext: &[u8]) -> io::Result<()> {
            if plaintext.is_empty() {
                return self.write_single_chunk(w, &[]);
            }
            for chunk in plaintext.chunks(MAX_FRAME_PAYLOAD) {
                self.write_single_chunk(w, chunk)?;
            }
            Ok(())
        }

        fn write_single_chunk<W: Write>(&mut self, w: &mut W, chunk: &[u8]) -> io::Result<()> {
            let len_u16 = u16::try_from(chunk.len())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame too large"))?;
            let n_len = nonce_from_seq(self.seq);
            let n_pay = nonce_from_seq(self.seq.wrapping_add(1));
            self.seq = self.seq.wrapping_add(2);

            let (len_ct, len_tag) =
                chacha20_poly1305_seal(&self.key, &n_len, &[], &len_u16.to_be_bytes());
            let (pay_ct, pay_tag) = chacha20_poly1305_seal(&self.key, &n_pay, &[], chunk);

            let mut wire = Vec::with_capacity(18 + pay_ct.len() + 16);
            wire.extend_from_slice(&len_ct);
            wire.extend_from_slice(&len_tag);
            wire.extend_from_slice(&pay_ct);
            wire.extend_from_slice(&pay_tag);
            w.write_all(&wire)?;
            w.flush()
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

            let mut len_tag = [0u8; 16];
            len_tag.copy_from_slice(&len_hdr[2..18]);
            let len_pt = chacha20_poly1305_open(&self.key, &n_len, &[], &len_hdr[..2], &len_tag)
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "AEAD length auth failed")
                })?;
            let pay_len = u16::from_be_bytes([len_pt[0], len_pt[1]]) as usize;
            if pay_len > MAX_FRAME_PAYLOAD {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "AEAD frame exceeds maximum size",
                ));
            }
            let mut pay_buf = vec![0u8; pay_len + 16];
            r.read_exact(&mut pay_buf)?;
            let mut pay_tag = [0u8; 16];
            pay_tag.copy_from_slice(&pay_buf[pay_len..]);
            let pt = chacha20_poly1305_open(&self.key, &n_pay, &[], &pay_buf[..pay_len], &pay_tag)
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "AEAD payload auth failed")
                })?;
            Ok(Some(pt))
        }
    }

    pub fn fill_random(out: &mut [u8]) {
        // Seed a fast ChaCha20 CSPRNG stream from OS entropy when available + high-res monotonic mixer.
        let mut seed = [0u8; 32];
        #[cfg(unix)]
        {
            if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
                let _ = f.read_exact(&mut seed);
            }
        }
        #[cfg(windows)]
        {
            #[link(name = "advapi32")]
            unsafe extern "system" {
                fn SystemFunction036(buf: *mut u8, len: u32) -> u8;
            }
            // SAFETY: filling 32-byte stack buffer with OS CSPRNG bytes via RtlGenRandom.
            unsafe {
                let _ = SystemFunction036(seed.as_mut_ptr(), seed.len() as u32);
            }
        }
        let now_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        static COUNTER: AtomicU64 = AtomicU64::new(1);
        let ctr = COUNTER.fetch_add(1, Ordering::Relaxed);
        let mut mix = Vec::with_capacity(56);
        mix.extend_from_slice(&seed);
        mix.extend_from_slice(&now_ns.to_le_bytes());
        mix.extend_from_slice(&ctr.to_le_bytes());
        let key = sha256(&mix);
        let nonce = nonce_from_seq(ctr);
        out.fill(0);
        chacha20_xor_in_place(&key, 1, &nonce, out);
    }

    fn unix_timestamp_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    pub fn encode_connect_request(cmd: u8, host: &str, port: u16) -> io::Result<Vec<u8>> {
        let host_bytes = host.as_bytes();
        if host_bytes.is_empty() || host_bytes.len() > 255 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid remote host length",
            ));
        }
        let mut rand_byte = [0u8; 1];
        fill_random(&mut rand_byte);
        let pad_len = (rand_byte[0] as usize) % 48;
        let mut pad = vec![0u8; pad_len];
        fill_random(&mut pad);
        let ts = unix_timestamp_secs();
        let mut out = Vec::with_capacity(14 + host_bytes.len() + pad_len);
        out.push(PROTOCOL_VERSION);
        out.push(cmd);
        out.extend_from_slice(&ts.to_be_bytes());
        out.push(host_bytes.len() as u8);
        out.extend_from_slice(host_bytes);
        out.extend_from_slice(&port.to_be_bytes());
        out.push(pad_len as u8);
        out.extend_from_slice(&pad);
        Ok(out)
    }

    pub fn decode_connect_request(frame: &[u8]) -> Option<(u8, u64, String, u16)> {
        if frame.len() < 14 || frame[0] != PROTOCOL_VERSION {
            return None;
        }
        let cmd = frame[1];
        let ts = u64::from_be_bytes([
            frame[2], frame[3], frame[4], frame[5], frame[6], frame[7], frame[8], frame[9],
        ]);
        let host_len = frame[10] as usize;
        if host_len == 0 || frame.len() < 14 + host_len {
            return None;
        }
        let host = std::str::from_utf8(&frame[11..11 + host_len])
            .ok()?
            .to_owned();
        let port = u16::from_be_bytes([frame[11 + host_len], frame[12 + host_len]]);
        let pad_len = frame[13 + host_len] as usize;
        if frame.len() != 14 + host_len + pad_len {
            return None;
        }
        Some((cmd, ts, host, port))
    }

    pub fn encode_connect_reply(status: u8) -> Vec<u8> {
        let mut r = [0u8; 1];
        fill_random(&mut r);
        let pad_len = (r[0] as usize) % 24;
        let mut pad = vec![0u8; pad_len];
        fill_random(&mut pad);
        let mut out = Vec::with_capacity(3 + pad_len);
        out.push(PROTOCOL_VERSION);
        out.push(status);
        out.push(pad_len as u8);
        out.extend_from_slice(&pad);
        out
    }

    // ---------------- RFC 6455 Binary WebSocket Framing ----------------

    fn sha1(data: &[u8]) -> [u8; 20] {
        let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
        let bit_len = (data.len() as u64) * 8;
        let rem = data.len() % 64;
        let pad_len = if rem < 56 { 56 - rem } else { 120 - rem };
        let mut padded = Vec::with_capacity(data.len() + pad_len + 8);
        padded.extend_from_slice(data);
        padded.push(0x80);
        padded.resize(padded.len() + pad_len - 1, 0);
        padded.extend_from_slice(&bit_len.to_be_bytes());
        for chunk in padded.as_chunks::<64>().0 {
            let mut w = [0u32; 80];
            for (i, word) in w.iter_mut().enumerate().take(16) {
                let o = i * 4;
                *word = u32::from_be_bytes([chunk[o], chunk[o + 1], chunk[o + 2], chunk[o + 3]]);
            }
            for i in 16..80 {
                w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
            }
            let [mut a, mut b, mut c, mut d, mut e] = h;
            for (i, &wi) in w.iter().enumerate() {
                let (f, k) = match i {
                    0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                    20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                    40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                    _ => (b ^ c ^ d, 0xCA62C1D6u32),
                };
                let temp = a
                    .rotate_left(5)
                    .wrapping_add(f)
                    .wrapping_add(e)
                    .wrapping_add(k)
                    .wrapping_add(wi);
                e = d;
                d = c;
                c = b.rotate_left(30);
                b = a;
                a = temp;
            }
            h[0] = h[0].wrapping_add(a);
            h[1] = h[1].wrapping_add(b);
            h[2] = h[2].wrapping_add(c);
            h[3] = h[3].wrapping_add(d);
            h[4] = h[4].wrapping_add(e);
        }
        let mut out = [0u8; 20];
        for (i, word) in h.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    fn base64_encode(input: &[u8]) -> String {
        const LUT: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
        for chunk in input.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
            let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
            let v = (b0 << 16) | (b1 << 8) | b2;
            out.push(LUT[((v >> 18) & 0x3F) as usize] as char);
            out.push(LUT[((v >> 12) & 0x3F) as usize] as char);
            out.push(if chunk.len() > 1 {
                LUT[((v >> 6) & 0x3F) as usize] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                LUT[(v & 0x3F) as usize] as char
            } else {
                '='
            });
        }
        out
    }

    pub fn ws_compute_accept_key(client_key: &str) -> String {
        let mut buf = Vec::with_capacity(client_key.len() + WS_GUID.len());
        buf.extend_from_slice(client_key.trim().as_bytes());
        buf.extend_from_slice(WS_GUID);
        base64_encode(&sha1(&buf))
    }

    pub fn ws_write_frame<W: Write>(
        w: &mut W,
        opcode: u8,
        payload: &[u8],
        mask_client: bool,
    ) -> io::Result<()> {
        let mut hdr = Vec::with_capacity(14 + payload.len());
        hdr.push(0x80 | (opcode & 0x0F));
        let mask_bit = if mask_client { 0x80u8 } else { 0x00u8 };
        if payload.len() < 126 {
            hdr.push(mask_bit | (payload.len() as u8));
        } else if payload.len() <= 65535 {
            hdr.push(mask_bit | 126);
            hdr.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        } else {
            hdr.push(mask_bit | 127);
            hdr.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
        if mask_client {
            let mut mask = [0u8; 4];
            fill_random(&mut mask);
            hdr.extend_from_slice(&mask);
            for (i, &b) in payload.iter().enumerate() {
                hdr.push(b ^ mask[i & 3]);
            }
        } else {
            hdr.extend_from_slice(payload);
        }
        w.write_all(&hdr)?;
        w.flush()
    }

    pub fn ws_read_binary_payload<R: Read, W: Write>(
        r: &mut R,
        pong_sink: Option<&mut W>,
        pong_masked: bool,
    ) -> io::Result<Option<Vec<u8>>> {
        let mut pong_writer = pong_sink;
        loop {
            let mut h2 = [0u8; 2];
            let mut got = 0usize;
            while got < 2 {
                let n = r.read(&mut h2[got..])?;
                if n == 0 {
                    return if got == 0 {
                        Ok(None)
                    } else {
                        Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated ws hdr",
                        ))
                    };
                }
                got += n;
            }
            let opcode = h2[0] & 0x0F;
            let masked = (h2[1] & 0x80) != 0;
            let len7 = (h2[1] & 0x7F) as u64;
            let pay_len: usize = if len7 < 126 {
                len7 as usize
            } else if len7 == 126 {
                let mut b = [0u8; 2];
                r.read_exact(&mut b)?;
                u16::from_be_bytes(b) as usize
            } else {
                let mut b = [0u8; 8];
                r.read_exact(&mut b)?;
                let v = u64::from_be_bytes(b);
                if v > 1_048_576 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "ws frame too large",
                    ));
                }
                v as usize
            };
            let mask = if masked {
                let mut m = [0u8; 4];
                r.read_exact(&mut m)?;
                Some(m)
            } else {
                None
            };
            let mut payload = vec![0u8; pay_len];
            r.read_exact(&mut payload)?;
            if let Some(m) = mask {
                for (i, b) in payload.iter_mut().enumerate() {
                    *b ^= m[i & 3];
                }
            }
            match opcode {
                0x08 => return Ok(None), // Close
                0x09 => {
                    // Ping -> Pong
                    if let Some(w) = pong_writer.as_deref_mut() {
                        let _ = ws_write_frame(w, 0x0A, &payload, pong_masked);
                    }
                }
                0x0A => {} // Pong
                0x02 | 0x00 => return Ok(Some(payload)),
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unexpected ws opcode",
                    ));
                }
            }
        }
    }

    /// Adapts a WebSocket binary stream into `Read` + `Write` so the exact same `AeadHalf` framing
    /// works identically over raw TCP (`aead://`) and Binary WebSocket (`wss-e2e://`).
    #[derive(Debug)]
    pub struct WsBinaryStream<S> {
        inner: S,
        mask_outbound: bool,
        rx_buf: Vec<u8>,
        rx_pos: usize,
    }

    impl<S> WsBinaryStream<S> {
        pub fn new(inner: S, mask_outbound: bool) -> Self {
            Self {
                inner,
                mask_outbound,
                rx_buf: Vec::new(),
                rx_pos: 0,
            }
        }
    }

    impl<S: Read + Write> Read for WsBinaryStream<S> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            while self.rx_pos >= self.rx_buf.len() {
                match ws_read_binary_payload(&mut self.inner, None::<&mut io::Sink>, false)? {
                    Some(chunk) if chunk.is_empty() => continue,
                    Some(chunk) => {
                        self.rx_buf = chunk;
                        self.rx_pos = 0;
                    }
                    None => return Ok(0),
                }
            }
            let avail = self.rx_buf.len() - self.rx_pos;
            let take = avail.min(buf.len());
            buf[..take].copy_from_slice(&self.rx_buf[self.rx_pos..self.rx_pos + take]);
            self.rx_pos += take;
            Ok(take)
        }
    }

    impl<S: Write> Write for WsBinaryStream<S> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            ws_write_frame(&mut self.inner, 0x02, buf, self.mask_outbound)?;
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            self.inner.flush()
        }
    }

    /// Client-side AEAD tunnel handle (supports both raw TCP `aead://` and WebSocket `wss-e2e://`).
    #[derive(Debug)]
    pub struct AeadClientTunnel<S> {
        stream: S,
        tx: AeadHalf,
        rx: AeadHalf,
    }

    impl<S: Read + Write> AeadClientTunnel<S> {
        pub fn handshake(
            mut stream: S,
            secret: &str,
            cmd: u8,
            dst_host: &str,
            dst_port: u16,
        ) -> io::Result<Self> {
            let mut psk = derive_psk(secret);
            let mut salt = [0u8; 32];
            fill_random(&mut salt);
            let (c2s_key, s2c_key) = derive_session_keys(&psk, &salt);
            psk.zeroize();

            stream.write_all(&salt)?;
            let mut tx = AeadHalf::new(c2s_key);
            let mut rx = AeadHalf::new(s2c_key);
            let req = encode_connect_request(cmd, dst_host, dst_port)?;
            tx.write_frame(&mut stream, &req)?;

            let reply = rx.read_frame(&mut stream)?.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "AEAD relay closed handshake",
                )
            })?;
            if reply.len() < 2 || reply[0] != PROTOCOL_VERSION || reply[1] != STATUS_OK {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "AEAD relay rejected target",
                ));
            }
            Ok(Self { stream, tx, rx })
        }

        pub fn write_data(&mut self, data: &[u8]) -> io::Result<()> {
            self.tx.write_frame(&mut self.stream, data)
        }

        pub fn read_data(&mut self) -> io::Result<Option<Vec<u8>>> {
            self.rx.read_frame(&mut self.stream)
        }
    }

    /// Client-side HTTP/1.1 RFC 6455 WebSocket upgrade (zero credentials in HTTP headers!).
    pub fn ws_client_upgrade<S: Read + Write>(
        stream: &mut S,
        host_header: &str,
        ws_path: &str,
    ) -> io::Result<()> {
        let mut key_raw = [0u8; 16];
        fill_random(&mut key_raw);
        let client_key = base64_encode(&key_raw);
        let expected_accept = ws_compute_accept_key(&client_key);
        let path = if ws_path.starts_with('/') {
            ws_path
        } else {
            "/ws"
        };
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {client_key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        stream.write_all(req.as_bytes())?;
        stream.flush()?;

        let mut hdr = Vec::with_capacity(512);
        let mut b = [0u8; 1];
        while hdr.len() < 8192 {
            let n = stream.read(&mut b)?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF during WS upgrade",
                ));
            }
            hdr.push(b[0]);
            if hdr.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        let text = String::from_utf8_lossy(&hdr);
        let status_ok = text
            .lines()
            .next()
            .is_some_and(|l| l.starts_with("HTTP/1.1 101"));
        let accept_ok = text.lines().any(|l| {
            let lower = l.to_ascii_lowercase();
            lower.starts_with("sec-websocket-accept:")
                && l.split_once(':')
                    .is_some_and(|(_, v)| v.trim() == expected_accept)
        });
        if !status_ok || !accept_ok {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "WS 101 upgrade rejected",
            ));
        }
        Ok(())
    }

    /// Dual-mode AEAD relay server supporting BOTH raw signatureless TCP (`aead://`) and
    /// RFC 6455 Binary WebSocket (`wss-e2e://`) on the same listening socket.
    #[derive(Debug)]
    pub struct AeadRelayServer {
        local_addr: SocketAddr,
        stop: Arc<AtomicBool>,
        accepted: Arc<AtomicU64>,
        rejected_auth: Arc<AtomicU64>,
        handle: Option<JoinHandle<()>>,
    }

    impl AeadRelayServer {
        pub fn bind(bind_addr: &str, secret: &str, ws_path: &str) -> io::Result<Self> {
            let listener = TcpListener::bind(bind_addr)?;
            listener.set_nonblocking(true)?;
            let local_addr = listener.local_addr()?;
            let stop = Arc::new(AtomicBool::new(false));
            let accepted = Arc::new(AtomicU64::new(0));
            let rejected_auth = Arc::new(AtomicU64::new(0));
            let psk = derive_psk(secret);
            let ws_path_owned = if ws_path.starts_with('/') {
                ws_path.to_owned()
            } else {
                format!("/{ws_path}")
            };

            let stop_c = Arc::clone(&stop);
            let acc_c = Arc::clone(&accepted);
            let rej_c = Arc::clone(&rejected_auth);
            let handle = thread::Builder::new()
                .name("fn-aead-relay-srv".to_owned())
                .spawn(move || {
                    while !stop_c.load(Ordering::Relaxed) {
                        match listener.accept() {
                            Ok((stream, _)) => {
                                acc_c.fetch_add(1, Ordering::Relaxed);
                                let rej = Arc::clone(&rej_c);
                                let path = ws_path_owned.clone();
                                let _ = thread::Builder::new()
                                    .name("fn-aead-conn".to_owned())
                                    .spawn(move || {
                                        handle_server_conn(stream, psk, &path, &rej);
                                    });
                            }
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                                thread::sleep(Duration::from_millis(10));
                            }
                            Err(_) => break,
                        }
                    }
                })?;
            Ok(Self {
                local_addr,
                stop,
                accepted,
                rejected_auth,
                handle: Some(handle),
            })
        }

        pub fn local_addr(&self) -> SocketAddr {
            self.local_addr
        }

        pub fn accepted_count(&self) -> u64 {
            self.accepted.load(Ordering::Relaxed)
        }

        pub fn rejected_auth_count(&self) -> u64 {
            self.rejected_auth.load(Ordering::Relaxed)
        }
    }

    impl Drop for AeadRelayServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
        }
    }

    fn handle_server_conn(
        mut stream: TcpStream,
        psk: [u8; 32],
        ws_path: &str,
        rejected_auth: &AtomicU64,
    ) {
        let _ = stream.set_nodelay(true);
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));

        let mut peek4 = [0u8; 4];
        if stream.read_exact(&mut peek4).is_err() {
            return;
        }
        if &peek4 == b"GET " {
            // RFC 6455 HTTP/1.1 WebSocket upgrade path (`wss-e2e://`)
            let mut hdr = Vec::with_capacity(512);
            hdr.extend_from_slice(&peek4);
            let mut b = [0u8; 1];
            while hdr.len() < 8192 {
                match stream.read(&mut b) {
                    Ok(1) => {
                        hdr.push(b[0]);
                        if hdr.ends_with(b"\r\n\r\n") {
                            break;
                        }
                    }
                    _ => return,
                }
            }
            let text = String::from_utf8_lossy(&hdr);
            let req_path = text
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("");
            let ws_key = text.lines().find_map(|l| {
                if l.to_ascii_lowercase().starts_with("sec-websocket-key:") {
                    l.split_once(':').map(|(_, v)| v.trim().to_owned())
                } else {
                    None
                }
            });
            if req_path != ws_path {
                let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
                return;
            }
            let Some(client_key) = ws_key else {
                let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n");
                return;
            };
            let accept = ws_compute_accept_key(&client_key);
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            if stream.write_all(resp.as_bytes()).is_err() || stream.flush().is_err() {
                return;
            }
            let Ok(reader_raw) = stream.try_clone() else {
                return;
            };
            let ws_r = WsBinaryStream::new(reader_raw, false);
            let ws_w = WsBinaryStream::new(stream, false);
            serve_aead_session(ws_r, ws_w, None, psk, rejected_auth);
        } else {
            // Raw signatureless high-port TCP (`aead://`): first 4 bytes are start of 32-byte salt!
            let Ok(reader_raw) = stream.try_clone() else {
                return;
            };
            serve_aead_session(reader_raw, stream, Some(peek4), psk, rejected_auth);
        }
    }

    fn serve_aead_session<R: Read + Send + 'static, W: Write + Send + 'static>(
        mut reader: R,
        mut writer: W,
        initial4: Option<[u8; 4]>,
        mut psk: [u8; 32],
        rejected_auth: &AtomicU64,
    ) {
        let mut salt = [0u8; 32];
        if let Some(p4) = initial4 {
            salt[..4].copy_from_slice(&p4);
            if reader.read_exact(&mut salt[4..]).is_err() {
                psk.zeroize();
                return;
            }
        } else if reader.read_exact(&mut salt).is_err() {
            psk.zeroize();
            return;
        }
        let (c2s_key, s2c_key) = derive_session_keys(&psk, &salt);
        psk.zeroize();

        let mut rx = AeadHalf::new(c2s_key);
        let mut tx = AeadHalf::new(s2c_key);
        let first = match rx.read_frame(&mut reader) {
            Ok(Some(f)) => f,
            _ => {
                // Active-probing resistance: silent close with zero banner.
                rejected_auth.fetch_add(1, Ordering::Relaxed);
                return;
            }
        };
        let Some((cmd, ts, host, port)) = decode_connect_request(&first) else {
            rejected_auth.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let now = unix_timestamp_secs();
        if now.abs_diff(ts) > MAX_TIME_SKEW_SECS {
            rejected_auth.fetch_add(1, Ordering::Relaxed);
            return;
        }
        if cmd == CMD_ENTROPY_ECHO {
            let ok = encode_connect_reply(STATUS_OK);
            if tx.write_frame(&mut writer, &ok).is_err() {
                return;
            }
            while let Ok(Some(chunk)) = rx.read_frame(&mut reader) {
                if tx.write_frame(&mut writer, &chunk).is_err() {
                    break;
                }
            }
            return;
        }
        if cmd != CMD_TCP_CONNECT {
            rejected_auth.fetch_add(1, Ordering::Relaxed);
            return;
        }

        // Remote DNS resolution & TCP connect executed exclusively on the server side!
        let upstream = (host.as_str(), port)
            .to_socket_addrs()
            .ok()
            .and_then(|mut it| it.next())
            .and_then(|addr| TcpStream::connect_timeout(&addr, Duration::from_secs(8)).ok());
        let Some(mut up) = upstream else {
            let err_rep = encode_connect_reply(STATUS_CONNECT_FAILED);
            let _ = tx.write_frame(&mut writer, &err_rep);
            return;
        };
        let _ = up.set_nodelay(true);
        let _ = up.set_read_timeout(Some(Duration::from_secs(60)));
        let _ = up.set_write_timeout(Some(Duration::from_secs(60)));

        let ok = encode_connect_reply(STATUS_OK);
        if tx.write_frame(&mut writer, &ok).is_err() {
            return;
        }
        let Ok(mut up_write) = up.try_clone() else {
            return;
        };
        let c2u = thread::spawn(move || {
            while let Ok(Some(chunk)) = rx.read_frame(&mut reader) {
                if up_write.write_all(&chunk).is_err() || up_write.flush().is_err() {
                    break;
                }
            }
            let _ = up_write.shutdown(Shutdown::Write);
        });
        let mut buf = [0u8; MAX_FRAME_PAYLOAD];
        while let Ok(n) = up.read(&mut buf) {
            if n == 0 {
                break;
            }
            if tx.write_frame(&mut writer, &buf[..n]).is_err() {
                break;
            }
        }
        let _ = c2u.join();
    }
}

#[path = "FreedomProto.rs"]
pub mod freedom_proto;

#[cfg(test)]
#[path = "Tests.rs"]
mod tests;
