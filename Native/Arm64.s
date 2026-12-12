// Freedom Network — AArch64 (ARM64) Assembly (NEON). Android primary architecture.
//
// Optimized NEON hot-path primitives:
// 1. freedom_ascii_lowercase(dst=x0, src=x1, len=x2)
//      Single-compare unsigned range test (`sub 'A'` + `cmhi 26`) with 2x unrolled 32B/iter ldp/stp.
// 2. freedom_csum_fold(buf=x0, len=x1, initial=x2) -> w0 (u16)
//      4x unrolled (64B/iter) multi-accumulator (v4..v7) RFC 1071 NEON sum without per-iter rev16;
//      single rev16 applied once after folding the LE sum to 16 bits.
// 3. freedom_csum_delta(old_check=w0, old_word=w1, new_word=w2) -> w0 (u16)
//      RFC 1624 incremental checksum update (inlined in Rust Core.rs; symbol kept for ABI parity).
// 4. freedom_scan_pattern(hay=x0, hay_len=x1, needle=x2, needle_len=x3) -> x0 (usize)
//      Dual-byte (`needle[0]` & `needle[len-1]`) NEON pre-filter with nibble bitmask
//      (`shrn` + `fmov` + `rbit` + `clz`) to jump directly to matching byte offsets.

.text
.globl freedom_ascii_lowercase
.p2align 4
freedom_ascii_lowercase:
    cbz     x2, 2f
    movi    v1.16b, #0x41              // 'A'
    movi    v2.16b, #26                // 'Z' - 'A' + 1
    movi    v3.16b, #0x20
    mov     x3, #0                     // index
1:
    cmp     x2, #32
    blo     10f
    add     x4, x1, x3
    ldp     q0, q6, [x4]               // load 32 bytes
    sub     v4.16b, v0.16b, v1.16b     // b0 - 'A'
    sub     v5.16b, v6.16b, v1.16b     // b1 - 'A'
    cmhi    v4.16b, v2.16b, v4.16b     // 26 > (b0 - 'A')
    cmhi    v5.16b, v2.16b, v5.16b     // 26 > (b1 - 'A')
    and     v4.16b, v4.16b, v3.16b     // & 0x20
    and     v5.16b, v5.16b, v3.16b     // & 0x20
    add     v0.16b, v0.16b, v4.16b
    add     v6.16b, v6.16b, v5.16b
    add     x4, x0, x3
    stp     q0, q6, [x4]               // store 32 bytes
    add     x3, x3, #32
    sub     x2, x2, #32
    b       1b
10:
    cmp     x2, #16
    blo     3f
    ldr     q0, [x1, x3]               // load 16 bytes
    sub     v4.16b, v0.16b, v1.16b     // b - 'A'
    cmhi    v4.16b, v2.16b, v4.16b     // 26 > (b - 'A')
    and     v4.16b, v4.16b, v3.16b     // & 0x20
    add     v0.16b, v0.16b, v4.16b
    str     q0, [x0, x3]
    add     x3, x3, #16
    sub     x2, x2, #16
3:
    cbz     x2, 2f
4:
    ldrb    w4, [x1, x3]
    sub     w5, w4, #0x41              // b - 'A'
    cmp     w5, #25
    bhi     5f                         // unsigned > 25 -> not a letter
    add     w4, w4, #0x20
5:
    strb    w4, [x0, x3]
    add     x3, x3, #1
    sub     x2, x2, #1
    cbnz    x2, 4b
2:
    ret

.globl freedom_csum_fold
.p2align 4
freedom_csum_fold:
    mov     x3, x2                     // 64-bit accumulator = initial (BE order)
    cbz     x1, 14f
    movi    v4.4s, #0                  // 4 independent 32-bit lane accumulators (LE u16 sum)
    movi    v5.4s, #0
    movi    v6.4s, #0
    movi    v7.4s, #0
    mov     x4, #0                     // offset
11:
    cmp     x1, #64
    blo     16f
    add     x5, x0, x4
    ldp     q0, q1, [x5]               // bytes 0..31 (no rev16 inside loop!)
    ldp     q2, q3, [x5, #32]          // bytes 32..63
    uadalp  v4.4s, v0.8h
    uadalp  v5.4s, v1.8h
    uadalp  v6.4s, v2.8h
    uadalp  v7.4s, v3.8h
    add     x4, x4, #64
    sub     x1, x1, #64
    b       11b
16:
    cmp     x1, #16
    blo     12f
    ldr     q0, [x0, x4]
    uadalp  v4.4s, v0.8h
    add     x4, x4, #16
    sub     x1, x1, #16
    b       16b
12:
    uaddlv  d4, v4.4s                  // sum each 4x u32 accumulator into 64-bit (no 32-bit wrap)
    uaddlv  d5, v5.4s
    uaddlv  d6, v6.4s
    uaddlv  d7, v7.4s
    fmov    x5, d4
    fmov    x6, d5
    add     x5, x5, x6
    fmov    x6, d6
    add     x5, x5, x6
    fmov    x6, d7
    add     x5, x5, x6
    // Fold LE vector sum strictly to <= 0xffff, then single rev16 -> exact BE 16-bit sum
    lsr     x6, x5, #32
    and     x5, x5, #0xffffffff
    add     x5, x5, x6
    lsr     x6, x5, #16
    and     x5, x5, #0xffff
    add     x5, x5, x6
    lsr     x6, x5, #16
    and     x5, x5, #0xffff
    add     x5, x5, x6
    lsr     x6, x5, #16
    and     x5, x5, #0xffff
    add     x5, x5, x6                 // strictly <= 0xffff (even if previous sum was 0x1_ffff)
    rev16   w5, w5                     // single byte-swap outside loop
    and     w5, w5, #0xffff
    add     x3, x3, x5
    add     x5, x0, x4                 // pointer to remaining tail bytes
13:
    cmp     x1, #2
    blo     15f
    ldrb    w6, [x5], #1
    ldrb    w7, [x5], #1
    orr     w6, w7, w6, lsl #8
    add     x3, x3, x6
    sub     x1, x1, #2
    b       13b
15:
    cbz     x1, 14f
    ldrb    w6, [x5]
    lsl     w6, w6, #8
    add     x3, x3, x6
14:
    lsr     x6, x3, #32
    and     x3, x3, #0xffffffff
    add     x3, x3, x6                 // max 0x1_fffffffe (33 bits)
    lsr     x6, x3, #16
    and     x3, x3, #0xffff
    add     x3, x3, x6                 // max 0x2_fffe (18 bits)
    lsr     x6, x3, #16
    and     w0, w3, #0xffff
    add     w0, w0, w6                 // max 0x1_0001 (17 bits)
    lsr     w6, w0, #16
    and     w0, w0, #0xffff
    add     w0, w0, w6                 // max 0xffff (strictly <= 0xffff)
    ret

.globl freedom_csum_delta
.p2align 4
freedom_csum_delta:
    mvn     w0, w0
    and     w0, w0, #0xffff
    mvn     w1, w1
    and     w1, w1, #0xffff
    and     w2, w2, #0xffff
    add     w0, w0, w1
    add     w0, w0, w2
    lsr     w3, w0, #16
    and     w0, w0, #0xffff
    add     w0, w0, w3
    lsr     w3, w0, #16
    add     w0, w0, w3
    mvn     w0, w0
    and     w0, w0, #0xffff
    ret

.globl freedom_scan_pattern
.p2align 4
freedom_scan_pattern:
    cbz     x3, 28f
    cmp     x3, x1
    bhi     29f
    sub     x4, x1, x3                 // max_pos = hay_len - needle_len
    sub     x12, x3, #1                // last_idx = needle_len - 1
    ldrb    w5, [x2]                   // needle[0]
    ldrb    w7, [x2, x12]              // needle[len - 1]
    dup     v1.16b, w5                 // broadcast needle[0]
    dup     v2.16b, w7                 // broadcast needle[len - 1]
    mov     x6, #0                     // pos = 0
21:
    cmp     x6, x4
    bhi     29f
    sub     x7, x4, x6
    cmp     x7, #15
    blo     25f
    add     x8, x0, x6
    ldr     q0, [x8]                   // hay[pos .. pos+16]
    ldr     q3, [x8, x12]              // hay[pos+last .. pos+last+16]
    cmeq    v0.16b, v0.16b, v1.16b     // first-byte match mask
    cmeq    v3.16b, v3.16b, v2.16b     // last-byte match mask
    and     v0.16b, v0.16b, v3.16b     // dual-byte pre-filter
    shrn    v0.8b, v0.8h, #4           // 16 bytes -> 16 x 4-bit nibbles in d0
    fmov    x7, d0
    cbz     x7, 22f
23:
    rbit    x9, x7                     // reverse bits to locate lowest set nibble
    clz     x9, x9                     // bit_pos = 4 * lane_idx (0, 4, ..., 60)
    mov     x11, #0xf
    lsl     x11, x11, x9
    bic     x7, x7, x11                // clear matched nibble
    lsr     x10, x9, #2                // lane_idx in 0..15
    add     x10, x6, x10               // cand = pos + lane_idx
    cmp     x10, x4
    bhi     29f
    cmp     x3, #2                     // if needle_len <= 2, first & last already matched!
    bls     32f
    add     x8, x0, x10                // &hay[cand]
    mov     x11, #1                    // k = 1 .. last_idx - 1
24:
    cmp     x11, x12
    bhs     32f
    ldrb    w9, [x8, x11]
    ldrb    w5, [x2, x11]
    cmp     w9, w5
    bne     26f
    add     x11, x11, #1
    b       24b
26:
    cbnz    x7, 23b
22:
    add     x6, x6, #16
    b       21b
25:
    cmp     x6, x4
    bhi     29f
    mov     x7, #0
30:
    cmp     x7, x3
    bhs     27f
    add     x8, x0, x6
    ldrb    w9, [x8, x7]
    ldrb    w10, [x2, x7]
    cmp     w9, w10
    bne     31f
    add     x7, x7, #1
    b       30b
31:
    add     x6, x6, #1
    b       25b
32:
    mov     x0, x10
    ret
27:
    mov     x0, x6
    ret
28:
    mov     x0, #0
    ret
29:
    mov     x0, x1
    ret
