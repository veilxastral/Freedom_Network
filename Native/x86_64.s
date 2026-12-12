// Freedom Network — x86_64 Assembly (SSE2), AT&T syntax, System V AMD64 calling convention.
//
// Win64-friendly SSE2/GPR hot-path primitives (strictly uses ONLY %xmm0..%xmm5 — never
// touches Win64 callee-saved %xmm6..%xmm15 — eliminating XMM spill/restore overhead):
// 1. freedom_ascii_lowercase(dst=%rdi, src=%rsi, len=%rdx)
//      Single-compare range test (`psubb 0xC1` + `pcmpgtb 0x9A`) using only %xmm0..%xmm5.
// 2. freedom_csum_fold(buf=%rdi, len=%rsi, initial=%rdx) -> %eax (u16)
//      4x unrolled (64B/iter) 64-bit `adcq` chain without per-iteration byte-swap;
//      single `rolw $8` at the end (zero XMM register usage).
// 3. freedom_csum_delta(old_check=%edi, old_word=%esi, new_word=%edx) -> %eax (u16)
//      RFC 1624 incremental checksum update (inlined in Rust Core.rs; symbol kept for ABI parity).
// 4. freedom_scan_pattern(hay=%rdi, hay_len=%rsi, needle=%rdx, needle_len=%rcx) -> %rax (usize)
//      Dual-byte (`needle[0]` & `needle[len-1]`) SSE2 pre-filter (`pcmpeqb` + `pand` + `pmovmskb`
//      + `bsf`) with zero GPR<->XMM domain-crossing and zero %xmm6..%xmm15 usage.

.text
.globl freedom_ascii_lowercase
.p2align 4
freedom_ascii_lowercase:
    test    %rdx, %rdx
    je      .Ldpi_done
    movdqa  .Ldpi_cC1(%rip), %xmm3      // ('A' + 0x80) mod 256 = 0xC1
    movdqa  .Ldpi_c9A(%rip), %xmm4      // (26 - 128) = 0x9A (-102 signed)
    movdqa  .Ldpi_c20(%rip), %xmm5      // 0x20
    xor     %rax, %rax                  // index
    mov     %rdx, %rcx                  // remaining
.Ldpi_chunk:
    cmp     $16, %rcx
    jb      .Ldpi_tail
    movdqu  (%rsi,%rax), %xmm0          // b
    movdqa  %xmm0, %xmm1
    psubb   %xmm3, %xmm1                // t = b - ('A' + 128): 'A'..'Z' -> -128..-103
    movdqa  %xmm4, %xmm2                // -102
    pcmpgtb %xmm1, %xmm2                // -102 > t  iff  b in 'A'..'Z'
    pand    %xmm5, %xmm2                // delta = mask & 0x20
    paddb   %xmm2, %xmm0                // b += delta
    movdqu  %xmm0, (%rdi,%rax)
    add     $16, %rax
    sub     $16, %rcx
    jmp     .Ldpi_chunk
.Ldpi_tail:
    test    %rcx, %rcx
    je      .Ldpi_done
.Ldpi_byte:
    movzbl  (%rsi,%rax), %r8d
    mov     %r8d, %r9d
    sub     $0x41, %r9d                 // b - 'A'
    cmp     $25, %r9d
    ja      .Ldpi_store                 // unsigned > 25 -> not a letter
    add     $0x20, %r8d
.Ldpi_store:
    mov     %r8b, (%rdi,%rax)
    inc     %rax
    dec     %rcx
    jnz     .Ldpi_byte
.Ldpi_done:
    ret

.globl freedom_csum_fold
.p2align 4
freedom_csum_fold:
    mov     %rdx, %rax                  // 64-bit accumulator = initial (BE order)
    test    %rsi, %rsi
    je      .Lcsum_fold64
    xor     %r8, %r8                    // 64-bit LE one's-complement accumulator
    xor     %rcx, %rcx                  // byte offset
.Lcsum_u64x8:
    cmp     $64, %rsi
    jb      .Lcsum_u64
    addq    (%rdi,%rcx), %r8            // 64B/iter native LE carry chain (zero loop bswap!)
    adcq    8(%rdi,%rcx), %r8
    adcq    16(%rdi,%rcx), %r8
    adcq    24(%rdi,%rcx), %r8
    adcq    32(%rdi,%rcx), %r8
    adcq    40(%rdi,%rcx), %r8
    adcq    48(%rdi,%rcx), %r8
    adcq    56(%rdi,%rcx), %r8
    adcq    $0, %r8
    add     $64, %rcx
    sub     $64, %rsi
    jmp     .Lcsum_u64x8
.Lcsum_u64:
    cmp     $8, %rsi
    jb      .Lcsum_le_fold
    addq    (%rdi,%rcx), %r8
    adcq    $0, %r8
    add     $8, %rcx
    sub     $8, %rsi
    jmp     .Lcsum_u64
.Lcsum_le_fold:
    // Fold 64-bit LE sum to 16 bits, then single rolw $8 -> exact BE 16-bit sum
    mov     %r8, %r9
    shr     $32, %r9
    mov     %r8d, %r8d
    add     %r9, %r8
    mov     %r8, %r9
    shr     $16, %r9
    and     $0xffff, %r8d
    add     %r9d, %r8d
    mov     %r8d, %r9d
    shr     $16, %r9d
    and     $0xffff, %r8d
    add     %r9d, %r8d
    mov     %r8d, %r9d
    shr     $16, %r9d
    and     $0xffff, %r8d
    add     %r9d, %r8d
    rolw    $8, %r8w                    // single byte-swap outside loop
    movzwl  %r8w, %r8d
    add     %r8, %rax
.Lcsum_words:
    cmp     $2, %rsi
    jb      .Lcsum_odd
    movzbl  (%rdi,%rcx), %r8d
    movzbl  1(%rdi,%rcx), %r9d
    shl     $8, %r8d
    or      %r9d, %r8d
    add     %r8, %rax
    add     $2, %rcx
    sub     $2, %rsi
    jmp     .Lcsum_words
.Lcsum_odd:
    test    %rsi, %rsi
    je      .Lcsum_fold64
    movzbl  (%rdi,%rcx), %r8d
    shl     $8, %r8d
    add     %r8, %rax
.Lcsum_fold64:
    mov     %rax, %r8
    shr     $32, %r8
    mov     %eax, %eax                  // zero-extend lower 32 bits into %rax
    add     %r8, %rax                   // max 0x1_fffffffe (33 bits)
    mov     %rax, %r8
    shr     $16, %r8                    // max 0x1_ffff
    and     $0xffff, %eax               // max 0xffff (zero-extended)
    add     %r8d, %eax                  // max 0x2_fffe
    mov     %eax, %r8d
    shr     $16, %r8d                   // max 2
    and     $0xffff, %eax
    add     %r8d, %eax                  // max 0x1_0001
    mov     %eax, %r8d
    shr     $16, %r8d                   // 0 or 1
    and     $0xffff, %eax
    add     %r8d, %eax                  // max 0xffff
    ret

.globl freedom_csum_delta
.p2align 4
freedom_csum_delta:
    movzwl  %di, %eax
    not     %eax
    and     $0xffff, %eax
    movzwl  %si, %ecx
    not     %ecx
    and     $0xffff, %ecx
    movzwl  %dx, %r8d
    add     %ecx, %eax
    add     %r8d, %eax
    mov     %eax, %ecx
    shr     $16, %ecx
    and     $0xffff, %eax
    add     %ecx, %eax
    mov     %eax, %ecx
    shr     $16, %ecx
    add     %cx, %ax
    not     %ax
    movzwl  %ax, %eax
    ret

.globl freedom_scan_pattern
.p2align 4
freedom_scan_pattern:
    test    %rcx, %rcx
    je      .Lscan_zero
    cmp     %rsi, %rcx
    ja      .Lscan_not_found_orig
    mov     %rsi, %r8
    sub     %rcx, %r8                   // max_pos = hay_len - needle_len (hay_len == %r8 + %rcx)
    lea     -1(%rcx), %r11              // last_idx = needle_len - 1
    movzbl  (%rdx), %eax                // needle[0]
    movd    %eax, %xmm4
    punpcklbw %xmm4, %xmm4
    punpcklwd %xmm4, %xmm4
    pshufd  $0, %xmm4, %xmm4            // broadcast needle[0]
    movzbl  (%rdx,%r11), %eax           // needle[len - 1]
    movd    %eax, %xmm5
    punpcklbw %xmm5, %xmm5
    punpcklwd %xmm5, %xmm5
    pshufd  $0, %xmm5, %xmm5            // broadcast needle[len - 1]
    xor     %r9, %r9                    // pos = 0
.Lscan_vec_loop:
    cmp     %r8, %r9
    ja      .Lscan_not_found
    mov     %r8, %r10
    sub     %r9, %r10
    cmp     $15, %r10
    jb      .Lscan_scalar_loop
    lea     (%rdi,%r9), %rax            // &hay[pos]
    movdqu  (%rax), %xmm0               // hay[pos .. pos+16]
    lea     -1(%rcx), %rsi              // last_idx
    movdqu  (%rax,%rsi), %xmm1          // hay[pos+last .. pos+last+16]
    pcmpeqb %xmm4, %xmm0                // match needle[0]
    pcmpeqb %xmm5, %xmm1                // match needle[len - 1]
    pand    %xmm1, %xmm0                // dual-byte pre-filter
    pmovmskb %xmm0, %r10d
    test    %r10d, %r10d
    je      .Lscan_vec_next
.Lscan_mask_bits:
    bsf     %r10d, %eax                 // lowest set bit index in 0..15
    lea     (%r9,%rax), %r11            // candidate offset = pos + bit_idx
    cmp     %r8, %r11
    ja      .Lscan_not_found
    lea     -1(%r10d), %eax
    and     %eax, %r10d                 // clear lowest set bit in %r10d (stays in GPR!)
    cmp     $2, %rcx                    // needle_len <= 2 already matched both bytes
    jbe     .Lscan_vec_hit_off
    lea     (%rdi,%r11), %r11           // &hay[cand]
    mov     $1, %rax                    // k = 1 .. needle_len - 2
    lea     -1(%rcx), %rsi              // limit = needle_len - 1 (already matched)
.Lscan_cmp_vec:
    cmp     %rsi, %rax
    jae     .Lscan_vec_hit
    movzbl  (%r11,%rax), %esi           // scratch byte in %esi (no XMM transfer!)
    cmpb    (%rdx,%rax), %sil
    jne     .Lscan_cmp_miss
    lea     -1(%rcx), %rsi
    inc     %rax
    jmp     .Lscan_cmp_vec
.Lscan_cmp_miss:
    test    %r10d, %r10d
    jne     .Lscan_mask_bits
.Lscan_vec_next:
    add     $16, %r9
    jmp     .Lscan_vec_loop
.Lscan_vec_hit:
    sub     %rdi, %r11
.Lscan_vec_hit_off:
    mov     %r11, %rax
    ret
.Lscan_scalar_loop:
    cmp     %r8, %r9
    ja      .Lscan_not_found
    xor     %r11, %r11
.Lscan_scalar_inner:
    cmp     %rcx, %r11
    jae     .Lscan_found_r9
    lea     (%r9,%r11), %r10
    movzbl  (%rdi,%r10), %eax
    cmpb    (%rdx,%r11), %al
    jne     .Lscan_scalar_next
    inc     %r11
    jmp     .Lscan_scalar_inner
.Lscan_scalar_next:
    inc     %r9
    jmp     .Lscan_scalar_loop
.Lscan_found_r9:
    mov     %r9, %rax
    ret
.Lscan_zero:
    xor     %rax, %rax
    ret
.Lscan_not_found:
    lea     (%r8,%rcx), %rax            // restore hay_len = max_pos + needle_len
    ret
.Lscan_not_found_orig:
    mov     %rsi, %rax
    ret

.p2align 4
.Ldpi_cC1: .byte 0xC1,0xC1,0xC1,0xC1,0xC1,0xC1,0xC1,0xC1,0xC1,0xC1,0xC1,0xC1,0xC1,0xC1,0xC1,0xC1
.Ldpi_c9A: .byte 0x9A,0x9A,0x9A,0x9A,0x9A,0x9A,0x9A,0x9A,0x9A,0x9A,0x9A,0x9A,0x9A,0x9A,0x9A,0x9A
.Ldpi_c20: .byte 0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20
