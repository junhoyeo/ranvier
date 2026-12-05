# SPDX-License-Identifier: AGPL-3.0-or-later
    # SP1 6.10 RV64 guest: memcmp with an aligned 8-byte equality fast path.
    # a0/a1 are pointers, a2 is the byte length; only caller-saved a-registers
    # are clobbered. All word loads are aligned and contained in the range.
    # The unrolled byte loop checks addresses in order and preserves the first
    # unsigned-byte difference; the remaining tail is compared byte by byte.
    # a2 is an unsigned usize; bltu checks the word-loop bound without a signed
    # conversion. As with libc, both ranges must be valid for the entire length.
    .section .text.memcmp,"ax",@progbits
    .p2align 2
    .globl memcmp
    .type memcmp,@function
memcmp:
    beqz a2, .Lequal
    xor a3, a0, a1
    andi a3, a3, 7
    bnez a3, .Lbytes
.Lalign:
    andi a3, a0, 7
    beqz a3, .Lwords
    lbu a3, 0(a0)
    lbu a4, 0(a1)
    bne a3, a4, .Ldiff
    addi a0, a0, 1
    addi a1, a1, 1
    addi a2, a2, -1
    bnez a2, .Lalign
    j .Lequal
.Lwords:
    li a3, 8
    bltu a2, a3, .Lbytes
    ld a3, 0(a0)
    ld a4, 0(a1)
    bne a3, a4, .Lbytes
    addi a0, a0, 8
    addi a1, a1, 8
    addi a2, a2, -8
    j .Lwords
.Lbytes:
    li a3, 8
    bltu a2, a3, .Lbyte_tail
    lbu a3, 0(a0)
    lbu a4, 0(a1)
    bne a3, a4, .Ldiff
    lbu a3, 1(a0)
    lbu a4, 1(a1)
    bne a3, a4, .Ldiff
    lbu a3, 2(a0)
    lbu a4, 2(a1)
    bne a3, a4, .Ldiff
    lbu a3, 3(a0)
    lbu a4, 3(a1)
    bne a3, a4, .Ldiff
    lbu a3, 4(a0)
    lbu a4, 4(a1)
    bne a3, a4, .Ldiff
    lbu a3, 5(a0)
    lbu a4, 5(a1)
    bne a3, a4, .Ldiff
    lbu a3, 6(a0)
    lbu a4, 6(a1)
    bne a3, a4, .Ldiff
    lbu a3, 7(a0)
    lbu a4, 7(a1)
    bne a3, a4, .Ldiff
    addi a0, a0, 8
    addi a1, a1, 8
    addi a2, a2, -8
    j .Lbytes
.Lbyte_tail:
    beqz a2, .Lequal
    lbu a3, 0(a0)
    lbu a4, 0(a1)
    bne a3, a4, .Ldiff
    addi a0, a0, 1
    addi a1, a1, 1
    addi a2, a2, -1
    j .Lbyte_tail
.Ldiff:
    sub a0, a3, a4
    ret
.Lequal:
    li a0, 0
    ret
    .size memcmp, .-memcmp
