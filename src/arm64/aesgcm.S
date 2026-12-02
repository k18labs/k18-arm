/* AES-128 block encryption and a 64x64 carry-less product for GCM. */
.arch armv8-a+crypto
.text
.p2align 2
.global arm_aes128_encrypt_block_hw
.type arm_aes128_encrypt_block_hw, %function
arm_aes128_encrypt_block_hw:
    ld1     {v0.16b}, [x1]
    ld1     {v1.16b}, [x2], #16
    eor     v0.16b, v0.16b, v1.16b
    movi    v2.16b, #0
    .rept 9
    aese    v0.16b, v2.16b
    aesmc   v0.16b, v0.16b
    ld1     {v1.16b}, [x2], #16
    eor     v0.16b, v0.16b, v1.16b
    .endr
    aese    v0.16b, v2.16b
    ld1     {v1.16b}, [x2]
    eor     v0.16b, v0.16b, v1.16b
    st1     {v0.16b}, [x0]
    movi    v0.16b, #0
    movi    v1.16b, #0
    movi    v2.16b, #0
    ret
.size arm_aes128_encrypt_block_hw, .-arm_aes128_encrypt_block_hw

.p2align 2
.global arm_pmull_64
.type arm_pmull_64, %function
arm_pmull_64:
    fmov    d0, x0
    fmov    d1, x1
    pmull   v0.1q, v0.1d, v1.1d
    str     q0, [x2]
    movi    v0.16b, #0
    movi    v1.16b, #0
    ret
.size arm_pmull_64, .-arm_pmull_64

.section .note.GNU-stack,"",%progbits
