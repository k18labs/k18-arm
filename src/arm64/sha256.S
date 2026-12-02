.text
.arch armv8-a+crypto
.align 4

/* SHA-256 block transform. x0 = eight-word chaining state, x1 = 64-byte block. */
.macro sha256_rounds ev, rc, schedule=
    mov v26.16b, v24.16b
    .ifeq \ev
        add v23.4s, v\schedule\().4s, \rc\().4s
        sha256h q24, q25, v22.4s
        sha256h2 q25, q26, v22.4s
    .else
        .ifnb \schedule
            add v22.4s, v\schedule\().4s, \rc\().4s
        .endif
        sha256h q24, q25, v23.4s
        sha256h2 q25, q26, v23.4s
    .endif
.endm

.macro sha256_update ev, rc, s0, s1, s2, s3
    sha256su0 v\s0\().4s, v\s1\().4s
    sha256_rounds \ev, \rc, \s1
    sha256su1 v\s0\().4s, v\s2\().4s, v\s3\().4s
.endm

.global arm_sha256_compress_sha2
.type arm_sha256_compress_sha2, %function
arm_sha256_compress_sha2:
    /* AAPCS64 requires the low 64 bits of v8-v15 to survive a call. */
    sub sp, sp, #96
    stp d8, d9, [sp, #32]
    stp d10, d11, [sp, #48]
    stp d12, d13, [sp, #64]
    stp d14, d15, [sp, #80]
    ld1 {v20.4s, v21.4s}, [x0]
    stp q20, q21, [sp]
    mov v24.16b, v20.16b
    mov v25.16b, v21.16b

    adr x2, .Lsha256_k
    ld1 {v0.4s-v3.4s}, [x2], #64
    ld1 {v4.4s-v7.4s}, [x2], #64
    ld1 {v8.4s-v11.4s}, [x2], #64
    ld1 {v12.4s-v15.4s}, [x2]

    ld1 {v16.4s-v19.4s}, [x1]
    rev32 v16.16b, v16.16b
    rev32 v17.16b, v17.16b
    rev32 v18.16b, v18.16b
    rev32 v19.16b, v19.16b

    add v22.4s, v16.4s, v0.4s
    sha256_update 0, v1, 16, 17, 18, 19
    sha256_update 1, v2, 17, 18, 19, 16
    sha256_update 0, v3, 18, 19, 16, 17
    sha256_update 1, v4, 19, 16, 17, 18
    sha256_update 0, v5, 16, 17, 18, 19
    sha256_update 1, v6, 17, 18, 19, 16
    sha256_update 0, v7, 18, 19, 16, 17
    sha256_update 1, v8, 19, 16, 17, 18
    sha256_update 0, v9, 16, 17, 18, 19
    sha256_update 1, v10, 17, 18, 19, 16
    sha256_update 0, v11, 18, 19, 16, 17
    sha256_update 1, v12, 19, 16, 17, 18
    sha256_rounds 0, v13, 17
    sha256_rounds 1, v14, 18
    sha256_rounds 0, v15, 19
    sha256_rounds 1, v15

    ldp q20, q21, [sp]
    add v24.4s, v24.4s, v20.4s
    add v25.4s, v25.4s, v21.4s
    st1 {v24.4s, v25.4s}, [x0]
    ldp d8, d9, [sp, #32]
    ldp d10, d11, [sp, #48]
    ldp d12, d13, [sp, #64]
    ldp d14, d15, [sp, #80]
    add sp, sp, #96
    ret
.size arm_sha256_compress_sha2, .-arm_sha256_compress_sha2

.section .rodata,"a"
.align 4
.Lsha256_k:
    .word 0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5
    .word 0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5
    .word 0xd807aa98,0x12835b01,0x243185be,0x550c7dc3
    .word 0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174
    .word 0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc
    .word 0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da
    .word 0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7
    .word 0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967
    .word 0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13
    .word 0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85
    .word 0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3
    .word 0xd192e819,0xd6990624,0xf40e3585,0x106aa070
    .word 0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5
    .word 0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3
    .word 0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208
    .word 0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
