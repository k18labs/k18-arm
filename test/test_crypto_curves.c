#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "crypto.h"

static void unhex(uint8_t *out, const char *in, size_t n) {
    for (size_t i=0;i<n;i++) {
        unsigned x=0;
        assert(sscanf(in+2*i,"%2x",&x)==1);
        out[i]=(uint8_t)x;
    }
}

static void test_x25519_rfc7748(void) {
    uint8_t alice[32],bob[32],alice_pub[32],bob_pub[32],shared[32],got[32],base[32]={9};
    unhex(alice,"77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",32);
    unhex(bob,"5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",32);
    unhex(alice_pub,"8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",32);
    unhex(bob_pub,"de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",32);
    unhex(shared,"4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742",32);
    arm_x25519_public(got,alice);assert(memcmp(got,alice_pub,32)==0);
    arm_x25519_public(got,bob);assert(memcmp(got,bob_pub,32)==0);
    assert(arm_x25519(got,alice,bob_pub));assert(memcmp(got,shared,32)==0);
    assert(arm_x25519(got,bob,alice_pub));assert(memcmp(got,shared,32)==0);
    bob_pub[31]|=0x80;assert(arm_x25519(got,alice,bob_pub));assert(memcmp(got,shared,32)==0);
    assert(arm_x25519(got,alice,base));assert(memcmp(got,alice_pub,32)==0);
}

static void test_x25519_low_order_rejected(void) {
    uint8_t scalar[32]={7},point[32]={0},out[32];
    memset(out,0xa5,sizeof(out));assert(!arm_x25519(out,scalar,point));
    for(size_t i=0;i<sizeof(out);i++)assert(out[i]==0);
    point[0]=1;memset(out,0xa5,sizeof(out));assert(!arm_x25519(out,scalar,point));
    for(size_t i=0;i<sizeof(out);i++)assert(out[i]==0);
}

static void test_output_input_aliasing(void) {
    uint8_t alice[32],alice_pub[32],bob_pub[32],shared[32],area[96];
    unhex(alice,"77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",32);
    unhex(alice_pub,"8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",32);
    unhex(bob_pub,"de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",32);
    unhex(shared,"4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742",32);

    memcpy(area,alice,32);assert(arm_x25519(area,area,bob_pub));assert(memcmp(area,shared,32)==0);
    memcpy(area,bob_pub,32);assert(arm_x25519(area,alice,area));assert(memcmp(area,shared,32)==0);
    memcpy(area,alice,32);arm_x25519_public(area,area);assert(memcmp(area,alice_pub,32)==0);
    memcpy(area,alice,32);memcpy(area+32,bob_pub,32);
    assert(arm_x25519(area+8,area,area+32));assert(memcmp(area+8,shared,32)==0);

    /* P-256 signature output overlaps all three inputs. */
    static const uint8_t expected[64]={
        0x6b,0x17,0xd1,0xf2,0xe1,0x2c,0x42,0x47,0xf8,0xbc,0xe6,0xe5,0x63,0xa4,0x40,0xf2,
        0x77,0x03,0x7d,0x81,0x2d,0xeb,0x33,0xa0,0xf4,0xa1,0x39,0x45,0xd8,0x98,0xc2,0x96,
        0x6b,0x17,0xd1,0xf2,0xe1,0x2c,0x42,0x47,0xf8,0xbc,0xe6,0xe5,0x63,0xa4,0x40,0xf2,
        0x77,0x03,0x7d,0x81,0x2d,0xeb,0x33,0xa0,0xf4,0xa1,0x39,0x45,0xd8,0x98,0xc2,0x96};
    memset(area,0,sizeof(area));area[31]=1;area[63]=1;
    assert(arm_p256_sign(area+16,area,area+32,area+64));
    assert(memcmp(area+16,expected,sizeof(expected))==0);
}

static void test_p256_known_signature(void) {
    static const uint8_t expected[64]={
        0x6b,0x17,0xd1,0xf2,0xe1,0x2c,0x42,0x47,0xf8,0xbc,0xe6,0xe5,0x63,0xa4,0x40,0xf2,
        0x77,0x03,0x7d,0x81,0x2d,0xeb,0x33,0xa0,0xf4,0xa1,0x39,0x45,0xd8,0x98,0xc2,0x96,
        0x6b,0x17,0xd1,0xf2,0xe1,0x2c,0x42,0x47,0xf8,0xbc,0xe6,0xe5,0x63,0xa4,0x40,0xf2,
        0x77,0x03,0x7d,0x81,0x2d,0xeb,0x33,0xa0,0xf4,0xa1,0x39,0x45,0xd8,0x98,0xc2,0x96};
    uint8_t d[32]={0},k[32]={0},z[32]={0},sig[64];d[31]=1;k[31]=1;
    assert(arm_p256_sign(sig,d,k,z));assert(memcmp(sig,expected,sizeof(sig))==0);
    z[31]=1;assert(arm_p256_sign(sig,d,k,z));
    /* k=1,d=1 => r=x(G), s=z+r mod n. */
    uint8_t expected_s[32];memcpy(expected_s,expected,32);
    /* This vector is generated with independent integer arithmetic. */
    unhex(expected_s,"6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c297",32);
    assert(memcmp(sig,expected,32)==0);assert(memcmp(sig+32,expected_s,32)==0);

    /* Independent affine reference: d=1, k=2, z=0. */
    static const uint8_t sig_k2[64]={
        0x7c,0xf2,0x7b,0x18,0x8d,0x03,0x4f,0x7e,0x8a,0x52,0x38,0x03,0x04,0xb5,0x1a,0xc3,
        0xc0,0x89,0x69,0xe2,0x77,0xf2,0x1b,0x35,0xa6,0x0b,0x48,0xfc,0x47,0x66,0x99,0x78,
        0x3e,0x79,0x3d,0x8c,0x46,0x81,0xa7,0xbf,0x45,0x29,0x1c,0x01,0x82,0x5a,0x8d,0x61,
        0xe0,0x44,0xb4,0xf1,0x3b,0xf9,0x0d,0x9a,0xd3,0x05,0xa4,0x7e,0x23,0xb3,0x4c,0xbc};
    memset(k,0,sizeof(k));k[31]=2;memset(z,0,sizeof(z));
    assert(arm_p256_sign(sig,d,k,z));assert(memcmp(sig,sig_k2,sizeof(sig))==0);

    /* d=2, k=3, z=1 exercises a nontrivial scalar addition and inversion. */
    static const uint8_t sig_d2_k3_z1[64]={
        0x5e,0xcb,0xe4,0xd1,0xa6,0x33,0x0a,0x44,0xc8,0xf7,0xef,0x95,0x1d,0x4b,0xf1,0x65,
        0xe6,0xc6,0xb7,0x21,0xef,0xad,0xa9,0x85,0xfb,0x41,0x66,0x1b,0xc6,0xe7,0xfd,0x6c,
        0x3f,0x32,0x98,0x8b,0xc4,0x22,0x06,0xd8,0x85,0xfa,0x9f,0xb8,0xbe,0x32,0xa0,0xee,
        0x99,0xd9,0xcf,0x6b,0xf5,0x1e,0x71,0x03,0xfc,0xd6,0x44,0x12,0x84,0x9a,0xa8,0xf3};
    memset(d,0,sizeof(d));d[31]=2;memset(k,0,sizeof(k));k[31]=3;
    memset(z,0,sizeof(z));z[31]=1;
    assert(arm_p256_sign(sig,d,k,z));assert(memcmp(sig,sig_d2_k3_z1,sizeof(sig))==0);

    /* k=n-1 gives -G, so r=x(G) and s=-r for d=1,z=0. */
    static const uint8_t sig_k_nm1[64]={
        0x6b,0x17,0xd1,0xf2,0xe1,0x2c,0x42,0x47,0xf8,0xbc,0xe6,0xe5,0x63,0xa4,0x40,0xf2,
        0x77,0x03,0x7d,0x81,0x2d,0xeb,0x33,0xa0,0xf4,0xa1,0x39,0x45,0xd8,0x98,0xc2,0x96,
        0x94,0xe8,0x2e,0x0c,0x1e,0xd3,0xbd,0xb9,0x07,0x43,0x19,0x1a,0x9c,0x5b,0xbf,0x0d,
        0x45,0xe3,0x7d,0x2c,0x79,0x2c,0x6a,0xe3,0xff,0x18,0x91,0x7d,0x23,0xca,0x62,0xbb};
    unhex(k,"ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550",32);
    memset(d,0,sizeof(d));d[31]=1;memset(z,0,sizeof(z));
    assert(arm_p256_sign(sig,d,k,z));assert(memcmp(sig,sig_k_nm1,sizeof(sig))==0);
}

static void test_p256_invalid_scalars(void) {
    uint8_t d[32]={0},k[32]={0},z[32]={0},sig[64];
    static const char order[]="ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";
    memset(sig,0xa5,sizeof(sig));assert(!arm_p256_sign(sig,d,k,z));
    for(size_t i=0;i<sizeof(sig);i++)assert(sig[i]==0);
    d[31]=1;assert(!arm_p256_sign(sig,d,k,z));
    unhex(k,order,32);memset(sig,0xa5,sizeof(sig));assert(!arm_p256_sign(sig,d,k,z));
    for(size_t i=0;i<sizeof(sig);i++)assert(sig[i]==0);
    memset(k,0,sizeof(k));k[31]=1;unhex(d,order,32);memset(sig,0xa5,sizeof(sig));
    assert(!arm_p256_sign(sig,d,k,z));for(size_t i=0;i<sizeof(sig);i++)assert(sig[i]==0);
}

int main(void) {
    test_x25519_rfc7748();test_x25519_low_order_rejected();test_output_input_aliasing();
    test_p256_known_signature();test_p256_invalid_scalars();
    puts("X25519 and P-256 tests passed");return 0;
}
