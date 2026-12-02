#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "crypto.h"

static size_t unhex(uint8_t *out, const char *in) {
    size_t n = 0;
    while (in[0] && in[1]) {
        unsigned v = 0;
        assert(sscanf(in, "%2x", &v) == 1);
        out[n++] = (uint8_t)v;
        in += 2;
    }
    assert(!*in);
    return n;
}

static void check_vector(const char *key_hex, const char *nonce_hex,
                         const char *aad_hex, const char *plain_hex,
                         const char *cipher_hex, const char *tag_hex) {
    uint8_t key[16], nonce[12], aad[128], plain[256], want[256], tag[16], want_tag[16], out[256];
    size_t aad_len=unhex(aad,aad_hex), plain_len=unhex(plain,plain_hex);
    assert(unhex(key,key_hex)==sizeof(key));
    assert(unhex(nonce,nonce_hex)==sizeof(nonce));
    assert(unhex(want,cipher_hex)==plain_len);
    assert(unhex(want_tag,tag_hex)==sizeof(want_tag));
    assert(arm_aes128_gcm_seal(out,tag,key,nonce,aad,aad_len,plain,plain_len));
    assert(!memcmp(out,want,plain_len));
    if (memcmp(tag,want_tag,sizeof(tag))) {
        fprintf(stderr, "tag got=");for(size_t i=0;i<sizeof(tag);++i)fprintf(stderr,"%02x",tag[i]);
        fprintf(stderr," want=");for(size_t i=0;i<sizeof(want_tag);++i)fprintf(stderr,"%02x",want_tag[i]);
        fputc('\n',stderr);
    }
    assert(!memcmp(tag,want_tag,sizeof(tag)));
    memset(out,0xa5,sizeof(out));
    assert(arm_aes128_gcm_open(out,key,nonce,aad,aad_len,want,plain_len,want_tag));
    assert(!memcmp(out,plain,plain_len));
}

static void test_nist_empty_and_block(void) {
    check_vector("00000000000000000000000000000000",
                 "000000000000000000000000", "", "",
                 "", "58e2fccefa7e3061367f1d57a4e7455a");
    check_vector("00000000000000000000000000000000",
                 "000000000000000000000000", "",
                 "00000000000000000000000000000000",
                 "0388dace60b6a392f328c2b971b2fe78",
                 "ab6e47d42cec13bdf53a67b21257bddf");
}

static void test_aes_block_helper_and_overlap(void) {
    uint8_t key[16], input[16], expected[16], out[16], buf[40], key_in_place[16];
    assert(unhex(key,"000102030405060708090a0b0c0d0e0f")==sizeof(key));
    assert(unhex(input,"00112233445566778899aabbccddeeff")==sizeof(input));
    assert(unhex(expected,"69c4e0d86a7b0430d8cdb78070b4c55a")==sizeof(expected));
    assert(arm_aes128_encrypt_block(out,key,input));
    assert(!memcmp(out,expected,sizeof(out)));
    memcpy(buf+4,input,sizeof(input));
    assert(arm_aes128_encrypt_block(buf+2,key,buf+4));
    assert(!memcmp(buf+2,expected,sizeof(expected)));
    memcpy(buf,input,sizeof(input));
    assert(arm_aes128_encrypt_block(buf,key,buf));
    assert(!memcmp(buf,expected,sizeof(expected)));
    memcpy(key_in_place,key,sizeof(key));
    assert(arm_aes128_encrypt_block(key_in_place,key_in_place,input));
    assert(!memcmp(key_in_place,expected,sizeof(expected)));
    assert(!arm_aes128_encrypt_block(NULL,key,input));
    assert(!arm_aes128_encrypt_block(out,NULL,input));
    assert(!arm_aes128_encrypt_block(out,key,NULL));
}

static void test_nist_aad_and_partial_block(void) {
    check_vector("feffe9928665731c6d6a8f9467308308",
                 "cafebabefacedbaddecaf888",
                 "feedfacedeadbeeffeedfacedeadbeefabaddad2",
                 "d9313225f88406e5a55909c5aff5269a"
                 "86a7a9531534f7da2e4c303d8a318a72"
                 "1c3c0c95956809532fcf0e2449a6b525"
                 "b16aedf5aa0de657ba637b39",
                 "42831ec2217774244b7221b784d0d49c"
                 "e3aa212f2c02a4e035c17e2329aca12e"
                 "21d514b25466931c7d8f6a5aac84aa05"
                 "1ba30b396a0aac973d58e091",
                 "5bc94fbc3221a5db94fae95ae7121a47");
}

static void test_in_place_and_bad_tag(void) {
    uint8_t key[16]={0},nonce[12]={0},plain[16]={0},tag[16],bad[16],want[16],out[16];
    assert(unhex(want,"0388dace60b6a392f328c2b971b2fe78")==sizeof(want));
    assert(arm_aes128_gcm_seal(plain,tag,key,nonce,NULL,0,plain,sizeof(plain)));
    assert(!memcmp(plain,want,sizeof(want)));
    memcpy(bad,tag,sizeof(bad));bad[7]^=1;
    memset(out,0xa5,sizeof(out));
    assert(!arm_aes128_gcm_open(out,key,nonce,NULL,0,plain,sizeof(plain),bad));
    for(size_t i=0;i<sizeof(out);i++)assert(out[i]==0);
    assert(arm_aes128_gcm_open(plain,key,nonce,NULL,0,plain,sizeof(plain),tag));
    for(size_t i=0;i<sizeof(plain);i++)assert(plain[i]==0);
}

static void test_block_boundaries(void) {
    static const char *vectors[] = {
        "03435c41d8a22bf4b5cc99aa9a033efb7c",
        "0389d8cd64b3a595fb21c8b27dbff0cab00f39552732f1c2134f2cd3989b1b",
        "0389d8cd64b3a595fb21c8b27dbff07718736d329d3057763d43c08c9ec50644",
        "0389d8cd64b3a595fb21c8b27dbff077e7fb5fc52344c39ed218fd9ab6d9ed3d0e",
        "0389d8cd64b3a595fb21c8b27dbff077e784b8b85d5e4f34efe493e48896df915affa258ee4ba82c58b9b379d7a77e",
        "0389d8cd64b3a595fb21c8b27dbff077e784b8b85d5e4f34efe493e48896dfff3b34e602933bd4c1dfb420a0f5e37e24",
        "0389d8cd64b3a595fb21c8b27dbff077e784b8b85d5e4f34efe493e48896dfff0066fcbfd5fcdf6eb9ba8b508f93e43f49"
    };
    static const size_t lengths[]={1,15,16,17,31,32,33};
    uint8_t key[16]={0},nonce[12]={0},aad[5]={1,2,3,4,5};
    uint8_t plain[33],cipher[33],tag[16],expected[49],opened[33];
    for(size_t i=0;i<sizeof(plain);i++)plain[i]=(uint8_t)i;
    for(size_t v=0;v<sizeof(lengths)/sizeof(lengths[0]);v++) {
        size_t n=lengths[v];
        assert(unhex(expected,vectors[v])==n+16);
        assert(arm_aes128_gcm_seal(cipher,tag,key,nonce,aad,sizeof(aad),plain,n));
        assert(!memcmp(cipher,expected,n));
        assert(!memcmp(tag,expected+n,sizeof(tag)));
        assert(arm_aes128_gcm_open(opened,key,nonce,aad,sizeof(aad),cipher,n,tag));
        assert(!memcmp(opened,plain,n));
    }
}

static void test_reject_invalid_arguments(void) {
    uint8_t key[16]={0},nonce[12]={0},tag[16]={0},out[4]={0};
    assert(!arm_aes128_gcm_seal(NULL,tag,key,nonce,NULL,0,NULL,0));
    assert(!arm_aes128_gcm_seal(out,NULL,key,nonce,NULL,0,NULL,0));
    assert(!arm_aes128_gcm_seal(out,tag,NULL,nonce,NULL,0,NULL,0));
    assert(!arm_aes128_gcm_seal(out,tag,key,NULL,NULL,0,NULL,0));
    assert(!arm_aes128_gcm_seal(out,tag,key,nonce,NULL,1,NULL,0));
    assert(!arm_aes128_gcm_seal(out,tag,key,nonce,NULL,0,NULL,1));
    assert(!arm_aes128_gcm_open(NULL,key,nonce,NULL,0,NULL,0,tag));
    assert(!arm_aes128_gcm_open(out,NULL,nonce,NULL,0,NULL,0,tag));
    assert(!arm_aes128_gcm_open(out,key,NULL,NULL,0,NULL,0,tag));
    assert(!arm_aes128_gcm_open(out,key,nonce,NULL,1,NULL,0,tag));
    assert(!arm_aes128_gcm_open(out,key,nonce,NULL,0,NULL,1,tag));
    assert(!arm_aes128_gcm_open(out,key,nonce,NULL,0,NULL,0,NULL));
}

static void test_overlap_contract(void) {
    uint8_t key[16]={0},nonce[12]={0},tag[16]={0},buf[40],before[40],aad[4]={1,2,3,4};
    for(size_t i=0;i<sizeof(buf);i++)buf[i]=(uint8_t)i;
    memcpy(before,buf,sizeof(buf));
    assert(!arm_aes128_gcm_seal(buf+1,tag,key,nonce,NULL,0,buf,16));
    assert(!memcmp(buf,before,sizeof(buf)));
    assert(!arm_aes128_gcm_open(buf+1,key,nonce,NULL,0,buf,16,tag));
    assert(!memcmp(buf,before,sizeof(buf)));
    assert(!arm_aes128_gcm_seal(buf,tag,key,nonce,buf,4,buf+8,16));
    assert(!memcmp(buf,before,sizeof(buf)));
    assert(!arm_aes128_gcm_open(buf+8,key,nonce,aad,sizeof(aad),buf,16,tag));
    assert(!memcmp(buf,before,sizeof(buf)));
}

int main(void) {
    test_aes_block_helper_and_overlap();
    test_nist_empty_and_block();
    test_nist_aad_and_partial_block();
    test_block_boundaries();
    test_in_place_and_bad_tag();
    test_reject_invalid_arguments();
    test_overlap_contract();
    puts("AES-128-GCM NIST and bounds tests passed");
    return 0;
}
