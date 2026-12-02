#include "crypto.h"

/* Freestanding memory ABI supplied by the kernel's bounded byte routines. */
void *memcpy(void *dst,const void *src,size_t len);
void *memset(void *dst,int value,size_t len);

static void secure_clear(void *p,size_t n) {
    volatile uint8_t *v=(volatile uint8_t *)p;
    while(n--)*v++=0;
}

/*
 * Fixed-schedule curve primitives for the small freestanding ARM build.
 * The field multipliers use bit-serial double-and-add instead of tables. It
 * is deliberately simple to audit and has fixed control flow; it is slower
 * than the eventual AArch64 assembly implementation.
 */

/* ---------- X25519 over 2^255 - 19, radix 2^51 ---------- */
typedef struct { uint64_t v[5]; } fe25519;
static const uint64_t FE_MASK=(UINT64_C(1)<<51)-1;

static void fe_reduce(fe25519 *r) {
    for(unsigned pass=0;pass<3;pass++) {
        for(unsigned i=0;i<4;i++) {
            uint64_t c=r->v[i]>>51;
            r->v[i]&=FE_MASK;
            r->v[i+1]+=c;
        }
        uint64_t c=r->v[4]>>51;
        r->v[4]&=FE_MASK;
        r->v[0]+=c*19;
    }
}

static void fe_add(fe25519 *out,const fe25519 *a,const fe25519 *b) {
    fe25519 t;
    for(unsigned i=0;i<5;i++)t.v[i]=a->v[i]+b->v[i];
    fe_reduce(&t);*out=t;secure_clear(&t,sizeof(t));
}

static void fe_sub(fe25519 *out,const fe25519 *a,const fe25519 *b) {
    fe25519 t;
    t.v[0]=a->v[0]+2*FE_MASK-36-b->v[0];
    for(unsigned i=1;i<5;i++)t.v[i]=a->v[i]+2*FE_MASK-b->v[i];
    fe_reduce(&t);*out=t;secure_clear(&t,sizeof(t));
}

static void fe_cmov(fe25519 *out,const fe25519 *a,const fe25519 *b,uint64_t choose_b) {
    uint64_t m=UINT64_C(0)-choose_b;
    for(unsigned i=0;i<5;i++)out->v[i]=(a->v[i]&~m)|(b->v[i]&m);
}

static void fe_mul(fe25519 *out,const fe25519 *a,const fe25519 *b) {
    fe25519 acc={{0,0,0,0,0}},cur=*a,tmp;
    for(unsigned i=0;i<255;i++) {
        fe_add(&tmp,&acc,&cur);
        uint64_t bit=(b->v[i/51]>>(i%51))&1;
        fe_cmov(&acc,&acc,&tmp,bit);
        fe_add(&cur,&cur,&cur);
    }
    *out=acc;secure_clear(&acc,sizeof(acc));secure_clear(&cur,sizeof(cur));secure_clear(&tmp,sizeof(tmp));
}

static void fe_mul_small(fe25519 *out,const fe25519 *a,uint32_t k) {
    fe25519 acc={{0,0,0,0,0}},cur=*a,tmp;
    for(unsigned i=0;i<32;i++) {
        fe_add(&tmp,&acc,&cur);
        uint64_t bit=(k>>i)&1;
        fe_cmov(&acc,&acc,&tmp,bit);
        fe_add(&cur,&cur,&cur);
    }
    *out=acc;secure_clear(&acc,sizeof(acc));secure_clear(&cur,sizeof(cur));secure_clear(&tmp,sizeof(tmp));
}

static void fe_inv(fe25519 *out,const fe25519 *a) {
    fe25519 r={{1,0,0,0,0}};
    /* p-2 = 2^255-21 = 0x7fff...ffeb; exponent bits are public. */
    for(int i=254;i>=0;i--) {
        fe_mul(&r,&r,&r);
        unsigned bit=(i>=8)?1u:((0xebu>>(unsigned)i)&1u);
        if(bit)fe_mul(&r,&r,a);
    }
    *out=r;secure_clear(&r,sizeof(r));
}

static void fe_frombytes(fe25519 *out,const uint8_t in[32]) {
    fe25519 r={{0,0,0,0,0}};
    for(unsigned i=0;i<255;i++) {
        uint64_t bit=(in[i/8]>>(i%8))&1u;
        r.v[i/51]|=bit<<(i%51);
    }
    *out=r;
}

static void fe_tobytes(uint8_t out[32],const fe25519 *in) {
    fe25519 h=*in,d;
    fe_reduce(&h);
    static const uint64_t p[5]={FE_MASK-18,FE_MASK,FE_MASK,FE_MASK,FE_MASK};
    uint64_t borrow=0;
    for(unsigned i=0;i<5;i++) {
        uint64_t sub=p[i]+borrow;
        d.v[i]=(h.v[i]-sub)&FE_MASK;
        borrow=(uint64_t)(h.v[i]<sub);
    }
    fe_cmov(&h,&h,&d,borrow^1u);
    memset(out,0,32);
    for(unsigned i=0;i<255;i++)
        out[i/8]|=(uint8_t)(((h.v[i/51]>>(i%51))&1u)<<(i%8));
    secure_clear(&h,sizeof(h));secure_clear(&d,sizeof(d));
}

static void fe_cswap(fe25519 *a,fe25519 *b,uint64_t swap) {
    uint64_t m=UINT64_C(0)-swap;
    for(unsigned i=0;i<5;i++) {
        uint64_t x=m&(a->v[i]^b->v[i]);
        a->v[i]^=x;b->v[i]^=x;
    }
}

bool arm_x25519(uint8_t shared[32],const uint8_t scalar[32],const uint8_t point[32]) {
    if(!shared)return false;
    if(!scalar||!point){memset(shared,0,32);return false;}
    uint8_t k[32],u[32];memcpy(k,scalar,32);memcpy(u,point,32);
    memset(shared,0,32);
    k[0]&=248;k[31]&=127;k[31]|=64;u[31]&=127;
    fe25519 x1,x2={{1,0,0,0,0}},z2={{0,0,0,0,0}},x3,z3={{1,0,0,0,0}};
    fe_frombytes(&x1,u);x3=x1;
    uint64_t swap=0;
    for(int t=254;t>=0;t--) {
        uint64_t kt=(k[(unsigned)t/8]>>((unsigned)t&7))&1u;
        swap^=kt;fe_cswap(&x2,&x3,swap);fe_cswap(&z2,&z3,swap);swap=kt;
        fe25519 a,aa,b,bb,e,c,d,da,cb,tmp0,tmp1;
        fe_add(&a,&x2,&z2);fe_mul(&aa,&a,&a);
        fe_sub(&b,&x2,&z2);fe_mul(&bb,&b,&b);fe_sub(&e,&aa,&bb);
        fe_add(&c,&x3,&z3);fe_sub(&d,&x3,&z3);
        fe_mul(&da,&d,&a);fe_mul(&cb,&c,&b);
        fe_add(&tmp0,&da,&cb);fe_mul(&x3,&tmp0,&tmp0);
        fe_sub(&tmp0,&da,&cb);fe_mul(&tmp0,&tmp0,&tmp0);fe_mul(&z3,&x1,&tmp0);
        fe_mul(&x2,&aa,&bb);fe_mul_small(&tmp0,&e,121665);fe_add(&tmp1,&aa,&tmp0);fe_mul(&z2,&e,&tmp1);
        secure_clear(&a,sizeof(a));secure_clear(&aa,sizeof(aa));secure_clear(&b,sizeof(b));secure_clear(&bb,sizeof(bb));
        secure_clear(&e,sizeof(e));secure_clear(&c,sizeof(c));secure_clear(&d,sizeof(d));secure_clear(&da,sizeof(da));
        secure_clear(&cb,sizeof(cb));secure_clear(&tmp0,sizeof(tmp0));secure_clear(&tmp1,sizeof(tmp1));
    }
    fe_cswap(&x2,&x3,swap);fe_cswap(&z2,&z3,swap);
    fe25519 zi,result;fe_inv(&zi,&z2);fe_mul(&result,&x2,&zi);
    fe_tobytes(shared,&result);
    secure_clear(k,sizeof(k));secure_clear(u,sizeof(u));
    uint8_t nz=0;for(unsigned i=0;i<32;i++)nz|=shared[i];
    secure_clear(&x1,sizeof(x1));secure_clear(&x2,sizeof(x2));secure_clear(&z2,sizeof(z2));
    secure_clear(&x3,sizeof(x3));secure_clear(&z3,sizeof(z3));secure_clear(&zi,sizeof(zi));secure_clear(&result,sizeof(result));
    return nz!=0;
}

void arm_x25519_public(uint8_t public_key[32],const uint8_t scalar[32]) {
    static const uint8_t base[32]={9};
    if(!public_key)return;
    (void)arm_x25519(public_key,scalar,base);
}

/* ---------- P-256 deterministic ECDSA primitive ---------- */
typedef struct { uint64_t v[4]; } u256;
typedef struct { u256 x,y,z; } jacobian;
__extension__ typedef unsigned __int128 u128;

static const u256 FP={{UINT64_C(0xffffffffffffffff),UINT64_C(0x00000000ffffffff),0,UINT64_C(0xffffffff00000001)}};
static const u256 FN={{UINT64_C(0xf3b9cac2fc632551),UINT64_C(0xbce6faada7179e84),UINT64_C(0xffffffffffffffff),UINT64_C(0xffffffff00000000)}};
static const u256 GX={{UINT64_C(0xf4a13945d898c296),UINT64_C(0x77037d812deb33a0),UINT64_C(0xf8bce6e563a440f2),UINT64_C(0x6b17d1f2e12c4247)}};
static const u256 GY={{UINT64_C(0xcbb6406837bf51f5),UINT64_C(0x2bce33576b315ece),UINT64_C(0x8ee7eb4a7c0f9e16),UINT64_C(0x4fe342e2fe1a7f9b)}};
static const u256 ONE={{1,0,0,0}};

static uint64_t u256_zero(const u256 *a) {
    uint64_t x=a->v[0]|a->v[1]|a->v[2]|a->v[3];
    return ((x|(UINT64_C(0)-x))>>63)^1u;
}

static uint64_t u256_lt(const u256 *a,const u256 *b) {
    uint64_t borrow=0;
    for(unsigned i=0;i<4;i++) {
        uint64_t sub=b->v[i]+borrow;
        uint64_t overflow=(uint64_t)(sub<b->v[i]);
        borrow=overflow|(uint64_t)(a->v[i]<sub);
    }
    return borrow;
}

static uint64_t u256_sub_raw(u256 *r,const u256 *a,const u256 *b) {
    uint64_t borrow=0;
    for(unsigned i=0;i<4;i++) {
        uint64_t sub=b->v[i]+borrow;
        uint64_t ov=(uint64_t)(sub<b->v[i]);
        r->v[i]=a->v[i]-sub;borrow=ov|(uint64_t)(a->v[i]<sub);
    }
    return borrow;
}

static void u256_select(u256 *r,const u256 *a,const u256 *b,uint64_t choose_b) {
    uint64_t m=UINT64_C(0)-choose_b;
    for(unsigned i=0;i<4;i++)r->v[i]=(a->v[i]&~m)|(b->v[i]&m);
}

static void mod_add(u256 *r,const u256 *a,const u256 *b,const u256 *m) {
    u256 s,d;uint64_t carry=0,borrow=0;
    for(unsigned i=0;i<4;i++) {
        u128 t=(u128)a->v[i]+b->v[i]+carry;s.v[i]=(uint64_t)t;carry=(uint64_t)(t>>64);
    }
    for(unsigned i=0;i<4;i++) {
        uint64_t sub=m->v[i]+borrow;
        uint64_t ov=(uint64_t)(sub<m->v[i]);
        d.v[i]=s.v[i]-sub;borrow=ov|(uint64_t)(s.v[i]<sub);
    }
    u256_select(r,&s,&d,carry|(borrow^1u));secure_clear(&s,sizeof(s));secure_clear(&d,sizeof(d));
}

static void mod_sub(u256 *r,const u256 *a,const u256 *b,const u256 *m) {
    u256 d,plus;uint64_t borrow=0,carry=0;
    for(unsigned i=0;i<4;i++) {
        uint64_t sub=b->v[i]+borrow;
        uint64_t ov=(uint64_t)(sub<b->v[i]);
        d.v[i]=a->v[i]-sub;borrow=ov|(uint64_t)(a->v[i]<sub);
    }
    uint64_t mask=UINT64_C(0)-borrow;
    for(unsigned i=0;i<4;i++) {
        u128 t=(u128)d.v[i]+(m->v[i]&mask)+carry;
        plus.v[i]=(uint64_t)t;carry=(uint64_t)(t>>64);
    }
    *r=plus;secure_clear(&d,sizeof(d));secure_clear(&plus,sizeof(plus));
}

static void mod_mul(u256 *r,const u256 *a,const u256 *b,const u256 *m) {
    u256 acc={{0,0,0,0}},cur=*a,tmp;
    for(unsigned i=0;i<256;i++) {
        mod_add(&tmp,&acc,&cur,m);
        uint64_t bit=(b->v[i/64]>>(i&63))&1u;
        u256_select(&acc,&acc,&tmp,bit);
        mod_add(&cur,&cur,&cur,m);
    }
    *r=acc;secure_clear(&acc,sizeof(acc));secure_clear(&cur,sizeof(cur));secure_clear(&tmp,sizeof(tmp));
}

static void mod_pow(u256 *r,const u256 *a,const u256 *e,const u256 *m) {
    u256 acc=ONE,tmp;
    for(int i=255;i>=0;i--) {
        mod_mul(&acc,&acc,&acc,m);
        uint64_t bit=(e->v[(unsigned)i/64]>>((unsigned)i&63))&1u;
        mod_mul(&tmp,&acc,a,m);u256_select(&acc,&acc,&tmp,bit);
    }
    *r=acc;secure_clear(&acc,sizeof(acc));secure_clear(&tmp,sizeof(tmp));
}

static void mod_inverse(u256 *r,const u256 *a,const u256 *m) {
    u256 two={{2,0,0,0}},e;
    mod_sub(&e,m,&two,m);mod_pow(r,a,&e,m);secure_clear(&e,sizeof(e));
}

static void u256_from_be(u256 *r,const uint8_t in[32]) {
    for(unsigned i=0;i<4;i++) {
        uint64_t v=0;
        for(unsigned j=0;j<8;j++)v=(v<<8)|in[24-8*i+j];
        r->v[i]=v;
    }
}

static void u256_to_be(uint8_t out[32],const u256 *a) {
    for(unsigned i=0;i<4;i++)for(unsigned j=0;j<8;j++)
        out[24-8*i+j]=(uint8_t)(a->v[i]>>(56-8*j));
}

static void point_select(jacobian *r,const jacobian *a,const jacobian *b,uint64_t choose_b) {
    u256_select(&r->x,&a->x,&b->x,choose_b);
    u256_select(&r->y,&a->y,&b->y,choose_b);
    u256_select(&r->z,&a->z,&b->z,choose_b);
}

static void point_infinity(jacobian *r) {
    memset(r,0,sizeof(*r));r->y=ONE;
}

static void point_double(jacobian *r,const jacobian *p) {
    u256 delta,gamma,beta,alpha,t0,t1,x,y,z,small;
    mod_mul(&delta,&p->z,&p->z,&FP);
    mod_mul(&gamma,&p->y,&p->y,&FP);
    mod_mul(&beta,&p->x,&gamma,&FP);
    mod_sub(&t0,&p->x,&delta,&FP);mod_add(&t1,&p->x,&delta,&FP);
    mod_mul(&alpha,&t0,&t1,&FP);mod_add(&t0,&alpha,&alpha,&FP);mod_add(&alpha,&t0,&alpha,&FP);
    mod_mul(&x,&alpha,&alpha,&FP);
    mod_add(&small,&beta,&beta,&FP);mod_add(&small,&small,&small,&FP);mod_add(&small,&small,&small,&FP);
    mod_sub(&x,&x,&small,&FP);
    mod_add(&t0,&p->y,&p->z,&FP);mod_mul(&z,&t0,&t0,&FP);
    mod_sub(&z,&z,&gamma,&FP);mod_sub(&z,&z,&delta,&FP);
    mod_mul(&t0,&gamma,&gamma,&FP);mod_add(&t1,&t0,&t0,&FP);mod_add(&t1,&t1,&t1,&FP);mod_add(&t1,&t1,&t1,&FP);
    mod_add(&small,&beta,&beta,&FP);mod_add(&small,&small,&small,&FP);
    mod_sub(&t0,&small,&x,&FP);mod_mul(&y,&alpha,&t0,&FP);mod_sub(&y,&y,&t1,&FP);
    r->x=x;r->y=y;r->z=z;
    secure_clear(&delta,sizeof(delta));secure_clear(&gamma,sizeof(gamma));secure_clear(&beta,sizeof(beta));
    secure_clear(&alpha,sizeof(alpha));secure_clear(&t0,sizeof(t0));secure_clear(&t1,sizeof(t1));
    secure_clear(&x,sizeof(x));secure_clear(&y,sizeof(y));secure_clear(&z,sizeof(z));secure_clear(&small,sizeof(small));
}

static void point_add(jacobian *r,const jacobian *p,const jacobian *q) {
    u256 z1z1,z2z2,u1,u2,s1,s2,h,rr,i,j,v,x,y,z,t0,t1;
    mod_mul(&z1z1,&p->z,&p->z,&FP);mod_mul(&z2z2,&q->z,&q->z,&FP);
    mod_mul(&u1,&p->x,&z2z2,&FP);mod_mul(&u2,&q->x,&z1z1,&FP);
    mod_mul(&t0,&q->z,&z2z2,&FP);mod_mul(&s1,&p->y,&t0,&FP);
    mod_mul(&t0,&p->z,&z1z1,&FP);mod_mul(&s2,&q->y,&t0,&FP);
    mod_sub(&h,&u2,&u1,&FP);mod_sub(&rr,&s2,&s1,&FP);
    mod_add(&i,&h,&h,&FP);mod_mul(&i,&i,&i,&FP);mod_mul(&j,&h,&i,&FP);
    mod_add(&rr,&rr,&rr,&FP);mod_mul(&v,&u1,&i,&FP);mod_mul(&x,&rr,&rr,&FP);
    mod_sub(&x,&x,&j,&FP);mod_add(&t0,&v,&v,&FP);mod_sub(&x,&x,&t0,&FP);
    mod_sub(&t0,&v,&x,&FP);mod_mul(&y,&rr,&t0,&FP);mod_mul(&t1,&s1,&j,&FP);
    mod_add(&t1,&t1,&t1,&FP);mod_sub(&y,&y,&t1,&FP);
    mod_add(&t0,&p->z,&q->z,&FP);mod_mul(&z,&t0,&t0,&FP);
    mod_sub(&z,&z,&z1z1,&FP);mod_sub(&z,&z,&z2z2,&FP);mod_mul(&z,&z,&h,&FP);
    jacobian general={x,y,z},doubled,infinity,chosen;
    point_double(&doubled,p);point_infinity(&infinity);
    uint64_t hzero=u256_zero(&h),rzero=u256_zero(&rr);
    point_select(&chosen,&general,&doubled,hzero&rzero);
    point_select(&chosen,&chosen,&infinity,hzero&(rzero^1u));
    uint64_t pinf=u256_zero(&p->z),qinf=u256_zero(&q->z);
    point_select(&chosen,&chosen,q,pinf);
    point_select(r,&chosen,p,qinf);
    secure_clear(&z1z1,sizeof(z1z1));secure_clear(&z2z2,sizeof(z2z2));secure_clear(&u1,sizeof(u1));
    secure_clear(&u2,sizeof(u2));secure_clear(&s1,sizeof(s1));secure_clear(&s2,sizeof(s2));secure_clear(&h,sizeof(h));
    secure_clear(&rr,sizeof(rr));secure_clear(&i,sizeof(i));secure_clear(&j,sizeof(j));secure_clear(&v,sizeof(v));
    secure_clear(&x,sizeof(x));secure_clear(&y,sizeof(y));secure_clear(&z,sizeof(z));secure_clear(&t0,sizeof(t0));
    secure_clear(&t1,sizeof(t1));secure_clear(&general,sizeof(general));secure_clear(&doubled,sizeof(doubled));
    secure_clear(&infinity,sizeof(infinity));secure_clear(&chosen,sizeof(chosen));
}

static void point_mul_base(jacobian *r,const u256 *scalar) {
    jacobian acc;point_infinity(&acc);
    const jacobian base={GX,GY,ONE};
    for(int i=255;i>=0;i--) {
        jacobian doubled,sum,selected;
        point_double(&doubled,&acc);point_add(&sum,&doubled,&base);
        uint64_t bit=(scalar->v[(unsigned)i/64]>>((unsigned)i&63))&1u;
        point_select(&selected,&doubled,&sum,bit);acc=selected;
        secure_clear(&doubled,sizeof(doubled));secure_clear(&sum,sizeof(sum));secure_clear(&selected,sizeof(selected));
    }
    *r=acc;secure_clear(&acc,sizeof(acc));
}

static bool point_x_affine(u256 *x,const jacobian *p) {
    u256 zi,zi2;mod_inverse(&zi,&p->z,&FP);mod_mul(&zi2,&zi,&zi,&FP);
    mod_mul(x,&p->x,&zi2,&FP);uint64_t valid=u256_zero(&p->z)^1u;
    secure_clear(&zi,sizeof(zi));secure_clear(&zi2,sizeof(zi2));return valid!=0;
}

bool arm_p256_sign(uint8_t signature[64],const uint8_t private_key[32],
                   const uint8_t nonce[32],const uint8_t digest[32]) {
    if(!signature)return false;
    if(!private_key||!nonce||!digest){memset(signature,0,64);return false;}
    uint8_t private_copy[32],nonce_copy[32],digest_copy[32];
    memcpy(private_copy,private_key,32);memcpy(nonce_copy,nonce,32);memcpy(digest_copy,digest,32);
    memset(signature,0,64);
    u256 d,k,z,r,s,tmp,kinv,x,work,d_safe,k_safe,r_safe,s_safe; jacobian point; uint64_t point_valid;
    u256_from_be(&d,private_copy);u256_from_be(&k,nonce_copy);u256_from_be(&z,digest_copy);
    uint64_t d_valid=(u256_zero(&d)^1u)&u256_lt(&d,&FN);
    uint64_t k_valid=(u256_zero(&k)^1u)&u256_lt(&k,&FN);
    u256_select(&d_safe,&ONE,&d,d_valid);u256_select(&k_safe,&ONE,&k,k_valid);
    uint64_t z_borrow=u256_sub_raw(&work,&z,&FN);u256_select(&z,&work,&z,z_borrow);
    point_mul_base(&point,&k_safe);point_valid=(uint64_t)point_x_affine(&x,&point);
    uint64_t x_borrow=u256_sub_raw(&work,&x,&FN);u256_select(&r,&work,&x,x_borrow);
    uint64_t r_valid=u256_zero(&r)^1u;u256_select(&r_safe,&ONE,&r,r_valid);
    mod_mul(&tmp,&r_safe,&d_safe,&FN);mod_add(&tmp,&tmp,&z,&FN);
    mod_inverse(&kinv,&k_safe,&FN);mod_mul(&s,&kinv,&tmp,&FN);
    uint64_t s_valid=u256_zero(&s)^1u;u256_select(&s_safe,&ONE,&s,s_valid);
    u256_to_be(signature,&r_safe);u256_to_be(signature+32,&s_safe);
    uint64_t valid=d_valid&k_valid&point_valid&r_valid&s_valid;
    uint8_t mask=(uint8_t)(0u-(uint8_t)valid);
    for(unsigned i=0;i<64;i++)signature[i]&=mask;
    secure_clear(&d,sizeof(d));secure_clear(&k,sizeof(k));secure_clear(&z,sizeof(z));secure_clear(&r,sizeof(r));
    secure_clear(&s,sizeof(s));secure_clear(&tmp,sizeof(tmp));secure_clear(&kinv,sizeof(kinv));secure_clear(&x,sizeof(x));
    secure_clear(&work,sizeof(work));secure_clear(&d_safe,sizeof(d_safe));secure_clear(&k_safe,sizeof(k_safe));
    secure_clear(&r_safe,sizeof(r_safe));secure_clear(&s_safe,sizeof(s_safe));secure_clear(&point,sizeof(point));
    secure_clear(private_copy,sizeof(private_copy));secure_clear(nonce_copy,sizeof(nonce_copy));
    secure_clear(digest_copy,sizeof(digest_copy));
    return valid!=0;
}
