#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "platform.h"

enum { BEGIN_NODE=1, END_NODE=2, PROP=3, NOP=4, END=9, MAGIC=0xd00dfeed,
       HEADER=40, DEPTH_MAX=16 };
struct node {
    const uint8_t *name;
    size_t name_len;
    uint32_t ac, sc, parent_ac, parent_sc;
    uint32_t ranges_bytes;
    uint64_t reg_base, reg_size;
    bool reg, bad_width, memory, cpu, virtio, uart, enabled, okay, has_status, has_ranges;
};
static uint32_t be32(const uint8_t *p) { return (uint32_t)p[0]<<24|(uint32_t)p[1]<<16|(uint32_t)p[2]<<8|p[3]; }
static void zero(void *p,size_t n) { uint8_t *b=p; while(n--)*b++=0; }
static uint64_t read_cells(const uint8_t *p, uint32_t n) {
    uint64_t v=0; for (uint32_t i=0;i<n;i++) v=(v<<32)|be32(p+4*i); return v;
}
static bool bounds(size_t o,size_t n,size_t lim) { return o<=lim && n<=lim-o; }
static size_t cstr(const uint8_t *p,size_t n) { for(size_t i=0;i<n;i++) if(!p[i]) return i+1; return 0; }
static bool eq(const uint8_t *p,size_t n,const char *s) {
    size_t z=0;while(s[z])z++;
    if(n!=z&&n!=z+1)return false;
    for(size_t i=0;i<z;i++)if(p[i]!=(uint8_t)s[i])return false;
    return n==z||p[z]==0;
}
static bool has_compat(const uint8_t *p,size_t n,const char *s) {
    while(n) { size_t z=cstr(p,n); if(!z)return false; if(eq(p,z-1,s))return true; p+=z;n-=z; } return false;
}
static bool add_range(struct platform *o,uint64_t b,uint64_t s) {
    if(!s || b>UINT64_MAX-s || o->ram_count==PLATFORM_MAX_RANGES)return false;
    o->ram[o->ram_count++]=(struct platform_range){b,s}; return true;
}
static bool add_device(struct platform *o,uint64_t b,uint64_t s) {
    if(!s || b>UINT64_MAX-s || o->device_count==PLATFORM_MAX_DEVICES)return false;
    o->devices[o->device_count++]=(struct platform_device){b,s,0}; return true;
}

bool fdt_init(const void *data,size_t bytes,struct platform *out) {
    if(!data||!out||bytes<HEADER)return false;
    const uint8_t *b=data;
    uint32_t total=be32(b+4),so=be32(b+8),stro=be32(b+12),rsv=be32(b+16),ver=be32(b+20),last=be32(b+24),strn=be32(b+32),sn=be32(b+36);
    if(be32(b)!=MAGIC || total>bytes || total<HEADER || ver<17 || last>17 || last>ver ||
       so<HEADER || stro<HEADER || (so&3) || (stro&3) || (rsv&7) ||
       !bounds(so,sn,total)||!bounds(stro,strn,total)||rsv>=total) return false;
    /* The reservation map must terminate inside the complete blob. */
    size_t rp=rsv; bool terminated=false;
    while(bounds(rp,16,total)) { uint64_t a=read_cells(b+rp,2), n=read_cells(b+rp+8,2); rp+=16; if(!a&&!n){terminated=true;break;} if(a>UINT64_MAX-n)return false; }
    if(!terminated)return false;
    zero(out,sizeof(*out));
    struct node stack[DEPTH_MAX]; size_t depth=0,cur=so,end=so+sn; bool root=false,ended=false;
    while(bounds(cur,4,end)) {
        uint32_t t=be32(b+cur);cur+=4;
        if(t==NOP)continue;
        if(t==BEGIN_NODE) {
            size_t z=cstr(b+cur,end-cur); if(!z||depth==DEPTH_MAX||(!depth&&(root||z!=1)))return false;
            struct node n={0}; n.name=b+cur;n.name_len=z-1;n.enabled=true;
            if(depth) { n.parent_ac=stack[depth-1].ac; n.parent_sc=stack[depth-1].sc; n.ac=n.parent_ac;n.sc=n.parent_sc; }
            else { n.ac=2;n.sc=1;n.parent_ac=2;n.parent_sc=1;root=true; }
            size_t step=(z+3)&~(size_t)3; if(!bounds(cur,step,end))return false;cur+=step;stack[depth++]=n;continue;
        }
        if(t==END_NODE) {
            if(!depth)return false;
            struct node n=stack[--depth];
            if(n.enabled&&n.bad_width&&(n.memory||n.uart||n.virtio))return false;
            if(n.has_ranges&&n.ranges_bytes) {
                uint32_t cells=n.parent_ac+n.ac+n.sc;
                if(!n.parent_ac||n.parent_ac>4||!n.ac||n.ac>4||n.sc>2||!cells||n.ranges_bytes%(4*cells))return false;
            }
            if(n.enabled&&n.reg) {
                if(n.memory&&!add_range(out,n.reg_base,n.reg_size))return false;
                if(n.uart && !out->uart) out->uart=n.reg_base;
                if(n.virtio&&!add_device(out,n.reg_base,n.reg_size))return false;
            }
            if(n.enabled&&n.cpu&&out->cpu_count<PLATFORM_MAX_CPUS) {
                /* reg is a single address cell tuple for CPU nodes. */
                if(n.reg)out->cpu_id[out->cpu_count++]=n.reg_base;
            }
            continue;
        }
        if(t==END) { if(depth||!root)return false; ended=true; break; }
        if(t!=PROP||!depth||!bounds(cur,8,end))return false;
        uint32_t nbytes=be32(b+cur),no=be32(b+cur+4);cur+=8;
        size_t padded=((size_t)nbytes+3)&~(size_t)3;
        if(!bounds(cur,padded,end)||no>=strn)return false;
        size_t nl=cstr(b+stro+no,strn-no);if(!nl)return false;
        const uint8_t *name=b+stro+no,*v=b+cur; struct node *n=&stack[depth-1];
        if(eq(name,nl-1,"#address-cells")) { if(nbytes!=4)return false; n->ac=be32(v); if(n->ac>4)return false; }
        else if(eq(name,nl-1,"#size-cells")) { if(nbytes!=4)return false; n->sc=be32(v); if(n->sc>2)return false; }
        else if(eq(name,nl-1,"device_type")) {
            n->memory=eq(v,nbytes,"memory"); n->cpu=eq(v,nbytes,"cpu");
        } else if(eq(name,nl-1,"compatible")) {
            n->uart=has_compat(v,nbytes,"arm,pl011");
            n->virtio=has_compat(v,nbytes,"virtio,mmio");
        } else if(eq(name,nl-1,"status")) {
            n->has_status=true; n->okay=eq(v,nbytes,"okay")||eq(v,nbytes,"ok");
        } else if(eq(name,nl-1,"reg")) {
            uint32_t ac=n->parent_ac,sc=n->parent_sc;
            if(!ac||ac>4||sc>2||nbytes<4*(ac+sc)||nbytes%(4*(ac+sc)))return false;
            if(ac>2)n->bad_width=true;
            else { n->reg_base=read_cells(v,ac);n->reg_size=sc?read_cells(v+4*ac,sc):0;n->reg=true; }
        } else if(eq(name,nl-1,"ranges")) {
            /* Cell-width properties may appear after ranges; validate at END_NODE. */
            n->has_ranges=true;n->ranges_bytes=nbytes;
        }
        cur+=padded;
    }
    if(!ended||cur>end||!out->ram_count||!out->uart)return false;
    return true;
}
