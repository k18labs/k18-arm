#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "platform.h"

enum { BEGIN_NODE=1, END_NODE=2, PROP=3, NOP=4, END=9, MAGIC=0xd00dfeed,
       HEADER=40, DEPTH_MAX=16 };
struct node {
    const uint8_t *reg, *ranges, *parent_ranges;
    uint32_t reg_size, ranges_size, parent_ranges_size, ac, sc, parent_ac, parent_sc;
    uint32_t parent_ranges_ac, parent_ranges_sc, parent_ranges_pac;
    uint64_t reg_base, reg_extent;
    bool has_reg, has_ranges, range_checked, child_identity, bus_ok, parent_root;
    bool memory, cpu, virtio, uart, enabled, available, bad_width, children;
};
static uint32_t be32(const uint8_t *p) { return (uint32_t)p[0]<<24|(uint32_t)p[1]<<16|(uint32_t)p[2]<<8|p[3]; }
static void zero(void *p,size_t n) { volatile uint8_t *b=p; while(n--)*b++=0; }
static void copy_volatile(void *dst,const void *src,size_t n) {
    volatile uint8_t *d=dst;const uint8_t *s=src;while(n--)*d++=*s++;
}
static uint64_t cells(const uint8_t *p,uint32_t n) { uint64_t v=0;for(uint32_t i=0;i<n;i++)v=(v<<32)|be32(p+4*i);return v; }
static bool bounds(size_t o,size_t n,size_t lim) { return o<=lim&&n<=lim-o; }
static size_t cstr(const uint8_t *p,size_t n) { for(size_t i=0;i<n;i++)if(!p[i])return i+1;return 0; }
static bool eq(const uint8_t *p,size_t n,const char *s) {
    size_t z=0;while(s[z])z++;if(n!=z&&n!=z+1)return false;
    for(size_t i=0;i<z;i++)if(p[i]!=(uint8_t)s[i])return false;
    return n==z||p[z]==0;
}
static bool strings_valid(const uint8_t *p,size_t n) {
    while(n){size_t z=cstr(p,n);if(!z)return false;p+=z;n-=z;}return true;
}
static bool has_string(const uint8_t *p,size_t n,const char *s) {
    while(n){size_t z=cstr(p,n);if(!z)return false;if(eq(p,z-1,s))return true;p+=z;n-=z;}return false;
}
static bool overlap(size_t a,size_t an,size_t b,size_t bn) {
    return a<b+bn&&b<a+an;
}
static bool add_ram(struct platform *p,uint64_t base,uint64_t size) {
    if(!size||base>UINT64_MAX-size||p->ram_count==PLATFORM_MAX_RANGES)return false;
    struct platform_range *r=&p->ram[p->ram_count++];r->base=base;r->size=size;return true;
}
static bool add_device(struct platform *p,uint64_t base,uint64_t size) {
    if(!size||base>UINT64_MAX-size||p->device_count==PLATFORM_MAX_DEVICES)return false;
    struct platform_device *d=&p->devices[p->device_count++];d->base=base;d->size=size;d->id=0;return true;
}
/* Validate deferred ranges once the full property list (including cell counts) is known. */
static bool validate_ranges(struct node *n) {
    if(n->range_checked)return true;
    n->range_checked=true;n->child_identity=true;
    if(!n->has_ranges||!n->ranges_size)return true;
    uint32_t ac=n->ac,sc=n->sc,pac=n->parent_ac;
    uint32_t tuple=ac+sc+pac;
    if(!ac||ac>4||sc>2||!pac||pac>4||!tuple||n->ranges_size%(4*tuple))return false;
    if(ac>2||pac>2){n->child_identity=false;return true;}
    size_t stride=4*(size_t)tuple;
    for(size_t off=0;off<n->ranges_size;off+=stride) {
        uint64_t child=cells(n->ranges+off,ac),parent=cells(n->ranges+off+4*ac,pac);
        if(child!=parent)n->child_identity=false;
    }
    return true;
}
static bool parent_range_contains(const struct node *n,uint64_t base,uint64_t size) {
    if(n->parent_root)return true;
    if(!n->bus_ok||!size||base>UINT64_MAX-size)return false;
    if(!n->parent_ranges_size)return true; /* Explicit empty ranges means identity across the address space. */
    uint32_t ac=n->parent_ranges_ac,sc=n->parent_ranges_sc,pac=n->parent_ranges_pac;
    if(!n->parent_ranges||!ac||ac>2||!sc||sc>2||!pac||pac>2)return false;
    size_t cells_per_range=(size_t)ac+pac+sc,stride=4*cells_per_range;
    if(!stride||n->parent_ranges_size%stride)return false;
    for(size_t off=0;off<n->parent_ranges_size;off+=stride) {
        uint64_t child=cells(n->parent_ranges+off,ac);
        uint64_t parent=cells(n->parent_ranges+off+4*ac,pac);
        uint64_t extent=cells(n->parent_ranges+off+4*(ac+pac),sc);
        if(child==parent&&extent&&base>=child&&base-child<extent&&size<=extent-(base-child))return true;
    }
    return false;
}
static bool publish_node(struct node *n,struct platform *out) {
    if(!validate_ranges(n))return false;
    bool target=n->memory||n->cpu||n->uart||n->virtio;
    if(!n->enabled||!n->available||!target)return true;
    if(n->bad_width||(!n->cpu&&!n->bus_ok))return false;
    if(!n->has_reg)return true;
    uint32_t ac=n->parent_ac,sc=n->parent_sc,tuple=4*(ac+sc);
    if(!tuple||!ac||ac>2||sc>2||n->reg_size%tuple)return false;
    for(size_t off=0;off<n->reg_size;off+=tuple) {
        uint64_t base=cells(n->reg+off,ac),size=sc?cells(n->reg+off+4*ac,sc):0;
        if(!n->cpu&&!parent_range_contains(n,base,size))return false;
        if(n->memory&&!add_ram(out,base,size))return false;
        if(n->virtio&&!add_device(out,base,size))return false;
        if(n->uart&&!out->uart) {
            if(!size||base>UINT64_MAX-size)return false;
            out->uart=base;
        }
        if(n->cpu&&out->cpu_count<PLATFORM_MAX_CPUS)out->cpu_id[out->cpu_count++]=base;
    }
    return true;
}

bool fdt_init(const void *data,size_t bytes,struct platform *out) {
    if(!out)return false;
    zero(out,sizeof(*out));
    if(!data||bytes<HEADER)return false;
    const uint8_t *b=data;
    uint32_t total=be32(b+4),so=be32(b+8),stro=be32(b+12),rsv=be32(b+16);
    uint32_t ver=be32(b+20),last=be32(b+24),strn=be32(b+32),sn=be32(b+36);
    if(be32(b)!=MAGIC||total>bytes||total<HEADER||ver<17||last>17||last>ver||
       so<HEADER||stro<HEADER||rsv<HEADER||(so&3)||(stro&3)||(rsv&7)||
       !bounds(so,sn,total)||!bounds(stro,strn,total)||rsv>=total||
       overlap(0,HEADER,so,sn)||overlap(0,HEADER,stro,strn)||overlap(so,sn,stro,strn))return false;
    size_t rp=rsv;bool terminated=false;
    while(bounds(rp,16,total)) {
        uint64_t base=cells(b+rp,2),size=cells(b+rp+8,2);rp+=16;
        if(!base&&!size){terminated=true;break;}
        if(base>UINT64_MAX-size)return false;
    }
    if(!terminated||overlap(rsv,rp-rsv,so,sn)||overlap(rsv,rp-rsv,stro,strn))return false;

    struct node stack[DEPTH_MAX];size_t depth=0,cur=so,end=so+sn;
    bool root=false,ended=false;
    while(bounds(cur,4,end)) {
        uint32_t token=be32(b+cur);cur+=4;
        if(token==NOP)continue;
        if(token==BEGIN_NODE) {
            size_t n=cstr(b+cur,end-cur);
            if(!n||depth==DEPTH_MAX||(!depth&&(root||n!=1)))return false;
            struct node node;zero(&node,sizeof(node));node.enabled=true;node.available=true;node.child_identity=true;
            if(depth) {
                struct node *parent=&stack[depth-1];
                if(!validate_ranges(parent))return false;
                parent->children=true;
                node.parent_ac=parent->ac;node.parent_sc=parent->sc;
                node.ac=node.parent_ac;node.sc=node.parent_sc;
                node.parent_root=depth==1;
                node.available=parent->available&&parent->enabled;
                node.bus_ok=node.parent_root?node.available:
                    parent->bus_ok&&parent->enabled&&parent->has_ranges&&parent->child_identity;
                node.parent_ranges=parent->ranges;node.parent_ranges_size=parent->ranges_size;
                node.parent_ranges_ac=parent->ac;node.parent_ranges_sc=parent->sc;
                node.parent_ranges_pac=parent->parent_ac;
            } else { node.ac=2;node.sc=1;node.parent_ac=2;node.parent_sc=1;node.bus_ok=true;root=true; }
            size_t step=(n+3)&~(size_t)3;if(!bounds(cur,step,end))return false;
            cur+=step;copy_volatile(&stack[depth++],&node,sizeof(node));continue;
        }
        if(token==END_NODE) {
            if(!depth)return false;
            struct node node;copy_volatile(&node,&stack[--depth],sizeof(node));
            if(!publish_node(&node,out))return false;continue;
        }
        if(token==END) { if(depth||!root)return false;ended=true;break; }
        if(token!=PROP||!depth||!bounds(cur,8,end)||stack[depth-1].children)return false;
        uint32_t n=be32(b+cur),nameoff=be32(b+cur+4);cur+=8;
        size_t padded=((size_t)n+3)&~(size_t)3;
        if(!bounds(cur,padded,end)||nameoff>=strn)return false;
        size_t nl=cstr(b+stro+nameoff,strn-nameoff);if(!nl)return false;
        const uint8_t *name=b+stro+nameoff,*v=b+cur;struct node *node=&stack[depth-1];
        if(eq(name,nl-1,"#address-cells")) { if(n!=4)return false;node->ac=be32(v);if(node->ac>4)return false; }
        else if(eq(name,nl-1,"#size-cells")) { if(n!=4)return false;node->sc=be32(v);if(node->sc>2)return false; }
        else if(eq(name,nl-1,"device_type")) { node->memory=eq(v,n,"memory");node->cpu=eq(v,n,"cpu"); }
        else if(eq(name,nl-1,"compatible")) {
            if(!n||!strings_valid(v,n))return false;
            node->uart=has_string(v,n,"arm,pl011");node->virtio=has_string(v,n,"virtio,mmio");
        } else if(eq(name,nl-1,"status")) {
            if(!n||cstr(v,n)!=n)return false;
            node->enabled=eq(v,n,"okay")||eq(v,n,"ok");
        }
        else if(eq(name,nl-1,"reg")) {
            uint32_t ac=node->parent_ac,sc=node->parent_sc;
            if(node->has_reg||!ac||ac>4||sc>2||n<4*(ac+sc)||n%(4*(ac+sc)))return false;
            node->has_reg=true;node->reg=v;node->reg_size=n;node->bad_width=ac>2;
        } else if(eq(name,nl-1,"ranges")) {
            if(node->has_ranges)return false;
            node->has_ranges=true;node->ranges=v;node->ranges_size=n;
        }
        cur+=padded;
    }
    if(!ended||cur!=end||depth||!out->ram_count||!out->uart)return false;
    return true;
}
