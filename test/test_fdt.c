#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "platform.h"

enum { DISABLE_UART=1, DISABLE_VIRTIO=2, MULTI_RAM=4, NESTED_NONIDENTITY=8,
       BAD_TOKEN=16, BAD_NAME=32, TRAILING_TOKEN=64, ENABLE_CPU=128,
       NESTED_IDENTITY=256, NESTED_MISSING_RANGES=512,
       DISABLED_ANCESTOR=1024, OUT_OF_WINDOW_REG=2048,
       NESTED_OUTER_OUT_OF_WINDOW=4096, ENABLE_PSCI=8192,
       BAD_PSCI_METHOD=16384, SMC_PSCI=32768, SPIN_TABLE_CPU=65536,
       MISSING_CPU_RELEASE=131072 };
static uint8_t blob[2048], structure[1024];
static size_t pos;
static const char strings[]="#address-cells\0#size-cells\0device_type\0reg\0compatible\0ranges\0status\0method\0enable-method\0cpu-release-addr\0";
enum { AC=0, SC=15, TYPE=27, REG=39, COMPAT=43, RANGES=54, STATUS=61,
       METHOD=68, ENABLE_METHOD=75, RELEASE_ADDR=89 };
enum { FDT_END=9 };

static void be32(uint8_t *p,uint32_t v){p[0]=(uint8_t)(v>>24);p[1]=(uint8_t)(v>>16);p[2]=(uint8_t)(v>>8);p[3]=(uint8_t)v;}
static uint32_t read_be32(const uint8_t *p){return (uint32_t)p[0]<<24|(uint32_t)p[1]<<16|(uint32_t)p[2]<<8|p[3];}
static void word(uint32_t v){be32(structure+pos,v);pos+=4;}
static void begin(const char *s){word(1);size_t n=strlen(s)+1;memcpy(structure+pos,s,n);pos+=n;while(pos&3)structure[pos++]=0;}
static void endnode(void){word(2);}
static void prop(uint32_t name,const void *value,uint32_t n){word(3);word(n);word(name);memcpy(structure+pos,value,n);pos+=n;while(pos&3)structure[pos++]=0;}
static void propstr(uint32_t name,const char *s){prop(name,s,(uint32_t)strlen(s)+1);}
static void propcells(uint32_t name,uint64_t a,uint64_t s){uint8_t v[16];be32(v,(uint32_t)(a>>32));be32(v+4,(uint32_t)a);be32(v+8,(uint32_t)(s>>32));be32(v+12,(uint32_t)s);prop(name,v,sizeof(v));}
static void propcells32(uint32_t name,uint32_t a,uint32_t s){uint8_t v[8];be32(v,a);be32(v+4,s);prop(name,v,sizeof(v));}
static void prop_status(bool disabled){if(disabled)propstr(STATUS,"disabled");}

static size_t fixture(unsigned flags){
    memset(blob,0,sizeof(blob));memset(structure,0,sizeof(structure));pos=0;
    begin("");uint8_t two[4];be32(two,2);prop(AC,two,4);be32(two,2);prop(SC,two,4);
    begin("memory@40000000");propstr(TYPE,"memory");
    if(flags&MULTI_RAM){uint8_t ranges[32];be32(ranges,0);be32(ranges+4,0x40000000);be32(ranges+8,0);be32(ranges+12,0x08000000);be32(ranges+16,0);be32(ranges+20,0x48000000);be32(ranges+24,0);be32(ranges+28,0x08000000);prop(REG,ranges,sizeof(ranges));}
    else propcells(REG,0x40000000,0x10000000);
    endnode();

    /* A harmless PCI-like bus proves wide cell counts on unrelated nodes are tolerated. */
    begin("pci");be32(two,3);prop(AC,two,4);be32(two,2);prop(SC,two,4);
    uint8_t pci_ranges[28]={0};prop(RANGES,pci_ranges,sizeof(pci_ranges));
    begin("device@0");uint8_t wide_reg[20]={0};prop(REG,wide_reg,sizeof(wide_reg));endnode();endnode();

    if(flags&(NESTED_NONIDENTITY|NESTED_IDENTITY|NESTED_MISSING_RANGES|DISABLED_ANCESTOR|OUT_OF_WINDOW_REG|NESTED_OUTER_OUT_OF_WINDOW)){
        begin("outer-bus");be32(two,1);prop(AC,two,4);be32(two,1);prop(SC,two,4);
        if(!(flags&NESTED_MISSING_RANGES)) {
            uint8_t mapped[16]={0};
            uint32_t outer_base=(flags&NESTED_OUTER_OUT_OF_WINDOW)?0x0a000000:0x09000000;
            be32(mapped,outer_base);
            be32(mapped+8,(flags&NESTED_NONIDENTITY)?0x0b000000:outer_base);
            be32(mapped+12,0x00100000);prop(RANGES,mapped,sizeof(mapped));
        }
        if(flags&DISABLED_ANCESTOR)propstr(STATUS,"disabled");
        begin("inner-bus");be32(two,1);prop(AC,two,4);be32(two,1);prop(SC,two,4);
        uint8_t inner_ranges[12];be32(inner_ranges,0x09000000);
        be32(inner_ranges+4,0x09000000);be32(inner_ranges+8,0x00100000);
        prop(RANGES,inner_ranges,sizeof(inner_ranges));
        begin("virtio@9000000");propstr(COMPAT,"virtio,mmio");
        propcells32(REG,(flags&OUT_OF_WINDOW_REG)?0x0a000000:0x09000000,0x200);
        endnode();endnode();endnode();
    }
    begin("uart@9000000");propstr(COMPAT,"arm,pl011");propcells(REG,0x09000000,0x1000);prop_status(flags&DISABLE_UART);endnode();
    begin("virtio_mmio@a000000");propstr(COMPAT,"virtio,mmio");propcells(REG,0x0a000000,0x200);prop_status(flags&DISABLE_VIRTIO);endnode();
    if(flags&ENABLE_PSCI) {
        begin("psci");propstr(COMPAT,"arm,psci-1.0");
        propstr(METHOD,(flags&SMC_PSCI)?"smc":(flags&BAD_PSCI_METHOD)?"fast":"hvc");
        endnode();
    }
    begin("cpus");uint8_t one[4],zero[4]={0};be32(one,1);prop(AC,one,4);prop(SC,zero,4);
    begin("cpu@0");propstr(TYPE,"cpu");be32(one,0);prop(REG,one,4);
    if(flags&(ENABLE_PSCI|SPIN_TABLE_CPU))propstr(ENABLE_METHOD,(flags&SPIN_TABLE_CPU)?"spin-table":"psci");
    if((flags&SPIN_TABLE_CPU)&&!(flags&MISSING_CPU_RELEASE)){uint8_t release[8];be32(release,0);be32(release+4,0x40001000);prop(RELEASE_ADDR,release,8);}
    propstr(STATUS,(flags&ENABLE_CPU)?"okay":"disabled");endnode();endnode();
    endnode();word(FDT_END);
    if(flags&BAD_TOKEN)be32(structure+pos-4,42);
    if(flags&TRAILING_TOKEN)word(4); /* NOP after END is outside the valid structure. */
    uint32_t structoff=56,stroff=structoff+(uint32_t)pos;
    memcpy(blob+structoff,structure,pos);memcpy(blob+stroff,strings,sizeof(strings));
    if(flags&BAD_NAME)be32(blob+structoff+16,0xfffffff0);
    be32(blob,0xd00dfeed);be32(blob+4,stroff+sizeof(strings));be32(blob+8,structoff);be32(blob+12,stroff);be32(blob+16,40);be32(blob+20,17);be32(blob+24,16);be32(blob+28,0);be32(blob+32,sizeof(strings));be32(blob+36,(uint32_t)pos);
    return stroff+sizeof(strings);
}

static void expect_invalid(unsigned flags){struct platform p;assert(!fdt_init(blob,fixture(flags),&p));}
int main(int argc,char **argv){
    struct platform p={0};
    if(argc==2) {
        FILE *f=fopen(argv[1],"rb");assert(f);assert(!fseek(f,0,SEEK_END));long size=ftell(f);assert(size>0);rewind(f);
        uint8_t *actual=malloc((size_t)size);assert(actual);assert(fread(actual,1,(size_t)size,f)==(size_t)size);fclose(f);
        bool valid=fdt_init(actual,(size_t)size,&p);
        fprintf(stderr,"actual DTB: valid=%d RAM=%zu devices=%zu UART=%llx CPUs=%zu PSCI=%u CPU0-method=%u\n",valid,p.ram_count,p.device_count,(unsigned long long)p.uart,p.cpu_count,(unsigned)p.psci_conduit,p.cpu_enable_method[0]);
        free(actual);return valid?0:1;
    }
    size_t n=fixture(0);assert(fdt_init(blob,n,&p));
    assert(p.ram_count==1&&p.ram[0].base==0x40000000&&p.ram[0].size==0x10000000);
    assert(p.uart==0x09000000&&p.device_count==1&&p.devices[0].base==0x0a000000&&p.cpu_count==0);
    n=fixture(ENABLE_CPU);assert(fdt_init(blob,n,&p));assert(p.cpu_count==1&&p.cpu_id[0]==0);
    n=fixture(ENABLE_CPU|ENABLE_PSCI);assert(fdt_init(blob,n,&p));
    assert(p.psci_conduit==PLATFORM_PSCI_HVC&&p.cpu_enable_method[0]==PLATFORM_CPU_ENABLE_PSCI);
    n=fixture(ENABLE_CPU|ENABLE_PSCI|SMC_PSCI);assert(fdt_init(blob,n,&p));
    assert(p.psci_conduit==PLATFORM_PSCI_SMC);
    n=fixture(ENABLE_CPU|SPIN_TABLE_CPU);assert(fdt_init(blob,n,&p));
    assert(p.cpu_enable_method[0]==PLATFORM_CPU_ENABLE_SPIN_TABLE&&
           p.cpu_release_addr[0]==0x40001000&&p.psci_conduit==PLATFORM_PSCI_NONE);
    n=fixture(MULTI_RAM);assert(fdt_init(blob,n,&p));
    assert(p.ram_count==2&&p.ram[0].size==0x08000000&&p.ram[1].base==0x48000000);
    n=fixture(DISABLE_VIRTIO);assert(fdt_init(blob,n,&p));assert(p.device_count==0);
    n=fixture(NESTED_IDENTITY);assert(fdt_init(blob,n,&p));
    assert(p.device_count==2&&p.devices[0].base==0x09000000&&p.devices[0].size==0x200);
    expect_invalid(DISABLE_UART);
    expect_invalid(ENABLE_PSCI|BAD_PSCI_METHOD);
    expect_invalid(ENABLE_CPU|SPIN_TABLE_CPU|MISSING_CPU_RELEASE);
    expect_invalid(NESTED_NONIDENTITY);
    expect_invalid(NESTED_MISSING_RANGES);
    expect_invalid(OUT_OF_WINDOW_REG);
    expect_invalid(NESTED_OUTER_OUT_OF_WINDOW);
    n=fixture(DISABLED_ANCESTOR);assert(fdt_init(blob,n,&p));assert(p.device_count==1);
    expect_invalid(BAD_TOKEN);expect_invalid(BAD_NAME);expect_invalid(TRAILING_TOKEN);
    n=fixture(0);assert(!fdt_init(blob,n-1,&p));
    n=fixture(0);be32(blob+16,32);assert(!fdt_init(blob,n,&p)); /* reservation map in header */
    n=fixture(0);be32(blob+16,read_be32(blob+8)+8);assert(!fdt_init(blob,n,&p)); /* terminator in structure */
    n=fixture(0);be32(blob+12,read_be32(blob+8));assert(!fdt_init(blob,n,&p)); /* strings overlap structure */
    puts("FDT bounds, availability, translation, and multi-range tests passed");
    return 0;
}
