#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "platform.h"

static uint8_t blob[1024], structure[512];
static size_t pos;
static const char strings[]="#address-cells\0#size-cells\0device_type\0reg\0compatible\0ranges\0";
enum { AC=0, SC=15, TYPE=27, REG=39, COMPAT=43, RANGES=54 };
static void be32(uint8_t *p,uint32_t v){p[0]=(uint8_t)(v>>24);p[1]=(uint8_t)(v>>16);p[2]=(uint8_t)(v>>8);p[3]=(uint8_t)v;}
static void word(uint32_t v){be32(structure+pos,v);pos+=4;}
static void begin(const char *s){word(1);size_t n=strlen(s)+1;memcpy(structure+pos,s,n);pos+=n;while(pos&3)structure[pos++]=0;}
static void endnode(void){word(2);}
static void prop(uint32_t name,const void *value,uint32_t n){word(3);word(n);word(name);memcpy(structure+pos,value,n);pos+=n;while(pos&3)structure[pos++]=0;}
static void propstr(uint32_t name,const char *s){prop(name,s,(uint32_t)strlen(s)+1);}
static void propcells(uint32_t name,uint64_t a,uint64_t s){uint8_t v[16];be32(v,(uint32_t)(a>>32));be32(v+4,(uint32_t)a);be32(v+8,(uint32_t)(s>>32));be32(v+12,(uint32_t)s);prop(name,v,sizeof(v));}
static size_t fixture(bool uart,bool badtoken,bool badname){
    memset(blob,0,sizeof(blob));memset(structure,0,sizeof(structure));pos=0;
    begin("");uint8_t two[4];be32(two,2);prop(AC,two,4);be32(two,2);prop(SC,two,4);
    begin("memory@40000000");propstr(TYPE,"memory");propcells(REG,0x40000000,0x10000000);endnode();
    begin("pci");be32(two,3);prop(AC,two,4);be32(two,2);prop(SC,two,4);
    uint8_t ranges[28]={0};prop(RANGES,ranges,sizeof(ranges));
    begin("device@0");uint8_t reg[20]={0};prop(REG,reg,sizeof(reg));endnode();
    endnode();
    if(uart){begin("uart@9000000");propstr(COMPAT,"arm,pl011");propcells(REG,0x09000000,0x1000);endnode();}
    begin("virtio_mmio@a000000");propstr(COMPAT,"virtio,mmio");propcells(REG,0x0a000000,0x200);endnode();
    endnode();word(9);
    if(badtoken)be32(structure+pos-4,42);
    uint32_t structoff=56, stroff=structoff+(uint32_t)pos;
    memcpy(blob+structoff,structure,pos);memcpy(blob+stroff,strings,sizeof(strings));
    if(badname)be32(blob+structoff+16,0xfffffff0);
    be32(blob,0xd00dfeed);be32(blob+4,stroff+sizeof(strings));be32(blob+8,structoff);be32(blob+12,stroff);be32(blob+16,40);be32(blob+20,17);be32(blob+24,16);be32(blob+28,0);be32(blob+32,sizeof(strings));be32(blob+36,(uint32_t)pos);
    return stroff+sizeof(strings);
}
int main(int argc,char **argv){
    struct platform p;
    if(argc==2) {
        FILE *f=fopen(argv[1],"rb");assert(f);assert(!fseek(f,0,SEEK_END));long size=ftell(f);assert(size>0);rewind(f);
        uint8_t *actual=malloc((size_t)size);assert(actual);assert(fread(actual,1,(size_t)size,f)==(size_t)size);fclose(f);
        bool valid=fdt_init(actual,(size_t)size,&p);
        fprintf(stderr,"actual DTB: valid=%d RAM=%zu devices=%zu UART=%llx CPUs=%zu\n",valid,p.ram_count,p.device_count,(unsigned long long)p.uart,p.cpu_count);
        free(actual);return valid?0:1;
    }
    size_t n=fixture(true,false,false);assert(fdt_init(blob,n,&p));
    assert(p.ram_count==1&&p.ram[0].base==0x40000000&&p.ram[0].size==0x10000000);
    assert(p.uart==0x09000000&&p.device_count==1&&p.devices[0].base==0x0a000000);
    assert(!fdt_init(blob,n-1,&p));
    n=fixture(false,false,false);assert(!fdt_init(blob,n,&p));
    n=fixture(true,true,false);assert(!fdt_init(blob,n,&p));
    n=fixture(true,false,true);assert(!fdt_init(blob,n,&p));
    puts("FDT bounds and device tests passed");
    return 0;
}
