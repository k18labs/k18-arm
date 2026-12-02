#include "http.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static uint8_t image[2048];
static void put16(size_t p, unsigned v) { image[p]=(uint8_t)v; image[p+1]=(uint8_t)(v>>8); }
static void put32(size_t p, unsigned v) { for (unsigned i=0;i<4;i++) image[p+i]=(uint8_t)(v>>(8*i)); }
static unsigned get32(size_t p) { return (unsigned)image[p]|(unsigned)image[p+1]<<8|(unsigned)image[p+2]<<16|(unsigned)image[p+3]<<24; }
enum { RESPONSE_OFFSET=76, PATH_OFFSET=252 };

static bool contains_bytes(const uint8_t *bytes, size_t length, const char *needle)
{
    size_t needle_length = strlen(needle);
    if (needle_length > length) return false;
    for (size_t i = 0; i <= length - needle_length; ++i)
        if (!memcmp(bytes + i, needle, needle_length)) return true;
    return false;
}

/* Build one route and immutable plain/gzip/Brotli and fallback responses. */
static size_t make_site(void)
{
    memset(image,0,sizeof(image));
    const char *r[]={
      "HTTP/1.1 200 OK\r\nETag: \"abc\"\r\nContent-Length: 2\r\n\r\nOK",
      "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nETag: \"gz\"\r\nContent-Length: 2\r\n\r\nGZ",
      "HTTP/1.1 200 OK\r\nContent-Encoding: br\r\nETag: \"br\"\r\nContent-Length: 2\r\n\r\nBR",
      "HTTP/1.1 304 Not Modified\r\nETag: \"abc\"\r\n\r\n",
      "HTTP/1.1 304 Not Modified\r\nETag: \"gz\"\r\n\r\n",
      "HTTP/1.1 304 Not Modified\r\nETag: \"br\"\r\n\r\n",
      "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n",
      "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n",
      "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n",
      "HTTP/1.1 301 Moved Permanently\r\nContent-Length: 0\r\n\r\n",
      "HTTP/1.1 406 Not Acceptable\r\nContent-Length: 0\r\n\r\n"};
    unsigned slots=2, count=11, hash=60, resp=76, path=252, blob=268;
    memcpy(image,"K18S",4); put16(4,2); put16(6,60);
    put32(12,slots); put32(16,1); put32(20,count); put32(24,hash); put32(28,resp);
    put32(32,path); put32(36,blob); put32(40,9); put32(44,6); put32(48,7); put32(52,8);
    put32(56,10);
    /* route /x with six representation and ETag indices */
    put16(path,2);
    for(unsigned i=0;i<6;i++) put16(path+2+i*2,i);
    memcpy(image+path+14,"/x",2);
    unsigned hsh=0x811c9dc5; hsh=(hsh^'/')*0x01000193; hsh=(hsh^'x')*0x01000193;
    put32(hash,hsh); put32(hash+4,path);
    size_t cursor=blob;
    for(unsigned i=0;i<count;i++) {
        unsigned h=0; size_t ent=resp+i*16, n=strlen(r[i]);
        while(h+3<n && memcmp(r[i]+h,"\r\n\r\n",4)) ++h; h+=4;
        put32(ent,(unsigned)cursor); put32(ent+4,(unsigned)n); put32(ent+8,h); put32(ent+12,0);
        memcpy(image+cursor,r[i],n); cursor+=n;
    }
    put32(8,(unsigned)cursor); return cursor;
}

int main(void)
{
    struct http_site site; struct http_response_view v;
    size_t n=make_site();
    assert(http_site_init(&site,image,n));
    unsigned original=get32(56);
    put32(56,11); assert(!http_site_init(&site,image,n)); put32(56,original);
    unsigned br_route_index=(unsigned)image[PATH_OFFSET+6]|(unsigned)image[PATH_OFFSET+7]<<8;
    put16(PATH_OFFSET+6,11); assert(!http_site_init(&site,image,n)); put16(PATH_OFFSET+6,br_route_index);
    unsigned br_entry=RESPONSE_OFFSET+2*16, original_offset=get32(br_entry), original_length=get32(br_entry+4);
    put32(br_entry,0xffffffffu); assert(!http_site_init(&site,image,n)); put32(br_entry,original_offset);
    put32(br_entry+4,0xffffffffu); assert(!http_site_init(&site,image,n)); put32(br_entry+4,original_length);
    assert(http_site_init(&site,image,n));
    const char *get="GET /x?q=1 HTTP/1.1\r\nHost: example.test\r\n\r\n";
    assert(http_respond(&site,(const uint8_t*)get,strlen(get),true,&v));
    assert(v.status_code==200 && v.length>v.header_length && memcmp(v.bytes+v.header_length,"OK",2)==0);
    assert(v.bytes>=image && v.bytes<image+n); /* direct image-backed response */
    const char *head="HEAD /x HTTP/1.1\r\nHost: x\r\n\r\n";
    assert(http_respond(&site,(const uint8_t*)head,strlen(head),true,&v));
    assert(v.status_code==200 && v.head_only && v.length==v.header_length);
    const char *cached="GET /x HTTP/1.1\r\nHost: x\r\nIf-None-Match: \"abc\"\r\n\r\n";
    assert(http_respond(&site,(const uint8_t*)cached,strlen(cached),true,&v) && v.status_code==304);
    assert(!contains_bytes(v.bytes,v.header_length,"Content-Length:"));
    const char *weak_cached="GET /x HTTP/1.1\r\nHost: x\r\nIf-None-Match: W/\"abc\"\r\n\r\n";
    assert(http_respond(&site,(const uint8_t*)weak_cached,strlen(weak_cached),true,&v) && v.status_code==304);
    const char *weak_list="GET /x HTTP/1.1\r\nHost: x\r\nIf-None-Match: \"a,b\", W/\"abc\"\r\n\r\n";
    assert(http_respond(&site,(const uint8_t*)weak_list,strlen(weak_list),true,&v) && v.status_code==304);
    const char *weak_miss="GET /x HTTP/1.1\r\nHost: x\r\nIf-None-Match: W/\"different\"\r\n\r\n";
    assert(http_respond(&site,(const uint8_t*)weak_miss,strlen(weak_miss),true,&v) && v.status_code==200);
    const char *bad_weak_prefix="GET /x HTTP/1.1\r\nHost: x\r\nIf-None-Match: w/\"abc\"\r\n\r\n";
    assert(http_respond(&site,(const uint8_t*)bad_weak_prefix,strlen(bad_weak_prefix),true,&v) && v.status_code==200);
    const char *br="GET /x HTTP/1.1\r\nHost: x\r\nAccept-Encoding: br\r\n\r\n";
    assert(http_respond(&site,(const uint8_t*)br,strlen(br),true,&v) &&
           v.status_code==200 && strstr((const char *)v.bytes,"Content-Encoding: br")!=NULL);
    const char *br_quality="GET /x HTTP/1.1\r\nHost: x\r\nAccept-Encoding: br;q=1, gzip;q=0.5\r\n\r\n";
    assert(http_respond(&site,(const uint8_t*)br_quality,strlen(br_quality),true,&v) &&
           v.status_code==200 && strstr((const char *)v.bytes,"Content-Encoding: br")!=NULL);
    const char *gzip_quality="GET /x HTTP/1.1\r\nHost: x\r\nAccept-Encoding: br;q=0.4, gzip;q=0.8\r\n\r\n";
    assert(http_respond(&site,(const uint8_t*)gzip_quality,strlen(gzip_quality),true,&v) &&
           v.status_code==200 && strstr((const char *)v.bytes,"Content-Encoding: gzip")!=NULL);
    const char *wildcard="GET /x HTTP/1.1\r\nHost: x\r\nAccept-Encoding: *\r\n\r\n";
    assert(http_respond(&site,(const uint8_t*)wildcard,strlen(wildcard),true,&v) &&
           v.status_code==200 && strstr((const char *)v.bytes,"Content-Encoding: br")!=NULL);
    const char *br_denied="GET /x HTTP/1.1\r\nHost: x\r\nAccept-Encoding: br;q=0, *;q=0.8, identity;q=0.5\r\n\r\n";
    assert(http_respond(&site,(const uint8_t*)br_denied,strlen(br_denied),true,&v) &&
           v.status_code==200 && strstr((const char *)v.bytes,"Content-Encoding: gzip")!=NULL);
    const char *duplicate_encoding="GET /x HTTP/1.1\r\nHost: x\r\nAccept-Encoding: br;q=1, br;q=0, gzip;q=0.8, identity;q=0\r\n\r\n";
    assert(http_respond(&site,(const uint8_t*)duplicate_encoding,strlen(duplicate_encoding),true,&v) &&
           v.status_code==200 && strstr((const char *)v.bytes,"Content-Encoding: gzip")!=NULL);
    const char *br_cached="GET /x HTTP/1.1\r\nHost: x\r\nAccept-Encoding: br\r\nIf-None-Match: \"br\"\r\n\r\n";
    assert(http_respond(&site,(const uint8_t*)br_cached,strlen(br_cached),true,&v) && v.status_code==304);
    const char *br_weak_cached="GET /x HTTP/1.1\r\nHost: x\r\nAccept-Encoding: br\r\nIf-None-Match: W/\"br\"\r\n\r\n";
    assert(http_respond(&site,(const uint8_t*)br_weak_cached,strlen(br_weak_cached),true,&v) && v.status_code==304);
    const char *none_acceptable="GET /x HTTP/1.1\r\nHost: x\r\nAccept-Encoding: br;q=0, gzip;q=0, identity;q=0\r\n\r\n";
    assert(http_respond(&site,(const uint8_t*)none_acceptable,strlen(none_acceptable),true,&v) &&
           v.status_code==406);
    const char *wildcard_denied="GET /x HTTP/1.1\r\nHost: x\r\nAccept-Encoding: *;q=0\r\n\r\n";
    assert(http_respond(&site,(const uint8_t*)wildcard_denied,strlen(wildcard_denied),true,&v) &&
           v.status_code==406);
    const char *missing="GET /missing HTTP/1.1\r\nHost: x\r\n\r\n";
    assert(http_respond(&site,(const uint8_t*)missing,strlen(missing),true,&v) && v.status_code==404);
    const char *bad="GET /x HTTP/1.1\r\n\r\n";
    assert(http_respond(&site,(const uint8_t*)bad,strlen(bad),true,&v) && v.status_code==400);
    const char *badhost="GET /x HTTP/1.1\r\nHost: bad..host\r\n\r\n";
    assert(http_respond(&site,(const uint8_t*)badhost,strlen(badhost),true,&v) && v.status_code==400);
    const char *duphost="GET /x HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n";
    assert(http_respond(&site,(const uint8_t*)duphost,strlen(duphost),true,&v) && v.status_code==400);
    const char *length="GET /x HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\n\r\n";
    assert(http_respond(&site,(const uint8_t*)length,strlen(length),true,&v) && v.status_code==400);
    const char *method="POST /x HTTP/1.1\r\nHost: x\r\n\r\n";
    assert(http_respond(&site,(const uint8_t*)method,strlen(method),true,&v) && v.status_code==405);
    const char *body="GET /x HTTP/1.1\r\nHost: x\r\n\r\nX";
    assert(http_respond(&site,(const uint8_t*)body,strlen(body),true,&v) && v.status_code==400);
    const char *te="GET /x HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n";
    assert(http_respond(&site,(const uint8_t*)te,strlen(te),true,&v) && v.status_code==400);
    const char *p80get="GET / HTTP/1.1\r\nHost: x\r\n\r\n";
    const char *p80head="HEAD / HTTP/1.1\r\nHost: x\r\n\r\n";
    assert(http_respond(&site,(const uint8_t*)p80get,strlen(p80get),false,&v) &&
           v.status_code==301 && !v.head_only && v.length==v.header_length);
    assert(http_respond(&site,(const uint8_t*)p80head,strlen(p80head),false,&v) &&
           v.status_code==301 && v.head_only && v.length==v.header_length);
    assert(http_respond(&site,(const uint8_t*)"GET /",5,false,&v) &&
           v.status_code==301 && !v.head_only);
    assert(!http_respond(&site,(const uint8_t*)"H",1,false,&v));
    assert(!http_respond(&site,(const uint8_t*)"HEAD",4,false,&v));
    assert(http_respond(&site,(const uint8_t*)"HEAD ",5,false,&v) &&
           v.status_code==301 && v.head_only && v.length==v.header_length);
    assert(!http_respond(&site,(const uint8_t*)"GET /",5,true,&v));
    image[8]=0; assert(!http_site_init(&site,image,n));
    puts("HTTP tests passed");
    return 0;
}
