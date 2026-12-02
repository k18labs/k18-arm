#include "http.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static uint8_t image[1024];
static void put16(size_t p, unsigned v) { image[p]=(uint8_t)v; image[p+1]=(uint8_t)(v>>8); }
static void put32(size_t p, unsigned v) { for (unsigned i=0;i<4;i++) image[p+i]=(uint8_t)(v>>(8*i)); }

/* Build one route and six immutable response records. */
static size_t make_site(void)
{
    memset(image,0,sizeof(image));
    const char *r[]={
      "HTTP/1.1 200 OK\r\nETag: \"abc\"\r\nContent-Length: 2\r\n\r\nOK",
      "HTTP/1.1 304 Not Modified\r\nETag: \"abc\"\r\nContent-Length: 0\r\n\r\n",
      "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n",
      "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n",
      "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n",
      "HTTP/1.1 301 Moved Permanently\r\nContent-Length: 0\r\n\r\n"};
    unsigned slots=2, count=6, hash=56, resp=72, path=168, blob=183;
    memcpy(image,"K18S",4); put16(4,1); put16(6,56);
    put32(12,slots); put32(16,1); put32(20,count); put32(24,hash); put32(28,resp);
    put32(32,path); put32(36,blob); put32(40,5); put32(44,2); put32(48,3); put32(52,4);
    /* route /x, with plain 200 and matching 304 */
    put16(path,2); put16(path+2,0); put16(path+4,HTTP_SITE_NO_RESPONSE);
    put16(path+6,1); put16(path+8,HTTP_SITE_NO_RESPONSE); memcpy(image+path+10,"/x",2);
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
    const char *get="GET /x?q=1 HTTP/1.1\r\nHost: example.test\r\n\r\n";
    assert(http_respond(&site,(const uint8_t*)get,strlen(get),true,&v));
    assert(v.status_code==200 && v.length>v.header_length && memcmp(v.bytes+v.header_length,"OK",2)==0);
    assert(v.bytes>=image && v.bytes<image+n); /* direct image-backed response */
    const char *head="HEAD /x HTTP/1.1\r\nHost: x\r\n\r\n";
    assert(http_respond(&site,(const uint8_t*)head,strlen(head),true,&v));
    assert(v.status_code==200 && v.head_only && v.length==v.header_length);
    const char *cached="GET /x HTTP/1.1\r\nHost: x\r\nIf-None-Match: \"abc\"\r\n\r\n";
    assert(http_respond(&site,(const uint8_t*)cached,strlen(cached),true,&v) && v.status_code==304);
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
