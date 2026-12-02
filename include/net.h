#ifndef K18_NET_H
#define K18_NET_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum { NET_TCP_SLOTS=4, NET_TCP_MSS=1200, NET_TCP_RX_BYTES=1024, NET_TCP_TX_SLOTS=4 };

/* cookie_key must be 32 unpredictable bytes from the runtime DRBG; initial_sequence must also be random. */
bool net_init(const uint8_t mac[6],uint32_t xid,uint32_t initial_sequence,
              const uint8_t cookie_key[32]);
void net_input(const uint8_t *frame,size_t len);
void net_poll(void);
bool net_address(uint32_t *address,uint32_t *mask,uint32_t *gateway);
size_t net_connection_count(void);
bool net_tcp_write(unsigned slot,const uint8_t *bytes,size_t len);
bool net_tcp_close(unsigned slot);
size_t net_tcp_read(unsigned slot,uint8_t *bytes,size_t capacity);

uint16_t net_checksum(const void *bytes,size_t len);
uint16_t net_tcp_checksum(uint32_t source,uint32_t destination,
                          const uint8_t *segment,size_t len);

#endif
