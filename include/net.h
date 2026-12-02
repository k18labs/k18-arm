#ifndef K18_NET_H
#define K18_NET_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum { NET_TCP_SLOTS=4, NET_TCP_MSS=1200, NET_TCP_RX_BYTES=1024,
       NET_TCP_RX_BITMAP_BYTES=(NET_TCP_RX_BYTES+7)/8, NET_TCP_TX_SLOTS=4 };

/* cookie_key must be 32 unpredictable bytes from the runtime DRBG; initial_sequence must also be random. */
bool net_init(const uint8_t mac[6],uint32_t xid,uint32_t initial_sequence,
              const uint8_t cookie_key[32]);
/* Configure a static unicast IPv6 address explicitly. IPv6 is disabled until set. */
bool net_set_ipv6_address(const uint8_t address[16]);
bool net_ipv6_address(uint8_t address[16]);
void net_input(const uint8_t *frame,size_t len);
void net_poll(void);
bool net_address(uint32_t *address,uint32_t *mask,uint32_t *gateway);
size_t net_connection_count(void);
bool net_tcp_write(unsigned slot,const uint8_t *bytes,size_t len);
bool net_tcp_close(unsigned slot);
/* Send a best-effort reset and immediately release this connection slot. */
bool net_tcp_abort(unsigned slot);
/* Read the slot's cumulative count of newly acknowledged TCP sequence bytes. */
bool net_tcp_tx_progress(unsigned slot,uint32_t *acknowledged);
/* Bytes still outstanding or queued for transmission on this slot. */
bool net_tcp_tx_pending(unsigned slot,size_t *bytes);
size_t net_tcp_read(unsigned slot,uint8_t *bytes,size_t capacity);
/* Slot lifecycle for bounded per-connection protocol state. Generation changes on reuse. */
bool net_tcp_slot_info(unsigned slot,uint32_t *generation,bool *connected,bool *peer_closed);
bool net_tcp_local_port(unsigned slot,uint16_t *local_port);

uint16_t net_checksum(const void *bytes,size_t len);
uint16_t net_tcp_checksum(uint32_t source,uint32_t destination,
                          const uint8_t *segment,size_t len);

#endif
