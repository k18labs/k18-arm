#ifndef K18_NET_INTERNAL_H
#define K18_NET_INTERNAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "net.h"

enum { ETH_LEN=14, ETH_ARP=0x0806, ETH_IP=0x0800, IP_LEN=20,
       IP_UDP=17, IP_TCP=6, ARP_LEN=28, DHCP_DISCOVER=1,
       DHCP_OFFER=2, DHCP_REQUEST=3, DHCP_ACK=5, DHCP_NAK=6,
       DHCP_INIT=0, DHCP_SELECTING=1, DHCP_REQUESTING=2, DHCP_BOUND=3,
       DHCP_RENEWING=4, DHCP_REBINDING=5,
       TCP_CLOSED=0,TCP_ESTABLISHED=1,TCP_CLOSE_WAIT=2,TCP_FIN_WAIT1=3,
       TCP_FIN_WAIT2=4,TCP_CLOSING=5,TCP_LAST_ACK=6,TCP_TIME_WAIT=7,
       TCP_FIN=1,TCP_SYN=2,TCP_RST=4,TCP_PSH=8,TCP_ACK=16,
       FRAME_MAX=1518, RETRY_MAX=5 };

struct net_tx_segment {
    uint32_t seq;
    uint16_t len;
    uint8_t retries,sent,sacked,fast_retransmitted;
    uint64_t deadline;
    uint8_t data[NET_TCP_MSS];
};

struct net_conn {
    uint8_t state,tx_head,tx_count,fin_sent,fin_acked,close_requested,fin_retries,is_ipv6;
    uint8_t sack_permitted,rx_fin_pending,rx_fin_received,sack_recent_valid;
    uint8_t peer_scale,timestamps,dup_acks,in_fast_recovery;
    uint32_t generation,tx_acknowledged,rx_read_seq,rx_fin_seq,sack_recent_seq;
    uint32_t congestion_window,slow_start_threshold,recovery_seq,ca_credit,peer_ts_recent;
    uint8_t peer_mac[6];
    uint32_t peer_ip,recv_next,send_una,send_next;
    uint8_t peer_ip6[16];
    uint16_t peer_port,local_port,peer_mss;
    uint32_t peer_window;
    uint64_t deadline,idle_deadline,timewait_deadline;
    struct net_tx_segment tx[NET_TCP_TX_SLOTS];
    uint8_t rx[NET_TCP_RX_BYTES];
    uint16_t rx_head,rx_len,rx_used;
    uint8_t rx_present[NET_TCP_RX_BITMAP_BYTES];
};

struct net_context {
    uint8_t mac[6],server_mac[6];
    uint8_t ipv6_address[16],ipv6_enabled;
    uint8_t cookie_key[32];
    uint32_t xid,initial_sequence,address,mask,gateway,server_id;
    uint32_t lease_seconds;
    uint8_t dhcp_state,have_server_mac;
    uint64_t dhcp_deadline,lease_t1,lease_t2,lease_expiry;
    uint8_t dhcp_retries;
    struct net_conn conn[NET_TCP_SLOTS];
};
extern struct net_context net_ctx;

void *net_memcpy(void *dst,const void *src,size_t len);
void *net_memset(void *dst,int value,size_t len);
int net_memcmp(const void *a,const void *b,size_t len);
#define memcpy net_memcpy
#define memset net_memset
#define memcmp net_memcmp

static inline uint16_t net_be16(const uint8_t *p) { return (uint16_t)((uint16_t)p[0]<<8|p[1]); }
static inline uint32_t net_be32(const uint8_t *p) { return (uint32_t)p[0]<<24|(uint32_t)p[1]<<16|(uint32_t)p[2]<<8|p[3]; }
static inline void net_put16(uint8_t *p,uint16_t v) { p[0]=(uint8_t)(v>>8);p[1]=(uint8_t)v; }
static inline void net_put32(uint8_t *p,uint32_t v) { p[0]=(uint8_t)(v>>24);p[1]=(uint8_t)(v>>16);p[2]=(uint8_t)(v>>8);p[3]=(uint8_t)v; }

bool net_emit(const uint8_t *bytes,size_t len);
uint64_t net_now(void);
bool net_has_address(void);
void net_poll_identification(uint16_t *id);
bool net_dhcp_input(uint32_t src,uint32_t dst,const uint8_t *eth_src,const uint8_t *udp,size_t len);
void net_dhcp_start(void);
void net_dhcp_poll(void);
bool net_arp_input(const uint8_t *frame,size_t len);
void net_tcp_input(const uint8_t *eth,const uint8_t *ip,size_t ip_len);
void net_tcp_input_ipv6(const uint8_t *eth,const uint8_t *source,
                        const uint8_t *destination,const uint8_t *segment,size_t segment_len);
void net_tcp_poll(void);
void net_tcp_reset(void);
bool net_tcp_write_impl(unsigned slot,const uint8_t *bytes,size_t len);
bool net_tcp_close_impl(unsigned slot);
bool net_tcp_abort_impl(unsigned slot);
bool net_tcp_tx_progress_impl(unsigned slot,uint32_t *acknowledged);
bool net_tcp_tx_pending_impl(unsigned slot,size_t *bytes);
size_t net_tcp_read_impl(unsigned slot,uint8_t *bytes,size_t capacity);
void net_ipv4_input(const uint8_t *eth,const uint8_t *ip,size_t len);
void net_ipv6_input(const uint8_t *frame,size_t len);
bool net_send_ipv4(uint32_t dst,const uint8_t *dst_mac,uint8_t protocol,
                   const uint8_t *payload,size_t payload_len,uint16_t identification);
uint16_t net_l4_checksum(uint32_t source,uint32_t destination,uint8_t protocol,
                         const uint8_t *segment,size_t len);
size_t net_build_ipv4(uint8_t *frame,const uint8_t *dst_mac,uint32_t dst,
                      uint8_t protocol,const uint8_t *payload,size_t payload_len,
                      uint16_t identification);
size_t net_build_ipv4_from(uint8_t *frame,const uint8_t *dst_mac,uint32_t src,uint32_t dst,
                           uint8_t protocol,const uint8_t *payload,size_t payload_len,
                           uint16_t identification);

#endif
