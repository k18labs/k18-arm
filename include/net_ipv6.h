#ifndef K18_NET_IPV6_H
#define K18_NET_IPV6_H

#include <stddef.h>
#include <stdint.h>

enum { K18_IPV6_HEADER_SIZE = 40, K18_IPV6_ETH_HEADER_SIZE = 14,
       K18_IPV6_ETHERTYPE = 0x86dd, K18_IPV6_TCP = 6, K18_IPV6_ICMP = 58,
       K18_IPV6_MAX_PACKET = 1504 };

struct k18_ipv6_packet {
    uint8_t source[16];
    uint8_t destination[16];
    uint8_t next_header;
    uint8_t hop_limit;
    const uint8_t *payload;
    size_t payload_size;
};

/* Parse a complete IPv6 packet beginning at its 40-byte header. Extension
 * headers and jumbograms are rejected, matching K18's direct TCP/ICMPv6 path. */
int k18_ipv6_parse(const uint8_t *packet, size_t available,
                   struct k18_ipv6_packet *out);

/* Validate a direct TCPv6 segment for the configured local address. On success,
 * packet contains bounded addresses/payload and tcp_payload points past a
 * structurally valid TCP header. */
int k18_ipv6_validate_tcp(const uint8_t *ip_packet, size_t available,
                          const uint8_t local_address[16],
                          struct k18_ipv6_packet *packet,
                          const uint8_t **tcp_payload, size_t *tcp_payload_size);

/* Return the one's-complement checksum for an IPv6 pseudo-header plus payload.
 * Store this value big-endian; validation returns zero for a valid segment. */
uint16_t k18_ipv6_checksum(const uint8_t source[16], const uint8_t destination[16],
                           uint8_t next_header, const uint8_t *payload,
                           size_t payload_size);

/* Build a Neighbor Advertisement for a valid unicast Neighbor Solicitation
 * targeting local_address. DAD/unspecified-source solicitations are ignored.
 * Returns frame length, or zero when no safe reply should be sent. */
size_t k18_ipv6_neighbor_solicitation_reply(
    const uint8_t *ethernet_frame, size_t frame_size,
    const uint8_t local_address[16], const uint8_t local_mac[6],
    uint8_t *reply, size_t reply_capacity);

#endif
