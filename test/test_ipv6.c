#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "net_ipv6.h"

static const uint8_t local_ip[16] = {
    0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
};
static const uint8_t peer_ip[16] = {
    0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2
};
static const uint8_t local_mac[6] = { 0x52, 0x54, 0, 0x12, 0x34, 0x56 };
static const uint8_t peer_mac[6] = { 0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee };

static void put16(uint8_t *p, uint16_t value)
{
    p[0] = (uint8_t)(value >> 8);
    p[1] = (uint8_t)value;
}

static size_t make_ns(uint8_t *frame, int solicited_node)
{
    memset(frame, 0, 128);
    if (solicited_node) {
        frame[0] = 0x33; frame[1] = 0x33; frame[2] = 0xff;
        frame[3] = local_ip[13]; frame[4] = local_ip[14]; frame[5] = local_ip[15];
    } else {
        memcpy(frame, local_mac, 6);
    }
    memcpy(frame + 6, peer_mac, 6);
    put16(frame + 12, K18_IPV6_ETHERTYPE);
    uint8_t *ip = frame + 14;
    ip[0] = 0x60;
    put16(ip + 4, 32);
    ip[6] = K18_IPV6_ICMP;
    ip[7] = 255;
    memcpy(ip + 8, peer_ip, 16);
    if (solicited_node) {
        ip[24] = 0xff; ip[25] = 2; ip[35] = 1; ip[36] = 0xff;
        ip[37] = local_ip[13]; ip[38] = local_ip[14]; ip[39] = local_ip[15];
    } else {
        memcpy(ip + 24, local_ip, 16);
    }
    uint8_t *icmp = ip + 40;
    icmp[0] = 135;
    memcpy(icmp + 8, local_ip, 16);
    icmp[24] = 1; icmp[25] = 1;
    memcpy(icmp + 26, peer_mac, 6);
    put16(icmp + 2, k18_ipv6_checksum(ip + 8, ip + 24, K18_IPV6_ICMP,
                                      icmp, 32));
    return 86;
}

static void test_checksum_and_parser(void)
{
    uint8_t packet[60] = { 0x60 };
    packet[5] = 20;
    packet[6] = K18_IPV6_TCP;
    packet[7] = 64;
    memcpy(packet + 8, peer_ip, 16);
    memcpy(packet + 24, local_ip, 16);
    packet[40 + 12] = 0x50;
    uint16_t tcp_checksum = k18_ipv6_checksum(peer_ip, local_ip, K18_IPV6_TCP,
                                               packet + 40, 20);
    put16(packet + 40 + 16, tcp_checksum);
    struct k18_ipv6_packet parsed;
    assert(k18_ipv6_parse(packet, sizeof(packet), &parsed));
    assert(parsed.payload_size == 20 && parsed.next_header == K18_IPV6_TCP);
    assert(!k18_ipv6_checksum(peer_ip, local_ip, K18_IPV6_TCP,
                              parsed.payload, parsed.payload_size));
    const uint8_t *tcp_payload = NULL;
    size_t tcp_payload_size = 99;
    assert(k18_ipv6_validate_tcp(packet, sizeof(packet), local_ip, &parsed,
                                 &tcp_payload, &tcp_payload_size));
    assert(tcp_payload == packet + 60 && tcp_payload_size == 0);
    packet[56] ^= 1;
    assert(!k18_ipv6_validate_tcp(packet, sizeof(packet), local_ip, &parsed,
                                  &tcp_payload, &tcp_payload_size));
    packet[56] ^= 1;
    packet[24] ^= 1;
    assert(!k18_ipv6_validate_tcp(packet, sizeof(packet), local_ip, &parsed,
                                  &tcp_payload, &tcp_payload_size));
    packet[24] ^= 1;
    packet[52] = 0x40; /* TCP data offset below the minimum header size. */
    put16(packet + 56, 0);
    tcp_checksum = k18_ipv6_checksum(peer_ip, local_ip, K18_IPV6_TCP,
                                     packet + 40, 20);
    put16(packet + 56, tcp_checksum);
    assert(!k18_ipv6_validate_tcp(packet, sizeof(packet), local_ip, &parsed,
                                  &tcp_payload, &tcp_payload_size));
    packet[52] = 0x50;
    put16(packet + 56, 0);
    tcp_checksum = k18_ipv6_checksum(peer_ip, local_ip, K18_IPV6_TCP,
                                     packet + 40, 20);
    put16(packet + 56, tcp_checksum);

    packet[6] = 44; /* Fragment header is intentionally unsupported. */
    assert(!k18_ipv6_parse(packet, sizeof(packet), &parsed));
    packet[6] = K18_IPV6_TCP;
    packet[0] = 0x40;
    assert(!k18_ipv6_parse(packet, sizeof(packet), &parsed));
    packet[0] = 0x60;
    packet[5] = 21;
    assert(!k18_ipv6_parse(packet, sizeof(packet), &parsed));
    packet[5] = 0;
    assert(!k18_ipv6_parse(packet, sizeof(packet), &parsed));
    assert(!k18_ipv6_parse(packet, 39, &parsed));
}

static void test_neighbor_solicitation_reply(void)
{
    uint8_t frame[128], reply[128];
    size_t frame_size = make_ns(frame, 1);
    size_t reply_size = k18_ipv6_neighbor_solicitation_reply(
        frame, frame_size, local_ip, local_mac, reply, sizeof(reply));
    assert(reply_size == 86);
    assert(reply[0] == peer_mac[0] && reply[5] == peer_mac[5]);
    assert(reply[6] == local_mac[0] && reply[11] == local_mac[5]);
    assert(reply[12] == 0x86 && reply[13] == 0xdd);
    const uint8_t *ip = reply + 14;
    const uint8_t *icmp = ip + 40;
    assert(ip[6] == K18_IPV6_ICMP && ip[7] == 255);
    assert(!memcmp(ip + 8, local_ip, 16) && !memcmp(ip + 24, peer_ip, 16));
    assert(icmp[0] == 136 && !icmp[1]);
    assert(icmp[4] == 0x60 && icmp[5] == 0 && icmp[6] == 0 && icmp[7] == 0);
    assert(!k18_ipv6_checksum(ip + 8, ip + 24, K18_IPV6_ICMP, icmp, 32));

    assert(!k18_ipv6_neighbor_solicitation_reply(
        frame, frame_size, local_ip, local_mac, reply, 85));
    frame[14 + 7] = 64; /* ND hop limit must be 255. */
    assert(!k18_ipv6_neighbor_solicitation_reply(
        frame, frame_size, local_ip, local_mac, reply, sizeof(reply)));
    frame_size = make_ns(frame, 1);
    frame[14 + 40 + 2] ^= 1; /* bad ICMPv6 checksum */
    assert(!k18_ipv6_neighbor_solicitation_reply(
        frame, frame_size, local_ip, local_mac, reply, sizeof(reply)));
    frame_size = make_ns(frame, 1);
    frame[14 + 40 + 25] = 0; /* zero-length option */
    put16(frame + 14 + 40 + 2, 0);
    put16(frame + 14 + 40 + 2,
          k18_ipv6_checksum(frame + 14 + 8, frame + 14 + 24,
                            K18_IPV6_ICMP, frame + 14 + 40, 32));
    assert(!k18_ipv6_neighbor_solicitation_reply(
        frame, frame_size, local_ip, local_mac, reply, sizeof(reply)));
    frame_size = make_ns(frame, 1);
    frame[14 + 40 + 30] ^= 1; /* SLLA must match Ethernet source. */
    put16(frame + 14 + 40 + 2, 0);
    put16(frame + 14 + 40 + 2,
          k18_ipv6_checksum(frame + 14 + 8, frame + 14 + 24,
                            K18_IPV6_ICMP, frame + 14 + 40, 32));
    assert(!k18_ipv6_neighbor_solicitation_reply(
        frame, frame_size, local_ip, local_mac, reply, sizeof(reply)));
}

static void test_dad_is_ignored(void)
{
    uint8_t frame[128], reply[128];
    size_t size = make_ns(frame, 1);
    memset(frame + 14 + 8, 0, 16);
    memset(frame + 14 + 40 + 2, 0, 2);
    put16(frame + 14 + 40 + 2,
          k18_ipv6_checksum(frame + 14 + 8, frame + 14 + 24,
                            K18_IPV6_ICMP, frame + 14 + 40, 32));
    /* DAD must not carry a source-link-layer option. */
    memset(frame + 14 + 40 + 24, 0, 8);
    put16(frame + 14 + 40 + 2, 0);
    put16(frame + 14 + 40 + 2,
          k18_ipv6_checksum(frame + 14 + 8, frame + 14 + 24,
                            K18_IPV6_ICMP, frame + 14 + 40, 32));
    assert(!k18_ipv6_neighbor_solicitation_reply(
        frame, size, local_ip, local_mac, reply, sizeof(reply)));
}

int main(void)
{
    test_checksum_and_parser();
    test_neighbor_solicitation_reply();
    test_dad_is_ignored();
    puts("IPv6 parser, checksum, and neighbor-discovery tests passed");
    return 0;
}
