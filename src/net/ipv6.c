#include "net_ipv6.h"

enum { ICMP6_NS = 135, ICMP6_NA = 136, ICMP6_NS_SIZE = 24,
       ICMP6_NA_SIZE = 32, ETHERNET_HEADER = 14 };

static int bytes_are_zero(const uint8_t *bytes, size_t size);
static int is_multicast(const uint8_t address[16]);

static uint16_t read16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] << 8 | p[1]);
}

static void write16(uint8_t *p, uint16_t value)
{
    p[0] = (uint8_t)(value >> 8);
    p[1] = (uint8_t)value;
}

static void write32(uint8_t *p, uint32_t value)
{
    p[0] = (uint8_t)(value >> 24);
    p[1] = (uint8_t)(value >> 16);
    p[2] = (uint8_t)(value >> 8);
    p[3] = (uint8_t)value;
}

static uint32_t add_bytes(uint32_t sum, const uint8_t *bytes, size_t size)
{
    while (size >= 2) {
        sum += ((uint16_t)bytes[0] << 8) | bytes[1];
        bytes += 2;
        size -= 2;
    }
    if (size)
        sum += (uint16_t)bytes[0] << 8;
    return sum;
}

static uint16_t fold_sum(uint32_t sum)
{
    while (sum >> 16)
        sum = (sum & 0xffffu) + (sum >> 16);
    return (uint16_t)~sum;
}

uint16_t k18_ipv6_checksum(const uint8_t source[16], const uint8_t destination[16],
                           uint8_t next_header, const uint8_t *payload,
                           size_t payload_size)
{
    if (!source || !destination || (!payload && payload_size) ||
        payload_size > UINT32_MAX)
        return 0xffff;

    uint8_t length_and_protocol[8] = {
        (uint8_t)(payload_size >> 24), (uint8_t)(payload_size >> 16),
        (uint8_t)(payload_size >> 8), (uint8_t)payload_size,
        0, 0, 0, next_header
    };
    uint32_t sum = add_bytes(0, source, 16);
    sum = add_bytes(sum, destination, 16);
    sum = add_bytes(sum, length_and_protocol, sizeof(length_and_protocol));
    sum = add_bytes(sum, payload, payload_size);
    return fold_sum(sum);
}

int k18_ipv6_parse(const uint8_t *packet, size_t available,
                   struct k18_ipv6_packet *out)
{
    if (!packet || !out || available < K18_IPV6_HEADER_SIZE ||
        (packet[0] >> 4) != 6)
        return 0;

    size_t payload_size = read16(packet + 4);
    uint8_t next_header = packet[6];
    if (!payload_size || payload_size > K18_IPV6_MAX_PACKET - K18_IPV6_HEADER_SIZE ||
        payload_size > available - K18_IPV6_HEADER_SIZE ||
        (next_header != K18_IPV6_TCP && next_header != K18_IPV6_ICMP))
        return 0;

    for (unsigned i = 0; i < 16; ++i) {
        out->source[i] = packet[8 + i];
        out->destination[i] = packet[24 + i];
    }
    out->next_header = next_header;
    out->hop_limit = packet[7];
    out->payload = packet + K18_IPV6_HEADER_SIZE;
    out->payload_size = payload_size;
    return 1;
}

int k18_ipv6_validate_tcp(const uint8_t *ip_packet, size_t available,
                          const uint8_t local_address[16],
                          struct k18_ipv6_packet *packet,
                          const uint8_t **tcp_payload, size_t *tcp_payload_size)
{
    if (!local_address || !packet || !tcp_payload || !tcp_payload_size ||
        !k18_ipv6_parse(ip_packet, available, packet) ||
        packet->next_header != K18_IPV6_TCP || packet->payload_size < 20 ||
        is_multicast(packet->source) || bytes_are_zero(packet->source, 16))
        return 0;

    uint8_t difference = 0;
    for (unsigned i = 0; i < 16; ++i)
        difference |= packet->destination[i] ^ local_address[i];
    if (difference ||
        k18_ipv6_checksum(packet->source, packet->destination, K18_IPV6_TCP,
                          packet->payload, packet->payload_size) != 0)
        return 0;

    size_t header_size = (size_t)(packet->payload[12] >> 4) * 4u;
    if (header_size < 20 || header_size > packet->payload_size)
        return 0;
    *tcp_payload = packet->payload + header_size;
    *tcp_payload_size = packet->payload_size - header_size;
    return 1;
}

static int bytes_are_zero(const uint8_t *bytes, size_t size)
{
    uint8_t aggregate = 0;
    for (size_t i = 0; i < size; ++i)
        aggregate |= bytes[i];
    return aggregate == 0;
}

static int is_multicast(const uint8_t address[16])
{
    return address[0] == 0xff;
}

static int valid_mac(const uint8_t mac[6])
{
    return !(mac[0] & 1u) && !bytes_are_zero(mac, 6);
}

static int is_solicited_node_for(const uint8_t destination[16],
                                 const uint8_t target[16])
{
    static const uint8_t prefix[13] = {
        0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff
    };
    for (unsigned i = 0; i < sizeof(prefix); ++i)
        if (destination[i] != prefix[i])
            return 0;
    return destination[13] == target[13] &&
           destination[14] == target[14] && destination[15] == target[15];
}

static int valid_ns_options(const uint8_t *icmp, size_t size,
                            const uint8_t source[16], const uint8_t ethernet_source[6])
{
    int found_source_mac = 0;
    size_t offset = ICMP6_NS_SIZE;
    while (offset < size) {
        if (size - offset < 2)
            return 0;
        uint8_t type = icmp[offset];
        size_t option_size = (size_t)icmp[offset + 1] * 8;
        if (!option_size || option_size > size - offset)
            return 0;
        if (type == 1) {
            if (found_source_mac || option_size != 8 ||
                !valid_mac(icmp + offset + 2))
                return 0;
            /* The link-layer option must agree with the Ethernet sender. */
            uint8_t difference = 0;
            for (unsigned i = 0; i < 6; ++i)
                difference |= icmp[offset + 2 + i] ^ ethernet_source[i];
            if (difference)
                return 0;
            found_source_mac = 1;
        } else if (type == 2) {
            /* Target link-layer addresses belong in Neighbor Advertisements. */
            return 0;
        }
        offset += option_size;
    }
    if (offset != size)
        return 0;
    return bytes_are_zero(source, 16) ? !found_source_mac : found_source_mac;
}

size_t k18_ipv6_neighbor_solicitation_reply(
    const uint8_t *frame, size_t frame_size,
    const uint8_t local_address[16], const uint8_t local_mac[6],
    uint8_t *reply, size_t reply_capacity)
{
    if (!frame || !local_address || !local_mac || !reply ||
        frame_size < ETHERNET_HEADER + K18_IPV6_HEADER_SIZE ||
        read16(frame + 12) != K18_IPV6_ETHERTYPE || !valid_mac(frame + 6) ||
        is_multicast(local_address) || bytes_are_zero(local_address, 16) ||
        !valid_mac(local_mac))
        return 0;

    struct k18_ipv6_packet packet;
    const uint8_t *ip = frame + ETHERNET_HEADER;
    size_t available = frame_size - ETHERNET_HEADER;
    if (!k18_ipv6_parse(ip, available, &packet) || packet.next_header != K18_IPV6_ICMP ||
        packet.hop_limit != 255 || packet.payload_size < ICMP6_NS_SIZE)
        return 0;

    const uint8_t *icmp = packet.payload;
    if (icmp[0] != ICMP6_NS || icmp[1] != 0 || !bytes_are_zero(icmp + 4, 4) ||
        k18_ipv6_checksum(packet.source, packet.destination, K18_IPV6_ICMP,
                          icmp, packet.payload_size) != 0 ||
        is_multicast(icmp + 8) || bytes_are_zero(icmp + 8, 16))
        return 0;

    uint8_t target_diff = 0;
    for (unsigned i = 0; i < 16; ++i)
        target_diff |= icmp[8 + i] ^ local_address[i];
    int local_destination = 1;
    for (unsigned i = 0; i < 16; ++i)
        if (packet.destination[i] != local_address[i])
            local_destination = 0;
    int multicast_destination = is_solicited_node_for(packet.destination, local_address);
    if (multicast_destination) {
        if (frame[0] != 0x33 || frame[1] != 0x33 || frame[2] != 0xff ||
            frame[3] != local_address[13] || frame[4] != local_address[14] ||
            frame[5] != local_address[15])
            return 0;
    } else if (local_destination) {
        uint8_t difference = 0;
        for (unsigned i = 0; i < 6; ++i)
            difference |= frame[i] ^ local_mac[i];
        if (difference)
            return 0;
    }
    if (target_diff || !valid_ns_options(icmp, packet.payload_size,
                                         packet.source, frame + 6) ||
        bytes_are_zero(packet.source, 16) || is_multicast(packet.source) ||
        (!local_destination && !multicast_destination))
        return 0;

    const size_t total = ETHERNET_HEADER + K18_IPV6_HEADER_SIZE + ICMP6_NA_SIZE;
    if (reply_capacity < total)
        return 0;

    for (unsigned i = 0; i < 6; ++i) {
        reply[i] = frame[6 + i];
        reply[6 + i] = local_mac[i];
    }
    write16(reply + 12, K18_IPV6_ETHERTYPE);
    uint8_t *out_ip = reply + ETHERNET_HEADER;
    for (unsigned i = 0; i < 40; ++i)
        out_ip[i] = 0;
    out_ip[0] = 0x60;
    write16(out_ip + 4, ICMP6_NA_SIZE);
    out_ip[6] = K18_IPV6_ICMP;
    out_ip[7] = 255;
    for (unsigned i = 0; i < 16; ++i) {
        out_ip[8 + i] = local_address[i];
        out_ip[24 + i] = packet.source[i];
    }

    uint8_t *out_icmp = out_ip + K18_IPV6_HEADER_SIZE;
    for (unsigned i = 0; i < ICMP6_NA_SIZE; ++i)
        out_icmp[i] = 0;
    out_icmp[0] = ICMP6_NA;
    write32(out_icmp + 4, 0x60000000u); /* solicited and override */
    for (unsigned i = 0; i < 16; ++i)
        out_icmp[8 + i] = local_address[i];
    out_icmp[24] = 2; /* target link-layer address */
    out_icmp[25] = 1;
    for (unsigned i = 0; i < 6; ++i)
        out_icmp[26 + i] = local_mac[i];
    write16(out_icmp + 2, k18_ipv6_checksum(out_ip + 8, out_ip + 24,
                                            K18_IPV6_ICMP, out_icmp,
                                            ICMP6_NA_SIZE));
    return total;
}

