#include <stdio.h>
#include <string.h>

#include "ip_parse.h"

#define IP_VERSION_4     4
#define IP_MIN_HDR_LEN   20
#define IP_MAX_OPTIONS  40

const char *ipv4_protocol_name(uint8_t protocol)
{
    switch (protocol) {
    case IP_PROTO_ICMP: return "ICMP";
    case IP_PROTO_TCP:  return "TCP";
    case IP_PROTO_UDP:  return "UDP";
    default:            return "UNKNOWN";
    }
}

bool ipv4_parse_header(const uint8_t *data, size_t len, ipv4_header_t *out)
{
    uint8_t version;
    uint8_t ihl;

    if (!data || !out)
        RETURN_VAL_IF_FAIL(data && out, false);

    if (len < IP_MIN_HDR_LEN) {
        LOG_ERROR("packet too short: %zu bytes, need at least %d", len, IP_MIN_HDR_LEN);
        return false;
    }

    version = (data[0] >> 4) & 0x0F;
    if (version != IP_VERSION_4) {
        LOG_ERROR("not IPv4: version=%u", version);
        return false;
    }

    ihl = data[0] & 0x0F;
    if (ihl < 5) {
        LOG_ERROR("invalid IHL: %u (must be >= 5)", ihl);
        return false;
    }

    size_t hdr_len = ihl * 4;
    if (hdr_len > IP_MIN_HDR_LEN + IP_MAX_OPTIONS) {
        LOG_ERROR("IHL too large: %u", ihl);
        return false;
    }

    if (len < hdr_len) {
        LOG_ERROR("packet length %zu less than header length %zu", len, hdr_len);
        return false;
    }

    memcpy(out, data, hdr_len);

    out->total_len   = __builtin_bswap16(out->total_len);
    out->id         = __builtin_bswap16(out->id);
    out->flags_frag = __builtin_bswap16(out->flags_frag);
    out->checksum   = __builtin_bswap16(out->checksum);
    out->src_ip     = __builtin_bswap32(out->src_ip);
    out->dst_ip     = __builtin_bswap32(out->dst_ip);

    LOG_INFO("parsed IPv4: %u bytes, proto=%s, %u.%u.%u.%u -> %u.%u.%u.%u",
            out->total_len,
            ipv4_protocol_name(out->protocol),
            (out->src_ip >> 24) & 0xFF, (out->src_ip >> 16) & 0xFF,
            (out->src_ip >> 8) & 0xFF, (out->src_ip >> 0) & 0xFF,
            (out->dst_ip >> 24) & 0xFF, (out->dst_ip >> 16) & 0xFF,
            (out->dst_ip >> 8) & 0xFF, (out->dst_ip >> 0) & 0xFF);

    return true;
}

int ipv4_dump_header(const ipv4_header_t *hdr, char *buf, size_t len)
{
    int written = 0;
    uint8_t version, ihl, flags;
    uint16_t frag_offset;
    uint8_t *src, *dst;

    if (!hdr || !buf)
        RETURN_VAL_IF_FAIL(hdr && buf, -1);

    version = (hdr->ver_ihl >> 4) & 0x0F;
    ihl = hdr->ver_ihl & 0x0F;
    flags = (hdr->flags_frag >> 13) & 0x07;
    frag_offset = hdr->flags_frag & 0x1FFF;

    src = (uint8_t *)&hdr->src_ip;
    dst = (uint8_t *)&hdr->dst_ip;

    written = snprintf(buf, len,
        "IPv4 Header (%u bytes):\n"
        "  Version: %u\n"
        "  IHL: %u (%u bytes)\n"
        "  TOS/DSCP: 0x%02x\n"
        "  Total Length: %u\n"
        "  ID: 0x%04x\n"
        "  Flags: 0x%02x (", hdr->total_len,
        version,
        ihl, ihl * 4,
        hdr->tos,
        hdr->total_len,
        hdr->id,
        flags);

    if (flags & 0x04) written += snprintf(buf + written, len - written, "RF ");
    if (flags & 0x02) written += snprintf(buf + written, len - written, "DF ");
    if (flags & 0x01) written += snprintf(buf + written, len - written, "MF ");
    if (written > 0 && buf[written-1] == ' ') written--;

    written += snprintf(buf + written, len - written,
        ")\n"
        "  Fragment Offset: %u\n"
        "  TTL: %u\n"
        "  Protocol: %u (%s)\n"
        "  Checksum: 0x%04x\n"
        "  Source IP: %u.%u.%u.%u\n"
        "  Dest IP: %u.%u.%u.%u\n",
        frag_offset,
        hdr->ttl,
        hdr->protocol, ipv4_protocol_name(hdr->protocol),
        hdr->checksum,
        src[3], src[2], src[1], src[0],
        dst[3], dst[2], dst[1], dst[0]);

    return written;
}

int ipv4_dump_payload(const uint8_t *payload, size_t len, char *buf, size_t buf_len)
{
    size_t i, j;
    int written = 0;

    if (!payload || !buf)
        RETURN_VAL_IF_FAIL(payload && buf, -1);

    if (len == 0)
        return snprintf(buf, buf_len, "(empty payload)");

    written = snprintf(buf, buf_len, "Payload (%zu bytes):\n", len);

    for (i = 0; i < len && written < (int)buf_len - 1; i += 16) {
        written += snprintf(buf + written, buf_len - written, "  %04zx: ", i);

        for (j = 0; j < 16 && i + j < len; j++) {
            written += snprintf(buf + written, buf_len - written,
                "%02x ", payload[i + j]);
        }

        for (; j < 16; j++) {
            written += snprintf(buf + written, buf_len - written, "   ");
        }

        written += snprintf(buf + written, buf_len - written, " |");

        for (j = 0; j < 16 && i + j < len; j++) {
            uint8_t c = payload[i + j];
            written += snprintf(buf + written, buf_len - written, "%c",
                (c >= 32 && c < 127) ? c : '.');
        }

        written += snprintf(buf + written, buf_len - written, "|\n");
    }

    return written;
}