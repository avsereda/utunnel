#ifndef IP_PARSE_H
#define IP_PARSE_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#include "common.h"

#define IP_PROTO_ICMP  1
#define IP_PROTO_TCP   6
#define IP_PROTO_UDP  17

typedef struct __attribute__((packed)) ipv4_header {
    uint8_t  ver_ihl;
    uint8_t  tos;
    uint16_t total_len;
    uint16_t id;
    uint16_t flags_frag;
    uint8_t  ttl;
    uint8_t  protocol;
    uint16_t checksum;
    uint32_t src_ip;
    uint32_t dst_ip;
} ipv4_header_t;

bool ipv4_parse_header(const uint8_t *data, size_t len, ipv4_header_t *out);

int ipv4_dump_header(const ipv4_header_t *hdr, char *buf, size_t len);

int ipv4_dump_payload(const uint8_t *payload, size_t len, char *buf, size_t buf_len);

const char *ipv4_protocol_name(uint8_t protocol);

#endif