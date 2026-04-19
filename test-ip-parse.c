#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stdlib.h>

#include "common.h"
#include "ip_parse.h"

#define TEST_IP_SRC  {10, 0, 0, 1}
#define TEST_IP_DST  {10, 0, 0, 2}

static uint8_t build_test_packet(uint8_t *buf, size_t *len)
{
    uint8_t src_ip[4] = TEST_IP_SRC;
    uint8_t dst_ip[4] = TEST_IP_DST;

    memset(buf, 0, 64);

    buf[0] = 0x45;
    buf[1] = 0x00;
    buf[2] = 0x00;
    buf[3] = 0x34;
    buf[4] = 0x1c;
    buf[5] = 0x46;
    buf[6] = 0x40;
    buf[7] = 0x00;
    buf[8] = 0x40;
    buf[9] = 0x06;
    buf[10] = 0xb8;
    buf[11] = 0x6e;

    memcpy(buf + 12, src_ip, 4);
    memcpy(buf + 16, dst_ip, 4);

    *len = 20 + 40;

    return 1;
}

int main(void)
{
    uint8_t packet[128];
    size_t pkt_len;
    ipv4_header_t hdr;
    char dump_buf[1024];
    char payload_buf[512];

    LOG_INFO("=== IPv4 Parser Test ===");

    if (!build_test_packet(packet, &pkt_len)) {
        LOG_ERROR("failed to build packet");
        return 1;
    }

    LOG_INFO("test packet: %zu bytes", pkt_len);

    if (!ipv4_parse_header(packet, pkt_len, &hdr)) {
        LOG_ERROR("failed to parse header");
        return 1;
    }

    ipv4_dump_header(&hdr, dump_buf, sizeof(dump_buf));
    printf("%s", dump_buf);

    uint8_t *payload = packet + 20;
    size_t payload_len = pkt_len - 20;

    ipv4_dump_payload(payload, payload_len, payload_buf, sizeof(payload_buf));
    printf("%s", payload_buf);

    LOG_INFO("=== Test Complete ===");
    return 0;
}