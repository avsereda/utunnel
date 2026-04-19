#include "common.h"
#include "ip_parse.h"
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

static int tests_passed = 0;
static int tests_failed = 0;

#define TEST_ASSERT(cond, msg) do { \
    if (cond) { \
        tests_passed++; \
        LOG_INFO("PASS: " msg); \
    } else { \
        tests_failed++; \
        LOG_ERROR("FAIL: " msg); \
    } \
} while(0)

static void build_tcp_packet(uint8_t *buf, size_t *len,
                              uint8_t src_ip[4], uint8_t dst_ip[4],
                              uint16_t id, uint8_t ttl)
{
    memset(buf, 0, 128);

    buf[0] = 0x45;
    buf[1] = 0x00;
    buf[2] = ((64) >> 8) & 0xFF;
    buf[3] = (64) & 0xFF;
    buf[4] = ((id) >> 8) & 0xFF;
    buf[5] = (id) & 0xFF;
    buf[6] = 0x40;
    buf[7] = 0x00;
    buf[8] = ttl;
    buf[9] = 0x06;
    buf[10] = 0x00;
    buf[11] = 0x00;

    memcpy(buf + 12, src_ip, 4);
    memcpy(buf + 16, dst_ip, 4);

    *len = 64;
}

static void build_udp_packet(uint8_t *buf, size_t *len,
                             uint8_t src_ip[4], uint8_t dst_ip[4])
{
    memset(buf, 0, 128);

    buf[0] = 0x45;
    buf[1] = 0x00;
    buf[2] = ((60) >> 8) & 0xFF;
    buf[3] = (60) & 0xFF;
    buf[4] = 0x00;
    buf[5] = 0x01;
    buf[6] = 0x40;
    buf[7] = 0x00;
    buf[8] = 64;
    buf[9] = 0x11;
    buf[10] = 0x00;
    buf[11] = 0x00;

    memcpy(buf + 12, src_ip, 4);
    memcpy(buf + 16, dst_ip, 4);

    *len = 60;
}

static void build_icmp_packet(uint8_t *buf, size_t *len)
{
    uint8_t src[4] = {192, 168, 1, 1};
    uint8_t dst[4] = {192, 168, 1, 2};

    memset(buf, 0, 128);

    buf[0] = 0x45;
    buf[1] = 0x00;
    buf[2] = ((64) >> 8) & 0xFF;
    buf[3] = (64) & 0xFF;
    buf[4] = 0x00;
    buf[5] = 0x01;
    buf[6] = 0x00;
    buf[7] = 0x00;
    buf[8] = 64;
    buf[9] = 0x01;
    buf[10] = 0x00;
    buf[11] = 0x00;

    memcpy(buf + 12, src, 4);
    memcpy(buf + 16, dst, 4);

    *len = 64;
}

static void test_parse_tcp_packet(void)
{
    uint8_t packet[128];
    size_t pkt_len;
    ipv4_header_t hdr;
    uint8_t src_ip[4] = {10, 0, 0, 1};
    uint8_t dst_ip[4] = {10, 0, 0, 2};

    build_tcp_packet(packet, &pkt_len, src_ip, dst_ip, 0x1234, 64);

    TEST_ASSERT(ipv4_parse_header(packet, pkt_len, &hdr) == true, "parse TCP packet");

    TEST_ASSERT(hdr.ver_ihl == 0x45, "version/IHL = 0x45");
    TEST_ASSERT(hdr.total_len == 64, "total length = 64");
    TEST_ASSERT(hdr.id == 0x1234, "identification = 0x1234");
    TEST_ASSERT(hdr.ttl == 64, "TTL = 64");
    TEST_ASSERT(hdr.protocol == IP_PROTO_TCP, "protocol = TCP");
    TEST_ASSERT(hdr.src_ip == 0x0A000001, "source IP = 10.0.0.1");
    TEST_ASSERT(hdr.dst_ip == 0x0A000002, "dest IP = 10.0.0.2");
}

static void test_parse_udp_packet(void)
{
    uint8_t packet[128];
    size_t pkt_len;
    ipv4_header_t hdr;
    uint8_t src_ip[4] = {192, 168, 1, 100};
    uint8_t dst_ip[4] = {192, 168, 1, 200};

    build_udp_packet(packet, &pkt_len, src_ip, dst_ip);

    TEST_ASSERT(ipv4_parse_header(packet, pkt_len, &hdr) == true, "parse UDP packet");

    TEST_ASSERT(hdr.protocol == IP_PROTO_UDP, "protocol = UDP");
    TEST_ASSERT(hdr.total_len == 60, "total length = 60");
}

static void test_parse_icmp_packet(void)
{
    uint8_t packet[128];
    size_t pkt_len;
    ipv4_header_t hdr;

    build_icmp_packet(packet, &pkt_len);

    TEST_ASSERT(ipv4_parse_header(packet, pkt_len, &hdr) == true, "parse ICMP packet");

    TEST_ASSERT(hdr.protocol == IP_PROTO_ICMP, "protocol = ICMP");
}

static void test_parse_packet_too_short(void)
{
    uint8_t packet[10];
    ipv4_header_t hdr;

    memset(packet, 0, sizeof(packet));

    TEST_ASSERT(ipv4_parse_header(packet, sizeof(packet), &hdr) == false,
               "parse fails for packet too short");
}

static void test_parse_not_ipv4(void)
{
    uint8_t packet[64];
    ipv4_header_t hdr;

    memset(packet, 0, sizeof(packet));
    packet[0] = 0x60;

    TEST_ASSERT(ipv4_parse_header(packet, sizeof(packet), &hdr) == false,
               "parse fails for non-IPv4 packet");
}

static void test_parse_invalid_ihl(void)
{
    uint8_t packet[64];
    ipv4_header_t hdr;

    memset(packet, 0, sizeof(packet));
    packet[0] = 0x40;

    TEST_ASSERT(ipv4_parse_header(packet, sizeof(packet), &hdr) == false,
               "parse fails for invalid IHL");
}

static void test_protocol_name(void)
{
    TEST_ASSERT(strcmp(ipv4_protocol_name(IP_PROTO_ICMP), "ICMP") == 0,
               "protocol name ICMP");
    TEST_ASSERT(strcmp(ipv4_protocol_name(IP_PROTO_TCP), "TCP") == 0,
               "protocol name TCP");
    TEST_ASSERT(strcmp(ipv4_protocol_name(IP_PROTO_UDP), "UDP") == 0,
               "protocol name UDP");
    TEST_ASSERT(strcmp(ipv4_protocol_name(99), "UNKNOWN") == 0,
               "protocol name UNKNOWN for unknown protocol");
}

static void test_dump_header(void)
{
    uint8_t packet[128];
    size_t pkt_len;
    ipv4_header_t hdr;
    char buf[512];
    int len;
    uint8_t src_ip[4] = {10, 0, 0, 1};
    uint8_t dst_ip[4] = {10, 0, 0, 2};

    build_tcp_packet(packet, &pkt_len, src_ip, dst_ip, 0x5678, 128);
    ipv4_parse_header(packet, pkt_len, &hdr);

    len = ipv4_dump_header(&hdr, buf, sizeof(buf));

    TEST_ASSERT(len > 0, "dump_header returns positive length");
    TEST_ASSERT(strstr(buf, "Version: 4") != NULL, "dump contains version");
    TEST_ASSERT(strstr(buf, "TCP") != NULL, "dump contains protocol name");
    TEST_ASSERT(strstr(buf, "10.0.0.1") != NULL, "dump contains source IP");
    TEST_ASSERT(strstr(buf, "10.0.0.2") != NULL, "dump contains dest IP");
    TEST_ASSERT(strstr(buf, "TTL: 128") != NULL, "dump contains TTL");
}

static void test_dump_payload(void)
{
    uint8_t payload[48];
    char buf[512];
    int len;
    size_t i;

    for (i = 0; i < sizeof(payload); i++)
        payload[i] = (uint8_t)i;

    len = ipv4_dump_payload(payload, sizeof(payload), buf, sizeof(buf));

    TEST_ASSERT(len > 0, "dump_payload returns positive length");
    TEST_ASSERT(strstr(buf, "Payload (48 bytes)") != NULL,
               "dump contains payload size");
    TEST_ASSERT(strstr(buf, "00 01 02 03") != NULL,
               "dump contains hex bytes");
}

static void test_dump_payload_empty(void)
{
    uint8_t payload[4] = {0};
    char buf[128];
    int len;

    len = ipv4_dump_payload(payload, 0, buf, sizeof(buf));

    TEST_ASSERT(len > 0, "dump_payload handles empty payload");
    TEST_ASSERT(strstr(buf, "(empty payload)") != NULL,
               "dump shows empty payload message");
}

static void test_dump_payload_ascii(void)
{
    uint8_t payload[] = "Hello, World!";
    char buf[256];
    int len;

    len = ipv4_dump_payload(payload, sizeof(payload) - 1, buf, sizeof(buf));

    TEST_ASSERT(len > 0, "dump_payload with ASCII");
    TEST_ASSERT(strstr(buf, "Hello") != NULL,
               "dump shows ASCII characters");
}

int main(int argc, char **argv) {
    LOG_INFO("Starting IPv4 parser unit tests");

    test_parse_tcp_packet();
    test_parse_udp_packet();
    test_parse_icmp_packet();
    test_parse_packet_too_short();
    test_parse_not_ipv4();
    test_parse_invalid_ihl();
    test_protocol_name();
    test_dump_header();
    test_dump_payload();
    test_dump_payload_empty();
    test_dump_payload_ascii();

    fprintf(stderr, "Tests passed: %d\n", tests_passed);
    fprintf(stderr, "Tests failed: %d\n", tests_failed);

    return tests_failed > 0 ? 1 : 0;
}