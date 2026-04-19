/**
 * @file ip_parse.h
 * @brief IPv4 header parsing and dumping utilities.
 */

#ifndef IP_PARSE_H
#define IP_PARSE_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#include "common.h"

/**
 * @def IP_PROTO_ICMP
 * @brief ICMP protocol number (RFC 792)
 */
#define IP_PROTO_ICMP  1

/**
 * @def IP_PROTO_TCP
 * @brief TCP protocol number (RFC 793)
 */
#define IP_PROTO_TCP   6

/**
 * @def IP_PROTO_UDP
 * @brief UDP protocol number (RFC 768)
 */
#define IP_PROTO_UDP  17

/**
 * @brief IPv4 header structure (RFC 791).
 *
 * This structure maps directly to the IPv4 header fields.
 * All multi-byte fields are stored in network byte order (big-endian)
 * and converted to host byte order by ipv4_parse_header().
 *
 * @note The structure is packed to ensure no padding between fields.
 * @note The ver_ihl field contains version (upper 4 bits) and IHL (lower 4 bits).
 * @note The flags_frag field contains flags (upper 3 bits) and fragment offset (lower 13 bits).
 */
typedef struct __attribute__((packed)) ipv4_header {
    uint8_t  ver_ihl;      /**< Version (4 bits) and IHL (4 bits) */
    uint8_t  tos;          /**< Type of Service / DSCP */
    uint16_t total_len;   /**< Total packet length in bytes */
    uint16_t id;          /**< Identification for fragmentation */
    uint16_t flags_frag;  /**< Flags (3 bits) and fragment offset (13 bits) */
    uint8_t  ttl;         /**< Time to Live */
    uint8_t  protocol;    /**< Protocol (e.g., TCP=6, UDP=17, ICMP=1) */
    uint16_t checksum;   /**< Header checksum */
    uint32_t src_ip;     /**< Source IPv4 address (in host byte order after parsing) */
    uint32_t dst_ip;     /**< Destination IPv4 address (in host byte order after parsing) */
} ipv4_header_t;

/**
 * @brief Parse an IPv4 header from raw packet data.
 *
 * Validates the IPv4 header and extracts all fields into the provided
 * ipv4_header_t structure. All multi-byte fields are converted from network
 * byte order to host byte order.
 *
 * @param[in] data  Pointer to raw packet data containing IPv4 header.
 * @param[in] len  Length of the packet data in bytes.
 * @param[out] out  Pointer to ipv4_header_t structure to store parsed header.
 *
 * @return true if the header was successfully parsed and validated.
 * @return false if validation failed (invalid version, IHL, or packet too short).
 *
 * @note The function validates:
 *       - Minimum packet length (at least 20 bytes)
 *       - IP version (must be 4)
 *       - IHL (must be >= 5, representing minimum 20-byte header)
 *       - Total packet length >= header length
 *
 * @note After successful parsing, src_ip and dst_ip are stored in host byte order
 *       and can be directly compared or printed as integers.
 *
 * @par Example
 * @code
 * uint8_t packet[128];
 * ipv4_header_t hdr;
 * ssize_t n = read(tun_fd, packet, sizeof(packet));
 * if (ipv4_parse_header(packet, n, &hdr)) {
 *     printf("Source: %u.%u.%u.%u\\n",
 *            (hdr.src_ip >> 24) & 0xFF,
 *            (hdr.src_ip >> 16) & 0xFF,
 *            (hdr.src_ip >> 8) & 0xFF,
 *            hdr.src_ip & 0xFF);
 * }
 * @endcode
 */
bool ipv4_parse_header(const uint8_t *data, size_t len, ipv4_header_t *out);

/**
 * @brief Dump an IPv4 header to a human-readable string.
 *
 * Formats the parsed IPv4 header as a multi-line human-readable string
 * containing all header fields with their values.
 *
 * @param[in] hdr   Pointer to parsed ipv4_header_t structure.
 * @param[out] buf  Buffer to store the formatted string.
 * @param[in] len  Size of the output buffer in bytes.
 *
 * @return Number of characters written (excluding null terminator).
 * @return -1 if hdr or buf is NULL.
 *
 * @note The output format includes:
 *       - Version and IHL values
 *       - TOS/DSCP in hexadecimal
 *       - Total length in bytes
 *       - Identification in hexadecimal
 *       - Flags (RF, DF, MF) and fragment offset
 *       - TTL
 *       - Protocol number and name (TCP/UDP/ICMP/UNKNOWN)
 *       - Header checksum in hexadecimal
 *       - Source and destination IP addresses in dotted-decimal notation
 *
 * @par Example
 * @code
 * ipv4_header_t hdr;
 * char buf[512];
 * ipv4_parse_header(packet, pkt_len, &hdr);
 * ipv4_dump_header(&hdr, buf, sizeof(buf));
 * printf("%s", buf);
 * @endcode
 */
int ipv4_dump_header(const ipv4_header_t *hdr, char *buf, size_t len);

/**
 * @brief Dump IPv4 payload as a hexadecimal hexdump.
 *
 * Formats the payload bytes as a hexadecimal hexdump with ASCII
 * representation, similar to the output of the hexdump -C command.
 *
 * @param[in] payload  Pointer to payload data.
 * @param[in] len      Length of the payload in bytes.
 * @param[out] buf     Buffer to store the formatted hexdump.
 * @param[in] buf_len  Size of the output buffer in bytes.
 *
 * @return Number of characters written (excluding null terminator).
 * @return -1 if payload or buf is NULL.
 *
 * @note The output format is:
 *       - Offset in hexadecimal (4 digits)
 *       - 16 bytes in hexadecimal (2 digits per byte, space separated)
 *       - ASCII representation (printable characters or '.' for non-printable)
 *
 * @note If len is 0, the output will be "(empty payload)".
 *
 * @par Example
 * @code
 * uint8_t *payload = packet + 20;  // Skip IPv4 header
 * size_t payload_len = hdr.total_len - 20;
 * char hex_buf[1024];
 * ipv4_dump_payload(payload, payload_len, hex_buf, sizeof(hex_buf));
 * printf("%s", hex_buf);
 * @endcode
 */
int ipv4_dump_payload(const uint8_t *payload, size_t len, char *buf, size_t buf_len);

/**
 * @brief Get the protocol name for an IPv4 protocol number.
 *
 * Returns a human-readable name for the protocol number.
 *
 * @param[in] protocol  Protocol number (e.g., 6 for TCP).
 *
 * @return Pointer to a static string containing the protocol name.
 * @return "UNKNOWN" if the protocol number is not recognized.
 *
 * @par Example
 * @code
 * const char *name = ipv4_protocol_name(hdr.protocol);
 * printf("Protocol: %s\\n", name);
 * @endcode
 */
const char *ipv4_protocol_name(uint8_t protocol);

#endif