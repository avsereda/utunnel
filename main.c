#include "common.h"

int main(int argc, char **argv)
{
    LOG_INFO("hello");
    return 0;
}

// struct ippacket { /* Specify alignment with 1 byte size */
// #pragma pack(1)
//     // Add fields here as needed...
// };
// {
//     uint8_t version;   // IP protocol version (4 or 6)
//     uint16_t ihl;      // Internet Header Length (in 32-bit words)
//     uint8_t tos;       // Type of Service
//     uint16_t tot_len;  // Total length of the packet (in bytes)
//     uint16_t id;       // Identification field (a unique number)
//     uint16_t frag_off; // Fragment offset and flags
//     uint8_t ttl;       // Time to live
//     uint8_t proto;     // Protocol type (e.g., TCP, UDP, ICMP)
//     uint16_t chksum;   // Checksum of the packet header
// };

// static inline void debug_packet(struct ippacket *pkt) {
//     LOG_INFO("Debugging IP packet: ");
//     unsigned int offset = 0;
//     LOG_HEX("version", &pkt->version, sizeof(pkt->version), offset);
//     LOG_HEX("ihl", &pkt->ihl, sizeof(pkt->ihl), offset += sizeof(pkt->ihl));
//     LOG_HEX("tos", &pkt->tos, sizeof(pkt->tos), offset += sizeof(pkt->tos));
//     LOG_HEX("tot_len", &pkt->tot_len, sizeof(pkt->tot_len), offset += sizeof(pkt->tot_len));
//     LOG_HEX("id", &pkt->id, sizeof(pkt->id), offset += sizeof(pkt->id));
//     LOG_HEX("frag_off", &pkt->frag_off, sizeof(pkt->frag_off), offset += sizeof(pkt->frag_off));
//     LOG_HEX("ttl", &pkt->ttl, sizeof(pkt->ttl), offset += sizeof(pkt->ttl));
//     LOG_HEX("proto", &pkt->proto, sizeof(pkt->proto), offset += sizeof(pkt->proto));
//     LOG_HEX("chksum", &pkt->chksum, sizeof(pkt->chksum), offset += sizeof(pkt->chksum));
//     LOG_INFO("\n");
// }