#include "common.h"
#include "threading.h"
#include "tun.h"
#include "aes-gcm.h"
#include <stdlib.h>
#include <string.h>
#include <signal.h>

static volatile sig_atomic_t running = 1;

static void signal_handler(int sig)
{
    (void)sig;
    running = 0;
}

static void print_usage(const char *prog)
{
    fprintf(stderr, "Usage: %s [options]\n", prog);
    fprintf(stderr, "Options:\n");
    fprintf(stderr, "  --batch-size N    Set batch size (default: %d)\n", DEFAULT_BATCH_SIZE);
    fprintf(stderr, "  --tun-name NAME  TUN device name (default: auto)\n");
    fprintf(stderr, "  --help          Show this help\n");
}

int main(int argc, char **argv)
{
    io_config_t config;
    tun_device_t tun_dev;
    aes_gcm_context_t crypto_ctx;
    spsc_queue_t rx_queue, tx_queue;
    io_thread_ctx_t rx_ctx, tx_ctx;
    int ret = 0;

    size_t batch_size = DEFAULT_BATCH_SIZE;
    const char *tun_name = NULL;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--batch-size") == 0 && i + 1 < argc) {
            batch_size = (size_t)atoi(argv[++i]);
        } else if (strcmp(argv[i], "--tun-name") == 0 && i + 1 < argc) {
            tun_name = argv[++i];
        } else if (strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        } else {
            fprintf(stderr, "Unknown option: %s\n", argv[i]);
            print_usage(argv[0]);
            return 1;
        }
    }

    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);

    LOG_INFO("Starting utunnel with batch_size=%zu", batch_size);

    io_config_init(&config, batch_size);

    memset(&tun_dev, 0, sizeof(tun_dev));
    tun_dev.fd = -1;

    if (tun_create(&tun_dev, tun_name) != 0) {
        LOG_ERROR("Failed to create TUN device");
        return 1;
    }

    LOG_INFO("TUN device created: %s", tun_dev.name);

    if (aes_gcm_init(&crypto_ctx, 1) != 1) {
        LOG_ERROR("Failed to initialize crypto");
        ret = 1;
        goto cleanup_tun;
    }

    spsc_queue_init(&rx_queue);
    spsc_queue_init(&tx_queue);

    io_thread_ctx_init(&rx_ctx, &rx_queue, &tun_dev, &crypto_ctx, &config);
    io_thread_ctx_init(&tx_ctx, &tx_queue, &tun_dev, &crypto_ctx, &config);

    if (io_threads_start(&rx_ctx, &tx_ctx) != 0) {
        LOG_ERROR("Failed to start IO threads");
        ret = 1;
        goto cleanup_threads;
    }

    while (running) {
        sleep(1);
    }

    LOG_INFO("Shutting down...");

cleanup_threads:
    io_threads_stop(&rx_ctx, &tx_ctx);
    io_thread_ctx_free(&rx_ctx);
    io_thread_ctx_free(&tx_ctx);
    spsc_queue_free(&rx_queue);
    spsc_queue_free(&tx_queue);

    aes_gcm_cleanup(&crypto_ctx);

cleanup_tun:
    tun_close(&tun_dev);
    io_config_free(&config);

    LOG_INFO("utunnel stopped");
    return ret;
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