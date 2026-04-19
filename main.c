#include "common.h"
#include "threading.h"
#include "tun.h"
#include "aes-gcm.h"
#include "udp.h"
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <errno.h>

static volatile sig_atomic_t running = 1;

static void signal_handler(int sig) {
    (void)sig;
    running = 0;
}

static void print_usage(const char *prog) {
    fprintf(stderr, "Usage: %s [mode] [options]\n", prog);
    fprintf(stderr, "Modes:\n");
    fprintf(stderr, "  --server --local-ip IP --local-port PORT\n");
    fprintf(stderr, "  --client --remote-ip IP --remote-port PORT\n");
    fprintf(stderr, "Options:\n");
    fprintf(stderr, "  --batch-size N    Set batch size (default: %d)\n", DEFAULT_BATCH_SIZE);
    fprintf(stderr, "  --tun-name NAME   TUN device name (default: auto)\n");
    fprintf(stderr, "  --key HEXKEY      32-byte encryption key as hex string\n");
    fprintf(stderr, "  --help           Show this help\n");
}

static int parse_hex_key(const char *hex, uint8_t *key, size_t key_len) {
    size_t hex_len = strlen(hex);
    if (hex_len != key_len * 2) {
        LOG_ERROR("Key must be %zu hex characters, got %zu", key_len * 2, hex_len);
        return -1;
    }

    for (size_t i = 0; i < key_len; i++) {
        unsigned int byte;
        if (sscanf(hex + i * 2, "%2x", &byte) != 1) {
            LOG_ERROR("Invalid hex at position %zu", i * 2);
            return -1;
        }
        key[i] = (uint8_t)byte;
    }

    return 0;
}

typedef enum {
    MODE_NONE,
    MODE_SERVER,
    MODE_CLIENT
} app_mode_t;

typedef struct {
    app_mode_t mode;
    char local_ip[64];
    uint16_t local_port;
    char remote_ip[64];
    uint16_t remote_port;
    size_t batch_size;
    char tun_name[64];
    uint8_t key[32];
    bool key_set;
} app_config_t;

static int parse_args(int argc, char **argv, app_config_t *cfg) {
    memset(cfg, 0, sizeof(*cfg));
    cfg->batch_size = DEFAULT_BATCH_SIZE;
    cfg->mode = MODE_NONE;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--server") == 0) {
            cfg->mode = MODE_SERVER;
        } else if (strcmp(argv[i], "--client") == 0) {
            cfg->mode = MODE_CLIENT;
        } else if (strcmp(argv[i], "--local-ip") == 0 && i + 1 < argc) {
            strncpy(cfg->local_ip, argv[++i], sizeof(cfg->local_ip) - 1);
        } else if (strcmp(argv[i], "--local-port") == 0 && i + 1 < argc) {
            cfg->local_port = (uint16_t)atoi(argv[++i]);
        } else if (strcmp(argv[i], "--remote-ip") == 0 && i + 1 < argc) {
            strncpy(cfg->remote_ip, argv[++i], sizeof(cfg->remote_ip) - 1);
        } else if (strcmp(argv[i], "--remote-port") == 0 && i + 1 < argc) {
            cfg->remote_port = (uint16_t)atoi(argv[++i]);
        } else if (strcmp(argv[i], "--batch-size") == 0 && i + 1 < argc) {
            cfg->batch_size = (size_t)atoi(argv[++i]);
        } else if (strcmp(argv[i], "--tun-name") == 0 && i + 1 < argc) {
            strncpy(cfg->tun_name, argv[++i], sizeof(cfg->tun_name) - 1);
        } else if (strcmp(argv[i], "--key") == 0 && i + 1 < argc) {
            if (parse_hex_key(argv[++i], cfg->key, 32) != 0) {
                return -1;
            }
            cfg->key_set = true;
        } else if (strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            exit(0);
        } else {
            fprintf(stderr, "Unknown option: %s\n", argv[i]);
            print_usage(argv[0]);
            return -1;
        }
    }

    return 0;
}

static int run_server(app_config_t *cfg) {
    tun_device_t tun_dev;
    aes_gcm_context_t crypto_ctx;
    udp_socket_t udp_sock;
    io_config_t io_config;
    io_thread_ctx_t rx_ctx;
    int ret = 0;

    LOG_INFO("Starting UDP server mode with threads");

    if (!cfg->key_set) {
        LOG_ERROR("Encryption key required (--key)");
        return -1;
    }

    if (cfg->local_port == 0) {
        LOG_ERROR("Local port required (--local-port)");
        return -1;
    }

    memset(&tun_dev, 0, sizeof(tun_dev));
    tun_dev.fd = -1;

    if (tun_create(&tun_dev, cfg->tun_name[0] ? cfg->tun_name : NULL) != 0) {
        LOG_ERROR("Failed to create TUN device");
        return -1;
    }

    LOG_INFO("TUN device created: %s", tun_dev.name);

    if (aes_gcm_init(&crypto_ctx, 1) != 1) {
        LOG_ERROR("Failed to initialize crypto");
        ret = -1;
        goto cleanup_tun;
    }

    if (aes_gcm_set_key(&crypto_ctx, cfg->key, 32) != 1) {
        LOG_ERROR("Failed to set encryption key");
        ret = -1;
        goto cleanup_crypto;
    }

    if (udp_server_init(&udp_sock, cfg->local_ip[0] ? cfg->local_ip : NULL, cfg->local_port) != 0) {
        LOG_ERROR("Failed to initialize UDP server");
        ret = -1;
        goto cleanup_crypto;
    }

    LOG_INFO("UDP server listening on %s:%d",
             cfg->local_ip[0] ? cfg->local_ip : "0.0.0.0", cfg->local_port);

    io_config_init(&io_config, cfg->batch_size);

    memset(&rx_ctx, 0, sizeof(rx_ctx));
    rx_ctx.tun_dev = &tun_dev;
    rx_ctx.udp_sock = &udp_sock;
    rx_ctx.crypto_ctx = &crypto_ctx;
    rx_ctx.config = &io_config;
    rx_ctx.shutdown = false;

    io_thread_ctx_t tx_ctx;
    memset(&tx_ctx, 0, sizeof(tx_ctx));
    tx_ctx.tun_dev = &tun_dev;
    tx_ctx.udp_sock = &udp_sock;
    tx_ctx.crypto_ctx = &crypto_ctx;
    tx_ctx.config = &io_config;
    tx_ctx.shutdown = false;

    if (pthread_create(&rx_ctx.thread, NULL, udp_rx_thread_func, &rx_ctx) != 0) {
        LOG_ERROR("Failed to create UDP RX thread");
        ret = -1;
        goto cleanup_udp;
    }

    if (pthread_create(&tx_ctx.thread, NULL, udp_tx_thread_func, &tx_ctx) != 0) {
        LOG_ERROR("Failed to create UDP TX thread");
        rx_ctx.shutdown = true;
        pthread_join(rx_ctx.thread, NULL);
        ret = -1;
        goto cleanup_udp;
    }

    while (running) {
        sleep(1);
    }

    LOG_INFO("Shutting down server...");
    rx_ctx.shutdown = true;
    tx_ctx.shutdown = true;
    pthread_join(rx_ctx.thread, NULL);
    pthread_join(tx_ctx.thread, NULL);

cleanup_udp:
    udp_server_close(&udp_sock);

cleanup_crypto:
    aes_gcm_cleanup(&crypto_ctx);

cleanup_tun:
    tun_close(&tun_dev);
    io_config_free(&io_config);

    LOG_INFO("Server stopped");
    return ret;
}

static int run_client(app_config_t *cfg) {
    tun_device_t tun_dev;
    aes_gcm_context_t crypto_ctx;
    udp_socket_t udp_sock;
    io_config_t io_config;
    io_thread_ctx_t tx_ctx;
    int ret = 0;

    LOG_INFO("Starting UDP client mode with threads");

    if (!cfg->key_set) {
        LOG_ERROR("Encryption key required (--key)");
        return -1;
    }

    if (cfg->remote_ip[0] == 0 || cfg->remote_port == 0) {
        LOG_ERROR("Remote IP and port required (--remote-ip, --remote-port)");
        return -1;
    }

    memset(&tun_dev, 0, sizeof(tun_dev));
    tun_dev.fd = -1;

    if (tun_create(&tun_dev, cfg->tun_name[0] ? cfg->tun_name : NULL) != 0) {
        LOG_ERROR("Failed to create TUN device");
        return -1;
    }

    LOG_INFO("TUN device created: %s", tun_dev.name);

    if (aes_gcm_init(&crypto_ctx, 1) != 1) {
        LOG_ERROR("Failed to initialize crypto");
        ret = -1;
        goto cleanup_tun;
    }

    if (aes_gcm_set_key(&crypto_ctx, cfg->key, 32) != 1) {
        LOG_ERROR("Failed to set encryption key");
        ret = -1;
        goto cleanup_crypto;
    }

    if (udp_client_init(&udp_sock, cfg->remote_ip, cfg->remote_port) != 0) {
        LOG_ERROR("Failed to initialize UDP client");
        ret = -1;
        goto cleanup_crypto;
    }

    LOG_INFO("UDP client sending to %s:%d", cfg->remote_ip, cfg->remote_port);

    io_config_init(&io_config, cfg->batch_size);

    io_thread_ctx_t rx_ctx;
    memset(&rx_ctx, 0, sizeof(rx_ctx));
    rx_ctx.tun_dev = &tun_dev;
    rx_ctx.udp_sock = &udp_sock;
    rx_ctx.crypto_ctx = &crypto_ctx;
    rx_ctx.config = &io_config;
    rx_ctx.shutdown = false;

    memset(&tx_ctx, 0, sizeof(tx_ctx));
    tx_ctx.tun_dev = &tun_dev;
    tx_ctx.udp_sock = &udp_sock;
    tx_ctx.crypto_ctx = &crypto_ctx;
    tx_ctx.config = &io_config;
    tx_ctx.shutdown = false;

    if (pthread_create(&rx_ctx.thread, NULL, udp_rx_thread_func, &rx_ctx) != 0) {
        LOG_ERROR("Failed to create UDP RX thread");
        ret = -1;
        goto cleanup_udp;
    }

    if (pthread_create(&tx_ctx.thread, NULL, udp_tx_thread_func, &tx_ctx) != 0) {
        LOG_ERROR("Failed to create UDP TX thread");
        rx_ctx.shutdown = true;
        pthread_join(rx_ctx.thread, NULL);
        ret = -1;
        goto cleanup_udp;
    }

    while (running) {
        sleep(1);
    }

    LOG_INFO("Shutting down client...");
    rx_ctx.shutdown = true;
    tx_ctx.shutdown = true;
    pthread_join(rx_ctx.thread, NULL);
    pthread_join(tx_ctx.thread, NULL);

cleanup_udp:
    udp_client_close(&udp_sock);

cleanup_crypto:
    aes_gcm_cleanup(&crypto_ctx);

cleanup_tun:
    tun_close(&tun_dev);
    io_config_free(&io_config);

    LOG_INFO("Client stopped");
    return ret;
}

int main(int argc, char **argv) {
    app_config_t config;
    int ret = 0;

    if (parse_args(argc, argv, &config) != 0) {
        return 1;
    }

    if (config.mode == MODE_NONE) {
        fprintf(stderr, "Error: must specify --server or --client\n\n");
        print_usage(argv[0]);
        return 1;
    }

    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);

    LOG_INFO("utunnel starting in %s mode (threaded)",
             config.mode == MODE_SERVER ? "server" : "client");

    if (config.mode == MODE_SERVER) {
        ret = run_server(&config);
    } else {
        ret = run_client(&config);
    }

    LOG_INFO("utunnel exited with code %d", ret);
    return ret;
}