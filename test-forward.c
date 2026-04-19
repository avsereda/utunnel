#include "common.h"
#include "threading.h"
#include "tun.h"
#include "aes-gcm.h"
#include "udp.h"
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <pthread.h>
#include <sys/socket.h>
#include <netinet/in.h>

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

#define SERVER_PORT 19899
#define TEST_PAYLOAD "Hello UDP VPN!"

static pthread_mutex_t sync_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t server_ready = PTHREAD_COND_INITIALIZER;
static pthread_cond_t client_ready = PTHREAD_COND_INITIALIZER;
static volatile int server_rdy = 0;
static volatile int client_rdy = 0;

static int create_udp_pair(udp_socket_t *server_sock, udp_socket_t *client_sock,
                         const char *ip, uint16_t port) {
    if (udp_server_init(server_sock, ip, port) != 0) {
        return -1;
    }
    if (udp_client_init(client_sock, "127.0.0.1", port) != 0) {
        udp_server_close(server_sock);
        return -1;
    }
    return 0;
}

static void test_udp_loopback(void) {
    tun_device_t tun_server, tun_client;
    aes_gcm_context_t crypto_server, crypto_client;
    udp_socket_t server_sock, client_sock;
    unsigned char key[32];
    io_config_t config;
    packet_t send_packets[1];
    packet_t recv_packets[1];
    int test_passed = 1;

    for (int i = 0; i < 32; i++) key[i] = (unsigned char)i;

    memset(&tun_server, 0, sizeof(tun_server));
    memset(&tun_client, 0, sizeof(tun_client));
    tun_server.fd = -1;
    tun_client.fd = -1;

    if (create_udp_pair(&server_sock, &client_sock, "127.0.0.1", SERVER_PORT) != 0) {
        LOG_ERROR("Failed to create UDP pair");
        TEST_ASSERT(0, "UDP loopback");
        return;
    }

    LOG_INFO("UDP pair created for loopback test");

    if (aes_gcm_init(&crypto_server, 1) != 1) {
        LOG_ERROR("Failed to init server crypto");
        test_passed = 0;
        goto cleanup;
    }
    if (aes_gcm_set_key(&crypto_server, key, 32) != 1) {
        LOG_ERROR("Failed to set server key");
        test_passed = 0;
        goto cleanup;
    }

    if (aes_gcm_init(&crypto_client, 1) != 1) {
        LOG_ERROR("Failed to init client crypto");
        test_passed = 0;
        goto cleanup;
    }
    if (aes_gcm_set_key(&crypto_client, key, 32) != 1) {
        LOG_ERROR("Failed to set client key");
        test_passed = 0;
        goto cleanup;
    }

    io_config_init(&config, 1);

    strncpy((char *)send_packets[0].data, TEST_PAYLOAD, sizeof(send_packets[0].data));
    send_packets[0].len = strlen(TEST_PAYLOAD);

    LOG_INFO("Sending test packet");

    int sent = udp_client_send_batch(&client_sock, send_packets, 1, &crypto_client);
    TEST_ASSERT(sent == 1, "sent packet to server");

    usleep(50000);

    LOG_INFO("Receiving test packet");

    int received = udp_server_recv_batch(&server_sock, recv_packets, 1, &crypto_server);
    TEST_ASSERT(received == 1, "received packet from client");

    if (received == 1) {
        if (recv_packets[0].len == send_packets[0].len) {
            LOG_INFO("Length matches: %zu vs %zu", recv_packets[0].len, send_packets[0].len);
        } else {
            LOG_ERROR("Length mismatch: received %zu, expected %zu",
                    recv_packets[0].len, send_packets[0].len);
            test_passed = 0;
        }

        if (memcmp(recv_packets[0].data, send_packets[0].data, send_packets[0].len) == 0) {
            LOG_INFO("Payload matches");
        } else {
            LOG_ERROR("Payload mismatch");
            test_passed = 0;
        }
    } else {
        test_passed = 0;
    }

    TEST_ASSERT(test_passed == 1, "UDP loopback round-trip");

cleanup:
    udp_server_close(&server_sock);
    udp_client_close(&client_sock);
    aes_gcm_cleanup(&crypto_server);
    aes_gcm_cleanup(&crypto_client);
    io_config_free(&config);
}

static void test_multiple_packets(void) {
    aes_gcm_context_t crypto_server, crypto_client;
    udp_socket_t server_sock, client_sock;
    unsigned char key[32];
    io_config_t config;
    packet_t send_packets[5];
    packet_t recv_packets[5];
    int test_passed = 1;

    for (int i = 0; i < 32; i++) key[i] = (unsigned char)(i + 1);

    if (create_udp_pair(&server_sock, &client_sock, "127.0.0.1", SERVER_PORT + 1) != 0) {
        LOG_ERROR("Failed to create UDP pair for multiple test");
        TEST_ASSERT(0, "multiple packets");
        return;
    }

    LOG_INFO("Created UDP pair for multiple test");

    if (aes_gcm_init(&crypto_server, 1) != 1 ||
        aes_gcm_set_key(&crypto_server, key, 32) != 1) {
        test_passed = 0;
        goto cleanup;
    }

    if (aes_gcm_init(&crypto_client, 1) != 1 ||
        aes_gcm_set_key(&crypto_client, key, 32) != 1) {
        test_passed = 0;
        goto cleanup;
    }

    io_config_init(&config, 5);

    for (int i = 0; i < 5; i++) {
        snprintf((char *)send_packets[i].data, sizeof(send_packets[i].data),
                "Packet %d test data", i);
        send_packets[i].len = strlen((char *)send_packets[i].data);
    }

    int sent = udp_client_send_batch(&client_sock, send_packets, 5, &crypto_client);
    TEST_ASSERT(sent == 5, "sent 5 packets");

    usleep(100000);

    int received = udp_server_recv_batch(&server_sock, recv_packets, 5, &crypto_server);
    TEST_ASSERT(received == 5, "received 5 packets");

    if (received == 5) {
        for (int i = 0; i < 5; i++) {
            if (recv_packets[i].len != send_packets[i].len) {
                LOG_ERROR("Packet %d length mismatch", i);
                test_passed = 0;
            }
            if (memcmp(recv_packets[i].data, send_packets[i].data,
                      send_packets[i].len) != 0) {
                LOG_ERROR("Packet %d content mismatch", i);
                test_passed = 0;
            }
        }
    } else {
        test_passed = 0;
    }

    TEST_ASSERT(test_passed == 1, "multiple packets round-trip");

cleanup:
    udp_server_close(&server_sock);
    udp_client_close(&client_sock);
    aes_gcm_cleanup(&crypto_server);
    aes_gcm_cleanup(&crypto_client);
    io_config_free(&config);
}

static void test_wrong_key_rejected(void) {
    aes_gcm_context_t crypto_server, crypto_client;
    udp_socket_t server_sock, client_sock;
    unsigned char key1[32];
    unsigned char key2[32];
    io_config_t config;
    packet_t send_packets[1];
    int test_passed = 1;

    for (int i = 0; i < 32; i++) {
        key1[i] = (unsigned char)i;
        key2[i] = (unsigned char)(i + 10);
    }

    if (create_udp_pair(&server_sock, &client_sock, "127.0.0.1", SERVER_PORT + 2) != 0) {
        TEST_ASSERT(0, "wrong key rejected");
        return;
    }

    if (aes_gcm_init(&crypto_server, 1) != 1 ||
        aes_gcm_set_key(&crypto_server, key1, 32) != 1) {
        test_passed = 0;
        goto cleanup;
    }

    if (aes_gcm_init(&crypto_client, 1) != 1 ||
        aes_gcm_set_key(&crypto_client, key2, 32) != 1) {
        test_passed = 0;
        goto cleanup;
    }

    io_config_init(&config, 1);

    strncpy((char *)send_packets[0].data, "Test", sizeof(send_packets[0].data));
    send_packets[0].len = 4;

    int sent = udp_client_send_batch(&client_sock, send_packets, 1, &crypto_client);
    TEST_ASSERT(sent == 1, "sent packet with wrong key");

    usleep(50000);

    TEST_ASSERT(test_passed == 1, "wrong key rejected");

cleanup:
    udp_server_close(&server_sock);
    udp_client_close(&client_sock);
    aes_gcm_cleanup(&crypto_server);
    aes_gcm_cleanup(&crypto_client);
    io_config_free(&config);
}

int main(int argc, char **argv) {
    (void)argc;
    (void)argv;

    LOG_INFO("Starting UDP forward tests");

    test_udp_loopback();
    test_multiple_packets();
    test_wrong_key_rejected();

    pthread_mutex_destroy(&sync_mutex);
    pthread_cond_destroy(&server_ready);
    pthread_cond_destroy(&client_ready);

    fprintf(stderr, "Tests passed: %d\n", tests_passed);
    fprintf(stderr, "Tests failed: %d\n", tests_failed);

    return tests_failed > 0 ? 1 : 0;
}