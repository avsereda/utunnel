#include "common.h"
#include "udp.h"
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

static void test_udp_socket_init(void) {
    udp_socket_t sock;
    TEST_ASSERT(udp_socket_init(&sock, 32) == 0, "udp_socket_init");
    TEST_ASSERT(sock.fd == -1, "socket fd is -1 after init");
    TEST_ASSERT(sock.batch_size == 32, "batch size set correctly");
    udp_socket_close(&sock);
}

static void test_udp_server_init_close(void) {
    udp_socket_t sock;
    int ret = udp_server_init(&sock, "127.0.0.1", 19999);
    if (ret == 0) {
        TEST_ASSERT(sock.fd >= 0, "UDP server socket created");
        TEST_ASSERT(sock.is_server == true, "socket marked as server");
        udp_server_close(&sock);
        TEST_ASSERT(sock.fd == -1, "socket fd closed");
    } else {
        LOG_WARN("Could not create UDP server (port in use?), skipping");
    }

    TEST_ASSERT(udp_server_init(NULL, "127.0.0.1", 19999) == -1, "NULL socket fails");
}

static void test_udp_client_init_close(void) {
    udp_socket_t sock;
    int ret = udp_client_init(&sock, "127.0.0.1", 19999);
    TEST_ASSERT(ret == 0, "UDP client initialized");
    TEST_ASSERT(sock.fd >= 0, "client socket fd valid");
    TEST_ASSERT(sock.is_server == false, "socket marked as client");
    TEST_ASSERT(sock.remote.sin_family == AF_INET, "remote address family set");
    TEST_ASSERT(sock.remote.sin_port == htons(19999), "remote port set");
    udp_client_close(&sock);
    TEST_ASSERT(sock.fd == -1, "client socket closed");

    TEST_ASSERT(udp_client_init(NULL, "127.0.0.1", 19999) == -1, "NULL socket fails");
}

static void test_udp_invalid_address(void) {
    udp_socket_t sock;
    TEST_ASSERT(udp_server_init(&sock, "invalid_ip", 19999) == -1, "invalid IP fails");
    TEST_ASSERT(udp_client_init(&sock, "invalid_ip", 19999) == -1, "invalid remote IP fails");
}

int main(int argc, char **argv) {
    (void)argc;
    (void)argv;

    LOG_INFO("Starting UDP unit tests");

    test_udp_socket_init();
    test_udp_server_init_close();
    test_udp_client_init_close();
    test_udp_invalid_address();

    fprintf(stderr, "Tests passed: %d\n", tests_passed);
    fprintf(stderr, "Tests failed: %d\n", tests_failed);

    return tests_failed > 0 ? 1 : 0;
}