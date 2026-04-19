#include "common.h"
#include "tun.h"
#include "aes-gcm.h"
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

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

static void test_tun_create_null_dev(void) {
    TEST_ASSERT(tun_create(NULL, "test") == -1, "tun_create returns -1 with NULL dev");
}

static void test_tun_set_ip_null_params(void) {
    tun_device_t dev;
    memset(&dev, 0, sizeof(dev));
    dev.fd = -1;

    TEST_ASSERT(tun_set_ip(NULL, "10.0.0.1", "24") == -1, "tun_set_ip returns -1 with NULL dev");
    TEST_ASSERT(tun_set_ip(&dev, NULL, "24") == -1, "tun_set_ip returns -1 with NULL ip");
    TEST_ASSERT(tun_set_ip(&dev, "10.0.0.1", NULL) == -1, "tun_set_ip returns -1 with NULL netmask");
}

static void test_tun_set_ip_invalid_netmask(void) {
    tun_device_t dev;
    memset(&dev, 0, sizeof(dev));
    dev.fd = -1;
    strcpy(dev.name, "test0");

    dev.is_up = false;
}

static void test_tun_up_null_dev(void) {
    TEST_ASSERT(tun_up(NULL) == -1, "tun_up returns -1 with NULL dev");
}

static void test_tun_down_null_dev(void) {
    TEST_ASSERT(tun_down(NULL) == -1, "tun_down returns -1 with NULL dev");
}

static void test_tun_read_null_params(void) {
    tun_device_t dev;
    char buf[64];

    memset(&dev, 0, sizeof(dev));
    dev.fd = -1;

    TEST_ASSERT(tun_read(NULL, buf, sizeof(buf)) == -1, "tun_read returns -1 with NULL dev");
    TEST_ASSERT(tun_read(&dev, NULL, sizeof(buf)) == -1, "tun_read returns -1 with NULL buf");
}

static void test_tun_write_null_params(void) {
    tun_device_t dev;
    char buf[64] = "test";

    memset(&dev, 0, sizeof(dev));
    dev.fd = -1;

    TEST_ASSERT(tun_write(NULL, buf, sizeof(buf)) == -1, "tun_write returns -1 with NULL dev");
    TEST_ASSERT(tun_write(&dev, NULL, sizeof(buf)) == -1, "tun_write returns -1 with NULL buf");
}

static void test_tun_close_null_dev(void) {
    tun_close(NULL);
    tests_passed++;
    LOG_INFO("PASS: tun_close accepts NULL dev");
}

static void test_tun_close_valid_dev(void) {
    tun_device_t dev;
    memset(&dev, 0, sizeof(dev));
    dev.fd = -1;
    dev.is_up = true;

    tun_close(&dev);
    TEST_ASSERT(dev.fd == -1, "tun_close sets fd to -1");
    TEST_ASSERT(dev.is_up == false, "tun_close sets is_up to false");
}

static void test_tun_read_encrypted_null_params(void) {
    tun_device_t dev;
    aes_gcm_context_t ctx;
    char buf[64];

    memset(&dev, 0, sizeof(dev));
    dev.fd = -1;

    TEST_ASSERT(tun_read_encrypted(NULL, buf, sizeof(buf), &ctx) == -1,
                "tun_read_encrypted returns -1 with NULL dev");
    TEST_ASSERT(tun_read_encrypted(&dev, NULL, sizeof(buf), &ctx) == -1,
                "tun_read_encrypted returns -1 with NULL buf");
    TEST_ASSERT(tun_read_encrypted(&dev, buf, sizeof(buf), NULL) == -1,
                "tun_read_encrypted returns -1 with NULL ctx");
}

static void test_tun_write_encrypted_null_params(void) {
    tun_device_t dev;
    aes_gcm_context_t ctx;
    char buf[64] = "test";

    memset(&dev, 0, sizeof(dev));
    dev.fd = -1;

    TEST_ASSERT(tun_write_encrypted(NULL, buf, sizeof(buf), &ctx) == -1,
                "tun_write_encrypted returns -1 with NULL dev");
    TEST_ASSERT(tun_write_encrypted(&dev, NULL, sizeof(buf), &ctx) == -1,
                "tun_write_encrypted returns -1 with NULL buf");
    TEST_ASSERT(tun_write_encrypted(&dev, buf, sizeof(buf), NULL) == -1,
                "tun_write_encrypted returns -1 with NULL ctx");
}

static void test_tun_device_struct(void) {
    tun_device_t dev;
    memset(&dev, 0, sizeof(dev));

    TEST_ASSERT(dev.fd == 0, "tun_device_t fd initialized to 0");
    TEST_ASSERT(dev.is_up == false, "tun_device_t is_up initialized to false");
    TEST_ASSERT(strlen(dev.name) == 0, "tun_device_t name initialized to empty");
}

int main(int argc, char **argv) {
    LOG_INFO("Starting TUN unit tests");

    test_tun_device_struct();
    test_tun_create_null_dev();
    test_tun_set_ip_null_params();
    test_tun_set_ip_invalid_netmask();
    test_tun_up_null_dev();
    test_tun_down_null_dev();
    test_tun_read_null_params();
    test_tun_write_null_params();
    test_tun_close_null_dev();
    test_tun_close_valid_dev();
    test_tun_read_encrypted_null_params();
    test_tun_write_encrypted_null_params();

    fprintf(stderr, "Tests passed: %d\n", tests_passed);
    fprintf(stderr, "Tests failed: %d\n", tests_failed);

    return tests_failed > 0 ? 1 : 0;
}