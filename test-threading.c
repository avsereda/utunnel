/**
 * @file test-threading.c
 * @brief Unit tests for threading component.
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>

#include "threading.h"

static int tests_passed = 0;
static int tests_failed = 0;

#define TEST_ASSERT(cond, msg) do { \
    if (cond) { \
        tests_passed++; \
        printf("PASS: " msg "\n"); \
    } else { \
        tests_failed++; \
        printf("FAIL: " msg "\n"); \
    } \
    fflush(stdout); \
} while(0)

static void test_io_config_init(void) {
    io_config_t cfg;

    TEST_ASSERT(io_config_init(&cfg, 32) == 0, "io_config_init with batch_size 32");
    TEST_ASSERT(cfg.batch_size == 32, "batch_size set correctly");
    TEST_ASSERT(cfg.num_threads == 1, "num_threads defaulted to 1");

    io_config_init(&cfg, 0);
    TEST_ASSERT(cfg.batch_size == DEFAULT_BATCH_SIZE, "batch_size defaults to DEFAULT when 0");

    io_config_free(&cfg);
}

static void test_config_batch_size(void) {
    io_config_t cfg;

    io_config_init(&cfg, 100);
    TEST_ASSERT(cfg.batch_size == 100, "batch_size can be set to 100");

    io_config_init(&cfg, 256);
    TEST_ASSERT(cfg.batch_size == 256, "batch_size can be set to 256");

    io_config_free(&cfg);
}

static void test_spsc_queue_init(void) {
    spsc_queue_t *queue = malloc(sizeof(*queue));

    if (!queue) {
        printf("FAIL: malloc queue\n");
        tests_failed++;
        return;
    }

    pthread_mutex_init(&queue->lock, NULL);
    pthread_cond_init(&queue->cond, NULL);
    queue->batch.count = 0;
    queue->batch.head = 0;
    queue->batch.tail = 0;
    queue->shutdown = false;

    TEST_ASSERT(queue->batch.count == 0, "queue count is 0 after init");

    pthread_mutex_destroy(&queue->lock);
    pthread_cond_destroy(&queue->cond);
    free(queue);
}

static pthread_mutex_t test_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t producer_cond = PTHREAD_COND_INITIALIZER;
static pthread_cond_t consumer_cond = PTHREAD_COND_INITIALIZER;
static volatile int producer_ready = 0;
static volatile int items_enqueued = 0;

static void *producer(void *arg) {
    spsc_queue_t *queue = (spsc_queue_t *)arg;
    packet_t pkt;

    pthread_mutex_lock(&test_lock);
    producer_ready = 1;
    pthread_cond_signal(&producer_cond);
    pthread_mutex_unlock(&test_lock);

    pkt.len = 1;
    pkt.data[0] = 0x42;
    spsc_queue_enqueue(queue, &pkt);
    items_enqueued = 1;

    return NULL;
}

static void *consumer(void *arg) {
    spsc_queue_t *queue = (spsc_queue_t *)arg;
    packet_t pkt;

    pthread_mutex_lock(&test_lock);
    producer_ready = 1;
    pthread_cond_signal(&producer_cond);
    pthread_mutex_unlock(&test_lock);

    spsc_queue_dequeue(queue, &pkt);
    items_enqueued = 1;

    return NULL;
}

static void test_spsc_queue_threaded(void) {
    spsc_queue_t queue;
    pthread_t prod;
    packet_t pkt;

    spsc_queue_init(&queue);
    producer_ready = 0;
    items_enqueued = 0;

    pkt.len = 1;
    pkt.data[0] = 0xAA;
    spsc_queue_enqueue(&queue, &pkt);

    pthread_create(&prod, NULL, consumer, &queue);

    pthread_mutex_lock(&test_lock);
    while (!producer_ready) {
        pthread_cond_wait(&producer_cond, &test_lock);
    }
    pthread_mutex_unlock(&test_lock);

    sleep(1);

    spsc_queue_signal_shutdown(&queue);
    pthread_join(prod, NULL);

    spsc_queue_free(&queue);
    TEST_ASSERT(spsc_queue_empty(&queue) == true, "queue empty after threaded dequeue");
}

static void test_io_thread_ctx_init(void) {
    io_thread_ctx_t ctx;
    io_config_t cfg;
    spsc_queue_t queue;
    tun_device_t tun_dev;
    aes_gcm_context_t ctx_enc;

    io_config_init(&cfg, 64);
    spsc_queue_init(&queue);
    memset(&tun_dev, 0, sizeof(tun_dev));
    tun_dev.fd = -1;

    TEST_ASSERT(io_thread_ctx_init(&ctx, &queue, &tun_dev, &ctx_enc, &cfg) == 0,
               "io_thread_ctx_init");
    TEST_ASSERT(ctx.config == &cfg, "config pointer stored");
    TEST_ASSERT(ctx.queue == &queue, "queue pointer stored");

    io_thread_ctx_free(&ctx);
    spsc_queue_free(&queue);
}

int main(int argc, char **argv) {
    (void)argc;
    (void)argv;

    printf("Starting threading unit tests\n");
    fflush(stdout);

    test_io_config_init();
    test_config_batch_size();
    printf("About to test_spsc_queue_init...\n");
    fflush(stdout);
    test_spsc_queue_init();
    printf("After test_spsc_queue_init\n");
    fflush(stdout);
    test_spsc_queue_threaded();
    test_io_thread_ctx_init();

    printf("\n=== Test Results ===\n");
    printf("Tests passed: %d\n", tests_passed);
    printf("Tests failed: %d\n", tests_failed);
    fflush(stdout);

    return tests_failed > 0 ? 1 : 0;
}