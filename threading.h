#ifndef THREADING_H
#define THREADING_H

#include <pthread.h>
#include <stddef.h>
#include <stdbool.h>

#include "common.h"
#include "aes-gcm.h"
#include "tun.h"

#define DEFAULT_BATCH_SIZE 32
#define MAX_PACKET_SIZE 65535
#define SPSC_QUEUE_SIZE 256

typedef struct {
    size_t batch_size;
    int num_threads;
} io_config_t;

typedef struct {
    size_t len;
    uint8_t data[MAX_PACKET_SIZE];
} packet_t;

typedef struct {
    packet_t packets[SPSC_QUEUE_SIZE];
    size_t count;
    size_t head;
    size_t tail;
} packet_batch_t;

typedef struct {
    packet_batch_t batch;
    pthread_mutex_t lock;
    pthread_cond_t cond;
    volatile bool shutdown;
} spsc_queue_t;

typedef struct {
    pthread_t thread;
    spsc_queue_t *queue;
    tun_device_t *tun_dev;
    aes_gcm_context_t *crypto_ctx;
    io_config_t *config;
    volatile bool running;
} io_thread_ctx_t;

int io_config_init(io_config_t *cfg, size_t batch_size);
void io_config_free(io_config_t *cfg);

int spsc_queue_init(spsc_queue_t *queue);
void spsc_queue_free(spsc_queue_t *queue);
int spsc_queue_enqueue(spsc_queue_t *queue, const packet_t *pkt);
int spsc_queue_dequeue(spsc_queue_t *queue, packet_t *pkt);
bool spsc_queue_empty(const spsc_queue_t *queue);
size_t spsc_queue_count(const spsc_queue_t *queue);
void spsc_queue_signal_shutdown(spsc_queue_t *queue);

int io_thread_ctx_init(io_thread_ctx_t *ctx, spsc_queue_t *queue, tun_device_t *tun_dev,
                      aes_gcm_context_t *crypto_ctx, io_config_t *config);
void io_thread_ctx_free(io_thread_ctx_t *ctx);

void *rx_thread_func(void *arg);
void *tx_thread_func(void *arg);

int io_threads_start(io_thread_ctx_t *rx_ctx, io_thread_ctx_t *tx_ctx);
int io_threads_stop(io_thread_ctx_t *rx_ctx, io_thread_ctx_t *tx_ctx);

#endif