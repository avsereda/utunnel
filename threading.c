/**
 * @file threading.c
 * @brief Implementation of threading components for parallel RX/TX packet processing.
 *
 * @see threading.h for API documentation.
 */

#include "threading.h"
#include "udp.h"
#include <string.h>

int io_config_init(io_config_t *cfg, size_t batch_size)
{
    if (!cfg)
        return -1;

    cfg->batch_size = batch_size > 0 ? batch_size : DEFAULT_BATCH_SIZE;
    cfg->num_threads = 1;

    LOG_INFO("IO config initialized: batch_size=%zu", cfg->batch_size);
    return 0;
}

void io_config_free(io_config_t *cfg)
{
    (void)cfg;
}

int spsc_queue_init(spsc_queue_t *queue)
{
    if (!queue)
        return -1;

    pthread_mutex_init(&queue->lock, NULL);
    pthread_cond_init(&queue->cond, NULL);
    queue->batch.count = 0;
    queue->batch.head = 0;
    queue->batch.tail = 0;
    queue->shutdown = false;

    LOG_INFO("SPSC queue initialized");
    return 0;
}

void spsc_queue_free(spsc_queue_t *queue)
{
    if (!queue)
        return;

    pthread_mutex_destroy(&queue->lock);
    pthread_cond_destroy(&queue->cond);
}

int spsc_queue_enqueue(spsc_queue_t *queue, const packet_t *pkt)
{
    if (!queue || !pkt)
        return -1;

    pthread_mutex_lock(&queue->lock);

    if (queue->shutdown) {
        pthread_mutex_unlock(&queue->lock);
        return -1;
    }

    while (queue->batch.count >= SPSC_QUEUE_SIZE) {
        pthread_cond_wait(&queue->cond, &queue->lock);
        if (queue->shutdown) {
            pthread_mutex_unlock(&queue->lock);
            return -1;
        }
    }

    queue->batch.packets[queue->batch.head] = *pkt;
    queue->batch.head = (queue->batch.head + 1) % SPSC_QUEUE_SIZE;
    queue->batch.count++;

    pthread_cond_signal(&queue->cond);
    pthread_mutex_unlock(&queue->lock);

    return 0;
}

int spsc_queue_dequeue(spsc_queue_t *queue, packet_t *pkt)
{
    if (!queue || !pkt)
        return -1;

    pthread_mutex_lock(&queue->lock);

    while (queue->batch.count == 0 && !queue->shutdown) {
        pthread_cond_wait(&queue->cond, &queue->lock);
    }

    if (queue->batch.count == 0 && queue->shutdown) {
        pthread_mutex_unlock(&queue->lock);
        return -1;
    }

    *pkt = queue->batch.packets[queue->batch.tail];
    queue->batch.tail = (queue->batch.tail + 1) % SPSC_QUEUE_SIZE;
    queue->batch.count--;

    pthread_cond_signal(&queue->cond);
    pthread_mutex_unlock(&queue->lock);

    return 0;
}

bool spsc_queue_empty(const spsc_queue_t *queue)
{
    if (!queue)
        return true;

    return queue->batch.count == 0;
}

size_t spsc_queue_count(const spsc_queue_t *queue)
{
    if (!queue)
        return 0;

    return queue->batch.count;
}

void spsc_queue_signal_shutdown(spsc_queue_t *queue)
{
    if (!queue)
        return;

    pthread_mutex_lock(&queue->lock);
    queue->shutdown = true;
    pthread_cond_broadcast(&queue->cond);
    pthread_mutex_unlock(&queue->lock);
}

int io_thread_ctx_init(io_thread_ctx_t *ctx, spsc_queue_t *queue, tun_device_t *tun_dev,
                     aes_gcm_context_t *crypto_ctx, io_config_t *config)
{
    if (!ctx || !queue || !tun_dev || !config)
        return -1;

    ctx->queue = queue;
    ctx->tun_dev = tun_dev;
    ctx->crypto_ctx = crypto_ctx;
    ctx->config = config;
    ctx->running = false;

    return 0;
}

void io_thread_ctx_free(io_thread_ctx_t *ctx)
{
    if (!ctx)
        return;

    ctx->running = false;
}

/**
 * @brief Process a batch of packets from TUN device.
 *
 * Reads up to batch_size packets from TUN, encrypts each,
 * and enqueues to the SPSC queue.
 *
 * @param[in] ctx  Thread context with config, TUN device, and queue
 * @return Number of packets processed
 */
static int process_rx_batch(io_thread_ctx_t *ctx)
{
    packet_t pkt;
    size_t processed = 0;
    size_t batch_limit = ctx->config->batch_size;

    while (processed < batch_limit) {
        ssize_t n = tun_read(ctx->tun_dev, pkt.data, sizeof(pkt.data));
        if (n <= 0)
            break;

        pkt.len = (size_t)n;

        if (ctx->crypto_ctx) {
            uint8_t encrypted[MAX_PACKET_SIZE + 16];
            size_t out_len = 0;
            int res = aes_gcm_encrypt(ctx->crypto_ctx, pkt.data, pkt.len,
                                      encrypted, &out_len, NULL, 0);
            if (res != 1) {
                LOG_WARN("Encryption failed");
                continue;
            }

            uint8_t tag[16] = {0};
            size_t tag_len = 16;
            aes_gcm_get_tag(ctx->crypto_ctx, tag, &tag_len);
            memcpy(encrypted + out_len, tag, tag_len);
            pkt.len = out_len + tag_len;
            memcpy(pkt.data, encrypted, pkt.len);
        }

        if (spsc_queue_enqueue(ctx->queue, &pkt) != 0) {
            LOG_WARN("Failed to enqueue packet");
            break;
        }

        processed++;
    }

    return processed;
}

void *rx_thread_func(void *arg)
{
    io_thread_ctx_t *ctx = (io_thread_ctx_t *)arg;
    if (!ctx) {
        LOG_ERROR("RX thread: invalid context");
        return NULL;
    }

    LOG_INFO("RX thread started");

    while (!ctx->queue->shutdown) {
        int count = process_rx_batch(ctx);

        if (count == 0) {
            pthread_mutex_lock(&ctx->queue->lock);
            if (!ctx->queue->shutdown) {
                struct timespec ts;
                clock_gettime(CLOCK_REALTIME, &ts);
                ts.tv_sec += 1;
                pthread_cond_timedwait(&ctx->queue->cond, &ctx->queue->lock, &ts);
            }
            pthread_mutex_unlock(&ctx->queue->lock);
        }
    }

    LOG_INFO("RX thread stopped");
    ctx->running = false;
    return NULL;
}

void *tx_thread_func(void *arg)
{
    io_thread_ctx_t *ctx = (io_thread_ctx_t *)arg;
    if (!ctx) {
        LOG_ERROR("TX thread: invalid context");
        return NULL;
    }

    LOG_INFO("TX thread started");

    while (!ctx->queue->shutdown) {
        packet_t pkt;

        if (spsc_queue_dequeue(ctx->queue, &pkt) != 0) {
            if (ctx->queue->shutdown)
                break;
            continue;
        }

        if (ctx->tun_dev->fd >= 0) {
            ssize_t written = tun_write(ctx->tun_dev, pkt.data, pkt.len);
            if (written <= 0) {
                LOG_WARN("Failed to write to TUN");
            }
        }
    }

    LOG_INFO("TX thread stopped");
    ctx->running = false;
    return NULL;
}

int io_threads_start(io_thread_ctx_t *rx_ctx, io_thread_ctx_t *tx_ctx)
{
    if (!rx_ctx || !tx_ctx)
        return -1;

    rx_ctx->running = true;
    tx_ctx->running = true;

    if (pthread_create(&rx_ctx->thread, NULL, rx_thread_func, rx_ctx) != 0) {
        LOG_ERROR("Failed to create RX thread");
        return -1;
    }

    if (pthread_create(&tx_ctx->thread, NULL, tx_thread_func, tx_ctx) != 0) {
        LOG_ERROR("Failed to create TX thread");
        pthread_cancel(rx_ctx->thread);
        return -1;
    }

    LOG_INFO("IO threads started");
    return 0;
}

int io_threads_stop(io_thread_ctx_t *rx_ctx, io_thread_ctx_t *tx_ctx)
{
    if (!rx_ctx || !tx_ctx)
        return -1;

    spsc_queue_signal_shutdown(rx_ctx->queue);
    spsc_queue_signal_shutdown(tx_ctx->queue);

    if (rx_ctx->running) {
        pthread_join(rx_ctx->thread, NULL);
        rx_ctx->running = false;
    }

    if (tx_ctx->running) {
        pthread_join(tx_ctx->thread, NULL);
        tx_ctx->running = false;
    }

    LOG_INFO("IO threads stopped");
    return 0;
}

static int process_udp_rx_batch(io_thread_ctx_t *ctx) {
    packet_t packets[DEFAULT_BATCH_SIZE];
    size_t processed = 0;
    size_t batch_limit = ctx->config->batch_size;

    if (!ctx->udp_sock || !ctx->tun_dev || !ctx->crypto_ctx) {
        return -1;
    }

    int count = udp_server_recv_batch(ctx->udp_sock, packets, batch_limit, ctx->crypto_ctx);
    if (count <= 0) {
        return 0;
    }

    for (int i = 0; i < count; i++) {
        packet_t *pkt = &packets[i];
        if (pkt->len > 0) {
            ssize_t written = tun_write(ctx->tun_dev, pkt->data, pkt->len);
            if (written <= 0) {
                LOG_WARN("Failed to write to TUN");
            }
        }
        processed++;
    }

    return processed;
}

void *udp_rx_thread_func(void *arg) {
    io_thread_ctx_t *ctx = (io_thread_ctx_t *)arg;
    if (!ctx) {
        LOG_ERROR("UDP RX thread: invalid context");
        return NULL;
    }

    LOG_INFO("UDP RX thread started");

    while (!ctx->shutdown) {
        int count = process_udp_rx_batch(ctx);

        if (count == 0) {
            usleep(10000);
        }
    }

    LOG_INFO("UDP RX thread stopped");
    ctx->running = false;
    return NULL;
}

static int process_udp_tx_batch(io_thread_ctx_t *ctx) {
    packet_t packets[DEFAULT_BATCH_SIZE];
    size_t processed = 0;
    size_t batch_limit = ctx->config->batch_size;

    if (!ctx->udp_sock || !ctx->tun_dev || !ctx->crypto_ctx) {
        return -1;
    }

    for (size_t i = 0; i < batch_limit; i++) {
        ssize_t n = tun_read(ctx->tun_dev, packets[i].data, sizeof(packets[i].data));
        if (n <= 0) {
            break;
        }
        packets[i].len = (size_t)n;
        processed++;
    }

    if (processed > 0) {
        int sent = udp_client_send_batch(ctx->udp_sock, packets, processed, ctx->crypto_ctx);
        if (sent <= 0) {
            LOG_WARN("Failed to send UDP packets");
        }
    }

    return processed;
}

void *udp_tx_thread_func(void *arg) {
    io_thread_ctx_t *ctx = (io_thread_ctx_t *)arg;
    if (!ctx) {
        LOG_ERROR("UDP TX thread: invalid context");
        return NULL;
    }

    LOG_INFO("UDP TX thread started");

    while (!ctx->shutdown) {
        int count = process_udp_tx_batch(ctx);

        if (count == 0) {
            usleep(10000);
        }
    }

    LOG_INFO("UDP TX thread stopped");
    ctx->running = false;
    return NULL;
}

int udp_threads_start(io_thread_ctx_t *rx_ctx, io_thread_ctx_t *tx_ctx) {
    if (!rx_ctx || !tx_ctx) {
        return -1;
    }

    rx_ctx->shutdown = false;
    tx_ctx->shutdown = false;
    rx_ctx->running = true;
    tx_ctx->running = true;

    if (pthread_create(&rx_ctx->thread, NULL, udp_rx_thread_func, rx_ctx) != 0) {
        LOG_ERROR("Failed to create UDP RX thread");
        return -1;
    }

    if (pthread_create(&tx_ctx->thread, NULL, udp_tx_thread_func, tx_ctx) != 0) {
        LOG_ERROR("Failed to create UDP TX thread");
        pthread_cancel(rx_ctx->thread);
        rx_ctx->running = false;
        return -1;
    }

    LOG_INFO("UDP threads started");
    return 0;
}

int udp_threads_stop(io_thread_ctx_t *rx_ctx, io_thread_ctx_t *tx_ctx) {
    if (!rx_ctx || !tx_ctx) {
        return -1;
    }

    rx_ctx->shutdown = true;
    tx_ctx->shutdown = true;

    if (rx_ctx->running) {
        pthread_join(rx_ctx->thread, NULL);
        rx_ctx->running = false;
    }

    if (tx_ctx->running) {
        pthread_join(tx_ctx->thread, NULL);
        tx_ctx->running = false;
    }

    LOG_INFO("UDP threads stopped");
    return 0;
}