/**
 * @file threading.h
 * @brief Threading components for parallel RX/TX packet processing.
 *
 * This module provides separate IO threads for handling packet receive (RX)
 * and transmit (TX) operations using a run-to-completion strategy.
 * Packets are processed in configurable batches via the global batch_size
 * configuration value.
 *
 * @par Thread Architecture
 * @code
 * +-----------+     +-----------+     +-----------+
 * | TUN Device| --> | RX Thread | --> | SPSC Queue| --> (network)
 * +-----------+     +-----------+     +-----------+
 *
 * +-----------+     +-----------+     +-----------+
 * | (network) | --> | SPSC Queue| --> | TX Thread | --> | TUN Device|
 * +-----------+     +-----------+     +-----------+
 * @endcode
 *
 * @par Run-to-Completion Strategy
 * Each thread processes ALL pending packets in its queue before
 * returning to wait state, maximizing throughput under load.
 */

#ifndef THREADING_H
#define THREADING_H

#include <pthread.h>
#include <stddef.h>
#include <stdbool.h>
#include <sys/socket.h>

#include "common.h"
#include "aes-gcm.h"
#include "tun.h"
#include <netinet/in.h>

typedef struct udp_socket udp_socket_t;

/**
 * @brief Default batch size for packet processing.
 *
 * Global batch size used for packet batches when no explicit
 * value is configured via CLI or config.
 */
#define DEFAULT_BATCH_SIZE 32
#define MAX_PACKET_SIZE 1500
#define SPSC_QUEUE_SIZE 64

/**
 * @brief IO thread configuration.
 *
 * Global configuration for IO threads, including batch size
 * and number of threads.
 */
typedef struct {
    size_t batch_size;    /**< Number of packets to process per batch */
    int num_threads;      /**< Number of IO threads (typically 1) */
} io_config_t;

/**
 * @brief Single packet structure.
 *
 * Holds a single packet's data and length.
 */
typedef struct {
    size_t len;                     /**< Length of packet data in bytes */
    uint8_t data[MAX_PACKET_SIZE];  /**< Packet payload */
} packet_t;

/**
 * @brief Internal packet batch storage.
 *
 * Ring buffer for storing multiple packets
 * within the SPSC queue.
 */
typedef struct {
    packet_t packets[SPSC_QUEUE_SIZE];  /**< Packet ring buffer */
    size_t count;                     /**< Number of packets in buffer */
    size_t head;                     /**< Head index for enqueue */
    size_t tail;                     /**< Tail index for dequeue */
} packet_batch_t;

/**
 * @brief Single-Producer-Single-Consumer queue.
 *
 * Thread-safe queue for passing packets between
 * RX and TX threads. Uses mutex + condition variable
 * for blocking wait semantics.
 *
 * @note This is a SPSC queue - only one producer
 *       (RX thread) and one consumer (TX thread).
 */
typedef struct {
    packet_batch_t batch;           /**< Internal packet storage */
    pthread_mutex_t lock;           /**< Mutex for thread safety */
    pthread_cond_t cond;           /**< Condition for blocking wait */
    volatile bool shutdown;        /**< Shutdown flag */
} spsc_queue_t;

/**
 * @brief IO thread context.
 *
 * Per-thread context holding all state needed
 * by RX/TX thread functions.
 */
typedef struct {
    pthread_t thread;              /**< Pthread handle */
    spsc_queue_t *queue;          /**< Queue for packet transfer */
    tun_device_t *tun_dev;        /**< TUN device for read/write */
    udp_socket_t *udp_sock;        /**< UDP socket for network I/O */
    aes_gcm_context_t *crypto_ctx;/**< AES-GCM encryption context */
    io_config_t *config;         /**< Configuration (batch_size) */
    volatile bool running;        /**< Thread running state */
    volatile bool shutdown;     /**< Shutdown flag */
} io_thread_ctx_t;

/**
 * @brief Initialize IO configuration.
 *
 * @param[out] cfg          Pointer to config structure
 * @param[in] batch_size   Desired batch size (> 0)
 * @return 0 on success, -1 on failure
 */
int io_config_init(io_config_t *cfg, size_t batch_size);

/**
 * @brief Free IO configuration resources.
 *
 * @param[in,out] cfg  Config to free
 */
void io_config_free(io_config_t *cfg);

/**
 * @brief Initialize SPSC queue.
 *
 * @param[out] queue  Queue to initialize
 * @return 0 on success, -1 on failure
 */
int spsc_queue_init(spsc_queue_t *queue);

/**
 * @brief Free SPSC queue resources.
 *
 * @param[in,out] queue  Queue to free
 */
void spsc_queue_free(spsc_queue_t *queue);

/**
 * @brief Enqueue packet to queue.
 *
 * Blocks if queue is full until space available
 * or shutdown signaled.
 *
 * @param[in,out] queue  Queue to enqueue to
 * @param[in] pkt       Packet to enqueue
 * @return 0 on success, -1 on failure (queue closed)
 */
int spsc_queue_enqueue(spsc_queue_t *queue, const packet_t *pkt);

/**
 * @brief Dequeue packet from queue.
 *
 * Blocks if queue is empty until packet
 * available or shutdown signaled.
 *
 * @param[in,out] queue  Queue to dequeue from
 * @param[out] pkt      Packet buffer for dequeued packet
 * @return 0 on success, -1 on failure (queue closed)
 */
int spsc_queue_dequeue(spsc_queue_t *queue, packet_t *pkt);

/**
 * @brief Check if queue is empty.
 *
 * @param[in] queue  Queue to check
 * @return true if empty, false otherwise
 */
bool spsc_queue_empty(const spsc_queue_t *queue);

/**
 * @brief Get number of packets in queue.
 *
 * @param[in] queue  Queue to check
 * @return Number of packets currently in queue
 */
size_t spsc_queue_count(const spsc_queue_t *queue);

/**
 * @brief Signal shutdown to queue.
 *
 * Wakes all waiting threads and sets shutdown
 * flag to prevent new enqueues/dequeues.
 *
 * @param[in,out] queue  Queue to signal shutdown
 */
void spsc_queue_signal_shutdown(spsc_queue_t *queue);

/**
 * @brief Initialize IO thread context.
 *
 * @param[out] ctx          Thread context to initialize
 * @param[in] queue         SPSC queue for packet transfer
 * @param[in] tun_dev       TUN device (NULL for TX thread direction)
 * @param[in] crypto_ctx   AES-GCM context (NULL to skip encryption)
 * @param[in] config       IO configuration
 * @return 0 on success, -1 on failure
 */
int io_thread_ctx_init(io_thread_ctx_t *ctx, spsc_queue_t *queue, tun_device_t *tun_dev,
                      aes_gcm_context_t *crypto_ctx, io_config_t *config);

/**
 * @brief Free IO thread context resources.
 *
 * @param[in,out] ctx  Thread context to free
 */
void io_thread_ctx_free(io_thread_ctx_t *ctx);

/**
 * @brief RX thread function.
 *
 * Reads packets from TUN device, encrypts with AES-GCM,
 * and enqueues to SPSC queue. Uses run-to-completion
 * strategy - processes all available packets up to
 * batch_size before waiting.
 *
 * @param[in] arg  Pointer to io_thread_ctx_t
 * @return NULL
 */
void *rx_thread_func(void *arg);

/**
 * @brief TX thread function.
 *
 * Dequeues packets from SPSC queue and writes to TUN.
 * Uses run-to-completion strategy - processes all
 * available packets before waiting.
 *
 * @param[in] arg  Pointer to io_thread_ctx_t
 * @return NULL
 */
void *tx_thread_func(void *arg);

/**
 * @brief Start IO threads.
 *
 * Creates and starts RX and TX threads.
 *
 * @param[in,out] rx_ctx  RX thread context
 * @param[in,out] tx_ctx  TX thread context
 * @return 0 on success, -1 on failure
 */
int io_threads_start(io_thread_ctx_t *rx_ctx, io_thread_ctx_t *tx_ctx);

/**
 * @brief Stop IO threads gracefully.
 *
 * Signals shutdown to queues, wakes threads,
 * and joins both RX and TX threads.
 *
 * @param[in,out] rx_ctx  RX thread context
 * @param[in,out] tx_ctx  TX thread context
 * @return 0 on success, -1 on failure
 */
int io_threads_stop(io_thread_ctx_t *rx_ctx, io_thread_ctx_t *tx_ctx);

/**
 * @brief UDP RX thread function (server mode).
 *
 * Reads packets from UDP socket, decrypts with AES-GCM,
 * and writes to TUN device. Uses run-to-completion
 * strategy - processes all available packets up to
 * batch_size before waiting.
 *
 * @param[in] arg  Pointer to io_thread_ctx_t
 * @return NULL
 */
void *udp_rx_thread_func(void *arg);

/**
 * @brief UDP TX thread function (client mode).
 *
 * Reads packets from TUN device, encrypts with AES-GCM,
 * and sends to UDP socket. Uses run-to-completion
 * strategy - processes all available packets up to
 * batch_size before waiting.
 *
 * @param[in] arg  Pointer to io_thread_ctx_t
 * @return NULL
 */
void *udp_tx_thread_func(void *arg);

/**
 * @brief Start UDP threading mode.
 *
 * Creates and starts UDP RX and TX threads.
 *
 * @param[in,out] rx_ctx  RX thread context
 * @param[in,out] tx_ctx  TX thread context
 * @return 0 on success, -1 on failure
 */
int udp_threads_start(io_thread_ctx_t *rx_ctx, io_thread_ctx_t *tx_ctx);

/**
 * @brief Stop UDP threads gracefully.
 *
 * Signals shutdown to threads, wakes threads,
 * and joins both RX and TX threads.
 *
 * @param[in,out] rx_ctx  RX thread context
 * @param[in,out] tx_ctx  TX thread context
 * @return 0 on success, -1 on failure
 */
int udp_threads_stop(io_thread_ctx_t *rx_ctx, io_thread_ctx_t *tx_ctx);

#endif