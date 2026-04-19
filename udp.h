/**
 * @file udp.h
 * @brief UDP socket operations for encrypted packet transmission.
 *
 * This module provides UDP socket functionality for both server and client
 * modes, with support for batched packet sending/receiving using AES-GCM
 * encryption.
 *
 * @par Packet Format
 * Each packet is transmitted with the following format:
 * @code
 * +----------------+------------------+-------------------+
 * | 4 bytes (len)  | 12 bytes (IV)    | variable (data)   |
 * +----------------+------------------+-------------------+
 * | length field   | AES-GCM IV       | ciphertext+tag   |
 * @endcode
 *
 * - Length field: 32-bit unsigned integer (network byte order)
 * - IV: AES-GCM initialization vector (12 bytes)
 * - Data: Encrypted payload with 16-byte authentication tag
 */

#ifndef UDP_H
#define UDP_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <sys/socket.h>

#include "common.h"
#include "aes-gcm.h"
#include "threading.h"
#include <netinet/in.h>

/**
 * @brief Maximum UDP packet size.
 *
 * Maximum size for a UDP datagram (65535 bytes) minus IP/UDP headers.
 */
#define UDP_MAX_PACKET_SIZE 65507

/**
 * @brief Maximum number of packets in a batch operation.
 */
#define UDP_MAX_BATCH_SIZE 64

/**
 * @brief UDP socket handle.
 *
 * Represents a UDP socket configured for either server
 * (receiving) or client (sending) operation.
 */
typedef struct udp_socket {
    int fd;                     /**< Socket file descriptor (-1 if closed) */
    struct sockaddr_in remote;  /**< Remote address (used for client mode) */
    bool is_server;             /**< true if socket is in server mode */
    size_t batch_size;          /**< Default batch size for operations */
} udp_socket_t;

/**
 * @brief Initialize a UDP server socket.
 *
 * Creates a UDP socket and binds it to the specified IP address and port.
 * The socket is configured for receiving encrypted packets.
 *
 * @param[out] sock    Socket structure to initialize
 * @param[in] ip       IP address to bind to (NULL or empty for INADDR_ANY)
 * @param[in] port     Port number to bind to
 * @return 0 on success, -1 on failure
 */
int udp_server_init(udp_socket_t *sock, const char *ip, uint16_t port);

/**
 * @brief Receive a batch of encrypted packets.
 *
 * Receives up to batch_size packets from the UDP socket, decrypts them
 * using AES-GCM, and stores the plaintext packets in the provided array.
 *
 * @param[in,out] sock        Server socket
 * @param[out] packets        Array to store received packets
 * @param[in] batch_size      Maximum number of packets to receive (0 for default)
 * @param[in] crypto          AES-GCM context for decryption
 * @return Number of packets received on success, -1 on failure
 */
int udp_server_recv_batch(udp_socket_t *sock, packet_t *packets, size_t batch_size,
                       aes_gcm_context_t *crypto);

/**
 * @brief Close a UDP server socket.
 *
 * Closes the socket and releases associated resources.
 *
 * @param[in,out] sock    Socket to close
 */
void udp_server_close(udp_socket_t *sock);

/**
 * @brief Initialize a UDP client socket.
 *
 * Creates a UDP socket configured to send packets to the specified
 * remote address.
 *
 * @param[out] sock            Socket structure to initialize
 * @param[in] remote_ip        IP address of the remote server
 * @param[in] remote_port      Port number of the remote server
 * @return 0 on success, -1 on failure
 */
int udp_client_init(udp_socket_t *sock, const char *remote_ip, uint16_t remote_port);

/**
 * @brief Send a batch of encrypted packets.
 *
 * Encrypts each packet using AES-GCM and sends it to the configured
 * remote address.
 *
 * @param[in] sock             Client socket
 * @param[in] packets          Array of packets to send
 * @param[in] batch_size       Number of packets to send (0 for default)
 * @param[in] crypto           AES-GCM context for encryption
 * @return Number of packets sent on success, -1 on failure
 */
int udp_client_send_batch(udp_socket_t *sock, const packet_t *packets, size_t batch_size,
                       aes_gcm_context_t *crypto);

/**
 * @brief Close a UDP client socket.
 *
 * Closes the socket and releases associated resources.
 *
 * @param[in,out] sock    Socket to close
 */
void udp_client_close(udp_socket_t *sock);

/**
 * @brief Initialize a UDP socket structure.
 *
 * Initializes the socket structure with default values. Does not
 * create an actual socket - use udp_server_init or udp_client_init
 * for that.
 *
 * @param[out] sock            Socket structure to initialize
 * @param[in] batch_size      Default batch size for operations
 * @return 0 on success, -1 on failure
 */
int udp_socket_init(udp_socket_t *sock, size_t batch_size);

/**
 * @brief Close a UDP socket.
 *
 * Closes the socket file descriptor if open.
 *
 * @param[in,out] sock    Socket to close
 */
void udp_socket_close(udp_socket_t *sock);

#endif
