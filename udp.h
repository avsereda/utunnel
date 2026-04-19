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

#define UDP_MAX_PACKET_SIZE 65507
#define UDP_MAX_BATCH_SIZE 64

typedef struct udp_socket {
    int fd;
    struct sockaddr_in remote;
    bool is_server;
    size_t batch_size;
} udp_socket_t;

int udp_server_init(udp_socket_t *sock, const char *ip, uint16_t port);
int udp_server_recv_batch(udp_socket_t *sock, packet_t *packets, size_t batch_size,
                       aes_gcm_context_t *crypto);
void udp_server_close(udp_socket_t *sock);

int udp_client_init(udp_socket_t *sock, const char *remote_ip, uint16_t remote_port);
int udp_client_send_batch(udp_socket_t *sock, const packet_t *packets, size_t batch_size,
                       aes_gcm_context_t *crypto);
void udp_client_close(udp_socket_t *sock);

int udp_socket_init(udp_socket_t *sock, size_t batch_size);
void udp_socket_close(udp_socket_t *sock);

#endif