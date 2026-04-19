#include "udp.h"
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <arpa/inet.h>

int udp_socket_init(udp_socket_t *sock, size_t batch_size) {
    if (!sock) {
        return -1;
    }

    memset(sock, 0, sizeof(*sock));
    sock->fd = -1;
    sock->batch_size = batch_size > 0 ? batch_size : DEFAULT_BATCH_SIZE;

    return 0;
}

void udp_socket_close(udp_socket_t *sock) {
    if (!sock) {
        return;
    }

    if (sock->fd >= 0) {
        close(sock->fd);
        sock->fd = -1;
    }
}

int udp_server_init(udp_socket_t *sock, const char *ip, uint16_t port) {
    if (!sock) {
        return -1;
    }

    udp_socket_init(sock, DEFAULT_BATCH_SIZE);

    sock->fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock->fd < 0) {
        LOG_ERROR("Failed to create UDP socket: %s", strerror(errno));
        return -1;
    }

    int opt = 1;
    setsockopt(sock->fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in local;
    memset(&local, 0, sizeof(local));
    local.sin_family = AF_INET;
    local.sin_port = htons(port);

    if (ip && strlen(ip) > 0) {
        if (inet_pton(AF_INET, ip, &local.sin_addr) != 1) {
            LOG_ERROR("Invalid IP address: %s", ip);
            close(sock->fd);
            sock->fd = -1;
            return -1;
        }
    } else {
        local.sin_addr.s_addr = htonl(INADDR_ANY);
    }

    if (bind(sock->fd, (struct sockaddr *)&local, sizeof(local)) < 0) {
        LOG_ERROR("Failed to bind UDP socket to port %d: %s", port, strerror(errno));
        close(sock->fd);
        sock->fd = -1;
        return -1;
    }

    sock->is_server = true;
    LOG_INFO("UDP server listening on %s:%d", ip ? ip : "0.0.0.0", port);

    return 0;
}

int udp_server_recv_batch(udp_socket_t *sock, packet_t *packets, size_t batch_size,
                        aes_gcm_context_t *crypto) {
    if (!sock || !packets || !crypto || sock->fd < 0) {
        return -1;
    }

    if (batch_size == 0) {
        batch_size = sock->batch_size;
    }

    size_t processed = 0;
    struct sockaddr_in remote;
    socklen_t addrlen = sizeof(remote);

    while (processed < batch_size) {
        packet_t *pkt = &packets[processed];

        uint8_t raw_buf[UDP_MAX_PACKET_SIZE];
        ssize_t n = recvfrom(sock->fd, raw_buf, sizeof(raw_buf), 0,
                          (struct sockaddr *)&remote, &addrlen);

        if (n <= 0) {
            if (n < 0 && errno == EAGAIN || errno == EWOULDBLOCK) {
                break;
            }
            LOG_WARN("recvfrom failed: %s", strerror(errno));
            break;
        }

        if (n < AES_GCM_IV_LEN + AES_GCM_TAG_LEN + 4) {
            LOG_WARN("Packet too short: %zd bytes", n);
            continue;
        }

        uint32_t len_field;
        memcpy(&len_field, raw_buf, 4);
        len_field = ntohl(len_field);

        if ((size_t)n != len_field + 4) {
            LOG_WARN("Length mismatch: header=%u, actual=%zd", len_field + 4, n);
            continue;
        }

        uint8_t *encrypted = raw_buf + 4;
        size_t encrypted_len = n - 4;

        size_t plaintext_len = 0;
        if (aes_gcm_decrypt_packet(crypto, encrypted, encrypted_len,
                              pkt->data, &plaintext_len) != 1) {
            LOG_WARN("Failed to decrypt packet");
            continue;
        }

        pkt->len = plaintext_len;
        processed++;
    }

    return processed;
}

void udp_server_close(udp_socket_t *sock) {
    if (sock) {
        LOG_INFO("Closing UDP server");
        udp_socket_close(sock);
    }
}

int udp_client_init(udp_socket_t *sock, const char *remote_ip, uint16_t remote_port) {
    if (!sock) {
        return -1;
    }

    udp_socket_init(sock, DEFAULT_BATCH_SIZE);

    sock->fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock->fd < 0) {
        LOG_ERROR("Failed to create UDP socket: %s", strerror(errno));
        return -1;
    }

    memset(&sock->remote, 0, sizeof(sock->remote));
    sock->remote.sin_family = AF_INET;
    sock->remote.sin_port = htons(remote_port);

    if (inet_pton(AF_INET, remote_ip, &sock->remote.sin_addr) != 1) {
        LOG_ERROR("Invalid remote IP address: %s", remote_ip);
        close(sock->fd);
        sock->fd = -1;
        return -1;
    }

    sock->is_server = false;
    LOG_INFO("UDP client configured for %s:%d", remote_ip, remote_port);

    return 0;
}

int udp_client_send_batch(udp_socket_t *sock, const packet_t *packets, size_t batch_size,
                        aes_gcm_context_t *crypto) {
    if (!sock || !packets || !crypto || sock->fd < 0) {
        return -1;
    }

    if (batch_size == 0) {
        batch_size = sock->batch_size;
    }

    if (sock->remote.sin_addr.s_addr == 0) {
        LOG_ERROR("Remote not configured");
        return -1;
    }

    size_t processed = 0;

    for (size_t i = 0; i < batch_size; i++) {
        const packet_t *pkt = &packets[i];
        if (pkt->len == 0) {
            continue;
        }

        uint8_t encrypted[AES_GCM_IV_LEN + MAX_PACKET_SIZE + AES_GCM_TAG_LEN];
        size_t encrypted_len = 0;

        if (aes_gcm_encrypt_packet(crypto, pkt->data, pkt->len,
                              encrypted, &encrypted_len) != 1) {
            LOG_WARN("Failed to encrypt packet");
            continue;
        }

        uint32_t len_field = htonl(encrypted_len);
        uint8_t buf[4 + AES_GCM_IV_LEN + MAX_PACKET_SIZE + AES_GCM_TAG_LEN];

        memcpy(buf, &len_field, 4);
        memcpy(buf + 4, encrypted, encrypted_len);

        ssize_t sent = sendto(sock->fd, buf, 4 + encrypted_len, 0,
                           (struct sockaddr *)&sock->remote, sizeof(sock->remote));

        if (sent <= 0) {
            LOG_WARN("sendto failed: %s", strerror(errno));
            continue;
        }

        processed++;
    }

    return processed;
}

void udp_client_close(udp_socket_t *sock) {
    if (sock) {
        LOG_INFO("Closing UDP client");
        udp_socket_close(sock);
    }
}