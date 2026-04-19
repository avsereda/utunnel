#ifndef TUN_H
#define TUN_H

#include <stddef.h>
#include <linux/if.h>

#include "common.h"
#include "aes-gcm.h"

typedef struct tun_device {
    int fd;
    char name[IFNAMSIZ];
    bool is_up;
} tun_device_t;

int tun_create(tun_device_t *dev, const char *name);
int tun_set_ip(tun_device_t *dev, const char *ip, const char *netmask);
int tun_up(tun_device_t *dev);
int tun_down(tun_device_t *dev);
ssize_t tun_read(tun_device_t *dev, void *buf, size_t len);
ssize_t tun_write(tun_device_t *dev, const void *buf, size_t len);
void tun_close(tun_device_t *dev);

ssize_t tun_read_encrypted(tun_device_t *dev, void *buf, size_t len, aes_gcm_context_t *ctx);
ssize_t tun_write_encrypted(tun_device_t *dev, const void *buf, size_t len, aes_gcm_context_t *ctx);

#endif