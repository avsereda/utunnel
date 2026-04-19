#include <fcntl.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include <linux/if.h>
#include <linux/if_tun.h>

#include "tun.h"

static int run_ip_cmd(const char *fmt, ...)
{
    char cmd[512];
    va_list args;
    int ret;

    va_start(args, fmt);
    vsnprintf(cmd, sizeof(cmd), fmt, args);
    va_end(args);

    __log_message("running: %s", cmd);
    ret = system(cmd);
    return ret;
}

int tun_create(tun_device_t *dev, const char *name)
{
    struct ifreq ifr;
    int fd;

    if (!dev)
        RETURN_VAL_IF_FAIL(dev, -1);

    memset(dev, 0, sizeof(*dev));
    dev->fd = -1;
    dev->is_up = false;

    fd = open("/dev/net/tun", O_RDWR);
    if (fd < 0) {
        LOG_ERROR("failed to open /dev/net/tun");
        return -1;
    }

    memset(&ifr, 0, sizeof(ifr));
    ifr.ifr_flags = IFF_TUN | IFF_NO_PI;

    if (name && name[0]) {
        strncpy(ifr.ifr_name, name, IFNAMSIZ - 1);
    }

    if (ioctl(fd, TUNSETIFF, &ifr) < 0) {
        LOG_ERROR("failed to ioctl TUNSETIFF");
        close(fd);
        return -1;
    }

    strncpy(dev->name, ifr.ifr_name, IFNAMSIZ - 1);
    dev->fd = fd;

    __log_message("created tun device: %s", dev->name);
    return 0;
}

int tun_set_ip(tun_device_t *dev, const char *ip, const char *netmask)
{
    int prefix;

    if (!dev || !ip || !netmask)
        RETURN_VAL_IF_FAIL(dev && ip && netmask, -1);

    prefix = atoi(netmask);
    if (prefix <= 0 || prefix > 32)
        prefix = 24;

    if (run_ip_cmd("ip addr add %s/%d dev %s", ip, prefix, dev->name) != 0) {
        LOG_ERROR("failed to set ip address");
        return -1;
    }

    __log_message("set ip %s/%d on %s", ip, prefix, dev->name);
    return 0;
}

int tun_up(tun_device_t *dev)
{
    if (!dev)
        RETURN_VAL_IF_FAIL(dev, -1);

    if (run_ip_cmd("ip link set %s up", dev->name) != 0) {
        LOG_ERROR("failed to bring up interface");
        return -1;
    }

    dev->is_up = true;
    __log_message("interface %s is up", dev->name);
    return 0;
}

int tun_down(tun_device_t *dev)
{
    if (!dev)
        RETURN_VAL_IF_FAIL(dev, -1);

    if (run_ip_cmd("ip link set %s down", dev->name) != 0) {
        LOG_ERROR("failed to bring down interface");
        return -1;
    }

    dev->is_up = false;
    __log_message("interface %s is down", dev->name);
    return 0;
}

ssize_t tun_read(tun_device_t *dev, void *buf, size_t len)
{
    ssize_t n;

    if (!dev || !buf)
        RETURN_VAL_IF_FAIL(dev && buf, -1);

    n = read(dev->fd, buf, len);
    if (n < 0) {
        LOG_ERROR("failed to read from tun");
        return -1;
    }

    return n;
}

ssize_t tun_write(tun_device_t *dev, const void *buf, size_t len)
{
    ssize_t n;

    if (!dev || !buf)
        RETURN_VAL_IF_FAIL(dev && buf, -1);

    n = write(dev->fd, buf, len);
    if (n < 0) {
        LOG_ERROR("failed to write to tun");
        return -1;
    }

    return n;
}

void tun_close(tun_device_t *dev)
{
    if (!dev)
        return;

    if (dev->fd >= 0) {
        close(dev->fd);
        dev->fd = -1;
    }

    dev->is_up = false;
    __log_message("closed tun device: %s", dev->name);
}

ssize_t tun_read_encrypted(tun_device_t *dev, void *buf, size_t len, aes_gcm_context_t *ctx)
{
    unsigned char tag[16];
    unsigned char *encrypted;
    size_t encrypted_len, decrypted_len;
    ssize_t n;
    size_t max_encrypted_len;

    if (!dev || !buf || !ctx)
        RETURN_VAL_IF_FAIL(dev && buf && ctx, -1);

    max_encrypted_len = len + 16;
    encrypted = malloc(max_encrypted_len);
    if (!encrypted)
        return -1;

    n = read(dev->fd, encrypted, max_encrypted_len);
    if (n < 0) {
        free(encrypted);
        return -1;
    }

    if (n < 16) {
        LOG_ERROR("encrypted packet too small");
        free(encrypted);
        return -1;
    }

    encrypted_len = n - 16;
    memcpy(tag, encrypted + encrypted_len, 16);

    aes_gcm_set_tag(ctx, tag, 16);

    if (aes_gcm_decrypt(ctx, encrypted, encrypted_len, buf, &decrypted_len, NULL, 0) != 1) {
        LOG_ERROR("decryption failed");
        free(encrypted);
        return -1;
    }

    free(encrypted);
    return decrypted_len;
}

ssize_t tun_write_encrypted(tun_device_t *dev, const void *buf, size_t len, aes_gcm_context_t *ctx)
{
    unsigned char tag[16];
    unsigned char *encrypted;
    size_t encrypted_len;
    size_t out_len;
    ssize_t n;
    size_t max_encrypted_len;

    if (!dev || !buf || !ctx)
        RETURN_VAL_IF_FAIL(dev && buf && ctx, -1);

    max_encrypted_len = len + 16;
    encrypted = malloc(max_encrypted_len);
    if (!encrypted)
        return -1;

    if (aes_gcm_encrypt(ctx, (unsigned char *)buf, len, encrypted, &out_len, NULL, 0) != 1) {
        LOG_ERROR("encryption failed");
        free(encrypted);
        return -1;
    }

    encrypted_len = out_len;

    aes_gcm_get_tag(ctx, tag, &(size_t){16});

    memcpy(encrypted + encrypted_len, tag, 16);

    n = write(dev->fd, encrypted, encrypted_len + 16);
    free(encrypted);

    if (n < 0)
        return -1;

    return len;
}