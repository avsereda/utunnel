/**
 * @file tun.h
 * @brief TUN device interface for creating and managing Linux TUN devices.
 */

#ifndef TUN_H
#define TUN_H

#include <stddef.h>
#include <linux/if.h>

#include "common.h"
#include "aes-gcm.h"

/**
 * @brief TUN device structure representing a virtual network interface.
 */
typedef struct tun_device {
    int fd;                  /**< File descriptor for the TUN device */
    char name[IFNAMSIZ];     /**< Name of the TUN device (e.g., tun0) */
    bool is_up;             /**< Whether the interface is up */
} tun_device_t;

/**
 * @brief Create a new TUN device.
 *
 * Opens /dev/net/tun and creates a persistent TUN interface with the
 * specified name. If name is NULL or empty, the kernel assigns a name.
 *
 * @param[out] dev     Pointer to tun_device_t to initialize
 * @param[in] name     Desired device name (can be NULL for auto-assignment)
 * @return 0 on success, -1 on failure
 */
int tun_create(tun_device_t *dev, const char *name);

/**
 * @brief Set the IP address and netmask of a TUN device.
 *
 * Uses the `ip addr add` command to assign an IP address to the interface.
 *
 * @param[in,out] dev     Pointer to the tun_device_t
 * @param[in] ip          IP address string (e.g., "10.0.0.1")
 * @param[in] netmask     Netmask prefix (e.g., "24" for 255.255.255.0)
 * @return 0 on success, -1 on failure
 */
int tun_set_ip(tun_device_t *dev, const char *ip, const char *netmask);

/**
 * @brief Bring up a TUN device.
 *
 * Uses the `ip link set up` command to enable the interface.
 *
 * @param[in,out] dev     Pointer to the tun_device_t
 * @return 0 on success, -1 on failure
 */
int tun_up(tun_device_t *dev);

/**
 * @brief Bring down a TUN device.
 *
 * Uses the `ip link set down` command to disable the interface.
 *
 * @param[in,out] dev     Pointer to the tun_device_t
 * @return 0 on success, -1 on failure
 */
int tun_down(tun_device_t *dev);

/**
 * @brief Read raw data from a TUN device.
 *
 * Reads an IP packet from the TUN interface without any decryption.
 *
 * @param[in] dev     Pointer to the tun_device_t
 * @param[out] buf    Buffer to store the read data
 * @param[in] len     Size of the buffer
 * @return Number of bytes read, -1 on failure
 */
ssize_t tun_read(tun_device_t *dev, void *buf, size_t len);

/**
 * @brief Write raw data to a TUN device.
 *
 * Writes an IP packet to the TUN interface without encryption.
 *
 * @param[in] dev     Pointer to the tun_device_t
 * @param[in] buf     Buffer containing data to write
 * @param[in] len     Number of bytes to write
 * @return Number of bytes written, -1 on failure
 */
ssize_t tun_write(tun_device_t *dev, const void *buf, size_t len);

/**
 * @brief Close and destroy a TUN device.
 *
 * Closes the file descriptor and marks the device as down.
 *
 * @param[in,out] dev     Pointer to the tun_device_t
 */
void tun_close(tun_device_t *dev);

/**
 * @brief Read and decrypt data from a TUN device.
 *
 * Reads an encrypted packet from the TUN interface, decrypts it
 * using AES-GCM, and stores the plaintext in buf.
 *
 * @param[in] dev     Pointer to the tun_device_t
 * @param[out] buf    Buffer to store decrypted data
 * @param[in] len     Size of the buffer
 * @param[in] ctx     AES-GCM context for decryption
 * @return Number of decrypted bytes, -1 on failure
 */
ssize_t tun_read_encrypted(tun_device_t *dev, void *buf, size_t len, aes_gcm_context_t *ctx);

/**
 * @brief Encrypt and write data to a TUN device.
 *
 * Encrypts the data using AES-GCM, appends the authentication tag,
 * and writes the resulting ciphertext to the TUN interface.
 *
 * @param[in] dev     Pointer to the tun_device_t
 * @param[in] buf     Buffer containing plaintext to encrypt and write
 * @param[in] len    Number of bytes to write
 * @param[in] ctx    AES-GCM context for encryption
 * @return Number of bytes written (plaintext length), -1 on failure
 */
ssize_t tun_write_encrypted(tun_device_t *dev, const void *buf, size_t len, aes_gcm_context_t *ctx);

#endif