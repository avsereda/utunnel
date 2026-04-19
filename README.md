# utunnel - Secure UDP Tunnel

A secure network tunneling application that creates encrypted UDP tunnels using Linux TUN devices with AES-256-GCM encryption and multi-threaded packet processing.

## Overview

utunnel is a point-to-point VPN solution that encrypts network traffic between two hosts using UDP transport. It creates a virtual TUN network interface on each end and encapsulates IP packets in encrypted UDP datagrams.

## Features

- AES-256-GCM encryption with authenticated encryption
- Multi-threaded packet processing (RX/TX separate threads)
- Batch processing for improved throughput
- SPSC (Single-Producer-Single-Consumer) queue for thread-safe packet transfer
- Run-to-completion strategy for maximum throughput
- Configurable batch size and TUN device name

## Architecture

### Module Structure

```
+---------------------------------------------------------------+
|                           utunnel                             |
+-----------------------+-----------------------+-------------------+
|         tun.c         |       aes-gcm.c       |       udp.c       |
|    TUN Device I/O    |   AES-256-GCM Crypto  |   UDP Transport   |
+-----------------------+-----------------------+-------------------+
|                       threading.c                               |
|          Multi-threaded RX/TX Packet Processing               |
+---------------------------------------------------------------+
|                        common.h                              |
|              Logging, utilities, constants                   |
+---------------------------------------------------------------+
```

### Server Mode Data Flow

```
                                    SERVER MODE
                                    +----------+

                         +------------------+      +------------------+
        Internet         |                  |      |                  |
        ========        |    utunnel       |      |   Local Network  |
                       |   (server)     |      |   ============  |
     UDP packets       |                 |      |                  |
    +--------->       | +---------+     |      | +---------+     |
    |               | | Crypto   |     |      | | TUN     |     |
    | (encrypted)  +-->| Decrypt |-+   |      |   | Device |     |
    |               | |         | |   |      |   |         |     |
    |               | +---------+ |   |      | +---------+     |
    |               |              |   |      |                  |
    |               | UDP recv   |   |      | TUN write  |     |
    |               | (batch)    |   |      | (batch)   |     |
    |               |              |   |      |                  |
    |               |  +---------+ |   +------>+---------+     |
    |               |  | UDP RX  | |   |         |         |     |
    |               |  | Thread |-+   |         |         |     |
    |               |  +---------+ |   |         |         |     |
    |               |              |   |         |         |     |
    +<--------------+              +   |         |         |     |
                       +------------------+---+         |         |
                                                
```

### Client Mode Data Flow

```
                                    CLIENT MODE
                                    +----------+

        Local Network      +------------------+      +------------------+
        ============    |                  |      |                  |
                       |   utunnel       |      |      Internet    |
      TUN packets      |   (client)     |      |    ========    |
    +--------->        |                 |      |                  |
    |               | +---------+     |      | +---------+     |
    | (plain)      +-->| Crypto   |     |      | |         |     |
    |               | | Encrypt |-+   |      | | UDP send|     |
    |               | |         | |   |      | +---------+     |
    |               | +---------+ |   |      |                  |
    |               |              |   |      |                  |
    |               | TUN read   |   |      | UDP send    |     |
    |               | (batch)    |   +------>+ (batch)   |     |
    |               |              |   |      |                  |
    |               |  +---------+ |   |      | +---------+     |
    |               |  | UDP TX  |-+   |      | |         |     |
    |               |  | Thread |     |      | |         |     |
    |               |  +---------+     |      |         |     |
    |               |                  |      |         |     |
    +<--------------+                  +------+         +-----+
                      
```

### Threading Model

```
+-------------------------------------------------------------------+
|                      Thread Architecture                           |
+--------------------+--------------------+---------------------------+
|                    |                    |                           |
|     Main Thread    |    UDP RX Thread   |      UDP TX Thread        |
|                    |                    |                           |
|  +-----------+   |  +-----------+    |  +-----------+            |
|  | Signal   |   |  | UDP recv |    |  | TUN read  |            |
|  | Handler  |   |  | batch   |    |  | batch    |            |
|  +-----------+   |  +-----------+    |  +-----------+            |
|                    |                    |                           |
|  +-----------+   |  +-----------+    |  +-----------+            |
|  | TUN init |   |  | Decrypt  |    |  | Encrypt  |            |
|  |          |   |  | packets  |    |  | packets |            |
|  +-----------+   |  +-----------+    |  +-----------+            |
|                    |                    |                           |
|  +-----------+   |  +-----------+    |  +-----------+            |
|  | Thread   |   |  | TUN write |    |  | UDP send |            |
|  | create  |   |  | packets  |    |  | packets |            |
|  +-----------+   |  +-----------+    |  +-----------+            |
|                    |                    |                           |
|  (blocking)       |  (run-to-          |  (run-to-                 |
|                   |   completion)      |   completion)            |
+--------------------+--------------------+---------------------------+
```

### Packet Flow (Bidirectional)

```
+-------------------------------------------------------------------+
|                    Full Packet Flow Diagram                        |
+-------------------------------------------------------------------+

   Client                                                             Server
   ======                                                             ======

  +----------+                  UDP Tunnel                    +----------+
  |          |                 (encrypted)                    |          |
  |  tun0    |                                            |  tun0    |
  | (TUN)   |                                            | (TUN)    |
  +----+----+                                            +----+----+
       |                                                      |
       | IP packet                                            | IP packet
       | (e.g., ICMP, TCP, UDP)                               | (e.g., ICMP, TCP, UDP)
       |                                                      |
       v                                                      v
  +---------+                                              +---------+
  |  TUN    |                                              |  TUN    |
  |  read() |                                              |  read() |
  +---------+                                              +---------+
       |                                                      ^
       | plaintext                                           |
       v                                                      | plaintext
  +---------+    +---------+                             +---------+    +---------+
  | Packet  |    | Packet  |       +---------+       | Packet  |    | Packet  |
  |   1    |    |   2    | .....|  ...   |.......|   n    |    |   n-1  |
  +---------+    +---------+       +---------+       +---------+    +---------+
       |                                                      |
       v                                                      ^
  +---------+                                              +---------+
  | AES-GCM |                                              | AES-GCM |
  | Encrypt|                                              | Decrypt |
  +---------+                                              +---------+
       |                                                      ^
       | ciphertext + tag                                     | ciphertext + tag
       v                                                      |
  +---------+                                              +---------+
  | UDP send|                                              | UDP recv|
  | batch  |         ==============================>         | batch  |
  +---------+                                              +---------+
       |                                                      ^
       v                                                      |
  +---------------------------------------------------------------+
  |                    UDP Network                             |
  +---------------------------------------------------------------+
```

### Queue Architecture (SPSC)

```
+-------------------------------------------------------------------+
|                 SPSC Queue (Single-Producer-Single-Consumer)             |
+-------------------------------------------------------------------+

   Producer (TX Thread)                                  Consumer (RX Thread)
   ================                                  ===================

  +--------+                                         +--------+
  | Packet |                                         | Packet |
  +---+----+                                         +---+----+
      |                                                   ^
      v                                                   |
  +-------+    +-------+    +-------+    +-------+    +-------+
  | Slot  | -> | Slot  | -> | Slot  | -> | Slot  | -> | Slot  |
  |   0   |    |   1   |    |   2   |    |   3   |    |  ...  |
  +---+---+    +---+---+    +---+---+    +---+---+    +-------+
      |                                                   ^
      +------------------- atomic -------------------------+
                          write head

  Ring Buffer (lock-free using C11 atomics)
  +-------------------------------------------------+

  head: -+                                                       tail: -+
        |                                                         |
        v                                                         ^
  +---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+-------+
  |   |   |   |   |   |   |   |   |   |   |   |   |   |   |     |
  +---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+-------+
       0   1   2   3   4   5   6   7   8   9  10  11  12  13  14

  +-------------------------------------------------+
  |  count: 5 (atomic counter)                       |
  |  queue size: 64 packets max                   |
  +-------------------------------------------------+
```

## Technical Details

### Encryption

- **Algorithm**: AES-256-GCM (Galois/Counter Mode)
- **Key Size**: 256 bits (32 bytes)
- **IV Size**: 96 bits (12 bytes) - unique per packet
- **Auth Tag**: 128 bits (16 bytes)
- **AAD Support**: Optional Additional Authenticated Data

### Network

- **Transport Protocol**: UDP
- **Maximum Packet Size**: 65507 bytes (UDP max - IP/UDP headers)
- **Batch Size**: Configurable (default: 32 packets)

### Threading

- **Model**: Separate RX and TX threads
- **Strategy**: Run-to-completion (process all pending packets before waiting)
- **Queue**: SPSC with atomic operations
- **Queue Size**: 64 packets

## Command Line Options

### Server Mode

```bash
utunnel --server --local-port PORT [--local-ip IP] [--batch-size N] [--tun-name NAME] --key HEXKEY
```

### Client Mode

```bash
utunnel --client --remote-ip IP --remote-port PORT [--batch-size N] [--tun-name NAME] --key HEXKEY
```

### Options

| Option | Description | Default |
|--------|-------------|---------|
| `--server` | Run in server mode (listen for connections) | - |
| `--client` | Run in client mode (connect to server) | - |
| `--local-ip IP` | Local IP to bind to | 0.0.0.0 |
| `--local-port PORT` | Local UDP port (server mode) | - |
| `--remote-ip IP` | Remote server IP (client mode) | - |
| `--remote-port PORT` | Remote server port (client mode) | - |
| `--batch-size N` | Batch size for packet processing | 32 |
| `--tun-name NAME` | TUN device name (e.g., tun0) | auto |
| `--key HEXKEY` | 32-byte encryption key as hex string | - |
| `--help` | Show help message | - |

## Building

### Prerequisites

- GCC or compatible C compiler
- OpenSSL development libraries
- pkg-config
- Linux with TUN device support (/dev/net/tun)

### Build

```bash
make
```

The executable will be created at `./build/utunnel`

### Testing

```bash
make test
```

### Clean

```bash
make clean
```

## Usage Examples

### Basic Server

```bash
# Start server listening on port 9000
./build/utunnel --server --local-port 9000 --key 00112233445566778899aabbccddeeff
```

Output:
```
 [    0.0000]: main.c.283:main(): info: utunnel starting in server mode (threaded)
 [    0.0001]: tun.c.57:tun_create(): info: TUN device created: tun0
 [    0.0002]: udp.c.82:udp_server_init(): info: UDP server listening on 0.0.0.0:9000
 [    0.0003]: threading.c.324:udp_rx_thread_func(): info: UDP RX thread started
```

### Basic Client

```bash
# Connect to remote server at 203.0.113.1:9000
./build/utunnel --client --remote-ip 203.0.113.1 --remote-port 9000 --key 00112233445566778899aabbccddeeff
```

Output:
```
 [    0.0000]: main.c.299:main(): info: utunnel starting in client mode (threaded)
 [    0.0001]: tun.c.57:tun_create(): info: TUN device created: tun0
 [    0.0002]: udp.c.98:udp_client_init(): info: UDP client sending to 203.0.113.1:9000
 [    0.0003]: threading.c.374:udp_tx_thread_func(): info: UDP TX thread started
```

### With Custom Options

```bash
# Server with larger batch size and custom TUN device name
./build/utunnel \
    --server \
    --local-port 9000 \
    --batch-size 64 \
    --tun-name utunnel0 \
    --key 00112233445566778899aabbccddeeff
```

```bash
# Client connecting to server on custom port
./build/utunnel \
    --client \
    --remote-ip 203.0.113.1 \
    --remote-port 9000 \
    --batch-size 64 \
    --key 00112233445566778899aabbccddeeff
```

### Network Setup Examples

After establishing the tunnel, configure the TUN device with an IP address:

#### Server Side

```bash
# Set up TUN device with IP
ip addr add 10.0.0.1/24 dev tun0
ip link set tun0 up

# Add route for client network
ip route add 10.0.0.2/32 via 10.0.0.2 dev tun0
```

#### Client Side

```bash
# Set up TUN device with IP
ip addr add 10.0.0.2/24 dev tun0
ip link set tun0 up

# Add route for server network
ip route add 10.0.0.1/32 via 10.0.0.1 dev tun0
```

### Testing the Tunnel

```bash
# Ping from client to server
ping 10.0.0.1

# Check tunnel is working
ip -s tunnel show tun0

# Monitor traffic
tcpdump -i tun0 -nn
```

### Generating a Random Key

```bash
# Generate a random 32-byte key in hex
openssl rand -hex 32
```

Example output:
```
00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff
```

## Security Considerations

### Key Management

- Use cryptographically secure random source for keys
- Store keys securely, never in plaintext
- Share keys through a secure channel
- Rotate keys periodically

### IV Requirements

- Each packet uses a unique 12-byte IV
- Never reuse IVs with the same key
- Use cryptographic random generator for IVs
- The application handles IV generation automatically

### Network Security

- Runs over UDP, not suitable for NAT traversal without additional configuration
- Firewall rules needed to restrict UDP port access
- Consider running over VPN (WireGuard, OpenVPN) for additional security

## Architecture Summary

```
+----------------+     +----------------+     +----------------+
|   Application  | --> |    Thread      | --> |   Network     |
|   Layer        |     |    Layer       |     |   Layer       |
+----------------+     +----------------+     +----------------+
       |                      |                      |
       v                      v                      v
  +---------+           +---------+            +---------+
  |   TUN   |           |  SPSC   |            |   UDP    |
  | Device  |           |  Queue  |            | Socket   |
  +---------+           +---------+            +---------+
       |                      |                      |
       v                      v                      v
  +---------+           +---------+            +---------+
  |  IP/TCP |           | Atomic |            |  Network |
  | Stack   |           | Ops    |            |  (UDP)   |
  +---------+           +---------+            +---------+
       |                                         |
       v                                         v
  +--------------------------------+     +----------------+
  |      Crypto Layer             |     |   Internet     |
  |     AES-256-GCM               |     +----------------+
  +--------------------------------+
```

## File Structure

```
utunnel/
+-- main.c           - Main entry point, server/client modes
+-- tun.c            - TUN device creation and I/O
+-- tun.h            - TUN device header
+-- aes-gcm.c       - AES-256-GCM encryption implementation
+-- aes-gcm.h       - AES-256-GCM header and API
+-- udp.c           - UDP socket handling
+-- udp.h           - UDP socket header
+-- threading.c     - Thread management and packet queues
+-- threading.h     - Threading header
+-- ip_parse.c      - IPv4 header parsing
+-- ip_parse.h     - IPv4 header structures
+-- common.h       - Common includes, logging, utilities
+-- Makefile       - Build configuration
+-- README.md      - This file
+-- test-*.c       - Test files
+-- build/        - Build output directory
```

## License

See project repository for license information.