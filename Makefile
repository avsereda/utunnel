SHELL		:= /bin/sh
CC			:= gcc
PKG			:= openssl
LD_FLAGS	:= -lc
CFLAGS 		:= -std=gnu99 -fPIC -I. -D_DEBUG -D_DEFAULT_SOURCE -I. -DALLOW_EXPERIMENTAL_API `pkg-config $(PKG) --cflags`
LIBS 		:= `pkg-config $(PKG) --libs` -pthread
DESTDIR		:= ./build

elf := $(DESTDIR)/utunnel
test_elf := $(DESTDIR)/test-aes-gcm
src	:= main.c aes-gcm.c tun.c ip_parse.c threading.c udp.c

#.SILENT:
.PHONY: clean test test_ip test_udp test_forward

all: $(elf)

test: $(test_elf)
	$(test_elf)

test_threading: $(DESTDIR)/test-threading
	$(DESTDIR)/test-threading

$(DESTDIR)/test-threading: test-threading.c threading.c tun.c aes-gcm.c udp.c
	$(CC) $(CFLAGS) test-threading.c threading.c tun.c aes-gcm.c udp.c -o $(DESTDIR)/test-threading $(LDFLAGS) $(LIBS)

test_ip: $(DESTDIR)/test-ip
	$(DESTDIR)/test-ip

$(DESTDIR)/test-ip: test-ip-parse.c ip_parse.c
	$(CC) $(CFLAGS) test-ip-parse.c ip_parse.c -o $(DESTDIR)/test-ip

test_tun: $(DESTDIR)/test-tun
	$(DESTDIR)/test-tun

$(DESTDIR)/test-tun: test-tun.c tun.c aes-gcm.c
	$(CC) $(CFLAGS) test-tun.c tun.c aes-gcm.c -o $(DESTDIR)/test-tun $(LDFLAGS) $(LIBS)

test_udp: $(DESTDIR)/test-udp
	$(DESTDIR)/test-udp

$(DESTDIR)/test-udp: test-udp.c udp.c aes-gcm.c
	$(CC) $(CFLAGS) test-udp.c udp.c aes-gcm.c -o $(DESTDIR)/test-udp $(LDFLAGS) $(LIBS) -lpthread

test_forward: $(DESTDIR)/test-forward
	$(DESTDIR)/test-forward

$(DESTDIR)/test-forward: test-forward.c udp.c aes-gcm.c tun.c threading.c ip_parse.c
	$(CC) $(CFLAGS) test-forward.c udp.c aes-gcm.c tun.c threading.c ip_parse.c -o $(DESTDIR)/test-forward $(LDFLAGS) $(LIBS) -lpthread

$(test_elf): test-aes-gcm.c aes-gcm.c
	$(CC) $(CFLAGS) test-aes-gcm.c aes-gcm.c -o $(test_elf) $(LDFLAGS) $(LIBS)

$(elf): $(src) $(wildcard *.h)
	@mkdir -p $(DESTDIR)
	$(CC) $(CFLAGS) $(src) -o $(elf) $(LDFLAGS) $(LIBS)

clean:
	rm -f $(elf)