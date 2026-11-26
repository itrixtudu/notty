CLANG ?= clang
BPFTOOL ?= bpftool
CC ?= cc
PKG_CONFIG ?= pkg-config
BUILD_DIR := build
LIBBPF_CFLAGS := $(shell $(PKG_CONFIG) --cflags libbpf)
LIBBPF_LIBS := $(shell $(PKG_CONFIG) --libs libbpf)

.DELETE_ON_ERROR:
.PHONY: all loader clean
all: loader
loader: $(BUILD_DIR)/nosh-sessions-monitor

$(BUILD_DIR):
	mkdir -p $@

vmlinux.h:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@.tmp
	mv $@.tmp $@

$(BUILD_DIR)/nosh_sessions.bpf.o: nosh_sessions.bpf.c vmlinux.h | $(BUILD_DIR)
	$(CLANG) -g -O2 -target bpf -I. -c $< -o $@

$(BUILD_DIR)/nosh_sessions.skel.h: $(BUILD_DIR)/nosh_sessions.bpf.o
	$(BPFTOOL) gen skeleton $< name nosh_sessions_bpf > $@.tmp
	mv $@.tmp $@

$(BUILD_DIR)/nosh-sessions-monitor: monitor.c traversal.h $(BUILD_DIR)/nosh_sessions.skel.h
	$(CC) -g -O2 -std=c17 -Wall -Wextra -Werror $(LIBBPF_CFLAGS) -I$(BUILD_DIR) $< -o $@ $(LIBBPF_LIBS)

clean:
	rm -rf $(BUILD_DIR) vmlinux.h vmlinux.h.tmp
