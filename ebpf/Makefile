CLANG ?= clang
BPFTOOL ?= bpftool
CC ?= gcc
BUILD_DIR ?= build
CFLAGS ?= -O2 -g -std=gnu11 -Wall -Wextra -Werror
BPF_CFLAGS ?= -O2 -g -target bpf -D__TARGET_ARCH_x86
LIBS := $(shell pkg-config --libs libbpf 2>/dev/null || echo -lbpf -lelf -lz -lzstd)
INCLUDES := $(shell pkg-config --cflags libbpf 2>/dev/null)

.PHONY: all clean probe
all: $(BUILD_DIR)/tracechain-ebpf-collect $(BUILD_DIR)/tracechain-ebpf-guard $(BUILD_DIR)/tracechain-ebpf-tls

$(BUILD_DIR):
	mkdir -p $@

$(BUILD_DIR)/vmlinux.h: | $(BUILD_DIR)
	@test -r /sys/kernel/btf/vmlinux || (echo "内核 BTF 不可读" >&2; exit 1)
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@.tmp
	@test -s $@.tmp
	mv $@.tmp $@

$(BUILD_DIR)/tracechain_collect.bpf.o: tracechain_collect.bpf.c tracechain_shared.h $(BUILD_DIR)/vmlinux.h
	$(CLANG) $(BPF_CFLAGS) -I$(BUILD_DIR) -I. $(INCLUDES) -c $< -o $@

$(BUILD_DIR)/tracechain_guard.bpf.o: tracechain_guard.bpf.c tracechain_shared.h $(BUILD_DIR)/vmlinux.h
	$(CLANG) $(BPF_CFLAGS) -I$(BUILD_DIR) -I. $(INCLUDES) -c $< -o $@

$(BUILD_DIR)/tracechain_tls.bpf.o: tracechain_tls.bpf.c tracechain_shared.h $(BUILD_DIR)/vmlinux.h
	$(CLANG) $(BPF_CFLAGS) -I$(BUILD_DIR) -I. $(INCLUDES) -c $< -o $@

$(BUILD_DIR)/tracechain_collect.skel.h: $(BUILD_DIR)/tracechain_collect.bpf.o
	$(BPFTOOL) gen skeleton $< > $@

$(BUILD_DIR)/tracechain_guard.skel.h: $(BUILD_DIR)/tracechain_guard.bpf.o
	$(BPFTOOL) gen skeleton $< > $@

$(BUILD_DIR)/tracechain_tls.skel.h: $(BUILD_DIR)/tracechain_tls.bpf.o
	$(BPFTOOL) gen skeleton $< > $@

$(BUILD_DIR)/tracechain-ebpf-collect: tracechain_collect.c tracechain_shared.h $(BUILD_DIR)/tracechain_collect.skel.h
	$(CC) $(CFLAGS) -I$(BUILD_DIR) -I. $(INCLUDES) $< -o $@ $(LIBS)

$(BUILD_DIR)/tracechain-ebpf-guard: tracechain_guard.c tracechain_shared.h $(BUILD_DIR)/tracechain_guard.skel.h
	$(CC) $(CFLAGS) -I$(BUILD_DIR) -I. $(INCLUDES) $< -o $@ $(LIBS)

$(BUILD_DIR)/tracechain-ebpf-tls: tracechain_tls.c tracechain_shared.h $(BUILD_DIR)/tracechain_tls.skel.h
	$(CC) $(CFLAGS) -I$(BUILD_DIR) -I. $(INCLUDES) $< -o $@ $(LIBS)

probe:
	@printf 'clang='; command -v $(CLANG) || true
	@printf 'bpftool='; command -v $(BPFTOOL) || true
	@printf 'libbpf='; pkg-config --modversion libbpf 2>/dev/null || true
	@printf 'btf='; test -r /sys/kernel/btf/vmlinux && echo yes || echo no
	@printf 'lsm='; cat /sys/kernel/security/lsm 2>/dev/null || true

clean:
	rm -rf -- $(BUILD_DIR)
