CLANG ?= clang
CC ?= gcc
BPFTOOL ?= bpftool
ARCH := $(shell uname -m | sed 's/x86_64/x86/' | sed 's/aarch64/arm64/')

BPF_CFLAGS := -O2 -g -target bpf -D__TARGET_ARCH_$(ARCH) -I. -Wall -Wextra -Wno-unused-parameter
USER_CFLAGS := -O2 -g -Wall -Wextra -I.
USER_LDFLAGS := -lbpf -lelf -lz

.PHONY: all clean vmlinux

all: dpg_probes.bpf.o dpg_ebpf_loader

vmlinux.h:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h

dpg_probes.bpf.o: dpg_probes.bpf.c dpg_ebpf_common.h vmlinux.h
	$(CLANG) $(BPF_CFLAGS) -c dpg_probes.bpf.c -o $@

dpg_ebpf_loader: dpg_ebpf_loader.c dpg_ebpf_common.h
	$(CC) $(USER_CFLAGS) dpg_ebpf_loader.c -o $@ $(USER_LDFLAGS)

clean:
	rm -f dpg_probes.bpf.o dpg_ebpf_loader
