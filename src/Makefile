.PHONY: all clean kernel bpf user

all: kernel bpf user

kernel:
	$(MAKE) -C kernel

bpf:
	clang -O2 -g -target bpf -D__TARGET_ARCH_x86 \
		-Ibpf -Icommon \
		-c bpf/netmon_bpf.bpf.c -o user/netmon_bpf.bpf.o
	bpftool gen skeleton user/netmon_bpf.bpf.o > user/netmon_bpf.skel.h

user:
	$(MAKE) -C user

clean:
	$(MAKE) -C kernel clean
	$(MAKE) -C user clean
	rm -f user/netmon_bpf.bpf.o user/netmon_bpf.skel.h
