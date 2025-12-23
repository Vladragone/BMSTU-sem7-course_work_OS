CC ?= gcc
CFLAGS += -O2 -g -Wall -Wextra \
          -I../common \
          -I/usr/include/libnl3

LDLIBS += -lbpf -lelf -lz -lnl-3 -lnl-genl-3

all: netmond

netmond: netmond.c netmon_bpf.skel.h
	$(CC) $(CFLAGS) -o $@ netmond.c $(LDLIBS)

clean:
	rm -f netmond
