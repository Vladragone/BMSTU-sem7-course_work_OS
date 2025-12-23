#define _GNU_SOURCE

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/resource.h>

#include <arpa/inet.h>

#include <bpf/libbpf.h>
#include <bpf/bpf.h>

#include <netlink/netlink.h>
#include <netlink/genl/genl.h>
#include <netlink/genl/ctrl.h>

#include "../common/netmon_uapi.h"
#include "netmon_bpf.skel.h"

static volatile sig_atomic_t g_stop = 0;

static void on_sig(int sig)
{
    (void)sig;
    g_stop = 1;
}


static struct nl_sock *nl = NULL;
static int nl_family_id = -1;

static int nl_init(void)
{
    nl = nl_socket_alloc();
    if (!nl)
        return -ENOMEM;

    if (genl_connect(nl))
        return -ENOLINK;

    nl_family_id = genl_ctrl_resolve(nl, NETMON_FAMILY_NAME);
    if (nl_family_id < 0)
        return nl_family_id;

    return 0;
}

static int nl_send_event(const struct netmon_event *ev)
{
    struct nl_msg *msg;
    void *hdr;
    int ret;

    msg = nlmsg_alloc();
    if (!msg)
        return -ENOMEM;

    hdr = genlmsg_put(msg,
                      NL_AUTO_PORT,
                      NL_AUTO_SEQ,
                      nl_family_id,
                      0,
                      0,
                      NETMON_CMD_EVENT,
                      1);
    if (!hdr) {
        nlmsg_free(msg);
        return -ENOMEM;
    }

    if (nla_put(msg, NETMON_A_EVENT, sizeof(*ev), ev)) {
        nlmsg_free(msg);
        return -EMSGSIZE;
    }

    ret = nl_send_auto(nl, msg);
    nlmsg_free(msg);

    return ret < 0 ? ret : 0;
}


static int handle_rb_event(void *ctx, void *data, size_t data_sz)
{
    (void)ctx;

    if (data_sz != sizeof(struct netmon_event))
        return 0;

    nl_send_event((const struct netmon_event *)data);
    return 0;
}


static void bump_rlimit(void)
{
    struct rlimit r = {
        .rlim_cur = RLIM_INFINITY,
        .rlim_max = RLIM_INFINITY,
    };

    if (setrlimit(RLIMIT_MEMLOCK, &r)) {
        perror("setrlimit(RLIMIT_MEMLOCK)");
    }
}


int main(int argc, char **argv)
{
    (void)argc;
    (void)argv;

    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);

    bump_rlimit();

    if (nl_init()) {
        fprintf(stderr, "netlink init failed (is netmon_kmod loaded?)\n");
        return 1;
    }

    struct netmon_bpf_bpf *skel = netmon_bpf_bpf__open();
    if (!skel) {
        fprintf(stderr, "failed to open BPF skeleton\n");
        return 1;
    }

    if (netmon_bpf_bpf__load(skel)) {
        fprintf(stderr, "failed to load BPF programs\n");
        netmon_bpf_bpf__destroy(skel);
        return 1;
    }

    if (netmon_bpf_bpf__attach(skel)) {
        fprintf(stderr, "failed to attach BPF programs\n");
        netmon_bpf_bpf__destroy(skel);
        return 1;
    }

    struct ring_buffer *rb =
        ring_buffer__new(bpf_map__fd(skel->maps.events),
                          handle_rb_event,
                          NULL,
                          NULL);
    if (!rb) {
        fprintf(stderr, "failed to create ring buffer\n");
        netmon_bpf_bpf__destroy(skel);
        return 1;
    }

    fprintf(stderr, "netmond: running\n");

    while (!g_stop) {
        int err = ring_buffer__poll(rb, 250);
        if (err == -EINTR)
            break;
        if (err < 0) {
            fprintf(stderr, "ring_buffer__poll error: %d\n", err);
            break;
        }
    }

    ring_buffer__free(rb);
    netmon_bpf_bpf__destroy(skel);

    if (nl)
        nl_socket_free(nl);

    fprintf(stderr, "netmond: stopped\n");
    return 0;
}
