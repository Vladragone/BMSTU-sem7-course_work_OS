#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/rhashtable.h>
#include <linux/jhash.h>
#include <linux/kobject.h>
#include <linux/sysfs.h>
#include <linux/uaccess.h>
#include <linux/genetlink.h>
#include <linux/inet.h>
#include "../common/netmon_uapi.h"
#include <linux/netlink.h>
#include <net/netlink.h>
#include <net/genetlink.h>
#include <linux/vmalloc.h>

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Vladragone");
MODULE_VERSION("0.1");

struct conn_key {
    __u32 saddr;
    __u32 daddr;
    __u16 sport;
    __u16 dport;
    __u8  proto;
    __u8  pad8;
    __u16 pad16;
};

struct conn_val {
    struct rhash_head node;
    struct conn_key k;

    __u64 first_ns;
    __u64 last_ns;

    __u32 last_type;
    __u32 last_aux; 
    __u32 pid;
    __u32 tgid;
    __u32 uid;
    __u32 gid;

    __u64 updates;
};

static struct rhashtable conn_ht;
static DEFINE_SPINLOCK(stats_lock);

static __u64 stat_conn;
static __u64 stat_new;
static __u64 stat_upd;
static __u64 stat_drop;

static u32 conn_key_hashfn(const void *data, u32 len, u32 seed)
{
    return jhash(data, len, seed);
}

static const struct rhashtable_params conn_ht_params = {
    .head_offset = offsetof(struct conn_val, node),
    .key_offset  = offsetof(struct conn_val, k),
    .key_len     = sizeof(struct conn_key),
    .hashfn      = conn_key_hashfn,
    .automatic_shrinking = true,
};

static inline void bump_stat(__u64 *p)
{
    unsigned long flags;
    spin_lock_irqsave(&stats_lock, flags);
    (*p)++;
    spin_unlock_irqrestore(&stats_lock, flags);
}

static struct genl_family netmon_genl_family;

enum {
    NETMON_MCGRP_EVENTS_ID,
};

static const struct genl_multicast_group netmon_mcgrps[] = {
    [NETMON_MCGRP_EVENTS_ID] = { .name = NETMON_MCGRP_EVENTS },
};

static int nl_send_event_mc(const struct netmon_event *ev)
{
    struct sk_buff *skb;
    void *hdr;

    skb = genlmsg_new(NLMSG_DEFAULT_SIZE, GFP_ATOMIC);
    if (!skb) return -ENOMEM;

    hdr = genlmsg_put(skb, 0, 0, &netmon_genl_family, 0, NETMON_CMD_EVENT);
    if (!hdr) { nlmsg_free(skb); return -ENOMEM; }

    if (nla_put(skb, NETMON_A_EVENT, sizeof(*ev), ev)) {
        nlmsg_free(skb);
        return -EMSGSIZE;
    }

    genlmsg_end(skb, hdr);
    return genlmsg_multicast(&netmon_genl_family, skb, 0, NETMON_MCGRP_EVENTS_ID, GFP_ATOMIC);
}

static int upsert_conn(const struct netmon_event *ev)
{
    struct conn_key k = {
        .saddr = ev->t.saddr,
        .daddr = ev->t.daddr,
        .sport = ev->t.sport,
        .dport = ev->t.dport,
        .proto = ev->t.proto,
    };

    struct conn_val *cv = rhashtable_lookup_fast(&conn_ht, &k, conn_ht_params);
    if (!cv) {
        cv = kzalloc(sizeof(*cv), GFP_ATOMIC);
        if (!cv) { bump_stat(&stat_drop); return -ENOMEM; }
        cv->k = k;
        cv->first_ns = ev->ts_ns;
        bump_stat(&stat_new);
        if (rhashtable_insert_fast(&conn_ht, &cv->node, conn_ht_params)) {
            kfree(cv);
            bump_stat(&stat_drop);
            return -EEXIST;
        }
        bump_stat(&stat_conn);
    } else {
        bump_stat(&stat_upd);
    }

    cv->last_ns = ev->ts_ns;
    cv->last_type = ev->type;
    cv->last_aux  = ev->aux;
    cv->pid = ev->pid;
    cv->tgid = ev->tgid;
    cv->uid = ev->uid;
    cv->gid = ev->gid;
    cv->updates++;

    return 0;
}

static int netmon_cmd_event(struct sk_buff *skb, struct genl_info *info)
{
    struct netmon_event ev;

    if (!info->attrs[NETMON_A_EVENT])
        return -EINVAL;
    if (nla_len(info->attrs[NETMON_A_EVENT]) != sizeof(ev))
        return -EINVAL;

    memcpy(&ev, nla_data(info->attrs[NETMON_A_EVENT]), sizeof(ev));

    upsert_conn(&ev);

    nl_send_event_mc(&ev);

    return 0;
}

static int netmon_cmd_get_stats(struct sk_buff *skb, struct genl_info *info)
{
    struct sk_buff *reply;
    void *hdr;
    __u64 c, n, u, d;
    unsigned long flags;

    spin_lock_irqsave(&stats_lock, flags);
    c = stat_conn; n = stat_new; u = stat_upd; d = stat_drop;
    spin_unlock_irqrestore(&stats_lock, flags);

    reply = genlmsg_new(NLMSG_DEFAULT_SIZE, GFP_KERNEL);
    if (!reply) return -ENOMEM;

    hdr = genlmsg_put_reply(reply, info, &netmon_genl_family, 0, NETMON_CMD_STATS);
    if (!hdr) { nlmsg_free(reply); return -ENOMEM; }

    nla_put_u64_64bit(reply, NETMON_A_STATS_CONN, c, NETMON_A_UNSPEC);
    nla_put_u64_64bit(reply, NETMON_A_STATS_NEW,  n, NETMON_A_UNSPEC);
    nla_put_u64_64bit(reply, NETMON_A_STATS_UPD,  u, NETMON_A_UNSPEC);
    nla_put_u64_64bit(reply, NETMON_A_STATS_DROP, d, NETMON_A_UNSPEC);

    genlmsg_end(reply, hdr);
    return genlmsg_reply(reply, info);
}

static const struct nla_policy netmon_nl_policy[NETMON_A_STATS_DROP + 1] = {
    [NETMON_A_EVENT] = { .type = NLA_BINARY, .len = sizeof(struct netmon_event) },
    [NETMON_A_IPV4]  = { .type = NLA_U32 },
    [NETMON_A_PID]   = { .type = NLA_U32 },
};

static const struct genl_ops netmon_genl_ops[] = {
    {
        .cmd = NETMON_CMD_EVENT,
        .flags = 0,
        .policy = netmon_nl_policy,
        .doit = netmon_cmd_event,
    },
    {
        .cmd = NETMON_CMD_GET_STATS,
        .flags = 0,
        .policy = netmon_nl_policy,
        .doit = netmon_cmd_get_stats,
    },
};

static struct genl_family netmon_genl_family = {
    .name = NETMON_FAMILY_NAME,
    .version = 1,
    .maxattr = NETMON_A_STATS_DROP,
    .ops = netmon_genl_ops,
    .n_ops = ARRAY_SIZE(netmon_genl_ops),
    .mcgrps = netmon_mcgrps,
    .n_mcgrps = ARRAY_SIZE(netmon_mcgrps),
};

static struct kobject *netmon_kobj;

static ssize_t stats_show(struct kobject *kobj, struct kobj_attribute *attr, char *buf)
{
    __u64 c, n, u, d;
    unsigned long flags;

    spin_lock_irqsave(&stats_lock, flags);
    c = stat_conn; n = stat_new; u = stat_upd; d = stat_drop;
    spin_unlock_irqrestore(&stats_lock, flags);

    return scnprintf(buf, PAGE_SIZE,
        "connections=%llu\nnew=%llu\nupdates=%llu\ndrops=%llu\n",
        c, n, u, d);
}
static struct kobj_attribute stats_attr = __ATTR_RO(stats);

static ssize_t connections_read(struct file *filp, struct kobject *kobj,
                                struct bin_attribute *attr, char *buf,
                                loff_t off, size_t count)
{
    struct rhashtable_iter iter;
    struct conn_val *cv;
    char *tmp;
    size_t cap = 1 << 20;
    size_t len = 0;
    int ret = 0;

    tmp = vzalloc(cap);
    if (!tmp) return -ENOMEM;

    rhashtable_walk_enter(&conn_ht, &iter);
    rhashtable_walk_start(&iter);

    while ((cv = rhashtable_walk_next(&iter)) && !IS_ERR(cv)) {
        __be32 sa = cv->k.saddr;
        __be32 da = cv->k.daddr;
        __u8 proto = cv->k.proto;

        if (len + 200 >= cap) break;

        len += scnprintf(tmp + len, cap - len,
            "proto=%u %pI4:%u -> %pI4:%u last_type=%u last_aux=%u tgid=%u uid=%u first_ns=%llu last_ns=%llu updates=%llu\n",
            proto,
            &sa, cv->k.sport,
            &da, cv->k.dport,
            cv->last_type, cv->last_aux,
            cv->tgid, cv->uid,
            cv->first_ns, cv->last_ns, cv->updates);
    }

    rhashtable_walk_stop(&iter);
    rhashtable_walk_exit(&iter);

    if (off >= len) { ret = 0; goto out; }
    if (count > len - off) count = len - off;
    memcpy(buf, tmp + off, count);
    ret = count;

out:
    vfree(tmp);
    return ret;
}

static struct bin_attribute connections_attr = {
    .attr = { .name = "connections", .mode = 0444 },
    .read = connections_read,
};

static int __init netmon_init(void)
{
    int err;

    err = rhashtable_init(&conn_ht, &conn_ht_params);
    if (err) return err;

    netmon_kobj = kobject_create_and_add("netmon", kernel_kobj);
    if (!netmon_kobj) { rhashtable_destroy(&conn_ht); return -ENOMEM; }

    if (sysfs_create_file(netmon_kobj, &stats_attr.attr)) {
        kobject_put(netmon_kobj);
        rhashtable_destroy(&conn_ht);
        return -ENOMEM;
    }

    if (sysfs_create_bin_file(netmon_kobj, &connections_attr)) {
        sysfs_remove_file(netmon_kobj, &stats_attr.attr);
        kobject_put(netmon_kobj);
        rhashtable_destroy(&conn_ht);
        return -ENOMEM;
    }

    err = genl_register_family(&netmon_genl_family);
    if (err) {
        sysfs_remove_bin_file(netmon_kobj, &connections_attr);
        sysfs_remove_file(netmon_kobj, &stats_attr.attr);
        kobject_put(netmon_kobj);
        rhashtable_destroy(&conn_ht);
        return err;
    }

    pr_info("netmon: loaded\n");
    return 0;
}

static void free_conn_cb(void *ptr, void *arg)
{
    kfree(ptr);
}

static void __exit netmon_exit(void)
{
    genl_unregister_family(&netmon_genl_family);

    sysfs_remove_bin_file(netmon_kobj, &connections_attr);
    sysfs_remove_file(netmon_kobj, &stats_attr.attr);
    kobject_put(netmon_kobj);

    rhashtable_free_and_destroy(&conn_ht, free_conn_cb, NULL);

    pr_info("netmon: unloaded\n");
}

module_init(netmon_init);
module_exit(netmon_exit);
