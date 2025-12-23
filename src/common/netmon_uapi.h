#pragma once

#ifdef __KERNEL__
#include <linux/types.h>
#else
typedef unsigned char      __u8;
typedef unsigned short     __u16;
typedef unsigned int       __u32;
typedef unsigned long long __u64;
#endif

#define NETMON_FAMILY_NAME "NETMON"
#define NETMON_MCGRP_EVENTS "events"

#define NETMON_MAX_ADDR_FILTERS 256
#define NETMON_MAX_PID_FILTERS  256

enum netmon_event_type {
    NETMON_EV_TCP_STATE = 1,
    NETMON_EV_UDP_TX    = 2,
    NETMON_EV_UDP_RX    = 3,
};

struct netmon_tuple_v4 {
    __u32 saddr;
    __u32 daddr;
    __u16 sport;
    __u16 dport;
    __u8  proto;   
    __u8  pad8;
    __u16 pad16;
};

struct netmon_event {
    __u64 ts_ns;
    __u32 pid;
    __u32 tgid;
    __u32 uid;
    __u32 gid;
    struct netmon_tuple_v4 t;
    __u32 aux;     
    __u32 type; 
};

enum netmon_nl_cmd {
    NETMON_CMD_UNSPEC = 0,
    NETMON_CMD_EVENT  = 1, 
    NETMON_CMD_ADD_ADDR = 2,
    NETMON_CMD_DEL_ADDR = 3,
    NETMON_CMD_ADD_PID  = 4,
    NETMON_CMD_DEL_PID  = 5,
    NETMON_CMD_CLEAR_FILTERS = 6,
    NETMON_CMD_GET_STATS = 7, 
    NETMON_CMD_STATS     = 8, 
};

enum netmon_nl_attr {
    NETMON_A_UNSPEC = 0,
    NETMON_A_EVENT  = 1, 
    NETMON_A_IPV4   = 2,
    NETMON_A_PID    = 3, 
    NETMON_A_STATS_CONN = 4, 
    NETMON_A_STATS_NEW  = 5, 
    NETMON_A_STATS_UPD  = 6, 
    NETMON_A_STATS_DROP = 7, 
};

