// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#include <algorithm>
#include <cstddef>
#include <limits>
#include <stdexcept>
#include <string_view>
#if __linux__
#include <linux/bpf.h>

#ifndef BPF_PROG_TYPE_CGROUP_SYSCTL
#define BPF_PROG_TYPE_CGROUP_SYSCTL 23
#endif
#ifndef BPF_PROG_TYPE_RAW_TRACEPOINT_WRITABLE
#define BPF_PROG_TYPE_RAW_TRACEPOINT_WRITABLE 24
#endif
#ifndef BPF_PROG_TYPE_CGROUP_SOCKOPT
#define BPF_PROG_TYPE_CGROUP_SOCKOPT 25
#endif
#ifndef BPF_PROG_TYPE_TRACING
#define BPF_PROG_TYPE_TRACING 26
#endif
#ifndef BPF_PROG_TYPE_STRUCT_OPS
#define BPF_PROG_TYPE_STRUCT_OPS 27
#endif
#ifndef BPF_PROG_TYPE_EXT
#define BPF_PROG_TYPE_EXT 28
#endif
#ifndef BPF_PROG_TYPE_LSM
#define BPF_PROG_TYPE_LSM 29
#endif
#ifndef BPF_PROG_TYPE_SK_LOOKUP
#define BPF_PROG_TYPE_SK_LOOKUP 30
#endif
#ifndef BPF_PROG_TYPE_SYSCALL
#define BPF_PROG_TYPE_SYSCALL 31
#endif
#ifndef BPF_PROG_TYPE_NETFILTER
#define BPF_PROG_TYPE_NETFILTER 32
#endif

#ifndef BPF_MAP_TYPE_XSKMAP
#define BPF_MAP_TYPE_XSKMAP 17
#endif
#ifndef BPF_MAP_TYPE_SOCKHASH
#define BPF_MAP_TYPE_SOCKHASH 18
#endif
#ifndef BPF_MAP_TYPE_CGROUP_STORAGE
#define BPF_MAP_TYPE_CGROUP_STORAGE 19
#endif
#ifndef BPF_MAP_TYPE_REUSEPORT_SOCKARRAY
#define BPF_MAP_TYPE_REUSEPORT_SOCKARRAY 20
#endif
#ifndef BPF_MAP_TYPE_PERCPU_CGROUP_STORAGE
#define BPF_MAP_TYPE_PERCPU_CGROUP_STORAGE 21
#endif
#ifndef BPF_MAP_TYPE_QUEUE
#define BPF_MAP_TYPE_QUEUE 22
#endif
#ifndef BPF_MAP_TYPE_STACK
#define BPF_MAP_TYPE_STACK 23
#endif
#ifndef BPF_MAP_TYPE_SK_STORAGE
#define BPF_MAP_TYPE_SK_STORAGE 24
#endif
#ifndef BPF_MAP_TYPE_DEVMAP_HASH
#define BPF_MAP_TYPE_DEVMAP_HASH 25
#endif
#ifndef BPF_MAP_TYPE_STRUCT_OPS
#define BPF_MAP_TYPE_STRUCT_OPS 26
#endif
#ifndef BPF_MAP_TYPE_RINGBUF
#define BPF_MAP_TYPE_RINGBUF 27
#endif
#ifndef BPF_MAP_TYPE_INODE_STORAGE
#define BPF_MAP_TYPE_INODE_STORAGE 28
#endif
#ifndef BPF_MAP_TYPE_TASK_STORAGE
#define BPF_MAP_TYPE_TASK_STORAGE 29
#endif
#ifndef BPF_MAP_TYPE_BLOOM_FILTER
#define BPF_MAP_TYPE_BLOOM_FILTER 30
#endif
#ifndef BPF_MAP_TYPE_USER_RINGBUF
#define BPF_MAP_TYPE_USER_RINGBUF 31
#endif
#ifndef BPF_MAP_TYPE_CGRP_STORAGE
#define BPF_MAP_TYPE_CGRP_STORAGE 32
#endif
#ifndef BPF_MAP_TYPE_ARENA
#define BPF_MAP_TYPE_ARENA 33
#endif

#define PTYPE(name, descr, native_type, prefixes) {name, descr, native_type, prefixes}
#define PTYPE_PRIVILEGED(name, descr, native_type, prefixes) {name, descr, native_type, prefixes, true}
#define PTYPE_WRITABLE_CTX(name, descr, native_type, prefixes) {name, descr, native_type, prefixes, false, false, true}
#else
#define PTYPE(name, descr, native_type, prefixes) {name, descr, 0, prefixes}
#define PTYPE_PRIVILEGED(name, descr, native_type, prefixes) {name, descr, 0, prefixes, true}
#define PTYPE_WRITABLE_CTX(name, descr, native_type, prefixes) {name, descr, 0, prefixes, false, false, true}
#endif
#include "io/elf_loader.hpp"
#include "linux/gpl/spec_type_descriptors.hpp"
#include "linux/kfunc.hpp"
#include "linux/linux_platform.hpp"
#include "platform.hpp"
#include "verifier.hpp"

namespace prevail {
// Map definitions as they appear in an ELF file, so field width matters.
struct BpfLoadMapDef {
    uint32_t type;
    uint32_t key_size;
    uint32_t value_size;
    uint32_t max_entries;
    uint32_t map_flags;
    uint32_t inner_map_idx;
    uint32_t numa_node;
};

// iproute2's struct bpf_elf_map. Only its first five fields are those of BpfLoadMapDef: the word that is
// inner_map_idx there is the map's own id here, and a map of maps names its inner map by that map's id.
struct BpfElfMapDef {
    uint32_t type;
    uint32_t size_key;
    uint32_t size_value;
    uint32_t max_elem;
    uint32_t flags;
    uint32_t id;
    uint32_t pinning;
    uint32_t inner_id;
    uint32_t inner_idx;
};

static int create_map_linux(uint32_t map_type, uint32_t key_size, uint32_t value_size, uint32_t max_entries);

// Allow for comma as a separator between multiple prefixes, to make
// the preprocessor treat a prefix list as one macro argument.
#define COMMA ,

// Allows LD_ABS/LD_IND, for a program type whose context is an sk_buff (may_access_skb() in
// kernel/bpf/verifier.c).
static EbpfProgramType with_legacy_packet_access(EbpfProgramType type) {
    type.legacy_packet_access = true;
    return type;
}

// Lets a program type write the packet as well as read it: the types that may_access_direct_pkt_data() in
// kernel/bpf/verifier.c gives write access, and those that stand for a tc program. Linux also counts cgroup_sockopt
// among them, for its option buffer, which is not modeled as a packet here.
static EbpfProgramType with_writable_packet(EbpfProgramType type) {
    type.packet_writable = true;
    return type;
}

// Gives a program type the layout of its context: the fields it has and the accesses each admits. Every
// program type here has one. Linux rewrites the accesses to most contexts, and admits only some accesses to
// the others, so a program type without a layout may access none of its context (see the T_CTX case of
// ValidAccess in the checker).
static EbpfProgramType with_ctx_layout(EbpfProgramType type, const EbpfStructDescriptor& layout) {
    type.ctx_layout = &layout;
    return type;
}

// Limits the values a program type may return. The ranges are those of return_retval_range() in
// kernel/bpf/verifier.c. Where Linux makes the range depend on the attach point, the program type has one row
// per range, told apart by the section prefix that names the attach point.
static EbpfProgramType returning(EbpfProgramType type, const int32_t min, const int32_t max) {
    type.return_range = EbpfReturnRange{min, max};
    return type;
}

const EbpfProgramType linux_socket_filter_program_type =
    with_ctx_layout(with_legacy_packet_access(PTYPE_WRITABLE_CTX("socket_filter", &g_socket_filter_descr,
                                                                 BPF_PROG_TYPE_SOCKET_FILTER, {"socket"})),
                    sk_filter_ctx_layout);

// The program type of a section whose name names none. What such a program will be loaded as is not known:
// loaders that do not go by section names (iproute2, cilium) leave the names free. It is checked as a program
// on an __sk_buff without the data_meta pointer, which only tc programs have. It may store to the context what
// some program type with that context may (see sk_buff_unknown_ctx_layout), and may call the helpers that
// is_helper_usable_linux() lets a program of unknown type call.
const EbpfProgramType linux_unknown_program_type =
    with_ctx_layout(with_writable_packet(with_legacy_packet_access(
                        PTYPE_WRITABLE_CTX("unknown", &g_socket_filter_descr, BPF_PROG_TYPE_UNSPEC, {}))),
                    sk_buff_unknown_ctx_layout);

const EbpfProgramType linux_xdp_program_type =
    with_ctx_layout(with_writable_packet(PTYPE("xdp", &g_xdp_descr, BPF_PROG_TYPE_XDP, {"xdp"})), xdp_ctx_layout);

// cilium's name for a sched_cls program.
const EbpfProgramType cilium_lxc_program_type =
    with_ctx_layout(with_writable_packet(with_legacy_packet_access(
                        PTYPE_WRITABLE_CTX("lxc", &g_sched_descr, BPF_PROG_TYPE_SOCKET_FILTER, {}))),
                    tc_ctx_layout);

// The address fields that a cgroup_sock_addr program sees depend on its hook (see bpf_sock_addr_fields), and so
// does what it may return. The section name tells the hook, so each combination is a row of its own.
static EbpfProgramType sock_addr_program_type(const std::vector<std::string>& prefixes,
                                              const EbpfStructDescriptor& layout, const int32_t min,
                                              const int32_t max) {
    return returning(with_ctx_layout(PTYPE_WRITABLE_CTX("cgroup_sock_addr", &g_sock_addr_descr,
                                                        BPF_PROG_TYPE_CGROUP_SOCK_ADDR, prefixes),
                                     layout),
                     min, max);
}

const std::vector<EbpfProgramType> linux_program_types = {
    with_ctx_layout(PTYPE("unspec", &g_unspec_descr, BPF_PROG_TYPE_UNSPEC, {}), no_ctx_layout),
    linux_socket_filter_program_type,
    // A program that a devmap runs on a frame it transmits also sees the device the frame leaves through. The
    // last name is that of libbpf before 1.0. These come before the row of the other xdp programs, whose prefix
    // they share.
    with_ctx_layout(with_writable_packet(PTYPE("xdp", &g_xdp_descr, BPF_PROG_TYPE_XDP,
                                               {"xdp/devmap" COMMA "xdp.frags/devmap" COMMA "xdp_devmap"})),
                    xdp_devmap_ctx_layout),
    linux_xdp_program_type,
    returning(with_ctx_layout(PTYPE("cgroup_device", &g_cgroup_dev_descr, BPF_PROG_TYPE_CGROUP_DEVICE, {"cgroup/dev"}),
                              bpf_cgroup_dev_ctx_layout),
              0, 1),
    // Without an attach point in the section name the range is that of ingress, as in Linux for a program
    // loaded without an expected attach type.
    returning(with_ctx_layout(PTYPE_WRITABLE_CTX("cgroup_skb", &g_socket_filter_descr, BPF_PROG_TYPE_CGROUP_SKB,
                                                 {"cgroup/skb" COMMA "cgroup_skb/ingress"}),
                              cg_skb_ctx_layout),
              0, 1),
    // On egress, bit 1 of the result asks for congestion notification.
    returning(with_ctx_layout(PTYPE_WRITABLE_CTX("cgroup_skb", &g_socket_filter_descr, BPF_PROG_TYPE_CGROUP_SKB,
                                                 {"cgroup_skb/egress"}),
                              cg_skb_ctx_layout),
              0, 3),
    // cgroup/sock, cgroup/sock_create and cgroup/sock_release.
    returning(with_ctx_layout(
                  PTYPE_WRITABLE_CTX("cgroup_sock", &g_cgroup_sock_descr, BPF_PROG_TYPE_CGROUP_SOCK, {"cgroup/sock"}),
                  bpf_sock_create_layout),
              0, 1),
    // A post_bind hook runs on the socket that was bound, a struct bpf_sock like the other cgroup_sock hooks and
    // unlike cgroup/bind, which runs on the address before the bind. It may store to no field of the socket, and
    // sees the source address of its own family (__sock_filter_check_attach_type() in net/core/filter.c). The
    // row that names no family comes last.
    returning(
        with_ctx_layout(PTYPE("cgroup_sock", &g_cgroup_sock_descr, BPF_PROG_TYPE_CGROUP_SOCK, {"cgroup/post_bind4"}),
                        bpf_sock_post_bind4_layout),
        0, 1),
    returning(
        with_ctx_layout(PTYPE("cgroup_sock", &g_cgroup_sock_descr, BPF_PROG_TYPE_CGROUP_SOCK, {"cgroup/post_bind6"}),
                        bpf_sock_post_bind6_layout),
        0, 1),
    returning(
        with_ctx_layout(PTYPE("cgroup_sock", &g_cgroup_sock_descr, BPF_PROG_TYPE_CGROUP_SOCK, {"cgroup/post_bind"}),
                        bpf_sock_post_bind_layout),
        0, 1),
    // The sections that libbpf loads as kprobe programs (its SEC_DEFs of type KPROBE): kprobe, kretprobe, uprobe,
    // uretprobe, ksyscall, kretsyscall and usdt, each on its own or followed by "/" and a target, and the forms
    // with ".multi", ".session" or ".s" after the name, which begin with the same names. All of them run on a
    // pt_regs. The ".s" forms may sleep; they are checked as programs that may not, which only refuses more.
    with_ctx_layout(PTYPE_PRIVILEGED("kprobe", &g_kprobe_descr, BPF_PROG_TYPE_KPROBE,
                                     {"kprobe" COMMA "kretprobe" COMMA "uprobe" COMMA "uretprobe" COMMA "ksyscall" COMMA
                                      "kretsyscall" COMMA "usdt"}),
                    pt_regs_ctx_layout),
    with_ctx_layout(PTYPE_WRITABLE_CTX("lwt_in", &g_lwt_inout_descr, BPF_PROG_TYPE_LWT_IN, {"lwt_in"}), lwt_ctx_layout),
    with_ctx_layout(PTYPE_WRITABLE_CTX("lwt_out", &g_lwt_inout_descr, BPF_PROG_TYPE_LWT_OUT, {"lwt_out"}),
                    lwt_ctx_layout),
    with_ctx_layout(
        with_writable_packet(PTYPE_WRITABLE_CTX("lwt_xmit", &g_lwt_xmit_descr, BPF_PROG_TYPE_LWT_XMIT, {"lwt_xmit"})),
        lwt_ctx_layout),
    with_ctx_layout(
        PTYPE("perf_event", &g_perf_event_descr, BPF_PROG_TYPE_PERF_EVENT, {"perf_section" COMMA "perf_event"}),
        bpf_perf_event_data_layout),
    with_ctx_layout(with_writable_packet(with_legacy_packet_access(
                        PTYPE_WRITABLE_CTX("sched_act", &g_sched_descr, BPF_PROG_TYPE_SCHED_ACT, {"action"}))),
                    tc_ctx_layout),
    // libbpf also names tc programs "tc", "tc/..." and "tcx/...".
    with_ctx_layout(with_writable_packet(with_legacy_packet_access(PTYPE_WRITABLE_CTX(
                        "sched_cls", &g_sched_descr, BPF_PROG_TYPE_SCHED_CLS, {"classifier" COMMA "tc"}))),
                    tc_ctx_layout),
    with_ctx_layout(
        with_writable_packet(PTYPE_WRITABLE_CTX("sk_skb", &g_sk_skb_descr, BPF_PROG_TYPE_SK_SKB, {"sk_skb"})),
        sk_skb_ctx_layout),
    returning(with_ctx_layout(PTYPE_WRITABLE_CTX("sock_ops", &g_sock_ops_descr, BPF_PROG_TYPE_SOCK_OPS, {"sockops"}),
                              bpf_sock_ops_layout),
              0, 1),
    // The event of a system call has a context of its own, not a trace record.
    with_ctx_layout(
        PTYPE("tracepoint", &g_sys_enter_descr, BPF_PROG_TYPE_TRACEPOINT, {"tracepoint/syscalls/sys_enter_"}),
        sys_enter_ctx_layout),
    with_ctx_layout(PTYPE("tracepoint", &g_sys_exit_descr, BPF_PROG_TYPE_TRACEPOINT, {"tracepoint/syscalls/sys_exit_"}),
                    sys_exit_ctx_layout),
    with_ctx_layout(PTYPE("tracepoint", &g_tracepoint_descr, BPF_PROG_TYPE_TRACEPOINT, {"tracepoint/"}),
                    tracepoint_ctx_layout),
    // The two hooks differ in the fields they may store to, and only getsockopt has a result to see.
    returning(with_ctx_layout(PTYPE_WRITABLE_CTX("cgroup_sockopt", &g_sockopt_descr, BPF_PROG_TYPE_CGROUP_SOCKOPT,
                                                 {"cgroup/getsockopt"}),
                              bpf_getsockopt_layout),
              0, 1),
    returning(with_ctx_layout(PTYPE_WRITABLE_CTX("cgroup_sockopt", &g_sockopt_descr, BPF_PROG_TYPE_CGROUP_SOCKOPT,
                                                 {"cgroup/setsockopt"}),
                              bpf_setsockopt_layout),
              0, 1),
    with_ctx_layout(with_writable_packet(PTYPE("sk_msg", &g_sk_msg_md, BPF_PROG_TYPE_SK_MSG, {"sk_msg"})),
                    sk_msg_md_layout),
    // Raw tracepoints receive the tracepoint arguments as a u64 array (bpf_tracing_ctx_access),
    // not a perf trace record.
    with_ctx_layout(PTYPE_PRIVILEGED("raw_tracepoint", &g_raw_tracepoint_descr, BPF_PROG_TYPE_RAW_TRACEPOINT,
                                     {"raw_tracepoint/" COMMA "raw_tp/"}),
                    raw_tracepoint_ctx_layout),
    // The writable buffer of a writable raw tracepoint is reached through a pointer loaded
    // from the context, not by storing into the context itself.
    with_ctx_layout(PTYPE_PRIVILEGED("raw_tracepoint_writable", &g_raw_tracepoint_descr,
                                     BPF_PROG_TYPE_RAW_TRACEPOINT_WRITABLE, {"raw_tracepoint.w/" COMMA "raw_tp.w/"}),
                    raw_tracepoint_writable_ctx_layout),
    // A hook of one address family comes before the row of the same hooks that names no family, which is
    // where an AF_UNIX hook ends up.
    sock_addr_program_type({"cgroup/connect4"}, bpf_sock_addr_inet4_layout, 0, 1),
    sock_addr_program_type({"cgroup/connect6"}, bpf_sock_addr_inet6_layout, 0, 1),
    sock_addr_program_type({"cgroup/sendmsg4"}, bpf_sock_addr_sendmsg4_layout, 0, 1),
    sock_addr_program_type({"cgroup/sendmsg6"}, bpf_sock_addr_sendmsg6_layout, 0, 1),
    sock_addr_program_type({"cgroup/connect", "cgroup/sendmsg"}, bpf_sock_addr_other_layout, 0, 1),
    // Bit 1 of a bind program's result asks to skip the check of the port against the privileged range.
    sock_addr_program_type({"cgroup/bind4"}, bpf_sock_addr_inet4_layout, 0, 3),
    sock_addr_program_type({"cgroup/bind6"}, bpf_sock_addr_inet6_layout, 0, 3),
    sock_addr_program_type({"cgroup/bind"}, bpf_sock_addr_other_layout, 0, 3),
    // These hooks run after the operation has happened and cannot refuse it.
    sock_addr_program_type({"cgroup/recvmsg4", "cgroup/getpeername4", "cgroup/getsockname4"},
                           bpf_sock_addr_inet4_layout, 1, 1),
    sock_addr_program_type({"cgroup/recvmsg6", "cgroup/getpeername6", "cgroup/getsockname6"},
                           bpf_sock_addr_inet6_layout, 1, 1),
    sock_addr_program_type({"cgroup/recvmsg", "cgroup/getpeername", "cgroup/getsockname"}, bpf_sock_addr_other_layout,
                           1, 1),
    with_ctx_layout(
        PTYPE_WRITABLE_CTX("lwt_seg6local", &g_lwt_xmit_descr, BPF_PROG_TYPE_LWT_SEG6LOCAL, {"lwt_seg6local"}),
        lwt_ctx_layout),
    with_ctx_layout(PTYPE("lirc_mode2", &g_lirc_mode2_descr, BPF_PROG_TYPE_LIRC_MODE2, {"lirc_mode2"}),
                    lirc_mode2_ctx_layout),
    with_ctx_layout(PTYPE("sk_reuseport", &g_sk_reuseport_descr, BPF_PROG_TYPE_SK_REUSEPORT, {"sk_reuseport/"}),
                    sk_reuseport_md_layout),
    with_ctx_layout(PTYPE("flow_dissector", &g_flow_dissector_descr, BPF_PROG_TYPE_FLOW_DISSECTOR, {"flow_dissector"}),
                    flow_dissector_ctx_layout),
    returning(with_ctx_layout(PTYPE_WRITABLE_CTX("cgroup_sysctl", &g_cgroup_sysctl_descr, BPF_PROG_TYPE_CGROUP_SYSCTL,
                                                 {"cgroup/sysctl"}),
                              bpf_sysctl_layout),
              0, 1),
    with_ctx_layout(PTYPE("ext", &g_unspec_descr, BPF_PROG_TYPE_EXT, {"freplace/"}), no_ctx_layout),
    // The argument array is where the trampoline saved the traced function's registers. Every context that is
    // the arguments of a function with a BTF prototype is accessed the same way (btf_args_ctx_layout).
    returning(with_ctx_layout(PTYPE("tracing", &g_tracing_descr, BPF_PROG_TYPE_TRACING,
                                    {"fentry/" COMMA "fentry.s/" COMMA "fexit/" COMMA "fexit.s/"}),
                              btf_args_ctx_layout),
              0, 0),
    // A fmod_ret program's result replaces that of the traced function.
    with_ctx_layout(PTYPE("tracing", &g_tracing_descr, BPF_PROG_TYPE_TRACING, {"fmod_ret/" COMMA "fmod_ret.s/"}),
                    btf_args_ctx_layout),
    // The other attach types of the program type do not run from a trampoline, and their contexts are not the
    // frame of one (see tracing_descr). A tp_btf program is a raw tracepoint program with typed arguments; its
    // result is ignored.
    with_ctx_layout(PTYPE("tracing", &g_raw_tracepoint_descr, BPF_PROG_TYPE_TRACING, {"tp_btf/" COMMA "tp_btf.s/"}),
                    btf_args_ctx_layout),
    // Every target has the two members that this row admits. For those with more, see iter_targets.
    returning(with_ctx_layout(PTYPE("tracing", &g_iter_descr, BPF_PROG_TYPE_TRACING, {"iter/" COMMA "iter.s/"}),
                              iter_ctx_layout<2>),
              0, 1),
    // What a struct_ops or lsm program may return depends on the prototype of the member or hook it implements
    // (nothing, any number, an errno, a pointer), which is not known here: any number is accepted. See
    // docs/parity/program-types.md.
    with_ctx_layout(
        PTYPE("struct_ops", &g_struct_ops_descr, BPF_PROG_TYPE_STRUCT_OPS, {"struct_ops/" COMMA "struct_ops.s/"}),
        btf_args_ctx_layout),
    // An lsm program runs from a trampoline, like fentry.
    with_ctx_layout(PTYPE("lsm", &g_tracing_descr, BPF_PROG_TYPE_LSM, {"lsm/" COMMA "lsm.s/"}), btf_args_ctx_layout),
    returning(with_ctx_layout(PTYPE("sk_lookup", &g_sk_lookup_descr, BPF_PROG_TYPE_SK_LOOKUP, {"sk_lookup/"}),
                              bpf_sk_lookup_layout),
              0, 1),
    with_ctx_layout(PTYPE_WRITABLE_CTX("syscall", &g_syscall_descr, BPF_PROG_TYPE_SYSCALL, {"syscall/"}),
                    syscall_ctx_layout),
    // NF_DROP or NF_ACCEPT. nf_hook_slow() acts on the verdict as returned: the upper bits of an NF_DROP are a
    // negated errno, and if that comes out as 1 the hook's caller continues with the packet that was just freed.
    returning(with_ctx_layout(PTYPE("netfilter", &g_netfilter_descr, BPF_PROG_TYPE_NETFILTER, {"netfilter/"}),
                              bpf_nf_ctx_layout),
              0, 1),
};

// The targets of an iter program whose struct bpf_iter__<target> has more than two members, as of Linux 6.18.
// A target is matched by its whole name: one that only starts like one of these is not known, and is held to the
// two members that every target has.
struct IterTarget {
    std::string_view name;
    const ebpf_ctx_descriptor_t* ctx_descriptor;
    const EbpfStructDescriptor* ctx_layout;
};
static const IterTarget iter_targets[] = {
    {"task_vma", &g_iter3_descr, &iter_ctx_layout<3>},           // task, vma
    {"tcp", &g_iter3_descr, &iter_ctx_layout<3>},                // sk_common, uid
    {"unix", &g_iter3_descr, &iter_ctx_layout<3>},               // unix_sk, uid
    {"bpf_map_elem", &g_iter4_descr, &iter_ctx_layout<4>},       // map, key, value
    {"bpf_sk_storage_map", &g_iter4_descr, &iter_ctx_layout<4>}, // map, sk, value
    {"sockmap", &g_iter4_descr, &iter_ctx_layout<4>},            // map, key, sk
    {"task_file", &g_iter4_descr, &iter_ctx_layout<4>},          // task, fd, file
    {"udp", &g_iter4_descr, &iter_ctx_layout<4>},                // udp_sk, uid, bucket
};

static EbpfProgramType get_program_type_linux(const std::string& section, const std::string& path) {
    EbpfProgramType type{};

    // linux only deduces from section, but cilium and cilium_test have this information
    // in the filename:
    // * cilium/bpf_xdp.o:from-netdev is XDP
    // * bpf_cilium_test/bpf_lb-DLB_L3.o:from-netdev is SK_SKB
    if (path.find("cilium") != std::string::npos) {
        if (path.find("xdp") != std::string::npos) {
            return linux_xdp_program_type;
        }
        if (path.find("lxc") != std::string::npos) {
            return cilium_lxc_program_type;
        }
    }

    for (const EbpfProgramType& t : linux_program_types) {
        for (const std::string& prefix : t.section_prefixes) {
            if (section.find(prefix) == 0) {
                EbpfProgramType result = t;
                result.is_sleepable = prefix.find(".s/") != std::string::npos || result.name == "syscall";
                if (result.ctx_descriptor == &g_iter_descr) {
                    const std::string_view target = std::string_view{section}.substr(prefix.size());
                    if (const auto it = std::ranges::find(iter_targets, target, &IterTarget::name);
                        it != std::ranges::end(iter_targets)) {
                        result.ctx_descriptor = it->ctx_descriptor;
                        result.ctx_layout = it->ctx_layout;
                    }
                }
                return result;
            }
        }
    }

    return linux_unknown_program_type;
}

#ifdef __linux__
#define BPF_MAP_TYPE(x) BPF_MAP_TYPE_##x, #x
#else
#define BPF_MAP_TYPE(x) 0, #x
#endif

// The last column marks the map types that check_map_prog_compatibility() in the Linux verifier lets a sleepable
// program use: those whose elements are freed only after a tasks-trace RCU grace period, which a sleeping program
// holds off.
static const EbpfMapType linux_map_types[] = {
    {BPF_MAP_TYPE(UNSPEC), false, EbpfMapValueType::ANY, false},
    {BPF_MAP_TYPE(HASH), false, EbpfMapValueType::ANY, true},
    {BPF_MAP_TYPE(ARRAY), true, EbpfMapValueType::ANY, true},
    {BPF_MAP_TYPE(PROG_ARRAY), true, EbpfMapValueType::PROGRAM, false},
    {BPF_MAP_TYPE(PERF_EVENT_ARRAY), true, EbpfMapValueType::ANY, false},
    {BPF_MAP_TYPE(PERCPU_HASH), false, EbpfMapValueType::ANY, true},
    {BPF_MAP_TYPE(PERCPU_ARRAY), true, EbpfMapValueType::ANY, true},
    {BPF_MAP_TYPE(STACK_TRACE), false, EbpfMapValueType::ANY, false},
    {BPF_MAP_TYPE(CGROUP_ARRAY), true, EbpfMapValueType::ANY, false},
    {BPF_MAP_TYPE(LRU_HASH), false, EbpfMapValueType::ANY, true},
    {BPF_MAP_TYPE(LRU_PERCPU_HASH), false, EbpfMapValueType::ANY, true},
    {BPF_MAP_TYPE(LPM_TRIE), false, EbpfMapValueType::ANY, false},
    {BPF_MAP_TYPE(ARRAY_OF_MAPS), true, EbpfMapValueType::MAP, true},
    {BPF_MAP_TYPE(HASH_OF_MAPS), false, EbpfMapValueType::MAP, true},
    {BPF_MAP_TYPE(DEVMAP), true, EbpfMapValueType::ANY, false},
    {BPF_MAP_TYPE(SOCKMAP), true, EbpfMapValueType::ANY, false},
    {BPF_MAP_TYPE(CPUMAP), true, EbpfMapValueType::ANY, false},
    {BPF_MAP_TYPE(XSKMAP), true, EbpfMapValueType::ANY, false},
    {BPF_MAP_TYPE(SOCKHASH), false, EbpfMapValueType::ANY, false},
    {BPF_MAP_TYPE(CGROUP_STORAGE), false, EbpfMapValueType::ANY, false, true},
    {BPF_MAP_TYPE(REUSEPORT_SOCKARRAY), true, EbpfMapValueType::ANY, false},
    {BPF_MAP_TYPE(PERCPU_CGROUP_STORAGE), false, EbpfMapValueType::ANY, false, true},
    {BPF_MAP_TYPE(QUEUE), false, EbpfMapValueType::ANY, true},
    {BPF_MAP_TYPE(STACK), false, EbpfMapValueType::ANY, true},
    {BPF_MAP_TYPE(SK_STORAGE), false, EbpfMapValueType::ANY, true},
    {BPF_MAP_TYPE(DEVMAP_HASH), false, EbpfMapValueType::ANY, false},
    {BPF_MAP_TYPE(STRUCT_OPS), false, EbpfMapValueType::ANY, false},
    {BPF_MAP_TYPE(RINGBUF), false, EbpfMapValueType::ANY, true},
    {BPF_MAP_TYPE(INODE_STORAGE), false, EbpfMapValueType::ANY, true},
    {BPF_MAP_TYPE(TASK_STORAGE), false, EbpfMapValueType::ANY, true},
    {BPF_MAP_TYPE(BLOOM_FILTER), false, EbpfMapValueType::ANY, false},
    {BPF_MAP_TYPE(USER_RINGBUF), false, EbpfMapValueType::ANY, true},
    {BPF_MAP_TYPE(CGRP_STORAGE), false, EbpfMapValueType::ANY, true},
    {BPF_MAP_TYPE(ARENA), false, EbpfMapValueType::ANY, true},
};

EbpfMapType get_map_type_linux(const uint32_t platform_specific_type) {
    const uint32_t index = platform_specific_type;
    if (index == 0 || index >= std::size(linux_map_types)) {
        return linux_map_types[0];
    }
    EbpfMapType type = linux_map_types[index];
#ifdef __linux__
    assert(type.platform_specific_type == platform_specific_type);
#else
    type.platform_specific_type = platform_specific_type;
#endif
    return type;
}

// How the records of a legacy maps section name the inner map of a map of maps.
enum class InnerMapNaming {
    none,     // The record has no field for it.
    by_index, // BpfLoadMapDef::inner_map_idx: the position of the inner map in the table of maps.
    by_id,    // BpfElfMapDef::inner_id: the id of the inner map.
};

// A legacy record carries no tag saying which loader's struct it is. Loaders go by its size, and so does this:
//   up to 20 bytes  libbpf's struct bpf_map_def, which ends with map_flags. No field names an inner map.
//   24 or 28 bytes  BpfLoadMapDef, the struct of the kernel samples' loader, with or without numa_node.
//   32 or 36 bytes  iproute2's struct bpf_elf_map, with or without inner_idx. iproute2 reads a record shorter
//                   than its struct as one padded with zeros, so a 32-byte record still has inner_id.
//   longer          No known layout, so no field is known to name an inner map.
// iproute2 also accepts records of 28 bytes and less. They end before inner_id, so it creates no map of maps from
// them, and reading them the other loaders' way gives such a map no meaning that iproute2 gives it another.
static InnerMapNaming inner_map_naming(const size_t map_def_size) {
    if (map_def_size < offsetof(BpfLoadMapDef, inner_map_idx) + sizeof(uint32_t)) {
        return InnerMapNaming::none;
    }
    if (map_def_size <= sizeof(BpfLoadMapDef)) {
        return InnerMapNaming::by_index;
    }
    if (map_def_size <= sizeof(BpfElfMapDef)) {
        return InnerMapNaming::by_id;
    }
    return InnerMapNaming::none;
}

// For each record of a legacy maps section, the position in the table of maps of the inner map it names, or
// NO_INNER_MAP_FD. The first record of the section will be at position base_index.
//
// A lookup in a map of maps is analyzed as yielding the map named here, so this must be the map the loader gives
// the kernel as the inner map: the kernel then lets only maps of that type, key size and value size into the outer
// map. A record that names none must get none. Reading a missing field as 0 would name the first map.
//
// Only a map of maps names an inner map. In other records loaders ignore the field, and so does this function.
static std::vector<int> legacy_inner_map_indices(const char* data, const size_t map_def_size, const int map_count,
                                                 const size_t base_index, const ebpf_platform_t* platform) {
    std::vector<int> result(map_count, NO_INNER_MAP_FD);
    const InnerMapNaming naming = inner_map_naming(map_def_size);
    if (naming == InnerMapNaming::none) {
        return result;
    }
    // Both structs fit in a BpfElfMapDef and share the fields up to flags. The bytes a shorter record lacks are 0.
    std::vector<BpfElfMapDef> defs(map_count);
    for (int i = 0; i < map_count; i++) {
        memcpy(&defs[i], data + i * map_def_size, std::min(map_def_size, sizeof(BpfElfMapDef)));
    }
    for (int i = 0; i < map_count; i++) {
        if (platform->get_map_type(defs[i].type).value_type != EbpfMapValueType::MAP) {
            continue;
        }
        if (naming == InnerMapNaming::by_index) {
            // The word after flags. resolve_inner_map_references_linux checks that it is a position in the table.
            const uint32_t inner_map_idx = defs[i].id;
            if (inner_map_idx > static_cast<uint32_t>(std::numeric_limits<int>::max())) {
                throw UnmarshalError("bad inner map index " + std::to_string(inner_map_idx) + " for map " +
                                     std::to_string(base_index + i));
            }
            result[i] = static_cast<int>(inner_map_idx);
            continue;
        }
        // iproute2 (bpf_find_map_id in lib/bpf_legacy.c) takes the first map of the object with this id, and
        // refuses to load a map of maps whose inner_id is 0 or is the id of no map.
        const uint32_t inner_id = defs[i].inner_id;
        if (inner_id == 0) {
            continue;
        }
        const auto inner = std::ranges::find(defs, inner_id, &BpfElfMapDef::id);
        if (inner == defs.end()) {
            throw UnmarshalError("unknown inner map id " + std::to_string(inner_id) + " for map " +
                                 std::to_string(base_index + i));
        }
        result[i] = gsl::narrow<int>(base_index + (inner - defs.begin()));
    }
    return result;
}

void parse_maps_section_linux(std::vector<EbpfMapDescriptor>& map_descriptors, const char* data,
                              const size_t map_def_size, const int map_count, const ebpf_platform_t* platform,
                              const VerifierOptions& options) {
    auto mapdefs = std::vector<BpfLoadMapDef>();
    for (int i = 0; i < map_count; i++) {
        BpfLoadMapDef def = {0};
        memcpy(&def, data + i * map_def_size, std::min(map_def_size, sizeof(def)));
        mapdefs.emplace_back(def);
    }
    const std::vector<int> inner_map_indices =
        legacy_inner_map_indices(data, map_def_size, map_count, map_descriptors.size(), platform);

    // The fd is the only identity a map has in the analysis (get_map_descriptor_linux returns the first
    // descriptor carrying it), so every definition gets its own mock fd even when its shape matches an
    // earlier one: maps of the same shape can still differ in type, inner map and address.
    // +1 so 0 is the null FD.
    std::vector<uint32_t> types;
    for (const auto& s : mapdefs) {
        types.push_back(s.type);
    }
    const std::vector<int> mock_fds = mock_map_fds_by_type(types, gsl::narrow<int>(map_descriptors.size()) + 1);

    for (size_t i = 0; i < mapdefs.size(); i++) {
        const auto& s = mapdefs[i];
        const int fd =
            options.mock_map_fds ? mock_fds[i] : create_map_linux(s.type, s.key_size, s.value_size, s.max_entries);
        map_descriptors.emplace_back(EbpfMapDescriptor{
            .original_fd = fd,
            .type = s.type,
            .key_size = s.key_size,
            .value_size = s.value_size,
            .max_entries = s.max_entries,
            .inner_map_fd = inner_map_indices[i], // A position; see resolve_inner_map_references_linux.
            .program_access = map_flags_to_program_access(s.map_flags),
        });
    }
}

// Replace the position that parse_maps_section_linux left in each inner_map_fd by the fd of the map there.
void resolve_inner_map_references_linux(std::vector<EbpfMapDescriptor>& map_descriptors) {
    for (size_t i = 0; i < map_descriptors.size(); i++) {
        const int inner = map_descriptors[i].inner_map_fd;
        if (inner == NO_INNER_MAP_FD) {
            continue;
        }
        if (inner < 0 || inner >= gsl::narrow<int>(map_descriptors.size())) {
            throw UnmarshalError("bad inner map index " + std::to_string(inner) + " for map " + std::to_string(i));
        }
        map_descriptors[i].inner_map_fd = map_descriptors.at(inner).original_fd;
    }
}

#if __linux__
static int do_bpf(const bpf_cmd cmd, bpf_attr& attr) { return syscall(321, cmd, &attr, sizeof(attr)); }
#endif

/** Try to allocate a Linux map.
 *
 *  This function requires admin privileges.
 */
static int create_map_linux(const uint32_t map_type, const uint32_t key_size, const uint32_t value_size,
                            const uint32_t max_entries) {
#if __linux__
    bpf_attr attr{};
    memset(&attr, '\0', sizeof(attr));
    attr.map_type = map_type;
    attr.key_size = key_size;
    attr.value_size = value_size;
    attr.max_entries = 20;
    attr.map_flags = map_type == BPF_MAP_TYPE_HASH ? BPF_F_NO_PREALLOC : 0;
    const int map_fd = do_bpf(BPF_MAP_CREATE, attr);
    if (map_fd < 0) {
        std::cerr << "Failed to create map, " << strerror(errno) << "\n";
        std::cerr << "Map: \n"
                  << " map_type = " << attr.map_type << "\n"
                  << " key_size = " << attr.key_size << "\n"
                  << " value_size = " << attr.value_size << "\n"
                  << " max_entries = " << attr.max_entries << "\n"
                  << " map_flags = " << attr.map_flags << "\n";
        exit(2);
    }
    return map_fd;
#else
    throw RuntimeInputError(std::string("cannot create a Linux map"));
#endif
}

const EbpfMapDescriptor& get_map_descriptor_linux(const int map_fd, const std::vector<EbpfMapDescriptor>& descriptors) {
    for (const EbpfMapDescriptor& map : descriptors) {
        if (map.original_fd == map_fd) {
            return map;
        }
    }

    throw UnmarshalError("map_fd " + std::to_string(map_fd) + " not found");
}

static std::optional<ResolvedCall> resolve_kfunc_call_linux(const int32_t btf_id, const int16_t module,
                                                            const EbpfProgramType& program_type, std::string* why_not) {
    return make_kfunc_call(btf_id, module, program_type, why_not);
}

namespace {
constexpr int32_t LINUX_BUILTIN_CALL_MEMSET = -11;
constexpr int32_t LINUX_BUILTIN_CALL_MEMCPY = -12;
constexpr int32_t LINUX_BUILTIN_CALL_MEMMOVE = -13;
constexpr int32_t LINUX_BUILTIN_CALL_MEMCMP = -14;
constexpr int32_t LINUX_BUILTIN_CALL_EXTERN_UNSPEC = -100;
} // namespace

std::optional<int32_t> resolve_builtin_call_linux(const std::string& name) {
    if (name == "memset") {
        return LINUX_BUILTIN_CALL_MEMSET;
    }
    if (name == "memcpy") {
        return LINUX_BUILTIN_CALL_MEMCPY;
    }
    if (name == "memmove") {
        return LINUX_BUILTIN_CALL_MEMMOVE;
    }
    if (name == "memcmp") {
        return LINUX_BUILTIN_CALL_MEMCMP;
    }

    if (const auto helper_id = resolve_helper_id_linux(name)) {
        return *helper_id;
    }

    if (!name.empty()) {
        return LINUX_BUILTIN_CALL_EXTERN_UNSPEC;
    }

    return std::nullopt;
}

std::optional<KsymBtfId> resolve_ksym_btf_id_linux(const std::string& name) {
    // Synthetic BTF IDs for test/sample kfunc symbols.  IDs 20001-20012, 21000 are
    // intentionally NOT in kfunc_prototypes — they exist only to exercise the ELF
    // relocation rewrite path and will fail prototype lookup during verification.
    // IDs 1009-1010 (cpumask) have prototype entries; 1010 is KF_RELEASE and is rejected by make_kfunc_call.
    // In production, the platform callout resolves to real kernel/module BTF IDs.
    if (name == "bpf_skb_ct_lookup") {
        return KsymBtfId{.btf_id = 20001, .module = 0};
    }
    if (name == "bpf_ct_release") {
        return KsymBtfId{.btf_id = 20002, .module = 0};
    }
    if (name == "bpf_fentry_test1") {
        return KsymBtfId{.btf_id = 20003, .module = 0};
    }
    if (name == "bpf_cpumask_create") {
        return KsymBtfId{.btf_id = 1009, .module = 0};
    }
    if (name == "bpf_cpumask_release") {
        return KsymBtfId{.btf_id = 1010, .module = 0};
    }
    if (name == "bpf_kfunc_call_test_mem_len_pass1") {
        return KsymBtfId{.btf_id = 20007, .module = 0};
    }
    if (name == "tcp_cong_avoid_ai") {
        return KsymBtfId{.btf_id = 20008, .module = 0};
    }
    if (name == "tcp_reno_cong_avoid") {
        return KsymBtfId{.btf_id = 20009, .module = 0};
    }
    if (name == "tcp_reno_undo_cwnd") {
        return KsymBtfId{.btf_id = 20010, .module = 0};
    }
    if (name == "tcp_slow_start") {
        return KsymBtfId{.btf_id = 20011, .module = 0};
    }
    if (name == "bpf_map_sum_elem_count") {
        return KsymBtfId{.btf_id = 20012, .module = 0};
    }
    if (name == "bpf_testmod_test_mod_kfunc") {
        return KsymBtfId{.btf_id = 21000, .module = 1};
    }

    return std::nullopt;
}

static std::optional<ResolvedCall> get_builtin_call_linux(const int32_t id) {
    const Call key{.func = id, .kind = CallKind::builtin};
    switch (id) {
    case LINUX_BUILTIN_CALL_MEMSET:
        return ResolvedCall{
            .call = key,
            .name = "memset",
            .contract = {.singles = {{ArgSingle::Kind::ANYTHING, false, Reg{2}}},
                         .pairs = {{ArgPair::Kind::PTR_TO_WRITABLE_MEM, false, Reg{1}, Reg{3}, false}},
                         .return_arg = Reg{1}},
        };
    case LINUX_BUILTIN_CALL_MEMCPY:
        return ResolvedCall{
            .call = key,
            .name = "memcpy",
            .contract = {.pairs = {{ArgPair::Kind::PTR_TO_WRITABLE_MEM, false, Reg{1}, Reg{3}, false},
                                   {ArgPair::Kind::PTR_TO_READABLE_MEM, false, Reg{2}, Reg{3}, false}},
                         .return_arg = Reg{1}},
        };
    case LINUX_BUILTIN_CALL_MEMMOVE:
        return ResolvedCall{
            .call = key,
            .name = "memmove",
            .contract = {.pairs = {{ArgPair::Kind::PTR_TO_WRITABLE_MEM, false, Reg{1}, Reg{3}, false},
                                   {ArgPair::Kind::PTR_TO_READABLE_MEM, false, Reg{2}, Reg{3}, false}},
                         .return_arg = Reg{1}},
        };
    case LINUX_BUILTIN_CALL_MEMCMP:
        return ResolvedCall{
            .call = key,
            .name = "memcmp",
            .contract = {.pairs = {{ArgPair::Kind::PTR_TO_READABLE_MEM, false, Reg{1}, Reg{3}, false},
                                   {ArgPair::Kind::PTR_TO_READABLE_MEM, false, Reg{2}, Reg{3}, false}}},
        };
    case LINUX_BUILTIN_CALL_EXTERN_UNSPEC:
        return ResolvedCall{
            .call = key,
            .name = "extern_unspecified",
            .contract = {.singles = {{ArgSingle::Kind::ANYTHING, false, Reg{1}},
                                     {ArgSingle::Kind::ANYTHING, false, Reg{2}},
                                     {ArgSingle::Kind::ANYTHING, false, Reg{3}},
                                     {ArgSingle::Kind::ANYTHING, false, Reg{4}},
                                     {ArgSingle::Kind::ANYTHING, false, Reg{5}}},
                         .reallocate_packet = true},
        };
    default: return std::nullopt;
    }
}

const ebpf_platform_t g_ebpf_platform_linux = {
    .get_program_type = get_program_type_linux,
    .get_helper_prototype = get_helper_prototype_linux,
    .is_helper_usable = is_helper_usable_linux,
    .resolve_builtin_call = resolve_builtin_call_linux,
    .resolve_ksym_btf_id = resolve_ksym_btf_id_linux,
    .get_builtin_call = get_builtin_call_linux,
    .resolve_kfunc_call = resolve_kfunc_call_linux,
    .map_record_size = sizeof(BpfLoadMapDef),
    .parse_maps_section = parse_maps_section_linux,
    .get_map_descriptor = get_map_descriptor_linux,
    .get_map_type = get_map_type_linux,
    .resolve_inner_map_references = resolve_inner_map_references_linux,
    .sock_common_layout = &bpf_sock_common_layout,
    .supported_conformance_groups = bpf_conformance_groups_t::default_groups | bpf_conformance_groups_t::packet,
    .runs_ctx_access_as_written = false,
};
} // namespace prevail
