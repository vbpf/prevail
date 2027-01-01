#pragma once

#include <array>

#include "spec/type_descriptors.hpp"

namespace prevail {
constexpr int NMAPS = 64;
constexpr int NONMAPS = 5;
constexpr int ALL_TYPES = NMAPS + NONMAPS;

// Context struct sizes — verified against kernel 6.14 uapi headers.
// A size is the upper bound every context access is checked against, so it
// must never exceed the object the program actually receives: rounding up
// accepts out-of-bounds accesses. pt_regs is architecture-specific and an
// ELF object does not name its target, so kprobe and perf_event model the
// x86_64 layout; that is merely conservative for targets with a larger
// pt_regs (e.g. arm64), and a platform targeting a smaller one must supply
// its own descriptors.
//
// Two sizes are only the most that Linux allows for any attach target, since
// the section name does not tell the size of the object: tracing_regions and
// tracepoint_regions. A program that reads up to them is accepted here and may
// read past the end of its context. Linux knows the target, and refuses such a
// program when it is loaded or attached. The analysis does not, and reports how
// much the program needs (AnalysisSummary::required_context_size), so that
// whoever knows the target can compare.
constexpr int perf_max_trace_size = 2048;
constexpr int ptregs_size = 21 * 8;         // sizeof(pt_regs) on x86_64: r15 through ss
constexpr int cgroup_dev_regions = 12;      // sizeof(bpf_cgroup_dev_ctx): 3 × u32
constexpr int kprobe_regions = ptregs_size; // sizeof(pt_regs)
constexpr int tracepoint_regions = perf_max_trace_size;
// sizeof(syscall_tp_t), the local variable that perf_call_bpf_enter() and perf_call_bpf_exit() pass as the
// context: the word that every trace record starts with, the number of the system call, and then its six
// arguments or its result.
constexpr int sys_enter_regions = 8 * 8;
constexpr int sys_exit_regions = 3 * 8;
constexpr int perf_event_regions = ptregs_size + 2 * 8; // sizeof(bpf_perf_event_data): regs, sample_period, addr
constexpr int sk_skb_regions = 192;                     // sizeof(__sk_buff): 48 fields through hwtstamp
constexpr int xdp_regions = 24;                         // sizeof(xdp_md): 6 × u32, incl. egress_ifindex
constexpr int cgroup_sock_regions = 80;                 // sizeof(bpf_sock): through rx_queue_mapping
constexpr int sock_ops_regions = 224;                   // sizeof(bpf_sock_ops): through skb_hwtstamp
constexpr int sock_addr_regions = 72;                   // sizeof(bpf_sock_addr)
constexpr int sockopt_regions = 40;                     // sizeof(bpf_sockopt)
constexpr int sk_lookup_regions = 72;                   // sizeof(bpf_sk_lookup)
constexpr int sk_msg_regions = 80;                      // sizeof(sk_msg_md)
constexpr int sk_reuseport_regions = 56;                // sizeof(sk_reuseport_md)
constexpr int cgroup_sysctl_regions = 8;                // sizeof(bpf_sysctl): 2 × u32
// Tracing, LSM, struct_ops and raw tracepoint programs receive arguments as context:
// an array of u64 values. The kernel allows up to 12 args
// (MAX_BPF_FUNC_ARGS), but typical functions have at most 5.
constexpr int tracing_regions = 12 * 8;
// LIRC_MODE2: context is a single u32 (pulse/space sample).
constexpr int lirc_mode2_regions = 4;
// Netfilter: context is struct bpf_nf_ctx { nf_hook_state*, sk_buff* }.
constexpr int netfilter_regions = 2 * 8;
// Syscall: context is user-supplied buffer, kernel allows up to U16_MAX.
constexpr int syscall_regions = 65535;

// The tables below state which accesses Linux admits to the fields of a structure that it does not let a
// program access as memory: it rewrites each access into one to the kernel object behind the field (the
// convert_ctx_access() of a program type), and its verifier admits an access only if the is_valid_access() of
// the program type does. Each table mirrors the function it names, as of Linux 6.18. Offsets are those of the
// uapi structs in include/uapi/linux/bpf.h.
//
// Five shapes recur. Linux loads a field of narrow_field() whole and narrows the result, so any aligned load
// within it is admitted, but a store only of the whole field. A narrow_at_start_field() is the same, except
// that is_valid_access() matches it by its offset alone, so a narrow load must be at its start. An
// exact_field() admits only an access of its whole width. A pointer_field() is an exact_field() whose load
// runs as the load of a 64-bit pointer, so Linux admits no sign-extending load of it. A memory_field() is
// accessed as written.
//
// Linux narrows the result of a load only if the load is narrower than the kernel field behind the uapi field,
// and the analysis takes a 1- or 2-byte load of a context to yield a number of that width. So a uapi field that is
// computed from a 16-bit kernel field, and need not fit in 16 bits, admits no 2-byte load.
//
// A context that Linux does not rewrite accesses to (the pt_regs of a kprobe, a trace record, an array of
// arguments) is memory, and has a table all the same: its is_valid_access() still says which of its bytes a
// program may load, and that every access is aligned to its width.

/// The field of four bytes at `offset`, as a range.
constexpr EbpfFieldRange u32_at(const int offset) { return {offset, offset + 4}; }
/// The field of eight bytes at `offset`, as a range.
constexpr EbpfFieldRange u64_at(const int offset) { return {offset, offset + 8}; }

/// A port of 16 bits, narrowed like any field, which Linux also admits a 32-bit load of at its start: the
/// field was once 32 bits wide. The 16 bits of padding behind it are not part of it.
constexpr EbpfStructFieldDescriptor port16_field(const int offset) {
    return {.offset = offset,
            .span = 2,
            .max_access_width = 2,
            .allow_narrow_access = true,
            .extra_read_widths_at_start = 4};
}

// struct bpf_sock.
namespace bpf_sock_field {
constexpr int bound_dev_if = 0;
constexpr int family = 4;
constexpr int type = 8;
constexpr int protocol = 12;
constexpr int mark = 16;
constexpr int priority = 20;
constexpr int src_ip4 = 24;
constexpr int src_ip6 = 28; // [4]
constexpr int src_port = 44;
constexpr int dst_port = 48; // __be16, followed by 16 bits of padding
constexpr int dst_ip4 = 52;
constexpr int dst_ip6 = 56; // [4]
constexpr int state = 72;
constexpr int rx_queue_mapping = 76;
} // namespace bpf_sock_field

// bpf_sock_is_valid_access(): the shape of an access to each field, whoever makes it.
inline constexpr std::array bpf_sock_fields{
    exact_field(bpf_sock_field::bound_dev_if, 4),
    narrow_at_start_field(bpf_sock_field::family, 4),
    narrow_at_start_field(bpf_sock_field::type, 4),
    narrow_at_start_field(bpf_sock_field::protocol, 4),
    exact_field(bpf_sock_field::mark, 4),
    exact_field(bpf_sock_field::priority, 4),
    narrow_field(bpf_sock_field::src_ip4, 4),
    array_of(narrow_field(bpf_sock_field::src_ip6, 4), 4),
    narrow_at_start_field(bpf_sock_field::src_port, 4),
    // The padding after it admits nothing.
    port16_field(bpf_sock_field::dst_port),
    narrow_field(bpf_sock_field::dst_ip4, 4),
    array_of(narrow_field(bpf_sock_field::dst_ip6, 4), 4),
    narrow_at_start_field(bpf_sock_field::state, 4),
    // Backed by 16 bits, and a 64-bit -1 if no queue is recorded: the whole word, or its first byte.
    exact_field(bpf_sock_field::rx_queue_mapping, 4),
    exact_field(bpf_sock_field::rx_queue_mapping, 1),
};

// The loads through a pointer to a full socket (PTR_TO_SOCKET).
inline constexpr EbpfStructDescriptor bpf_sock_layout = struct_layout(cgroup_sock_regions, bpf_sock_fields);

// bpf_sock_common_is_valid_access(): the loads through a pointer to what may be less than a full socket, such as one
// that waits for a connection to close (PTR_TO_SOCK_COMMON). That has none of the fields from type to priority.
inline constexpr auto bpf_sock_common_fields =
    select_fields(bpf_sock_fields, {{bpf_sock_field::type, bpf_sock_field::src_ip4}});
inline constexpr EbpfStructDescriptor bpf_sock_common_layout =
    struct_layout(cgroup_sock_regions, bpf_sock_common_fields);

// bpf_tcp_sock_is_valid_access(): the loads through a pointer to a struct bpf_tcp_sock (PTR_TO_TCP_SOCK). Linux runs
// each as a load of the whole kernel field and masks nothing, so the fields admit no narrow load.
inline constexpr std::array bpf_tcp_sock_fields{
    array_of(exact_field(0, 4), 20), // snd_cwnd to sacked_out
    array_of(exact_field(80, 8), 2), // bytes_received and bytes_acked
    array_of(exact_field(96, 4), 4), // dsack_dups, delivered, delivered_ce and icsk_retransmits
};
inline constexpr EbpfStructDescriptor bpf_tcp_sock_layout = struct_layout(112, bpf_tcp_sock_fields);

// sock_filter_is_valid_access() for the sock_create and sock_release attach points of cgroup_sock, where the
// socket is not bound yet or no longer: no source address, and the three fields a hook may set are writable
// (__sock_filter_check_attach_type()).
inline constexpr auto bpf_sock_create_fields =
    select_fields(bpf_sock_fields, {{bpf_sock_field::src_ip4, bpf_sock_field::dst_port}},
                  {bpf_sock_field::bound_dev_if, bpf_sock_field::mark, bpf_sock_field::priority});
inline constexpr EbpfStructDescriptor bpf_sock_create_layout =
    struct_layout(cgroup_sock_regions, bpf_sock_create_fields);

// sock_filter_is_valid_access() for the post_bind attach points of cgroup_sock: the socket is bound, so it has
// a source port and the source address of its family. The three fields that the hooks above may set are not
// for these hooks, not even to load, and they may store to nothing.
namespace bpf_sock_field {
constexpr EbpfFieldRange bound_dev_if_range = u32_at(bound_dev_if);
constexpr EbpfFieldRange mark_and_priority{mark, src_ip4};
constexpr EbpfFieldRange src_ip4_range = u32_at(src_ip4);
constexpr EbpfFieldRange src_ip6_range{src_ip6, src_port};
} // namespace bpf_sock_field
inline constexpr auto bpf_sock_post_bind4_fields =
    select_fields(bpf_sock_fields, {bpf_sock_field::bound_dev_if_range, bpf_sock_field::mark_and_priority,
                                    bpf_sock_field::src_ip6_range});
inline constexpr auto bpf_sock_post_bind6_fields =
    select_fields(bpf_sock_fields, {bpf_sock_field::bound_dev_if_range, bpf_sock_field::mark_and_priority,
                                    bpf_sock_field::src_ip4_range});
// A post_bind hook whose section name does not tell the family sees the address of neither.
inline constexpr auto bpf_sock_post_bind_fields =
    select_fields(bpf_sock_fields, {bpf_sock_field::bound_dev_if_range, bpf_sock_field::mark_and_priority,
                                    bpf_sock_field::src_ip4_range, bpf_sock_field::src_ip6_range});
inline constexpr EbpfStructDescriptor bpf_sock_post_bind4_layout =
    struct_layout(cgroup_sock_regions, bpf_sock_post_bind4_fields);
inline constexpr EbpfStructDescriptor bpf_sock_post_bind6_layout =
    struct_layout(cgroup_sock_regions, bpf_sock_post_bind6_fields);
inline constexpr EbpfStructDescriptor bpf_sock_post_bind_layout =
    struct_layout(cgroup_sock_regions, bpf_sock_post_bind_fields);

// Context layouts: the accesses that each program type's is_valid_access() admits in Linux, which rewrites a
// context access into an access to the kernel object behind the field at its offset.

// bpf_perf_event_data (pe_prog_is_valid_access, pe_prog_convert_ctx_access): every load outside sample_period
// and addr runs as a load of a whole word of the interrupted pt_regs, so only those are admitted; the two
// u64 fields are loaded whole and then narrowed, so they admit narrow loads.
inline constexpr std::array bpf_perf_event_data_fields{
    array_of(exact_field(0, 8), ptregs_size / 8),
    narrow_field(ptregs_size, 8),     // sample_period
    narrow_field(ptregs_size + 8, 8), // addr
};
inline constexpr EbpfStructDescriptor bpf_perf_event_data_layout{.size = perf_event_regions,
                                                                 .fields = bpf_perf_event_data_fields.data(),
                                                                 .field_count = bpf_perf_event_data_fields.size()};

// struct __sk_buff.
namespace sk_buff_field {
constexpr int len = 0;
constexpr int pkt_type = 4;
constexpr int mark = 8;
constexpr int queue_mapping = 12;
constexpr int protocol = 16;
constexpr int vlan_present = 20;
constexpr int vlan_tci = 24;
constexpr int vlan_proto = 28;
constexpr int priority = 32;
constexpr int ingress_ifindex = 36;
constexpr int ifindex = 40;
constexpr int tc_index = 44;
constexpr int cb = 48; // [5]
constexpr int hash = 68;
constexpr int tc_classid = 72;
constexpr int data = 76;
constexpr int data_end = 80;
constexpr int napi_id = 84;
constexpr int family = 88;
constexpr int remote_ip4 = 92;
constexpr int local_ip4 = 96;
constexpr int remote_ip6 = 100; // [4]
constexpr int local_ip6 = 116;  // [4]
constexpr int remote_port = 132;
constexpr int local_port = 136;
constexpr int data_meta = 140;
constexpr int flow_keys = 144;
constexpr int tstamp = 152;
constexpr int wire_len = 160;
constexpr int gso_segs = 164;
constexpr int sk = 168;
constexpr int gso_size = 176;
constexpr int tstamp_type = 180; // __u8, followed by 24 bits of padding
constexpr int hwtstamp = 184;
// The socket fields that only some program types may see, as one range: family to local_port.
constexpr EbpfFieldRange socket_fields{family, data_meta};
} // namespace sk_buff_field

// bpf_skb_is_valid_access(): the shape of an access to each field, in whichever program type may make it.
// Which fields a program type sees and which it may store to is its own is_valid_access(), below. flow_keys
// (flow_dissector only) and the padding after tstamp_type are left out: nothing here admits them.
inline constexpr std::array sk_buff_fields{
    narrow_field(sk_buff_field::len, 4),
    narrow_field(sk_buff_field::pkt_type, 4),
    narrow_field(sk_buff_field::mark, 4),
    narrow_field(sk_buff_field::queue_mapping, 4),
    narrow_field(sk_buff_field::protocol, 4),
    narrow_field(sk_buff_field::vlan_present, 4),
    narrow_field(sk_buff_field::vlan_tci, 4),
    narrow_field(sk_buff_field::vlan_proto, 4),
    narrow_field(sk_buff_field::priority, 4),
    narrow_field(sk_buff_field::ingress_ifindex, 4),
    narrow_field(sk_buff_field::ifindex, 4),
    narrow_field(sk_buff_field::tc_index, 4),
    // The program's scratch space: 20 bytes of skb->cb, accessed as written.
    memory_field(sk_buff_field::cb, 20, 8),
    narrow_field(sk_buff_field::hash, 4),
    narrow_field(sk_buff_field::tc_classid, 4),
    // Loads of the packet pointers run as loads of 64-bit pointers.
    pointer_field(sk_buff_field::data, 4),
    pointer_field(sk_buff_field::data_end, 4),
    narrow_field(sk_buff_field::napi_id, 4),
    narrow_field(sk_buff_field::family, 4),
    exact_field(sk_buff_field::remote_ip4, 4),
    exact_field(sk_buff_field::local_ip4, 4),
    array_of(exact_field(sk_buff_field::remote_ip6, 4), 4),
    array_of(exact_field(sk_buff_field::local_ip6, 4), 4),
    // Backed by 16 bits, which the load may shift into the upper half of the word: the whole word, or any one byte.
    exact_field(sk_buff_field::remote_port, 4),
    array_of(exact_field(sk_buff_field::remote_port, 1), 4),
    narrow_field(sk_buff_field::local_port, 4),
    pointer_field(sk_buff_field::data_meta, 4),
    exact_field(sk_buff_field::tstamp, 8),
    narrow_field(sk_buff_field::wire_len, 4),
    narrow_field(sk_buff_field::gso_segs, 4),
    exact_field(sk_buff_field::sk, 8),
    narrow_field(sk_buff_field::gso_size, 4),
    exact_field(sk_buff_field::hwtstamp, 8),
};

// sk_filter_is_valid_access(): socket_filter. No packet pointers, and only the scratch space is writable.
inline constexpr auto sk_filter_ctx_fields =
    select_fields(sk_buff_fields,
                  {u32_at(sk_buff_field::tc_classid), u32_at(sk_buff_field::data), u32_at(sk_buff_field::data_end),
                   sk_buff_field::socket_fields, u32_at(sk_buff_field::data_meta), u64_at(sk_buff_field::tstamp),
                   u32_at(sk_buff_field::wire_len), u64_at(sk_buff_field::hwtstamp)},
                  {sk_buff_field::cb});
inline constexpr EbpfStructDescriptor sk_filter_ctx_layout = struct_layout(sk_skb_regions, sk_filter_ctx_fields);

// cg_skb_is_valid_access(): cgroup_skb. Two of its rules depend on whether the loader has CAP_BPF, which is
// not known here. Without it Linux admits no store to tstamp, so none is admitted. Without it Linux also
// withholds data and data_end, but those stay: the program type is modeled as one that reads the packet
// (EbpfProgramType::packet_writable; see docs/parity/program-types.md).
inline constexpr auto cg_skb_ctx_fields = select_fields(
    sk_buff_fields,
    {u32_at(sk_buff_field::tc_classid), u32_at(sk_buff_field::data_meta), u32_at(sk_buff_field::wire_len)},
    {sk_buff_field::mark, sk_buff_field::priority, sk_buff_field::cb});
inline constexpr EbpfStructDescriptor cg_skb_ctx_layout = struct_layout(sk_skb_regions, cg_skb_ctx_fields);

// lwt_is_valid_access(): lwt_in, lwt_out, lwt_xmit and lwt_seg6local.
inline constexpr auto lwt_ctx_fields =
    select_fields(sk_buff_fields,
                  {u32_at(sk_buff_field::tc_classid), sk_buff_field::socket_fields, u32_at(sk_buff_field::data_meta),
                   u64_at(sk_buff_field::tstamp), u32_at(sk_buff_field::wire_len), u64_at(sk_buff_field::hwtstamp)},
                  {sk_buff_field::mark, sk_buff_field::priority, sk_buff_field::cb});
inline constexpr EbpfStructDescriptor lwt_ctx_layout = struct_layout(sk_skb_regions, lwt_ctx_fields);

// Every field of __sk_buff, with the stores that sched_cls and sched_act may make and the one byte of
// tstamp_type that only they may load. None of the program types here admits a store that this does not.
inline constexpr auto sk_buff_widest_fields = join_fields(
    select_fields(sk_buff_fields, {},
                  {sk_buff_field::mark, sk_buff_field::tc_index, sk_buff_field::priority, sk_buff_field::tc_classid,
                   sk_buff_field::cb, sk_buff_field::tstamp, sk_buff_field::queue_mapping}),
    std::array{exact_field(sk_buff_field::tstamp_type, 1)});

// tc_cls_act_is_valid_access(): sched_cls and sched_act see all of that but the socket fields.
inline constexpr auto tc_ctx_fields = select_fields(sk_buff_widest_fields, {sk_buff_field::socket_fields});
inline constexpr EbpfStructDescriptor tc_ctx_layout = struct_layout(sk_skb_regions, tc_ctx_fields);

// sk_skb_is_valid_access(): sk_skb.
inline constexpr auto sk_skb_ctx_fields =
    select_fields(sk_buff_fields,
                  {u32_at(sk_buff_field::mark), u32_at(sk_buff_field::tc_classid), u32_at(sk_buff_field::data_meta),
                   u64_at(sk_buff_field::tstamp), u32_at(sk_buff_field::wire_len), u64_at(sk_buff_field::hwtstamp)},
                  {sk_buff_field::tc_index, sk_buff_field::priority});
inline constexpr EbpfStructDescriptor sk_skb_ctx_layout = struct_layout(sk_skb_regions, sk_skb_ctx_fields);

// A program in a section whose name names no program type (linux_unknown_program_type). It is checked on an
// __sk_buff, but it may be any of the program types above, or none of them. An access is admitted if one of
// them admits it. bpf_convert_ctx_access(), which all of them share, then rewrites it the same way whichever
// of them the program turns out to be: a store so admitted has a store form there, and a load is of the width
// and at the offset that the rewriting of its field expects. Which fields the program really has depends on
// its type, which stays unknown (see docs/parity/program-types.md).
inline constexpr EbpfStructDescriptor sk_buff_unknown_ctx_layout = struct_layout(sk_skb_regions, sk_buff_widest_fields);

// flow_dissector_is_valid_access(): of a struct __sk_buff, a flow dissector sees the packet pointers and the
// pointer to the keys it fills in, and may store to nothing.
inline constexpr std::array flow_dissector_ctx_fields{
    pointer_field(sk_buff_field::data, 4),
    pointer_field(sk_buff_field::data_end, 4),
    exact_field(sk_buff_field::flow_keys, 8),
};
inline constexpr EbpfStructDescriptor flow_dissector_ctx_layout =
    struct_layout(sk_skb_regions, flow_dissector_ctx_fields);

// struct xdp_md, xdp_is_valid_access(): six words, each loaded whole, three of them packet pointers. Linux lets
// a program that is offloaded to a device store to rx_queue_index, which is not known here: no store is
// admitted.
namespace xdp_md_field {
constexpr int data = 0;
constexpr int data_end = 4;
constexpr int data_meta = 8;
constexpr int ingress_ifindex = 12;
constexpr int rx_queue_index = 16;
constexpr int egress_ifindex = 20;
} // namespace xdp_md_field

inline constexpr std::array xdp_md_fields{
    // Loads of the packet pointers run as loads of 64-bit pointers.
    pointer_field(xdp_md_field::data, 4),
    pointer_field(xdp_md_field::data_end, 4),
    pointer_field(xdp_md_field::data_meta, 4),
    // The indices of devices and of a queue are numbers.
    exact_field(xdp_md_field::ingress_ifindex, 4),
    exact_field(xdp_md_field::rx_queue_index, 4),
    exact_field(xdp_md_field::egress_ifindex, 4),
};
// Only a program that a devmap runs when a frame is transmitted has a device that the frame leaves through.
inline constexpr auto xdp_ctx_fields = select_fields(xdp_md_fields, {u32_at(xdp_md_field::egress_ifindex)});
inline constexpr EbpfStructDescriptor xdp_ctx_layout = struct_layout(xdp_regions, xdp_ctx_fields);
inline constexpr EbpfStructDescriptor xdp_devmap_ctx_layout = struct_layout(xdp_regions, xdp_md_fields);

// struct sk_msg_md, sk_msg_is_valid_access(): every field is loaded whole, and none is stored to.
namespace sk_msg_md_field {
constexpr int data = 0;
constexpr int data_end = 8;
constexpr int family = 16;
constexpr int remote_ip4 = 20;
constexpr int local_ip4 = 24;
constexpr int remote_ip6 = 28; // [4]
constexpr int local_ip6 = 44;  // [4]
constexpr int remote_port = 60;
constexpr int local_port = 64;
constexpr int size = 68;
constexpr int sk = 72;
} // namespace sk_msg_md_field

inline constexpr std::array sk_msg_md_fields{
    exact_field(sk_msg_md_field::data, 8),
    exact_field(sk_msg_md_field::data_end, 8),
    exact_field(sk_msg_md_field::family, 4),
    exact_field(sk_msg_md_field::remote_ip4, 4),
    exact_field(sk_msg_md_field::local_ip4, 4),
    array_of(exact_field(sk_msg_md_field::remote_ip6, 4), 4),
    array_of(exact_field(sk_msg_md_field::local_ip6, 4), 4),
    exact_field(sk_msg_md_field::remote_port, 4),
    exact_field(sk_msg_md_field::local_port, 4),
    exact_field(sk_msg_md_field::size, 4),
    exact_field(sk_msg_md_field::sk, 8),
};
inline constexpr EbpfStructDescriptor sk_msg_md_layout = struct_layout(sk_msg_regions, sk_msg_md_fields);

// struct bpf_sk_lookup, sk_lookup_is_valid_access(): read only, and narrowed anywhere but in sk.
namespace bpf_sk_lookup_field {
constexpr int sk = 0; // in a union with a 64-bit cookie
constexpr int family = 8;
constexpr int protocol = 12;
constexpr int remote_ip4 = 16;
constexpr int remote_ip6 = 20;  // [4]
constexpr int remote_port = 36; // __be16, followed by 16 bits of padding
constexpr int local_ip4 = 40;
constexpr int local_ip6 = 44; // [4]
constexpr int local_port = 60;
constexpr int ingress_ifindex = 64;
} // namespace bpf_sk_lookup_field

inline constexpr std::array bpf_sk_lookup_fields{
    exact_field(bpf_sk_lookup_field::sk, 8),
    narrow_field(bpf_sk_lookup_field::family, 4),
    narrow_field(bpf_sk_lookup_field::protocol, 4),
    narrow_field(bpf_sk_lookup_field::remote_ip4, 4),
    array_of(narrow_field(bpf_sk_lookup_field::remote_ip6, 4), 4),
    port16_field(bpf_sk_lookup_field::remote_port),
    // Here Linux admits loads of the padding too, narrowed within its 16 bits: they yield zero.
    narrow_field(bpf_sk_lookup_field::remote_port + 2, 2),
    narrow_field(bpf_sk_lookup_field::local_ip4, 4),
    array_of(narrow_field(bpf_sk_lookup_field::local_ip6, 4), 4),
    narrow_field(bpf_sk_lookup_field::local_port, 4),
    narrow_field(bpf_sk_lookup_field::ingress_ifindex, 4),
};
inline constexpr EbpfStructDescriptor bpf_sk_lookup_layout = struct_layout(sk_lookup_regions, bpf_sk_lookup_fields);

// struct sk_reuseport_md, sk_reuseport_is_valid_access(): read only.
namespace sk_reuseport_md_field {
constexpr int data = 0;
constexpr int data_end = 8;
constexpr int len = 16;
constexpr int eth_protocol = 20;
constexpr int ip_protocol = 24;
constexpr int bind_inany = 28;
constexpr int hash = 32; // followed by 32 bits of padding
constexpr int sk = 40;
constexpr int migrating_sk = 48;
} // namespace sk_reuseport_md_field

inline constexpr std::array sk_reuseport_md_fields{
    exact_field(sk_reuseport_md_field::data, 8),
    exact_field(sk_reuseport_md_field::data_end, 8),
    narrow_field(sk_reuseport_md_field::len, 4),
    // Narrowed to no less than the 16 bits of the field behind it: the whole word, or either half.
    exact_field(sk_reuseport_md_field::eth_protocol, 4),
    array_of(exact_field(sk_reuseport_md_field::eth_protocol, 2), 2),
    narrow_field(sk_reuseport_md_field::ip_protocol, 4),
    narrow_field(sk_reuseport_md_field::bind_inany, 4),
    exact_field(sk_reuseport_md_field::hash, 4),
    exact_field(sk_reuseport_md_field::sk, 8),
    exact_field(sk_reuseport_md_field::migrating_sk, 8),
};
inline constexpr EbpfStructDescriptor sk_reuseport_md_layout =
    struct_layout(sk_reuseport_regions, sk_reuseport_md_fields);

// struct bpf_cgroup_dev_ctx, cgroup_dev_is_valid_access(): read only. access_type is narrowed; major and minor
// are loaded whole.
inline constexpr std::array bpf_cgroup_dev_ctx_fields{
    narrow_field(0, 4),
    exact_field(4, 4),
    exact_field(8, 4),
};
inline constexpr EbpfStructDescriptor bpf_cgroup_dev_ctx_layout =
    struct_layout(cgroup_dev_regions, bpf_cgroup_dev_ctx_fields);

// lirc_mode2_is_valid_access(): the context is one sample, a u32, loaded whole.
inline constexpr std::array lirc_mode2_ctx_fields{exact_field(0, 4)};
inline constexpr EbpfStructDescriptor lirc_mode2_ctx_layout = struct_layout(lirc_mode2_regions, lirc_mode2_ctx_fields);

// struct bpf_nf_ctx, nf_is_valid_access(): the pointers to the hook state and to the sk_buff, loaded whole.
inline constexpr std::array bpf_nf_ctx_fields{exact_field(0, 8), exact_field(8, 8)};
inline constexpr EbpfStructDescriptor bpf_nf_ctx_layout = struct_layout(netfilter_regions, bpf_nf_ctx_fields);

// The contexts below are memory: Linux runs an access to one as written. What their is_valid_access() adds to
// the bounds is the alignment of every access to its width, and for some the bytes that may be loaded.

// kprobe_prog_is_valid_access(): the context is the pt_regs of the probed code.
inline constexpr std::array pt_regs_ctx_fields{memory_field(0, kprobe_regions, 8)};
inline constexpr EbpfStructDescriptor pt_regs_ctx_layout = struct_layout(kprobe_regions, pt_regs_ctx_fields);

// tp_prog_is_valid_access(): the record of a trace event. Its first word is a pointer that the kernel keeps
// there for itself, and that the program may not load.
inline constexpr std::array tracepoint_ctx_fields{memory_field(8, tracepoint_regions - 8, 8)};
inline constexpr EbpfStructDescriptor tracepoint_ctx_layout = struct_layout(tracepoint_regions, tracepoint_ctx_fields);
inline constexpr std::array sys_enter_ctx_fields{memory_field(8, sys_enter_regions - 8, 8)};
inline constexpr EbpfStructDescriptor sys_enter_ctx_layout = struct_layout(sys_enter_regions, sys_enter_ctx_fields);
inline constexpr std::array sys_exit_ctx_fields{memory_field(8, sys_exit_regions - 8, 8)};
inline constexpr EbpfStructDescriptor sys_exit_ctx_layout = struct_layout(sys_exit_regions, sys_exit_ctx_fields);

// bpf_tracing_ctx_access(), for raw_tracepoint: the arguments of the tracepoint, an array of u64.
inline constexpr std::array raw_tracepoint_ctx_fields{memory_field(0, tracing_regions, 8)};
inline constexpr EbpfStructDescriptor raw_tracepoint_ctx_layout =
    struct_layout(tracing_regions, raw_tracepoint_ctx_fields);

// raw_tp_writable_prog_is_valid_access(): the same, but the first argument is the pointer to the buffer that
// the program may write, and a load at its start must be of all of it. Linux still admits narrow loads of its
// other seven bytes, which are bytes of that pointer; they are not admitted here.
inline constexpr std::array raw_tracepoint_writable_ctx_fields{
    exact_field(0, 8),
    memory_field(8, tracing_regions - 8, 8),
};
inline constexpr EbpfStructDescriptor raw_tracepoint_writable_ctx_layout =
    struct_layout(tracing_regions, raw_tracepoint_writable_ctx_fields);

// bpf_tracing_btf_ctx_access() and btf_ctx_access(), for the program types whose context is the arguments of
// a function with a BTF prototype (tracing, lsm, struct_ops): an array of u64, one argument to a word, and
// behind the arguments the result of the function where the program sees one. A load must be at the start of
// a word. It may be narrower than the word if the argument is a number and not a pointer. Which of the two an
// argument is, and how many arguments there are, is in the prototype, which is not known here: the narrow
// load is admitted for every word. It runs as written, and a pointer loads as a number whatever the width.
inline constexpr std::array btf_args_ctx_fields{array_of(narrow_at_start_field(0, 8), tracing_regions / 8)};
inline constexpr EbpfStructDescriptor btf_args_ctx_layout = struct_layout(tracing_regions, btf_args_ctx_fields);

// The same for an iter program, whose context is a struct bpf_iter__<target> of `words` words: the prototype has
// one argument for each of its members.
template <int words>
inline constexpr std::array iter_ctx_fields{array_of(narrow_at_start_field(0, 8), words)};
template <int words>
inline constexpr EbpfStructDescriptor iter_ctx_layout = struct_layout(words * 8, iter_ctx_fields<words>);

// syscall_prog_is_valid_access(): a buffer of the caller's, which the program may also store to.
inline constexpr std::array syscall_ctx_fields{
    memory_field(0, syscall_regions, 8, EbpfStructFieldPermission::read_write)};
inline constexpr EbpfStructDescriptor syscall_ctx_layout = struct_layout(syscall_regions, syscall_ctx_fields);

// A program type whose context is not known (ext, which takes the place of a function of another program) or
// that has none: no access is admitted.
inline constexpr EbpfStructDescriptor no_ctx_layout{.size = 0};

// struct bpf_sock_addr.
namespace bpf_sock_addr_field {
constexpr int user_family = 0;
constexpr int user_ip4 = 4;
constexpr int user_ip6 = 8; // [4]
constexpr int user_port = 24;
constexpr int family = 28;
constexpr int type = 32;
constexpr int protocol = 36;
constexpr int msg_src_ip4 = 40;
constexpr int msg_src_ip6 = 44; // [4]
constexpr int sk = 64;
constexpr EbpfFieldRange user_ip4_range = u32_at(user_ip4);
constexpr EbpfFieldRange user_ip6_range{user_ip6, user_port};
constexpr EbpfFieldRange msg_src_ip4_range = u32_at(msg_src_ip4);
constexpr EbpfFieldRange msg_src_ip6_range{msg_src_ip6, msg_src_ip6 + 16};
} // namespace bpf_sock_addr_field

// sock_addr_is_valid_access(), all of it but the choice of address fields by attach point. The addresses and
// the port may be rewritten. The two IPv6 addresses also admit 8-byte loads and stores where one is aligned
// (bpf_ctx_wide_access_ok()): both halves of user_ip6, the middle of msg_src_ip6.
inline constexpr std::array bpf_sock_addr_fields{
    exact_field(bpf_sock_addr_field::user_family, 4),
    narrow_field(bpf_sock_addr_field::user_ip4, 4, EbpfStructFieldPermission::read_write),
    array_of(narrow_field(bpf_sock_addr_field::user_ip6, 4, EbpfStructFieldPermission::read_write), 4),
    array_of(exact_field(bpf_sock_addr_field::user_ip6, 8, EbpfStructFieldPermission::read_write), 2),
    narrow_field(bpf_sock_addr_field::user_port, 4, EbpfStructFieldPermission::read_write),
    exact_field(bpf_sock_addr_field::family, 4),
    exact_field(bpf_sock_addr_field::type, 4),
    exact_field(bpf_sock_addr_field::protocol, 4),
    narrow_field(bpf_sock_addr_field::msg_src_ip4, 4, EbpfStructFieldPermission::read_write),
    array_of(narrow_field(bpf_sock_addr_field::msg_src_ip6, 4, EbpfStructFieldPermission::read_write), 4),
    exact_field(bpf_sock_addr_field::msg_src_ip6 + 4, 8, EbpfStructFieldPermission::read_write),
    exact_field(bpf_sock_addr_field::sk, 8),
};

// The address fields that sock_addr_is_valid_access() admits depend on the attach point: the user address of
// the hook's own family, and the source address of the message only where a message is being sent.
// An AF_UNIX hook, or one whose family the section name does not tell, sees none of them.
inline constexpr auto bpf_sock_addr_inet4_fields =
    select_fields(bpf_sock_addr_fields, {bpf_sock_addr_field::user_ip6_range, bpf_sock_addr_field::msg_src_ip4_range,
                                         bpf_sock_addr_field::msg_src_ip6_range});
inline constexpr auto bpf_sock_addr_inet6_fields =
    select_fields(bpf_sock_addr_fields, {bpf_sock_addr_field::user_ip4_range, bpf_sock_addr_field::msg_src_ip4_range,
                                         bpf_sock_addr_field::msg_src_ip6_range});
inline constexpr auto bpf_sock_addr_sendmsg4_fields =
    select_fields(bpf_sock_addr_fields, {bpf_sock_addr_field::user_ip6_range, bpf_sock_addr_field::msg_src_ip6_range});
inline constexpr auto bpf_sock_addr_sendmsg6_fields =
    select_fields(bpf_sock_addr_fields, {bpf_sock_addr_field::user_ip4_range, bpf_sock_addr_field::msg_src_ip4_range});
inline constexpr auto bpf_sock_addr_other_fields = select_fields(
    bpf_sock_addr_fields, {bpf_sock_addr_field::user_ip4_range, bpf_sock_addr_field::user_ip6_range,
                           bpf_sock_addr_field::msg_src_ip4_range, bpf_sock_addr_field::msg_src_ip6_range});
inline constexpr EbpfStructDescriptor bpf_sock_addr_inet4_layout =
    struct_layout(sock_addr_regions, bpf_sock_addr_inet4_fields);
inline constexpr EbpfStructDescriptor bpf_sock_addr_inet6_layout =
    struct_layout(sock_addr_regions, bpf_sock_addr_inet6_fields);
inline constexpr EbpfStructDescriptor bpf_sock_addr_sendmsg4_layout =
    struct_layout(sock_addr_regions, bpf_sock_addr_sendmsg4_fields);
inline constexpr EbpfStructDescriptor bpf_sock_addr_sendmsg6_layout =
    struct_layout(sock_addr_regions, bpf_sock_addr_sendmsg6_fields);
inline constexpr EbpfStructDescriptor bpf_sock_addr_other_layout =
    struct_layout(sock_addr_regions, bpf_sock_addr_other_fields);

// struct bpf_sock_ops, sock_ops_is_valid_access(): 42 words of which a program may store to reply and
// sk_txhash, then the byte counters, three pointers, and what describes the packet being handled. Only
// skb_tcp_flags admits a narrow load, at its start.
namespace bpf_sock_ops_field {
constexpr int op = 0;
constexpr int reply = 4; // the first word of the union with args[4] and replylong[4]
constexpr int sk_txhash = 164;
constexpr int bytes_received = 168;
constexpr int bytes_acked = 176;
constexpr int sk = 184;
constexpr int skb_data = 192;
constexpr int skb_data_end = 200;
constexpr int skb_len = 208;
constexpr int skb_tcp_flags = 212;
constexpr int skb_hwtstamp = 216;
} // namespace bpf_sock_ops_field

inline constexpr std::array bpf_sock_ops_fields{
    exact_field(bpf_sock_ops_field::op, 4),
    exact_field(bpf_sock_ops_field::reply, 4, EbpfStructFieldPermission::read_write),
    // The rest of the union, and family through sacked_out.
    array_of(exact_field(bpf_sock_ops_field::reply + 4, 4),
             (bpf_sock_ops_field::sk_txhash - bpf_sock_ops_field::reply - 4) / 4),
    exact_field(bpf_sock_ops_field::sk_txhash, 4, EbpfStructFieldPermission::read_write),
    exact_field(bpf_sock_ops_field::bytes_received, 8),
    exact_field(bpf_sock_ops_field::bytes_acked, 8),
    exact_field(bpf_sock_ops_field::sk, 8),
    exact_field(bpf_sock_ops_field::skb_data, 8),
    exact_field(bpf_sock_ops_field::skb_data_end, 8),
    exact_field(bpf_sock_ops_field::skb_len, 4),
    narrow_at_start_field(bpf_sock_ops_field::skb_tcp_flags, 4),
    exact_field(bpf_sock_ops_field::skb_hwtstamp, 8),
};
inline constexpr EbpfStructDescriptor bpf_sock_ops_layout = struct_layout(sock_ops_regions, bpf_sock_ops_fields);

// struct bpf_sockopt, cg_sockopt_is_valid_access().
namespace bpf_sockopt_field {
constexpr int sk = 0;
constexpr int optval = 8;
constexpr int optval_end = 16;
constexpr int level = 24;
constexpr int optname = 28;
constexpr int optlen = 32;
constexpr int retval = 36;
} // namespace bpf_sockopt_field

// What both attach points admit: every field is read whole, and optlen may be stored to.
inline constexpr std::array bpf_sockopt_fields{
    exact_field(bpf_sockopt_field::sk, 8),
    exact_field(bpf_sockopt_field::optval, 8),
    exact_field(bpf_sockopt_field::optval_end, 8),
    exact_field(bpf_sockopt_field::level, 4),
    exact_field(bpf_sockopt_field::optname, 4),
    exact_field(bpf_sockopt_field::optlen, 4, EbpfStructFieldPermission::read_write),
    exact_field(bpf_sockopt_field::retval, 4),
};
// A getsockopt hook may also replace the result of the call.
inline constexpr auto bpf_getsockopt_fields = select_fields(bpf_sockopt_fields, {}, {bpf_sockopt_field::retval});
// A setsockopt hook has no result to see, and may redirect the call to another option.
inline constexpr auto bpf_setsockopt_fields = select_fields(bpf_sockopt_fields, {u32_at(bpf_sockopt_field::retval)},
                                                            {bpf_sockopt_field::level, bpf_sockopt_field::optname});
inline constexpr EbpfStructDescriptor bpf_getsockopt_layout = struct_layout(sockopt_regions, bpf_getsockopt_fields);
inline constexpr EbpfStructDescriptor bpf_setsockopt_layout = struct_layout(sockopt_regions, bpf_setsockopt_fields);

// struct bpf_sysctl, sysctl_is_valid_access(): write is read only, file_pos may be set.
inline constexpr std::array bpf_sysctl_fields{
    narrow_field(0, 4),
    narrow_field(4, 4, EbpfStructFieldPermission::read_write),
};
inline constexpr EbpfStructDescriptor bpf_sysctl_layout = struct_layout(cgroup_sysctl_regions, bpf_sysctl_fields);

constexpr ebpf_ctx_descriptor_t sk_buff = {sk_skb_regions, 76, 80, 140}; // data/data_end/data_meta
// __sk_buff outside tc: Linux rejects data_meta for these program types, and the
// cgroup_skb, sk_skb and socket_filter entry points never compute the pointer
// behind it (the slot holds unrelated skb->cb bytes), so it must not be typed
// as a packet pointer.
constexpr ebpf_ctx_descriptor_t sk_buff_no_meta = {sk_skb_regions, 76, 80, -1};
constexpr ebpf_ctx_descriptor_t xdp_md = {xdp_regions, 0, 4, 8}; // data/data_end/data_meta
// data/data_end
constexpr ebpf_ctx_descriptor_t sk_msg_md = {sk_msg_regions, 0, 8, -1};
constexpr ebpf_ctx_descriptor_t unspec_descr = {0, -1, -1, -1};
// Three kinds of context are arrays of u64 of one size. They differ in what lies around the array, and so in
// the helpers that may be handed the context. A helper names the context it works on by the address of the
// descriptor (is_helper_usable_linux()), so each kind has a descriptor object of its own.
//
// The arguments of a traced function or of an LSM hook, saved by a BPF trampoline (fentry, fexit, fmod_ret, lsm).
// The trampoline stores the number of arguments in the word in front of the array and, where the program runs
// after the function, the function's result in the word behind it. bpf_get_func_arg(), bpf_get_func_arg_cnt()
// and bpf_get_func_ret() read those words.
constexpr ebpf_ctx_descriptor_t tracing_descr = {tracing_regions, -1, -1, -1};
// The arguments of a tracepoint, which bpf_trace_run<N>() collects in a local array of its own for a
// raw_tracepoint, raw_tracepoint_writable or tp_btf program. No count precedes that array and no result follows
// it: the words around it are whatever else the frame holds.
constexpr ebpf_ctx_descriptor_t raw_tracepoint_descr = {tracing_regions, -1, -1, -1};
// The arguments of the kernel callback that a struct_ops program implements. The program is the callback: no
// function is traced, and no result of one lies behind the array.
constexpr ebpf_ctx_descriptor_t struct_ops_descr = {tracing_regions, -1, -1, -1};
// struct bpf_iter__<target>: a pointer to the metadata of the iteration and a pointer to the object visited. Some
// targets have a third member, or a third and a fourth (see iter_targets in linux_platform.cpp).
constexpr ebpf_ctx_descriptor_t iter_descr = {2 * 8, -1, -1, -1};
constexpr ebpf_ctx_descriptor_t iter3_descr = {3 * 8, -1, -1, -1};
constexpr ebpf_ctx_descriptor_t iter4_descr = {4 * 8, -1, -1, -1};
constexpr ebpf_ctx_descriptor_t lirc_mode2_descr = {lirc_mode2_regions, -1, -1, -1};
constexpr ebpf_ctx_descriptor_t netfilter_descr = {netfilter_regions, -1, -1, -1};
constexpr ebpf_ctx_descriptor_t syscall_descr = {syscall_regions, -1, -1, -1};
constexpr ebpf_ctx_descriptor_t cgroup_dev_descr = {cgroup_dev_regions, -1, -1, -1};
constexpr ebpf_ctx_descriptor_t kprobe_descr = {kprobe_regions, -1, -1, -1};
constexpr ebpf_ctx_descriptor_t tracepoint_descr = {tracepoint_regions, -1, -1, -1};
constexpr ebpf_ctx_descriptor_t sys_enter_descr = {sys_enter_regions, -1, -1, -1};
constexpr ebpf_ctx_descriptor_t sys_exit_descr = {sys_exit_regions, -1, -1, -1};
constexpr ebpf_ctx_descriptor_t perf_event_descr = {perf_event_regions, -1, -1, -1};
constexpr ebpf_ctx_descriptor_t cgroup_sock_descr = {cgroup_sock_regions, -1, -1, -1};
constexpr ebpf_ctx_descriptor_t sock_ops_descr = {sock_ops_regions, -1, -1, -1};
constexpr ebpf_ctx_descriptor_t sock_addr_descr = {sock_addr_regions, -1, -1, -1};
constexpr ebpf_ctx_descriptor_t sockopt_descr = {sockopt_regions, -1, -1, -1};
constexpr ebpf_ctx_descriptor_t sk_lookup_descr = {sk_lookup_regions, -1, -1, -1};
constexpr ebpf_ctx_descriptor_t sk_reuseport_descr = {sk_reuseport_regions, 0, 1 * 8, -1};
constexpr ebpf_ctx_descriptor_t cgroup_sysctl_descr = {cgroup_sysctl_regions, -1, -1, -1};
// flow_dissector uses __sk_buff layout but without data_meta.
constexpr ebpf_ctx_descriptor_t flow_dissector_descr = {sk_skb_regions, 76, 80, -1};

extern const ebpf_ctx_descriptor_t g_sk_buff;
extern const ebpf_ctx_descriptor_t g_sk_buff_no_meta;
extern const ebpf_ctx_descriptor_t g_xdp_md;
extern const ebpf_ctx_descriptor_t g_sk_msg_md;
extern const ebpf_ctx_descriptor_t g_unspec_descr;
extern const ebpf_ctx_descriptor_t g_tracing_descr;
extern const ebpf_ctx_descriptor_t g_raw_tracepoint_descr;
extern const ebpf_ctx_descriptor_t g_iter_descr;
extern const ebpf_ctx_descriptor_t g_iter3_descr;
extern const ebpf_ctx_descriptor_t g_iter4_descr;
extern const ebpf_ctx_descriptor_t g_struct_ops_descr;
extern const ebpf_ctx_descriptor_t g_lirc_mode2_descr;
extern const ebpf_ctx_descriptor_t g_netfilter_descr;
extern const ebpf_ctx_descriptor_t g_syscall_descr;
extern const ebpf_ctx_descriptor_t g_cgroup_dev_descr;
extern const ebpf_ctx_descriptor_t g_kprobe_descr;
extern const ebpf_ctx_descriptor_t g_tracepoint_descr;
extern const ebpf_ctx_descriptor_t g_sys_enter_descr;
extern const ebpf_ctx_descriptor_t g_sys_exit_descr;
extern const ebpf_ctx_descriptor_t g_perf_event_descr;
extern const ebpf_ctx_descriptor_t g_cgroup_sock_descr;
extern const ebpf_ctx_descriptor_t g_sock_ops_descr;
extern const ebpf_ctx_descriptor_t g_sock_addr_descr;
extern const ebpf_ctx_descriptor_t g_sockopt_descr;
extern const ebpf_ctx_descriptor_t g_sk_lookup_descr;
extern const ebpf_ctx_descriptor_t g_sk_reuseport_descr;
extern const ebpf_ctx_descriptor_t g_cgroup_sysctl_descr;
extern const ebpf_ctx_descriptor_t g_flow_dissector_descr;

// The following all use the __sk_buff context struct; only tc programs get data_meta.
#define g_sched_descr g_sk_buff
#define g_socket_filter_descr g_sk_buff_no_meta
#define g_lwt_xmit_descr g_sk_buff_no_meta
#define g_lwt_inout_descr g_sk_buff_no_meta
#define g_sk_skb_descr g_sk_buff_no_meta

// And these were also interchangeable.
#define g_xdp_descr g_xdp_md

} // namespace prevail
