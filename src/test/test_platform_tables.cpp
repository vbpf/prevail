// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#include <algorithm>
#include <array>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include <catch2/catch_all.hpp>

#include "ebpf_verifier.hpp"
#include "ir/arg_kind.hpp"
#include "ir/call_resolver.hpp"
#include "ir/program.hpp"
#include "ir/syntax.hpp"
#include "linux/gpl/spec_type_descriptors.hpp"
#include "linux/linux_platform.hpp"
#include "parse.hpp"
#include "platform.hpp"
#include "spec/function_prototypes.hpp"
#include "verifier.hpp"

using namespace prevail;

namespace {

struct ProgramTypeExpectation {
    const char* section;
    const char* expected_name;
    const ebpf_ctx_descriptor_t* expected_context;
};

struct HelperContextExpectation {
    int32_t id;
    const char* owner_section;
    const ebpf_ctx_descriptor_t* expected_context;
};

struct MapTypeExpectation {
    uint32_t id;
    const char* expected_name;
    bool expected_is_array;
    EbpfMapValueType expected_value_type;
};

bool has_unmodeled_return_type(const ebpf_return_type_t type) {
    switch (type) {
    case EBPF_RETURN_TYPE_INTEGER:
    case EBPF_RETURN_TYPE_PTR_TO_MAP_VALUE_OR_NULL:
    case EBPF_RETURN_TYPE_INTEGER_OR_NO_RETURN_IF_SUCCEED:
    case EBPF_RETURN_TYPE_VOID_OR_NO_RETURN_IF_SUCCEED:
    case EBPF_RETURN_TYPE_PTR_TO_SOCK_COMMON_OR_NULL:
    case EBPF_RETURN_TYPE_PTR_TO_SOCKET_OR_NULL:
    case EBPF_RETURN_TYPE_PTR_TO_TCP_SOCKET_OR_NULL:
    case EBPF_RETURN_TYPE_PTR_TO_ALLOC_MEM_OR_NULL:
    case EBPF_RETURN_TYPE_PTR_TO_BTF_ID_OR_NULL:
    case EBPF_RETURN_TYPE_PTR_TO_MEM_OR_BTF_ID_OR_NULL:
    case EBPF_RETURN_TYPE_PTR_TO_BTF_ID:
    case EBPF_RETURN_TYPE_PTR_TO_MEM_OR_BTF_ID: return false;
    default: return true;
    }
}

bool has_unmodeled_argument_type(const ebpf_argument_type_t type) {
    switch (type) {
    case EBPF_ARGUMENT_TYPE_DONTCARE:
    case EBPF_ARGUMENT_TYPE_ANYTHING:
    case EBPF_ARGUMENT_TYPE_CONST_SIZE:
    case EBPF_ARGUMENT_TYPE_CONST_SIZE_OR_ZERO:
    case EBPF_ARGUMENT_TYPE_PTR_TO_CTX:
    case EBPF_ARGUMENT_TYPE_PTR_TO_MAP:
    case EBPF_ARGUMENT_TYPE_CONST_PTR_TO_MAP:
    case EBPF_ARGUMENT_TYPE_PTR_TO_MAP_OF_PROGRAMS:
    case EBPF_ARGUMENT_TYPE_PTR_TO_MAP_KEY:
    case EBPF_ARGUMENT_TYPE_PTR_TO_MAP_VALUE:
    case EBPF_ARGUMENT_TYPE_PTR_TO_UNINIT_MAP_VALUE:
    case EBPF_ARGUMENT_TYPE_PTR_TO_READABLE_MEM:
    case EBPF_ARGUMENT_TYPE_PTR_TO_READABLE_MEM_OR_NULL:
    case EBPF_ARGUMENT_TYPE_PTR_TO_READONLY_MEM:
    case EBPF_ARGUMENT_TYPE_PTR_TO_READONLY_MEM_OR_NULL:
    case EBPF_ARGUMENT_TYPE_PTR_TO_WRITABLE_MEM:
    case EBPF_ARGUMENT_TYPE_PTR_TO_WRITABLE_MEM_OR_NULL:
    case EBPF_ARGUMENT_TYPE_PTR_TO_READWRITE_MEM:
    case EBPF_ARGUMENT_TYPE_PTR_TO_READWRITE_MEM_OR_NULL:
    case EBPF_ARGUMENT_TYPE_PTR_TO_STACK:
    case EBPF_ARGUMENT_TYPE_PTR_TO_STACK_OR_NULL:
    case EBPF_ARGUMENT_TYPE_PTR_TO_CTX_OR_NULL:
    case EBPF_ARGUMENT_TYPE_PTR_TO_FUNC:
    case EBPF_ARGUMENT_TYPE_PTR_TO_BTF_ID_SOCK_COMMON:
    case EBPF_ARGUMENT_TYPE_PTR_TO_SOCK_COMMON:
    case EBPF_ARGUMENT_TYPE_PTR_TO_BTF_ID:
    case EBPF_ARGUMENT_TYPE_PTR_TO_PERCPU_BTF_ID:
    case EBPF_ARGUMENT_TYPE_PTR_TO_ALLOC_MEM:
    case EBPF_ARGUMENT_TYPE_PTR_TO_SPIN_LOCK:
    case EBPF_ARGUMENT_TYPE_PTR_TO_TIMER:
    case EBPF_ARGUMENT_TYPE_CONST_ALLOC_SIZE_OR_ZERO:
    case EBPF_ARGUMENT_TYPE_PTR_TO_LONG:
    case EBPF_ARGUMENT_TYPE_PTR_TO_INT: return false;
    // PTR_TO_CONST_STR remains unmodeled until const-string provenance is supported.
    default: return true;
    }
}

bool has_unmodeled_abi_type(const EbpfHelperPrototype& proto) {
    if (has_unmodeled_return_type(proto.return_type)) {
        return true;
    }
    for (const auto arg_type : proto.argument_type) {
        if (has_unmodeled_argument_type(arg_type)) {
            return true;
        }
    }
    return false;
}

bool has_single_arg(const ResolvedCall& rc, const ArgSingle::Kind kind, const Reg reg, const bool or_null = false) {
    return std::any_of(rc.contract.singles.begin(), rc.contract.singles.end(), [&](const ArgSingle& arg) {
        return arg.kind == kind && arg.reg == reg && arg.or_null == or_null;
    });
}

} // namespace

TEST_CASE("linux program-type table maps modern section prefixes", "[platform][tables]") {
    const std::array<ProgramTypeExpectation, 18> expectations{{
        {"cgroup/bind4", "cgroup_sock_addr", &g_sock_addr_descr},
        {"cgroup/sock_create", "cgroup_sock", &g_cgroup_sock_descr},
        {"cgroup/sock_release", "cgroup_sock", &g_cgroup_sock_descr},
        {"cgroup/post_bind4", "cgroup_sock", &g_cgroup_sock_descr},
        {"cgroup/post_bind6", "cgroup_sock", &g_cgroup_sock_descr},
        {"cgroup/connect6", "cgroup_sock_addr", &g_sock_addr_descr},
        {"cgroup/recvmsg4", "cgroup_sock_addr", &g_sock_addr_descr},
        {"cgroup/getpeername6", "cgroup_sock_addr", &g_sock_addr_descr},
        {"cgroup/getsockname4", "cgroup_sock_addr", &g_sock_addr_descr},
        {"cgroup/getsockopt", "cgroup_sockopt", &g_sockopt_descr},
        {"cgroup/setsockopt", "cgroup_sockopt", &g_sockopt_descr},
        {"raw_tp/probe", "raw_tracepoint", &g_raw_tracepoint_descr},
        {"raw_tp.w/probe", "raw_tracepoint_writable", &g_raw_tracepoint_descr},
        {"sk_reuseport/test", "sk_reuseport", &g_sk_reuseport_descr},
        {"flow_dissector", "flow_dissector", &g_flow_dissector_descr},
        {"cgroup/sysctl", "cgroup_sysctl", &g_cgroup_sysctl_descr},
        {"sk_lookup/test", "sk_lookup", &g_sk_lookup_descr},
        {"freplace/test", "ext", &g_unspec_descr},
    }};

    for (const auto& [section, expected_name, expected_context] : expectations) {
        const EbpfProgramType type = g_ebpf_platform_linux.get_program_type(section, "");
        CAPTURE(section);
        REQUIRE(type.name == expected_name);
        REQUIRE(type.ctx_descriptor == expected_context);
    }
}

TEST_CASE("linux program-type table marks contexts the kernel keeps read-only", "[platform][tables]") {
    // Program types whose is_valid_access() rejects every BPF_WRITE.
    for (const char* section : {"kprobe/f",          "kretprobe/f",      "perf_event", "tracepoint/t",
                                "raw_tp/t",          "raw_tp.w/t",       "fentry/f",   "fexit/f",
                                "fmod_ret/f",        "iter/i",           "lsm/f",      "struct_ops/f",
                                "cgroup/dev",        "sk_lookup/l",      "xdp",        "sk_msg",
                                "sk_reuseport/r",    "flow_dissector",   "lirc_mode2", "netfilter/n",
                                "cgroup/post_bind4", "cgroup/post_bind6"}) {
        CAPTURE(section);
        REQUIRE_FALSE(g_ebpf_platform_linux.get_program_type(section, "").ctx_writable);
    }
    // Program types with at least one field the kernel lets the program store to.
    for (const char* section :
         {"socket", "cgroup/skb", "cgroup/sock", "lwt_in", "lwt_out", "lwt_xmit", "lwt_seg6local", "classifier",
          "action", "sk_skb", "sockops", "cgroup/setsockopt", "cgroup/connect4", "cgroup/sysctl", "syscall/s"}) {
        CAPTURE(section);
        REQUIRE(g_ebpf_platform_linux.get_program_type(section, "").ctx_writable);
    }
}

namespace {

// Verify a straight-line program under the Linux platform's type for `section`
// and return the first verification error, if any.
std::optional<std::string> verify_lines(const std::string& section, const std::vector<std::string>& lines) {
    const EbpfProgramType type = g_ebpf_platform_linux.get_program_type(section, "");
    const ProgramInfo info{.platform = &g_ebpf_platform_linux, .type = type};
    InstructionSeq seq;
    for (size_t i = 0; i < lines.size(); ++i) {
        seq.emplace_back(Label{static_cast<int>(i)}, parse_instruction(lines[i], {}, type), std::nullopt);
    }
    const VerifierOptions options{};
    const AnalysisContext context{Program::from_sequence(seq, info, options), options};
    if (const auto error = analyze(context).find_first_error()) {
        return to_string(*error);
    }
    return std::nullopt;
}

} // namespace

TEST_CASE("stores through a read-only context are rejected", "[platform][tables]") {
    // pt_regs.ip on x86-64: where the probed kernel code resumes.
    REQUIRE(verify_lines("kprobe/f", {"r2 = 1", "*(u64 *)(r1 + 128) = r2", "r0 = 0", "exit"}) ==
            "1: Context is read-only (valid_access(r1.offset+128, width=8) for write)");
    REQUIRE(verify_lines("kprobe/f", {"r2 = 1", "lock *(u64 *)(r1 + 128) += r2", "r0 = 0", "exit"}) ==
            "1: Context is read-only (valid_access(r1.offset+128, width=8) for write)");
    REQUIRE_FALSE(verify_lines("kprobe/f", {"r2 = *(u64 *)(r1 + 128)", "r0 = 0", "exit"}).has_value());
    // The first saved argument of the traced function.
    REQUIRE(verify_lines("fentry/f", {"r2 = 1", "*(u64 *)(r1 + 0) = r2", "r0 = 0", "exit"}) ==
            "1: Context is read-only (valid_access(r1.offset, width=8) for write)");
    // __sk_buff.mark, which a tc program may set.
    REQUIRE_FALSE(verify_lines("classifier", {"r2 = 1", "*(u32 *)(r1 + 8) = r2", "r0 = 0", "exit"}).has_value());
}

TEST_CASE("a post_bind program is checked against the socket it runs on", "[platform][tables]") {
    // bpf_bind(ctx, addr, addr_len) reads a struct bpf_sock_addr. A post_bind hook has a struct bpf_sock.
    const std::vector<std::string> bind{"r2 = 0",
                                        "*(u64 *)(r10 - 16) = r2",
                                        "*(u64 *)(r10 - 8) = r2",
                                        "r2 = r10",
                                        "r2 += -16",
                                        "r3 = 16",
                                        "call 64",
                                        "r0 = 1",
                                        "exit"};
    REQUIRE_FALSE(verify_lines("cgroup/connect4", bind).has_value());
    for (const char* section :
         {"cgroup/post_bind4", "cgroup/post_bind6", "cgroup/sock_create", "cgroup/sock_release"}) {
        CAPTURE(section);
        const EbpfProgramType type = g_ebpf_platform_linux.get_program_type(section, "");
        REQUIRE(type.ctx_descriptor == &g_cgroup_sock_descr);
        REQUIRE_FALSE(g_ebpf_platform_linux.is_helper_usable(64, type));
        REQUIRE_THROWS_WITH(verify_lines(section, bind),
                            Catch::Matchers::ContainsSubstring("helper function is unavailable on this platform"));
    }

    // bpf_sock.state, at offset 72. A struct bpf_sock_addr ends there.
    const std::vector<std::string> read_state{"r0 = *(u32 *)(r1 + 72)", "r0 = 1", "exit"};
    REQUIRE_FALSE(verify_lines("cgroup/post_bind4", read_state).has_value());
    REQUIRE_FALSE(verify_lines("cgroup/sock_create", read_state).has_value());
    REQUIRE(verify_lines("cgroup/connect4", read_state).has_value());

    // bpf_sock.mark, which a sock_create or sock_release program may set and a post_bind program may not.
    const std::vector<std::string> set_mark{"r2 = 1", "*(u32 *)(r1 + 16) = r2", "r0 = 1", "exit"};
    REQUIRE_FALSE(verify_lines("cgroup/sock_create", set_mark).has_value());
    REQUIRE(verify_lines("cgroup/post_bind4", set_mark) ==
            "1: Context is read-only (valid_access(r1.offset+16, width=4) for write)");
}

TEST_CASE("legacy packet access is limited to program types whose context is an sk_buff", "[platform][tables]") {
    const std::vector<std::string> lines{"r6 = r1", "r0 = *(u32 *)skb[23]", "r0 = 0", "exit"};
    for (const char* section : {"socket", "classifier", "action"}) {
        CAPTURE(section);
        REQUIRE(g_ebpf_platform_linux.get_program_type(section, "").legacy_packet_access);
        REQUIRE_FALSE(verify_lines(section, lines).has_value());
    }
    for (const char* section : {"xdp", "cgroup/skb", "sk_skb", "lwt_in", "kprobe/f", "perf_event", "cgroup/sysctl"}) {
        CAPTURE(section);
        REQUIRE_FALSE(g_ebpf_platform_linux.get_program_type(section, "").legacy_packet_access);
        REQUIRE_THROWS_WITH(verify_lines(section, lines),
                            Catch::Matchers::ContainsSubstring("legacy packet access is unavailable"));
    }
}

TEST_CASE("packet writes are rejected where the packet is read-only", "[platform][tables]") {
    // Bounds-check 8 bytes of the packet, then write its first byte, either by a store or by
    // bpf_map_pop_elem (helper 88) from a queue map with 1-byte values.
    const auto write_packet = [](const std::string& section, const bool through_helper) {
        const EbpfProgramType type = g_ebpf_platform_linux.get_program_type(section, "");
        const std::string data = std::to_string(type.ctx_descriptor->data);
        const std::string end = std::to_string(type.ctx_descriptor->end);
        // sk_reuseport_md holds its packet pointers in 64-bit fields; the __sk_buff and xdp_md ones are 32-bit.
        const std::string width = section.starts_with("sk_reuseport") ? "u64" : "u32";
        std::vector<std::string> lines{"r2 = *(" + width + " *)(r1 + " + data + ")",
                                       "r3 = *(" + width + " *)(r1 + " + end + ")", "r4 = r2", "r4 += 8",
                                       "if r4 > r3 goto <8>"};
        if (through_helper) {
            lines.insert(lines.end(), {"r1 = map_fd 1", "call 88", "r0 = 0"});
        } else {
            lines.insert(lines.end(), {"r5 = 0", "*(u8 *)(r2 + 0) = r5", "r0 = 0"});
        }
        lines.insert(lines.end(), {"r0 = 0", "exit"});

        constexpr uint32_t queue_map_type = 22;
        const EbpfMapDescriptor queue{
            .original_fd = 1, .type = queue_map_type, .key_size = 0, .value_size = 1, .max_entries = 4};
        const ProgramInfo info{.platform = &g_ebpf_platform_linux,
                               .map_descriptors = Cow<std::vector<EbpfMapDescriptor>>::make(std::vector{queue}),
                               .type = type};
        const std::map<std::string, Label> labels{{"<8>", Label{8}}};
        InstructionSeq seq;
        for (size_t i = 0; i < lines.size(); ++i) {
            seq.emplace_back(Label{static_cast<int>(i)}, parse_instruction(lines[i], labels, type), std::nullopt);
        }
        const VerifierOptions options{};
        const AnalysisContext context{Program::from_sequence(seq, info, options), options};
        const auto error = analyze(context).find_first_error();
        return error ? to_string(*error) : std::string{};
    };
    using Catch::Matchers::ContainsSubstring;

    for (const char* section :
         {"cgroup/skb", "lwt_in", "lwt_out", "lwt_seg6local", "sk_reuseport/r", "flow_dissector"}) {
        CAPTURE(section);
        REQUIRE_FALSE(g_ebpf_platform_linux.get_program_type(section, "").packet_writable);
        REQUIRE_THAT(write_packet(section, false), ContainsSubstring("Packet is read-only"));
        REQUIRE_THAT(write_packet(section, true), ContainsSubstring("Packet is read-only"));
    }
    for (const char* section : {"classifier", "action", "xdp", "lwt_xmit", "sk_skb"}) {
        CAPTURE(section);
        REQUIRE(g_ebpf_platform_linux.get_program_type(section, "").packet_writable);
        REQUIRE(write_packet(section, false).empty());
        REQUIRE(write_packet(section, true).empty());
    }
}

TEST_CASE("a netfilter program returns NF_DROP or NF_ACCEPT", "[platform][tables]") {
    const std::string invalid = "1: Invalid return value for the program type (r0.value in [0, 1])";
    REQUIRE_FALSE(verify_lines("netfilter/n", {"r0 = 0", "exit"}).has_value());
    REQUIRE_FALSE(verify_lines("netfilter/n", {"w0 = 1", "exit"}).has_value());
    REQUIRE(verify_lines("netfilter/n", {"r0 = 2", "exit"}) == invalid);
    REQUIRE(verify_lines("netfilter/n", {"r0 = -1", "exit"}) == invalid);
    // NF_DROP with 0xffff as its errno bits: the packet is freed, and the hook's caller is told to go on with it.
    REQUIRE(verify_lines("netfilter/n", {"r0 = 0xffff0000 ll", "exit"}) == invalid);
    // A number the program knows nothing about, and the same number once it is bounded.
    REQUIRE(verify_lines("netfilter/n", {"r0 = *(u64 *)(r1 + 0)", "exit"}) == invalid);
    REQUIRE_FALSE(verify_lines("netfilter/n", {"r0 = *(u64 *)(r1 + 0)", "r0 &= 1", "exit"}).has_value());
    // A pointer is still rejected by the type check.
    REQUIRE(verify_lines("netfilter/n", {"r0 = r1", "exit"}) == "1: Invalid type (r0.type == number)");
}

TEST_CASE("linux program types return the values return_retval_range() allows", "[platform][tables]") {
    struct Expectation {
        const char* section;
        std::optional<std::pair<int32_t, int32_t>> range;
    };
    const std::optional<std::pair<int32_t, int32_t>> any{};
    const auto range = [](const int32_t min, const int32_t max) { return std::optional{std::pair{min, max}}; };
    const std::vector<Expectation> expectations{
        // The program type alone decides.
        {"cgroup/dev", range(0, 1)},
        {"cgroup/sock", range(0, 1)},
        {"cgroup/sock_create", range(0, 1)},
        {"sockops", range(0, 1)},
        {"cgroup/getsockopt", range(0, 1)},
        {"cgroup/setsockopt", range(0, 1)},
        {"cgroup/sysctl", range(0, 1)},
        {"sk_lookup/l", range(0, 1)},
        {"netfilter/n", range(0, 1)},
        // The attach point decides.
        {"cgroup/skb", range(0, 1)},
        {"cgroup_skb/ingress", range(0, 1)},
        {"cgroup_skb/egress", range(0, 3)},
        {"cgroup/connect4", range(0, 1)},
        {"cgroup/sendmsg6", range(0, 1)},
        {"cgroup/post_bind4", range(0, 1)},
        {"cgroup/bind4", range(0, 3)},
        {"cgroup/bind6", range(0, 3)},
        {"cgroup/recvmsg4", range(1, 1)},
        {"cgroup/getpeername6", range(1, 1)},
        {"cgroup/getsockname4", range(1, 1)},
        {"fentry/f", range(0, 0)},
        {"fentry.s/f", range(0, 0)},
        {"fexit/f", range(0, 0)},
        {"fexit.s/f", range(0, 0)},
        {"iter/i", range(0, 1)},
        {"iter.s/i", range(0, 1)},
        {"fmod_ret/f", any},
        {"tp_btf/t", any},
        // Linux does not limit these.
        {"socket", any},
        {"xdp", any},
        {"classifier", any},
        {"action", any},
        {"kprobe/f", any},
        {"tracepoint/t", any},
        {"raw_tp/t", any},
        {"perf_event", any},
        {"sk_skb", any},
        {"sk_msg", any},
        {"lwt_in", any},
        {"flow_dissector", any},
        {"sk_reuseport/r", any},
        {"syscall/s", any},
        {"freplace/f", any},
        // Linux limits these by the prototype of the hook, which is not modeled.
        {"lsm/f", any},
        {"struct_ops/f", any},
    };
    for (const auto& [section, expected] : expectations) {
        CAPTURE(section);
        const EbpfProgramType type = g_ebpf_platform_linux.get_program_type(section, "");
        REQUIRE(type.return_range.has_value() == expected.has_value());
        const auto returns = [&](const std::string& value) {
            return !verify_lines(section, {"r0 = " + value, "exit"}).has_value();
        };
        if (!expected) {
            REQUIRE(returns("0xffff0000 ll"));
            REQUIRE(returns("-1"));
            continue;
        }
        const auto [min, max] = *expected;
        REQUIRE(type.return_range->min == min);
        REQUIRE(type.return_range->max == max);
        REQUIRE(returns(std::to_string(min)));
        REQUIRE(returns(std::to_string(max)));
        REQUIRE_FALSE(returns(std::to_string(min - 1)));
        REQUIRE_FALSE(returns(std::to_string(max + 1)));
        REQUIRE_FALSE(returns("0xffff0000 ll"));
    }
    // The attach point keeps its program type.
    REQUIRE(g_ebpf_platform_linux.get_program_type("cgroup_skb/egress", "").name == "cgroup_skb");
    REQUIRE(g_ebpf_platform_linux.get_program_type("cgroup/bind4", "").name == "cgroup_sock_addr");
    REQUIRE(g_ebpf_platform_linux.get_program_type("iter/i", "").name == "tracing");
    REQUIRE(g_ebpf_platform_linux.get_program_type("iter.s/i", "").is_sleepable);
}

TEST_CASE("linux map-type table covers post-cpumap map ids", "[platform][tables]") {
    const std::array<MapTypeExpectation, 17> expectations{{
        {17, "XSKMAP", true, EbpfMapValueType::ANY},
        {18, "SOCKHASH", false, EbpfMapValueType::ANY},
        {19, "CGROUP_STORAGE", false, EbpfMapValueType::ANY},
        {20, "REUSEPORT_SOCKARRAY", true, EbpfMapValueType::ANY},
        {21, "PERCPU_CGROUP_STORAGE", false, EbpfMapValueType::ANY},
        {22, "QUEUE", false, EbpfMapValueType::ANY},
        {23, "STACK", false, EbpfMapValueType::ANY},
        {24, "SK_STORAGE", false, EbpfMapValueType::ANY},
        {25, "DEVMAP_HASH", false, EbpfMapValueType::ANY},
        {26, "STRUCT_OPS", false, EbpfMapValueType::ANY},
        {27, "RINGBUF", false, EbpfMapValueType::ANY},
        {28, "INODE_STORAGE", false, EbpfMapValueType::ANY},
        {29, "TASK_STORAGE", false, EbpfMapValueType::ANY},
        {30, "BLOOM_FILTER", false, EbpfMapValueType::ANY},
        {31, "USER_RINGBUF", false, EbpfMapValueType::ANY},
        {32, "CGRP_STORAGE", false, EbpfMapValueType::ANY},
        {33, "ARENA", false, EbpfMapValueType::ANY},
    }};

    for (const auto& [id, expected_name, expected_is_array, expected_value_type] : expectations) {
        const EbpfMapType type = g_ebpf_platform_linux.get_map_type(id);
        CAPTURE(id);
        REQUIRE(type.platform_specific_type == id);
        REQUIRE(type.name == expected_name);
        REQUIRE(type.is_array == expected_is_array);
        REQUIRE(type.value_type == expected_value_type);
    }
}

TEST_CASE("linux map types usable in sleepable programs follow check_map_prog_compatibility", "[platform][tables]") {
    // HASH, ARRAY, PERCPU_HASH, PERCPU_ARRAY, LRU_HASH, LRU_PERCPU_HASH, ARRAY_OF_MAPS, HASH_OF_MAPS, QUEUE, STACK,
    // SK_STORAGE, RINGBUF, INODE_STORAGE, TASK_STORAGE, USER_RINGBUF, CGRP_STORAGE, ARENA.
    const std::set<uint32_t> usable{1, 2, 5, 6, 9, 10, 12, 13, 22, 23, 24, 27, 28, 29, 31, 32, 33};
    for (uint32_t id = 0; id <= 40; id++) {
        CAPTURE(id);
        REQUIRE(g_ebpf_platform_linux.get_map_type(id).usable_in_sleepable == usable.contains(id));
    }
}

TEST_CASE("linux map-type table marks only the cgroup storage maps as one per program", "[platform][tables]") {
    // A program has one storage buffer per cgroup storage type, and bpf_get_local_storage returns it
    // whichever map of that type it is passed.
    for (uint32_t id = 0; id <= 33; id++) {
        CAPTURE(id);
        REQUIRE(g_ebpf_platform_linux.get_map_type(id).one_per_program == (id == 19 || id == 21));
    }
}

TEST_CASE("linux legacy map definitions of the same shape get distinct mock fds", "[platform][tables]") {
    // {type, key_size, value_size, max_entries, map_flags, inner_map_idx, numa_node}
    constexpr std::array<std::array<uint32_t, 7>, 7> defs{{
        {12, 4, 4, 1, 0, 2, 0},   // ARRAY_OF_MAPS of defs[2]
        {12, 4, 4, 1, 0, 3, 0},   // ARRAY_OF_MAPS of defs[3]: same shape as defs[0], different inner map
        {2, 4, 4096, 1, 0, 0, 0}, // ARRAY
        {2, 4, 8, 1, 0, 0, 0},    // ARRAY
        {18, 4, 4, 16, 0, 0, 0},  // SOCKHASH
        {1, 4, 4, 16, 0, 0, 0},   // HASH: same shape as defs[4], different type
        {1, 4, 4, 16, 0, 0, 0},   // HASH: identical to defs[5], still a different map
    }};

    std::vector<EbpfMapDescriptor> descriptors;
    g_ebpf_platform_linux.parse_maps_section(descriptors, reinterpret_cast<const char*>(defs.data()), sizeof(defs[0]),
                                             static_cast<int>(defs.size()), &g_ebpf_platform_linux, VerifierOptions{});
    g_ebpf_platform_linux.resolve_inner_map_references(descriptors);

    // Looking a map up by its fd must yield that map, not an earlier one of the same shape.
    REQUIRE(descriptors.size() == defs.size());
    for (const EbpfMapDescriptor& descriptor : descriptors) {
        CAPTURE(descriptor.original_fd);
        REQUIRE(&g_ebpf_platform_linux.get_map_descriptor(descriptor.original_fd, descriptors) == &descriptor);
    }
    REQUIRE(descriptors[0].inner_map_fd == descriptors[2].original_fd);
    REQUIRE(descriptors[1].inner_map_fd == descriptors[3].original_fd);
    // Only a map of maps names an inner map: the 0 in the other records is not a reference to defs[0].
    REQUIRE(descriptors[2].inner_map_fd == NO_INNER_MAP_FD);

    // A word that is no position in the table is an error in a map of maps, and nothing in another map.
    auto bad_index = defs;
    bad_index[6][5] = 0xFFFFFFFF;
    std::vector<EbpfMapDescriptor> ignored;
    g_ebpf_platform_linux.parse_maps_section(ignored, reinterpret_cast<const char*>(bad_index.data()),
                                             sizeof(bad_index[0]), static_cast<int>(bad_index.size()),
                                             &g_ebpf_platform_linux, VerifierOptions{});
    REQUIRE_NOTHROW(g_ebpf_platform_linux.resolve_inner_map_references(ignored));
    for (const uint32_t index : {7U, 0xFFFFFFFFU}) {
        bad_index[0][5] = index;
        std::vector<EbpfMapDescriptor> rejected;
        REQUIRE_THROWS_WITH((g_ebpf_platform_linux.parse_maps_section(
                                 rejected, reinterpret_cast<const char*>(bad_index.data()), sizeof(bad_index[0]),
                                 static_cast<int>(bad_index.size()), &g_ebpf_platform_linux, VerifierOptions{}),
                             g_ebpf_platform_linux.resolve_inner_map_references(rejected)),
                            Catch::Matchers::ContainsSubstring("bad inner map index"));
    }
}

namespace {

// Parse one legacy maps section given as an array of 32-bit words per record.
template <size_t Words, size_t Count>
std::vector<EbpfMapDescriptor> legacy_maps(const std::array<std::array<uint32_t, Words>, Count>& defs) {
    std::vector<EbpfMapDescriptor> descriptors;
    g_ebpf_platform_linux.parse_maps_section(descriptors, reinterpret_cast<const char*>(defs.data()), sizeof(defs[0]),
                                             static_cast<int>(defs.size()), &g_ebpf_platform_linux, VerifierOptions{});
    g_ebpf_platform_linux.resolve_inner_map_references(descriptors);
    return descriptors;
}

// The first error of an XDP program that looks key 0 up in the map of maps `outer`, looks key 0 up in the map
// it got, and stores 8 bytes at `offset` of the value it got.
std::optional<VerificationError> store_through_map_of_maps(const std::vector<EbpfMapDescriptor>& descriptors,
                                                           const EbpfMapDescriptor& outer, const int offset) {
    const std::map<std::string, Label> labels{{"<out>", Label{14}}};
    const std::vector<std::string> lines{
        "r1 = 0",
        "*(u32 *)(r10 - 4) = r1",
        "r2 = r10",
        "r2 += -4",
        "r1 = map_fd " + std::to_string(outer.original_fd),
        "call 1",
        "if r0 == 0 goto <out>",
        "r1 = r0",
        "r2 = r10",
        "r2 += -4",
        "call 1",
        "if r0 == 0 goto <out>",
        "r1 = 1",
        "*(u64 *)(r0 + " + std::to_string(offset) + ") = r1",
        "r0 = 2",
        "exit",
    };
    InstructionSeq seq;
    int index = 0;
    for (const std::string& line : lines) {
        seq.emplace_back(Label{index++}, parse_instruction(line, labels, {}), std::nullopt);
    }
    const ProgramInfo info{
        .platform = &g_ebpf_platform_linux,
        .map_descriptors = Cow<std::vector<EbpfMapDescriptor>>::make(descriptors),
        .type = g_ebpf_platform_linux.get_program_type("xdp", ""),
    };
    const VerifierOptions options{};
    const Program prog = Program::from_sequence(seq, info, options);
    const ThreadLocalGuard guard;
    return analyze(prog, options).find_first_error();
}

} // namespace

TEST_CASE("linux iproute2 map definitions name their inner map by id", "[platform][tables]") {
    // struct bpf_elf_map: {type, size_key, size_value, max_elem, flags, id, pinning, inner_id, inner_idx}
    using Defs = std::array<std::array<uint32_t, 9>, 5>;
    constexpr Defs defs{{
        {2, 4, 4096, 1, 0, 0, 0, 0, 0}, // ARRAY
        {12, 4, 4, 1, 0, 0, 0, 7, 0},   // ARRAY_OF_MAPS of the map with id 7. Its own id, 0, is not a position.
        {2, 4, 8, 1, 0, 7, 0, 0, 0},    // ARRAY with id 7
        {2, 4, 16, 1, 0, 7, 0, 0, 1},   // ARRAY with id 7 again: iproute2 takes the first
        {2, 4, 8, 1, 0, 99, 0, 99, 0},  // ARRAY: not a map of maps, so its id and inner_id name nothing
    }};

    const std::vector<EbpfMapDescriptor> descriptors = legacy_maps(defs);
    REQUIRE(descriptors.size() == defs.size());
    REQUIRE(descriptors[1].inner_map_fd == descriptors[2].original_fd);
    for (const size_t i : {0, 2, 3, 4}) {
        CAPTURE(i);
        REQUIRE(descriptors[i].inner_map_fd == NO_INNER_MAP_FD);
    }

    // The value a lookup through the map of maps yields has the 8 bytes of defs[2], not the 4096 of defs[0].
    REQUIRE_FALSE(store_through_map_of_maps(descriptors, descriptors[1], 0).has_value());
    REQUIRE(store_through_map_of_maps(descriptors, descriptors[1], 4000).has_value());

    // Ids bind within a section, wherever its maps land in the table.
    std::vector<EbpfMapDescriptor> two_sections;
    for (int section = 0; section < 2; section++) {
        g_ebpf_platform_linux.parse_maps_section(two_sections, reinterpret_cast<const char*>(defs.data()),
                                                 sizeof(defs[0]), static_cast<int>(defs.size()), &g_ebpf_platform_linux,
                                                 VerifierOptions{});
    }
    g_ebpf_platform_linux.resolve_inner_map_references(two_sections);
    REQUIRE(two_sections[1].inner_map_fd == two_sections[2].original_fd);
    REQUIRE(two_sections[6].inner_map_fd == two_sections[7].original_fd);

    // iproute2 refuses to load a map of maps whose inner_id is the id of no map.
    Defs unknown_inner_id = defs;
    unknown_inner_id[1][7] = 9;
    REQUIRE_THROWS_WITH(legacy_maps(unknown_inner_id), Catch::Matchers::ContainsSubstring("unknown inner map id 9"));
}

TEST_CASE("linux iproute2 map definitions without inner_idx name their inner map by id", "[platform][tables]") {
    // iproute2 reads a record shorter than struct bpf_elf_map as one padded with zeros, so a record that ends
    // with inner_id means what a full one does: {type, size_key, size_value, max_elem, flags, id, pinning, inner_id}
    constexpr std::array<std::array<uint32_t, 8>, 3> defs{{
        {2, 4, 4096, 1, 0, 0, 0, 0}, // ARRAY
        {2, 4, 8, 1, 0, 7, 0, 0},    // ARRAY with id 7
        {12, 4, 4, 1, 0, 0, 0, 7},   // ARRAY_OF_MAPS of the map with id 7
    }};

    const std::vector<EbpfMapDescriptor> descriptors = legacy_maps(defs);
    REQUIRE(descriptors[2].inner_map_fd == descriptors[1].original_fd);
    REQUIRE(store_through_map_of_maps(descriptors, descriptors[2], 4000).has_value());
}

TEST_CASE("a legacy map definition with no field for an inner map names none", "[platform][tables]") {
    // An ARRAY and an ARRAY_OF_MAPS, in records of 16 and 20 bytes (libbpf's struct bpf_map_def, which ends with
    // map_flags), of 36 bytes with inner_id 0, and of 40 bytes, which is no known layout. None says which map
    // the ARRAY_OF_MAPS holds, so it is not defs[0].
    const auto check = [](const auto& defs) {
        CAPTURE(sizeof(defs[0]));
        const std::vector<EbpfMapDescriptor> descriptors = legacy_maps(defs);
        REQUIRE(descriptors[1].inner_map_fd == NO_INNER_MAP_FD);
        // Nothing is known about the map a lookup yields, so it cannot be used as a map.
        REQUIRE(store_through_map_of_maps(descriptors, descriptors[1], 0).has_value());
    };
    check(std::array<std::array<uint32_t, 4>, 2>{{{2, 4, 4096, 1}, {12, 4, 4, 1}}});
    check(std::array<std::array<uint32_t, 5>, 2>{{{2, 4, 4096, 1, 0}, {12, 4, 4, 1, 0}}});
    check(std::array<std::array<uint32_t, 9>, 2>{{{2, 4, 4096, 1, 0, 0, 0, 0, 0}, {12, 4, 4, 1, 0, 0, 0, 0, 0}}});
    check(std::array<std::array<uint32_t, 10>, 2>{{{2, 4, 4096, 1}, {12, 4, 4, 1}}});
}

TEST_CASE("mock map fds number maps of one type adjacently", "[platform][tables]") {
    // A register joined over two maps holds the interval of their fds, and map checks consider every fd in
    // it. Declared DEVMAP, ARRAY, CPUMAP: numbered by declaration, [DEVMAP, CPUMAP] would cover the ARRAY.
    const std::vector<uint32_t> types{14, 2, 16, 2};
    REQUIRE(mock_map_fds_by_type(types, 1) == std::vector<int>{3, 1, 4, 2});
    REQUIRE(mock_map_fds_by_type(types, 5) == std::vector<int>{7, 5, 8, 6});
    REQUIRE(mock_map_fds_by_type({}, 1).empty());
}

TEST_CASE("generic map helpers only accept map types whose elements they model", "[platform][tables]") {
    const auto program_type = g_ebpf_platform_linux.get_program_type("xdp", "");
    const auto allowed_map_types = [&](const int32_t id) {
        return g_ebpf_platform_linux.get_helper_prototype(id, program_type).allowed_map_types;
    };

    // HASH, ARRAY, PERCPU_HASH, PERCPU_ARRAY, LRU_HASH, LRU_PERCPU_HASH, LPM_TRIE.
    uint64_t plain_value = 0;
    for (const uint32_t type : {1, 2, 5, 6, 9, 10, 11}) {
        plain_value |= map_type_bit(type);
    }
    // map_lookup_elem also models ARRAY_OF_MAPS and HASH_OF_MAPS, returning the inner map.
    REQUIRE(allowed_map_types(1) == (plain_value | map_type_bit(12) | map_type_bit(13)));
    REQUIRE(allowed_map_types(2) == plain_value); // map_update_elem
    REQUIRE(allowed_map_types(3) == plain_value); // map_delete_elem
}

TEST_CASE("every helper taking a map declares its allowed map types", "[platform][tables]") {
    for (const char* section : {"socket", "xdp", "kprobe", "sk_skb", "sk_msg", "sockops", "perf_event"}) {
        const auto program_type = g_ebpf_platform_linux.get_program_type(section, "");
        for (int32_t id = 0; id <= 211; ++id) {
            if (!g_ebpf_platform_linux.is_helper_usable(id, program_type)) {
                continue;
            }
            const EbpfHelperPrototype proto = g_ebpf_platform_linux.get_helper_prototype(id, program_type);
            const bool takes_map = std::ranges::any_of(proto.argument_type, [](const ebpf_argument_type_t type) {
                return type == EBPF_ARGUMENT_TYPE_PTR_TO_MAP || type == EBPF_ARGUMENT_TYPE_CONST_PTR_TO_MAP;
            });
            CAPTURE(section, id, proto.name);
            REQUIRE((!takes_map || proto.allowed_map_types != 0));
        }
    }
}

TEST_CASE("mock map fds are not shared between maps of different types", "[platform][tables]") {
    // HASH, SOCKMAP, HASH as {type, key_size, value_size, max_entries, map_flags, inner_map_idx, numa_node}.
    constexpr uint32_t defs[3][7] = {{1, 4, 4, 16, 0, 0, 0}, {15, 4, 4, 16, 0, 0, 0}, {1, 4, 4, 16, 0, 0, 0}};
    REQUIRE(sizeof(defs[0]) == g_ebpf_platform_linux.map_record_size);
    std::vector<EbpfMapDescriptor> descriptors;
    g_ebpf_platform_linux.parse_maps_section(descriptors, reinterpret_cast<const char*>(defs), sizeof(defs[0]), 3,
                                             &g_ebpf_platform_linux, VerifierOptions{});
    REQUIRE(descriptors.size() == 3);
    REQUIRE(descriptors[0].original_fd != descriptors[1].original_fd);
    REQUIRE(g_ebpf_platform_linux.get_map_descriptor(descriptors[1].original_fd, descriptors).type == 15);
}

TEST_CASE("strict mode bounds the index of every map indexed by a u32 below max_entries", "[platform][verify]") {
    // r0 = map_lookup_elem(map, &key) with key = index, for a map of 4 entries.
    const auto lookup = [](const uint32_t map_type, const uint64_t index, const bool strict) {
        constexpr int fd = 1;
        const EbpfMapDescriptor map{
            .original_fd = fd, .type = map_type, .key_size = 4, .value_size = 4, .max_entries = 4};
        const ProgramInfo info{.platform = &g_ebpf_platform_linux,
                               .map_descriptors = Cow<std::vector<EbpfMapDescriptor>>::make(std::vector{map}),
                               .type = g_ebpf_platform_linux.get_program_type("xdp", "")};
        const auto at = [](const int label, Instruction ins) {
            return LabeledInstruction{Label{label}, std::move(ins), std::nullopt};
        };
        const InstructionSeq seq{
            at(0, Bin{Bin::Op::MOV, Reg{1}, Imm{index}, true, false}),
            at(1, Mem{Deref{4, Reg{10}, -4}, Reg{1}, false, false}),
            at(2, Bin{Bin::Op::MOV, Reg{2}, Reg{10}, true, false}),
            at(3, Bin{Bin::Op::SUB, Reg{2}, Imm{4}, true, false}),
            at(4, LoadMapFd{Reg{1}, fd}),
            at(5, Call{.func = 1, .kind = CallKind::helper}),
            at(6, Bin{Bin::Op::MOV, Reg{0}, Imm{0}, true, false}),
            at(7, Exit{}),
        };
        VerifierOptions options{};
        options.runtime.strict = strict;
        const AnalysisResult result = analyze(Program::from_sequence(seq, info, options), options);
        const auto error = result.find_first_error();
        return error ? to_string(*error) : std::string{};
    };
    using Catch::Matchers::ContainsSubstring;

    // ARRAY, DEVMAP, SOCKMAP, CPUMAP, XSKMAP, REUSEPORT_SOCKARRAY.
    for (const uint32_t map_type : {2u, 14u, 15u, 16u, 17u, 20u}) {
        CAPTURE(map_type);
        REQUIRE(g_ebpf_platform_linux.get_map_type(map_type).is_array);
        REQUIRE_THAT(lookup(map_type, 1000, true), ContainsSubstring("Array index overflow"));
        REQUIRE_THAT(lookup(map_type, 3, true), !ContainsSubstring("Array index"));
        REQUIRE_THAT(lookup(map_type, 1000, false), !ContainsSubstring("Array index"));
    }
    // SOCKHASH and DEVMAP_HASH take arbitrary keys.
    for (const uint32_t map_type : {18u, 25u}) {
        CAPTURE(map_type);
        REQUIRE_FALSE(g_ebpf_platform_linux.get_map_type(map_type).is_array);
        REQUIRE_THAT(lookup(map_type, 1000, true), !ContainsSubstring("Array index"));
    }
}

TEST_CASE("map_lookup_elem result is only a writable map value for plain-value maps", "[platform][verify]") {
    // r0 = map_lookup_elem(map, &key); if (r0) *(u32*)r0 = 0x41414141
    const auto lookup_and_store = [](const uint32_t map_type) {
        constexpr int fd = 1;
        const EbpfMapDescriptor map{
            .original_fd = fd, .type = map_type, .key_size = 4, .value_size = 4, .max_entries = 16};
        const ProgramInfo info{.platform = &g_ebpf_platform_linux,
                               .map_descriptors = Cow<std::vector<EbpfMapDescriptor>>::make(std::vector{map}),
                               .type = g_ebpf_platform_linux.get_program_type("xdp", "")};
        const auto at = [](const int index, Instruction ins) {
            return LabeledInstruction{Label{index}, std::move(ins), std::nullopt};
        };
        const InstructionSeq seq{
            at(0, Bin{Bin::Op::MOV, Reg{1}, Imm{0}, true, false}),
            at(1, Mem{Deref{4, Reg{10}, -4}, Reg{1}, false, false}),
            at(2, Bin{Bin::Op::MOV, Reg{2}, Reg{10}, true, false}),
            at(3, Bin{Bin::Op::SUB, Reg{2}, Imm{4}, true, false}),
            at(4, LoadMapFd{Reg{1}, fd}),
            at(5, Call{.func = 1, .kind = CallKind::helper}),
            at(6, Jmp{Condition{.op = Condition::Op::EQ, .left = Reg{0}, .right = Imm{0}, .is64 = true}, Label{8}}),
            at(7, Mem{Deref{4, Reg{0}, 0}, Imm{0x41414141}, false, false}),
            at(8, Bin{Bin::Op::MOV, Reg{0}, Imm{0}, true, false}),
            at(9, Exit{}),
        };
        const AnalysisResult result = analyze(Program::from_sequence(seq, info, {}), {});
        const auto error = result.find_first_error();
        return error ? to_string(*error) : std::string{};
    };
    using Catch::Matchers::ContainsSubstring;

    REQUIRE(lookup_and_store(1).empty()); // HASH
    REQUIRE(lookup_and_store(2).empty()); // ARRAY
    // SOCKMAP: the kernel returns the stored socket, not a value_size-byte buffer.
    REQUIRE_THAT(lookup_and_store(15), ContainsSubstring("map type 15 is not allowed for map_lookup_elem"));
    // PERF_EVENT_ARRAY: the kernel returns an ERR_PTR that is not null.
    REQUIRE_THAT(lookup_and_store(4), ContainsSubstring("map type 4 is not allowed for map_lookup_elem"));
}

TEST_CASE("a loop keeps the inner map that a lookup in a map of maps returns", "[platform][verify]") {
    constexpr uint32_t array = 2;
    constexpr uint32_t prog_array = 3;
    constexpr uint32_t array_of_maps = 12;
    const auto map = [](const int fd, const uint32_t type, const int inner_map_fd) {
        return EbpfMapDescriptor{.original_fd = fd,
                                 .type = type,
                                 .key_size = 4,
                                 .value_size = 4,
                                 .max_entries = 1,
                                 .inner_map_fd = inner_map_fd};
    };
    const std::vector descriptors{
        map(1, array, NO_INNER_MAP_FD),
        map(2, array_of_maps, 1),
        map(3, array_of_maps, 5),
        map(4, array_of_maps, NO_INNER_MAP_FD),
        map(5, prog_array, NO_INNER_MAP_FD),
    };
    const ProgramInfo info{
        .platform = &g_ebpf_platform_linux,
        .map_descriptors = Cow<std::vector<EbpfMapDescriptor>>::make(descriptors),
        .type = g_ebpf_platform_linux.get_program_type("xdp", ""),
    };
    // Every lookup that runs is in `outer`, so r9 holds an inner map after the loop. `other` is never loaded in a run,
    // but the analysis takes its load to be reachable until it has refined r8: the map of the lookup is unknown on the
    // way up and known on the way down, and r0 must have the type of the inner map in both.
    const auto first_error = [&](const int outer, const int other) {
        const std::map<std::string, Label> labels{{"<loop>", Label{3}}, {"<lookup>", Label{7}}, {"<out>", Label{15}}};
        const std::vector<std::string> lines{
            "r0 = 0",
            "r8 = 0",
            "*(u32 *)(r10 - 4) = r8",
            "r9 = r0",
            "r1 = map_fd " + std::to_string(outer),
            "if r8 < 100 goto <lookup>",
            "r1 = map_fd " + std::to_string(other),
            "r2 = r10",
            "r2 += -4",
            "call 1",
            "r8 += 1",
            "if r8 < 3 goto <loop>",
            "if r9 == 0 goto <out>",
            "r1 = 1",
            "*(u64 *)(r1 + 0) = r8",
            "r0 = 2",
            "exit",
        };
        InstructionSeq seq;
        int index = 0;
        for (const std::string& line : lines) {
            seq.emplace_back(Label{index++}, parse_instruction(line, labels, {}), std::nullopt);
        }
        const VerifierOptions options{};
        const Program prog = Program::from_sequence(seq, info, options);
        const ThreadLocalGuard guard;
        return analyze(prog, options).find_first_error();
    };

    // The inner map of `outer` is an array (fd 2) or a program array (fd 3). `other` is the same map, an ordinary one,
    // a map of maps with another inner map, or one that names none.
    const int outer = GENERATE(2, 3);
    const int other = GENERATE(1, 2, 3, 4);
    CAPTURE(outer, other);
    const auto error = first_error(outer, other);
    REQUIRE(error.has_value());
    REQUIRE(error->where == Label{14});
}

TEST_CASE("linux builtin relocation resolver maps known libc builtins", "[platform][tables]") {
    REQUIRE(g_ebpf_platform_linux.resolve_builtin_call != nullptr);
    REQUIRE(g_ebpf_platform_linux.get_builtin_call != nullptr);

    const auto resolve = g_ebpf_platform_linux.resolve_builtin_call;
    const auto get_builtin_call = g_ebpf_platform_linux.get_builtin_call;
    const auto memset_id = resolve("memset");
    const auto memcpy_id = resolve("memcpy");
    const auto memmove_id = resolve("memmove");
    const auto memcmp_id = resolve("memcmp");
    REQUIRE(memset_id.has_value());
    REQUIRE(memcpy_id.has_value());
    REQUIRE(memmove_id.has_value());
    REQUIRE(memcmp_id.has_value());
    const auto memset_call = get_builtin_call(*memset_id);
    const auto memcpy_call = get_builtin_call(*memcpy_id);
    const auto memmove_call = get_builtin_call(*memmove_id);
    const auto memcmp_call = get_builtin_call(*memcmp_id);
    REQUIRE(memset_call.has_value());
    REQUIRE(memcpy_call.has_value());
    REQUIRE(memmove_call.has_value());
    REQUIRE(memcmp_call.has_value());
    REQUIRE(memset_call->name == "memset");
    REQUIRE(memcpy_call->name == "memcpy");
    REQUIRE(memmove_call->name == "memmove");
    REQUIRE(memcmp_call->name == "memcmp");
    REQUIRE(memset_call->contract.return_arg == Reg{1});
    REQUIRE(memcpy_call->contract.return_arg == Reg{1});
    REQUIRE(memmove_call->contract.return_arg == Reg{1});
    REQUIRE_FALSE(memcmp_call->contract.return_arg.has_value());
    // Nothing is known of any other function, so there is no contract to check a call to it against.
    REQUIRE_FALSE(resolve("__does_not_exist").has_value());
    REQUIRE_FALSE(get_builtin_call(-999999).has_value());
}

TEST_CASE("linux ksym relocation resolver maps known kfunc symbols", "[platform][tables]") {
    REQUIRE(g_ebpf_platform_linux.resolve_ksym_btf_id != nullptr);

    const auto resolve = g_ebpf_platform_linux.resolve_ksym_btf_id;
    const auto known = resolve("bpf_testmod_test_mod_kfunc");
    REQUIRE(known.has_value());
    REQUIRE(known->module == 1);
    REQUIRE(known->btf_id > 0);

    const auto unknown = resolve("__does_not_exist");
    REQUIRE_FALSE(unknown.has_value());
}

TEST_CASE("helper prototypes with unmodeled ABI classes are conservatively rejected", "[platform][tables]") {
    const auto program_type = g_ebpf_platform_linux.get_program_type("socket", "");
    const ProgramInfo info{.platform = &g_ebpf_platform_linux, .type = program_type};

    size_t usable_helpers = 0;
    size_t unmodeled_helpers = 0;
    for (int32_t id = 0; id <= 211; ++id) {
        if (!g_ebpf_platform_linux.is_helper_usable(id, program_type)) {
            continue;
        }
        ++usable_helpers;
        const EbpfHelperPrototype proto = g_ebpf_platform_linux.get_helper_prototype(id, program_type);
        if (!has_unmodeled_abi_type(proto)) {
            continue;
        }

        ++unmodeled_helpers;
        const ResolvedCall rc = resolve(Call{.func = id, .kind = CallKind::helper}, info);
        CAPTURE(id, proto.name);
        REQUIRE_FALSE(rc.is_supported);
        REQUIRE_FALSE(rc.unsupported_reason.empty());
    }

    REQUIRE(usable_helpers > 0);
    REQUIRE(unmodeled_helpers > 0);
}

TEST_CASE("new helper ABI classes map to modeled call contracts", "[platform][tables]") {
    // A tc classifier may call every helper below.
    const auto program_type = g_ebpf_platform_linux.get_program_type("classifier", "");
    const ProgramInfo info{.platform = &g_ebpf_platform_linux, .type = program_type};

    const auto require_supported = [&](const int32_t id) -> ResolvedCall {
        const ResolvedCall rc = resolve(Call{.func = id, .kind = CallKind::helper}, info);
        CAPTURE(id, rc.name, rc.unsupported_reason);
        REQUIRE(rc.is_supported);
        return rc;
    };

    // A failed bpf_tail_call falls through without writing r0 on Linux (RET_VOID).
    const ResolvedCall tail_call = require_supported(12);
    REQUIRE(tail_call.contract.return_void);
    REQUIRE_FALSE(tail_call.contract.return_ptr_type.has_value());

    const ResolvedCall strtoul = require_supported(106);
    REQUIRE(has_single_arg(strtoul, ArgSingle::Kind::PTR_TO_WRITABLE_LONG, Reg{4}));

    const ResolvedCall map_push_elem = require_supported(87);
    REQUIRE(has_single_arg(map_push_elem, ArgSingle::Kind::PTR_TO_MAP_VALUE, Reg{2}));

    const ResolvedCall map_pop_elem = require_supported(88);
    REQUIRE(has_single_arg(map_pop_elem, ArgSingle::Kind::PTR_TO_WRITABLE_MAP_VALUE, Reg{2}));

    const ResolvedCall map_peek_elem = require_supported(89);
    REQUIRE(has_single_arg(map_peek_elem, ArgSingle::Kind::PTR_TO_WRITABLE_MAP_VALUE, Reg{2}));

    const ResolvedCall ringbuf_reserve = require_supported(131);
    REQUIRE(ringbuf_reserve.contract.return_ptr_type.has_value());
    REQUIRE(*ringbuf_reserve.contract.return_ptr_type == T_ALLOC_MEM);
    REQUIRE(ringbuf_reserve.contract.return_nullable);
    REQUIRE(has_single_arg(ringbuf_reserve, ArgSingle::Kind::CONST_SIZE_OR_ZERO, Reg{2}));

    const ResolvedCall ringbuf_submit = require_supported(132);
    REQUIRE(has_single_arg(ringbuf_submit, ArgSingle::Kind::PTR_TO_ALLOC_MEM, Reg{1}));

    const ResolvedCall per_cpu_ptr = require_supported(153);
    REQUIRE(per_cpu_ptr.contract.return_ptr_type.has_value());
    REQUIRE(*per_cpu_ptr.contract.return_ptr_type == T_BTF_ID);
    REQUIRE(per_cpu_ptr.contract.return_nullable);
    REQUIRE(has_single_arg(per_cpu_ptr, ArgSingle::Kind::PTR_TO_BTF_ID, Reg{1}));

    const ResolvedCall this_cpu_ptr = require_supported(154);
    REQUIRE(this_cpu_ptr.contract.return_ptr_type.has_value());
    REQUIRE(*this_cpu_ptr.contract.return_ptr_type == T_BTF_ID);
    REQUIRE_FALSE(this_cpu_ptr.contract.return_nullable);
    REQUIRE(has_single_arg(this_cpu_ptr, ArgSingle::Kind::PTR_TO_BTF_ID, Reg{1}));

    const ResolvedCall check_mtu = require_supported(163);
    REQUIRE(has_single_arg(check_mtu, ArgSingle::Kind::PTR_TO_WRITABLE_INT, Reg{3}));

    const ResolvedCall fib_lookup = require_supported(69);
    REQUIRE(fib_lookup.contract.pairs ==
            std::vector{ArgPair{ArgPair::Kind::PTR_TO_READWRITE_MEM, false, Reg{2}, Reg{3}, false}});

    const ResolvedCall timer_init = require_supported(169);
    REQUIRE(has_single_arg(timer_init, ArgSingle::Kind::PTR_TO_TIMER, Reg{1}));

    // Which structure the program sees through the pointer, as ret_type of each bpf_func_proto in net/core/filter.c.
    const std::map<int32_t, TypeEncoding> sockets{
        {84, T_SOCK},        // sk_lookup_tcp
        {85, T_SOCK},        // sk_lookup_udp
        {95, T_SOCK},        // sk_fullsock
        {96, T_TCP_SOCK},    // tcp_sock
        {98, T_SOCK},        // get_listener_sock
        {99, T_SOCK_COMMON}, // skc_lookup_tcp
    };
    for (const auto& [id, type] : sockets) {
        const ResolvedCall call = require_supported(id);
        CAPTURE(call.name);
        REQUIRE(call.contract.return_ptr_type == type);
        REQUIRE(call.contract.return_nullable);
    }

    const ResolvedCall sk_fullsock = require_supported(95);
    REQUIRE(sk_fullsock.contract.return_ptr_type.has_value());
    REQUIRE(*sk_fullsock.contract.return_ptr_type == T_SOCK);
    REQUIRE(sk_fullsock.contract.return_nullable);
    REQUIRE(has_single_arg(sk_fullsock, ArgSingle::Kind::PTR_TO_SOCKET, Reg{1}));
}

TEST_CASE("PTR_TO_CONST_STR helpers remain explicitly unsupported", "[platform][tables]") {
    const auto program_type = g_ebpf_platform_linux.get_program_type("socket", "");
    const ProgramInfo info{.platform = &g_ebpf_platform_linux, .type = program_type};

    const ResolvedCall strncmp = resolve(Call{.func = 182, .kind = CallKind::helper}, info);
    CAPTURE(strncmp.name, strncmp.unsupported_reason);
    REQUIRE_FALSE(strncmp.is_supported);
    REQUIRE_FALSE(strncmp.unsupported_reason.empty());
}

TEST_CASE("map key/value arguments require a preceding map argument", "[platform][tables]") {
    // Assertion extraction sizes a key/value pointer against the last MAP_FD argument;
    // a contract with no such argument must not be built.
    const auto outcome_after = [](const ebpf_argument_type_t first, const ebpf_argument_type_t type) {
        const std::array<ebpf_argument_type_t, 7> args{EBPF_ARGUMENT_TYPE_DONTCARE, first, type};
        CallContract contract;
        REQUIRE(process_arg(contract, args, 1) == ArgOutcome::Single);
        return process_arg(contract, args, 2);
    };

    for (const auto type : {EBPF_ARGUMENT_TYPE_PTR_TO_MAP_KEY, EBPF_ARGUMENT_TYPE_PTR_TO_MAP_VALUE,
                            EBPF_ARGUMENT_TYPE_PTR_TO_UNINIT_MAP_VALUE}) {
        CAPTURE(type);
        CallContract contract;
        REQUIRE(process_arg(contract, {EBPF_ARGUMENT_TYPE_DONTCARE, type}, 1) == ArgOutcome::Unavailable);
        REQUIRE(contract.singles.empty());

        REQUIRE(outcome_after(EBPF_ARGUMENT_TYPE_PTR_TO_MAP, type) == ArgOutcome::Single);
        REQUIRE(outcome_after(EBPF_ARGUMENT_TYPE_CONST_PTR_TO_MAP, type) == ArgOutcome::Single);
        REQUIRE(outcome_after(EBPF_ARGUMENT_TYPE_ANYTHING, type) == ArgOutcome::Unavailable);
        // A map of programs has no key/value size to check against (MAP_FD_PROGRAMS is not a MAP_FD).
        REQUIRE(outcome_after(EBPF_ARGUMENT_TYPE_PTR_TO_MAP_OF_PROGRAMS, type) == ArgOutcome::Unavailable);
    }

    // kptr_xchg (194) takes a map value with no map argument: it must stay unsupported,
    // not be bounds-checked against whatever map happens to be in r0.
    const auto program_type = g_ebpf_platform_linux.get_program_type("xdp", "");
    const ProgramInfo info{.platform = &g_ebpf_platform_linux, .type = program_type};
    const ResolvedCall kptr_xchg = resolve(Call{.func = 194, .kind = CallKind::helper}, info);
    CAPTURE(kptr_xchg.name, kptr_xchg.unsupported_reason);
    REQUIRE_FALSE(kptr_xchg.is_supported);
    REQUIRE_FALSE(kptr_xchg.unsupported_reason.empty());
}

TEST_CASE("socket cookie helper availability is not treated as fully context-agnostic", "[platform][tables]") {
    const auto cgroup_type = g_ebpf_platform_linux.get_program_type("cgroup/connect4", "");
    REQUIRE(g_ebpf_platform_linux.is_helper_usable(46, cgroup_type)); // get_socket_cookie

    const auto xdp_type = g_ebpf_platform_linux.get_program_type("xdp", "");
    REQUIRE_FALSE(g_ebpf_platform_linux.is_helper_usable(46, xdp_type));

    REQUIRE_FALSE(g_ebpf_platform_linux.is_helper_usable(47, cgroup_type)); // get_socket_uid remains skb-only
}

TEST_CASE("single-context helpers are gated by their context descriptor", "[platform][tables]") {
    // Helpers whose first argument is the context of exactly one program family.
    const std::array<HelperContextExpectation, 17> expectations{{
        {58, "kprobe/sys_open", &g_kprobe_descr},         // override_return
        {64, "cgroup/connect4", &g_sock_addr_descr},      // bind
        {77, "lirc_mode2", &g_lirc_mode2_descr},          // rc_repeat
        {78, "lirc_mode2", &g_lirc_mode2_descr},          // rc_keydown
        {92, "lirc_mode2", &g_lirc_mode2_descr},          // rc_pointer_rel
        {82, "sk_reuseport/test", &g_sk_reuseport_descr}, // sk_select_reuseport
        {97, "cgroup/skb", &g_sk_buff},                   // skb_ecn_set_ce
        {135, "classifier", &g_sk_buff},                  // csum_level
        {151, "classifier", &g_sk_buff},                  // skb_cgroup_classid
        {101, "cgroup/sysctl", &g_cgroup_sysctl_descr},   // sysctl_get_name
        {102, "cgroup/sysctl", &g_cgroup_sysctl_descr},   // sysctl_get_current_value
        {103, "cgroup/sysctl", &g_cgroup_sysctl_descr},   // sysctl_get_new_value
        {104, "cgroup/sysctl", &g_cgroup_sysctl_descr},   // sysctl_set_new_value
        {119, "perf_event", &g_perf_event_descr},         // read_branch_records
        {183, "fentry/test", &g_tracing_descr},           // get_func_arg
        {184, "fexit/test", &g_tracing_descr},            // get_func_ret
        {185, "lsm/test", &g_tracing_descr},              // get_func_arg_cnt
    }};

    const auto xdp_type = g_ebpf_platform_linux.get_program_type("xdp", "");
    for (const auto& [id, section, expected_context] : expectations) {
        const EbpfProgramType owner_type = g_ebpf_platform_linux.get_program_type(section, "");
        CAPTURE(id, section);
        // Non-tc __sk_buff program types use the same struct without data_meta; helpers gated on
        // g_sk_buff accept it too.
        const bool same_struct_without_meta =
            expected_context == &g_sk_buff && owner_type.ctx_descriptor == &g_sk_buff_no_meta;
        REQUIRE((owner_type.ctx_descriptor == expected_context || same_struct_without_meta));
        REQUIRE(g_ebpf_platform_linux.is_helper_usable(id, owner_type));
        const EbpfHelperPrototype proto = g_ebpf_platform_linux.get_helper_prototype(id, owner_type);
        REQUIRE(proto.argument_type[0] == EBPF_ARGUMENT_TYPE_PTR_TO_CTX);
        REQUIRE(proto.ctx_descriptor == expected_context);
        // An xdp_md is not the context these helpers dereference.
        REQUIRE_FALSE(g_ebpf_platform_linux.is_helper_usable(id, xdp_type));
    }
}

TEST_CASE("an argument-array context is a trampoline's only where a trampoline runs the program",
          "[platform][tables]") {
    // All of these contexts are arrays of u64, which a program may read and not write.
    const std::vector<std::pair<const char*, const ebpf_ctx_descriptor_t*>> expectations{
        {"fentry/f", &g_tracing_descr},
        {"fentry.s/f", &g_tracing_descr},
        {"fexit/f", &g_tracing_descr},
        {"fexit.s/f", &g_tracing_descr},
        {"fmod_ret/f", &g_tracing_descr},
        {"fmod_ret.s/f", &g_tracing_descr},
        {"lsm/hook", &g_tracing_descr},
        {"lsm.s/hook", &g_tracing_descr},
        {"tp_btf/sched_switch", &g_raw_tracepoint_descr},
        {"tp_btf.s/sched_switch", &g_raw_tracepoint_descr},
        {"raw_tp/sys_enter", &g_raw_tracepoint_descr},
        {"raw_tracepoint/sys_enter", &g_raw_tracepoint_descr},
        {"raw_tp.w/x", &g_raw_tracepoint_descr},
        {"raw_tracepoint.w/x", &g_raw_tracepoint_descr},
        {"iter/task", &g_iter_descr},
        {"iter.s/task", &g_iter_descr},
        {"struct_ops/cong_avoid", &g_struct_ops_descr},
        {"struct_ops.s/cong_avoid", &g_struct_ops_descr},
    };
    for (const auto& [section, descriptor] : expectations) {
        CAPTURE(section);
        const EbpfProgramType type = g_ebpf_platform_linux.get_program_type(section, "");
        REQUIRE(type.ctx_descriptor == descriptor);
        REQUIRE(type.ctx_descriptor->size == (descriptor == &g_iter_descr ? 2 : 12) * 8);
        REQUIRE_FALSE(type.ctx_writable);
        // bpf_get_func_arg, bpf_get_func_ret and bpf_get_func_arg_cnt read the words around the array, where
        // only a trampoline puts the argument count and the traced function's result.
        for (const int32_t id : {183, 184, 185}) {
            CAPTURE(id);
            REQUIRE(g_ebpf_platform_linux.is_helper_usable(id, type) == (descriptor == &g_tracing_descr));
        }
    }
    // The tp_btf and fmod_ret attach types have a row each, and neither limits what the program returns.
    for (const char* section : {"tp_btf/sched_switch", "fmod_ret/f"}) {
        CAPTURE(section);
        const EbpfProgramType type = g_ebpf_platform_linux.get_program_type(section, "");
        REQUIRE(type.name == "tracing");
        REQUIRE_FALSE(type.return_range.has_value());
    }
}

TEST_CASE("get_func_arg is refused where no trampoline bounds the argument index", "[platform][tables]") {
    // bpf_get_func_arg(ctx, 100, &value): the helper compares the index with the word in front of the context
    // and then loads ctx[100]. A tp_btf program runs on the bare u64 args[] of bpf_trace_run<N>().
    const std::vector<std::string> get_func_arg{"r2 = 100", "r3 = r10", "r3 += -8", "call 183", "r0 = 0", "exit"};
    using Catch::Matchers::ContainsSubstring;
    for (const char* section : {"tp_btf/sched_switch", "raw_tp/sys_enter", "raw_tp.w/x", "iter/task",
                                "struct_ops/cong_avoid", "tracepoint/sched/sched_switch"}) {
        CAPTURE(section);
        REQUIRE_THROWS_WITH(verify_lines(section, get_func_arg),
                            ContainsSubstring("helper function is unavailable on this platform"));
    }
    // A trampoline stores the number of arguments there, and the helper refuses a larger index.
    for (const char* section : {"fentry/f", "fexit/f", "fmod_ret/f", "lsm/hook"}) {
        CAPTURE(section);
        REQUIRE_FALSE(verify_lines(section, get_func_arg).has_value());
    }
    // The load that the helper would make, written out, is out of bounds in every one of them.
    const std::vector<std::pair<const char*, int>> context_sizes{
        {"tp_btf/sched_switch", 96}, {"raw_tp/sys_enter", 96}, {"iter/task", 16}, {"fentry/f", 96}};
    for (const auto& [section, size] : context_sizes) {
        CAPTURE(section);
        REQUIRE(verify_lines(section, {"r0 = *(u64 *)(r1 + 800)", "r0 = 0", "exit"}) ==
                "0: Upper bound must be at most " + std::to_string(size) +
                    " (valid_access(r1.offset+800, width=8) for read)");
    }
}

TEST_CASE("context-taking helpers without a descriptor are a closed set", "[platform][tables]") {
    // Helpers that accept the context of several program types (void *ctx or one
    // signature per context) and therefore cannot carry a single ctx_descriptor.
    // A new PTR_TO_CTX prototype must either name its descriptor or be added here
    // deliberately, so that it does not silently become usable from every program type.
    constexpr std::array<int32_t, 13> multi_context_helpers{
        12,  // tail_call
        25,  // perf_event_output
        27,  // get_stackid
        67,  // get_stack
        69,  // fib_lookup
        84,  // sk_lookup_tcp
        85,  // sk_lookup_udp
        99,  // skc_lookup_tcp
        122, // get_netns_cookie
        124, // sk_assign
        163, // check_mtu
        173, // get_func_ip
        174, // get_attach_cookie
    };

    const auto xdp_type = g_ebpf_platform_linux.get_program_type("xdp", "");
    for (int32_t id = 0; id <= 211; ++id) {
        if (!g_ebpf_platform_linux.is_helper_usable(id, xdp_type)) {
            continue;
        }
        const EbpfHelperPrototype proto = g_ebpf_platform_linux.get_helper_prototype(id, xdp_type);
        if (proto.argument_type[0] != EBPF_ARGUMENT_TYPE_PTR_TO_CTX || proto.ctx_descriptor != nullptr) {
            continue;
        }
        CAPTURE(id, proto.name);
        REQUIRE(std::find(multi_context_helpers.begin(), multi_context_helpers.end(), id) !=
                multi_context_helpers.end());
    }
}

TEST_CASE("helper map-type restrictions cover every map the register may refer to", "[platform][tables]") {
    constexpr uint32_t hash_map = 1;     // BPF_MAP_TYPE_HASH
    constexpr uint32_t ringbuf_map = 27; // BPF_MAP_TYPE_RINGBUF
    ProgramInfo info{.platform = &g_ebpf_platform_linux, .type = g_ebpf_platform_linux.get_program_type("xdp", "")};
    info.map_descriptors.get_mutable().push_back({.original_fd = 1, .type = ringbuf_map, .max_entries = 4096});
    info.map_descriptors.get_mutable().push_back({.original_fd = 2, .type = ringbuf_map, .max_entries = 4096});
    // Enough hash maps that the joined fd range [1, 40] is too wide for the analysis to enumerate.
    for (int fd = 3; fd <= 40; fd++) {
        info.map_descriptors.get_mutable().push_back(
            {.original_fd = fd, .type = hash_map, .key_size = 4, .value_size = 4, .max_entries = 1});
    }

    // ringbuf_reserve(r1, 8, 0) where r1 is one map or the other, depending on a runtime value.
    const auto first_error = [&](const int32_t fd, const int32_t other_fd, const int max_map_fd_range = 32) {
        VerifierOptions options{};
        options.runtime.max_map_fd_range = max_map_fd_range;
        InstructionSeq seq;
        const auto add = [&](Instruction ins) {
            seq.emplace_back(Label{gsl::narrow<int>(seq.size())}, std::move(ins), std::nullopt);
        };
        add(Mem{.access = {.width = 4, .basereg = Reg{1}, .offset = 12}, .value = Reg{2}, .is_load = true});
        add(LoadMapFd{.dst = Reg{1}, .mapfd = fd});
        add(Jmp{.cond = Condition{.op = Condition::Op::EQ, .left = Reg{2}, .right = Imm{0}, .is64 = true},
                .target = Label{4}});
        add(LoadMapFd{.dst = Reg{1}, .mapfd = other_fd});
        add(Bin{.op = Bin::Op::MOV, .dst = Reg{2}, .v = Imm{8}, .is64 = true});
        add(Bin{.op = Bin::Op::MOV, .dst = Reg{3}, .v = Imm{0}, .is64 = true});
        add(Call{.func = 131, .kind = CallKind::helper}); // ringbuf_reserve
        add(Bin{.op = Bin::Op::MOV, .dst = Reg{0}, .v = Imm{0}, .is64 = true});
        add(Exit{});
        const auto error = analyze(Program::from_sequence(seq, info, options), options).find_first_error();
        return error ? error->message : std::string{};
    };
    using Catch::Matchers::ContainsSubstring;

    REQUIRE(first_error(1, 1).empty());
    REQUIRE(first_error(1, 2).empty());
    REQUIRE_THAT(first_error(3, 3), ContainsSubstring("map type 1 is not allowed for ringbuf_reserve"));
    REQUIRE_THAT(first_error(1, 3), ContainsSubstring("map type 1 is not allowed for ringbuf_reserve"));
    REQUIRE_THAT(first_error(3, 2), ContainsSubstring("map type 1 is not allowed for ringbuf_reserve"));
    REQUIRE_THAT(first_error(1, 40),
                 ContainsSubstring("map fd range exceeds 32 maps (max_map_fd_range) for ringbuf_reserve"));
    // max_map_fd_range sets how many maps are enumerated: all 40, finding the hash maps among them, or only two.
    REQUIRE_THAT(first_error(1, 40, 40), ContainsSubstring("map type 1 is not allowed for ringbuf_reserve"));
    REQUIRE_THAT(first_error(1, 3, 2),
                 ContainsSubstring("map fd range exceeds 2 maps (max_map_fd_range) for ringbuf_reserve"));
    REQUIRE(first_error(1, 2, 2).empty());
}

TEST_CASE("get_socket_cookie is unavailable where Linux binds the id to a struct sock variant", "[platform][tables]") {
    // bpf_get_socket_ptr_cookie(sk)
    for (const auto* section : {"sk_reuseport/x", "fentry/x", "fexit/x", "iter/x", "tp_btf/x", "lsm/x"}) {
        CAPTURE(section);
        REQUIRE_FALSE(g_ebpf_platform_linux.is_helper_usable(46, g_ebpf_platform_linux.get_program_type(section, "")));
    }
    // The ctx variant.
    for (const auto* section : {"socket", "sockops", "cgroup/connect4", "cgroup/skb"}) {
        CAPTURE(section);
        REQUIRE(g_ebpf_platform_linux.is_helper_usable(46, g_ebpf_platform_linux.get_program_type(section, "")));
    }
}

TEST_CASE("setsockopt and getsockopt are unavailable where Linux binds the ids to a struct sock variant",
          "[platform][tables]") {
    // In these program types the ids are bpf_sk_setsockopt(sk, ...) and bpf_sk_getsockopt(sk, ...), or nothing at
    // all. The prototype rows take the context, the one thing those functions must not be given.
    for (const int32_t id : {49, 57}) {
        CAPTURE(id);
        for (const auto* section :
             {"cgroup/setsockopt", "cgroup/getsockopt", "struct_ops/x", "lsm/x", "lsm.s/x", "iter/tcp", "fentry/x",
              "cgroup/sock_create", "cgroup/post_bind4", "sk_msg", "sk_skb", "socket", "tc", "xdp", "kprobe/x"}) {
            CAPTURE(section);
            REQUIRE_FALSE(
                g_ebpf_platform_linux.is_helper_usable(id, g_ebpf_platform_linux.get_program_type(section, "")));
        }
        // bpf_sock_ops_setsockopt(ctx, ...) and bpf_sock_addr_setsockopt(ctx, ...).
        for (const auto* section : {"sockops", "cgroup/connect4", "cgroup/bind6", "cgroup/sendmsg4"}) {
            CAPTURE(section);
            const EbpfProgramType type = g_ebpf_platform_linux.get_program_type(section, "");
            REQUIRE(g_ebpf_platform_linux.is_helper_usable(id, type));
            REQUIRE(g_ebpf_platform_linux.get_helper_prototype(id, type).argument_type[0] ==
                    EBPF_ARGUMENT_TYPE_PTR_TO_CTX);
        }
    }
}

TEST_CASE("setsockopt on the context of a cgroup/setsockopt program is refused", "[platform][tables]") {
    // bpf_setsockopt(ctx, SOL_SOCKET, SO_MAX_PACING_RATE, &value, 4), with r1 still the context.
    const auto first_error = [](const char* section, const int32_t helper) {
        const ProgramInfo info{.platform = &g_ebpf_platform_linux,
                               .type = g_ebpf_platform_linux.get_program_type(section, "")};
        InstructionSeq seq;
        const auto add = [&](Instruction ins) {
            seq.emplace_back(Label{gsl::narrow<int>(seq.size())}, std::move(ins), std::nullopt);
        };
        add(Mem{.access = {.width = 4, .basereg = Reg{10}, .offset = -4}, .value = Imm{0x41414141}, .is_load = false});
        add(Bin{.op = Bin::Op::MOV, .dst = Reg{2}, .v = Imm{1}, .is64 = true});
        add(Bin{.op = Bin::Op::MOV, .dst = Reg{3}, .v = Imm{47}, .is64 = true});
        add(Bin{.op = Bin::Op::MOV, .dst = Reg{4}, .v = Reg{10}, .is64 = true});
        add(Bin{.op = Bin::Op::ADD, .dst = Reg{4}, .v = Imm{static_cast<uint64_t>(-4)}, .is64 = true});
        add(Bin{.op = Bin::Op::MOV, .dst = Reg{5}, .v = Imm{4}, .is64 = true});
        add(Call{.func = helper, .kind = CallKind::helper});
        add(Bin{.op = Bin::Op::MOV, .dst = Reg{0}, .v = Imm{1}, .is64 = true});
        add(Exit{});
        try {
            const auto error = analyze(Program::from_sequence(seq, info, {}), {}).find_first_error();
            return error ? error->message : std::string{};
        } catch (const std::exception& ex) {
            return std::string{ex.what()};
        }
    };
    using Catch::Matchers::ContainsSubstring;
    for (const int32_t helper : {49, 57}) {
        CAPTURE(helper);
        REQUIRE_THAT(first_error("cgroup/setsockopt", helper),
                     ContainsSubstring("helper function is unavailable on this platform"));
        REQUIRE_THAT(first_error("cgroup/getsockopt", helper),
                     ContainsSubstring("helper function is unavailable on this platform"));
        REQUIRE(first_error("sockops", helper).empty());
        REQUIRE(first_error("cgroup/connect4", helper).empty());
    }
}

TEST_CASE("a helper is usable only in the program types that Linux offers it to", "[platform][tables]") {
    // One section of every program type, and of every attach point that has a row of its own.
    const std::vector<std::string> sections{
        "socket",
        "xdp",
        "cgroup/dev",
        "cgroup/skb",
        "cgroup_skb/egress",
        "cgroup/sock_create",
        "cgroup/post_bind4",
        "kprobe/x",
        "lwt_in",
        "lwt_out",
        "lwt_xmit",
        "lwt_seg6local",
        "perf_event",
        "action",
        "classifier",
        "sk_skb",
        "sockops",
        "tracepoint/x",
        "cgroup/getsockopt",
        "cgroup/setsockopt",
        "sk_msg",
        "raw_tp/x",
        "raw_tp.w/x",
        "cgroup/connect4",
        "cgroup/bind4",
        "cgroup/recvmsg4",
        "lirc_mode2",
        "sk_reuseport/x",
        "flow_dissector",
        "cgroup/sysctl",
        "freplace/x",
        "fentry/x",
        "fmod_ret/x",
        "tp_btf/x",
        "iter/x",
        "struct_ops/x",
        "lsm/x",
        "sk_lookup/x",
        "syscall/x",
        "netfilter/x",
    };
    using Sections = std::set<std::string>;
    const Sections tc{"action", "classifier"};
    const Sections tc_and_lwt_xmit{"action", "classifier", "lwt_xmit"};
    const Sections tc_and_lwt{"action", "classifier", "lwt_in", "lwt_out", "lwt_xmit", "lwt_seg6local"};
    const Sections tracing{"kprobe/x",   "perf_event", "tracepoint/x", "raw_tp/x", "raw_tp.w/x", "fentry/x",
                           "fmod_ret/x", "tp_btf/x",   "iter/x",       "lsm/x",    "syscall/x"};
    // What net/core/filter.c, kernel/trace/bpf_trace.c and kernel/bpf/syscall.c offer each helper to.
    const std::vector<std::pair<int32_t, Sections>> expectations{
        // These recompute the packet pointers in skb->cb, which the hook must own, and may move the packet head.
        {9, {"action", "classifier", "lwt_xmit", "sk_skb"}},                       // skb_store_bytes
        {10, tc_and_lwt_xmit},                                                     // l3_csum_replace
        {11, tc_and_lwt_xmit},                                                     // l4_csum_replace
        {39, {"action", "classifier", "lwt_in", "lwt_out", "lwt_xmit", "sk_skb"}}, // skb_pull_data
        {18, tc},                                                                  // skb_vlan_push
        {19, tc},                                                                  // skb_vlan_pop
        {31, tc},                                                                  // skb_change_proto
        {38, {"action", "classifier", "lwt_xmit", "sk_skb"}},                      // skb_change_tail
        {43, {"action", "classifier", "lwt_xmit", "sk_skb"}},                      // skb_change_head
        {50, {"action", "classifier", "sk_skb"}},                                  // skb_adjust_room
        {13, tc_and_lwt_xmit},                                                     // clone_redirect
        {41, tc_and_lwt_xmit},                                                     // set_hash_invalid
        // These read or replace the route in skb's dst word, which holds a socket in a sockmap hook.
        {20, tc_and_lwt_xmit}, // skb_get_tunnel_key
        {21, tc_and_lwt_xmit}, // skb_set_tunnel_key
        {29, tc_and_lwt_xmit}, // skb_get_tunnel_opt
        {30, tc_and_lwt_xmit}, // skb_set_tunnel_opt
        {24, tc_and_lwt},      // get_route_realm
        {52, {"sk_skb"}},      // sk_redirect_map
        {72, {"sk_skb"}},      // sk_redirect_hash
        {34, tc_and_lwt},      // get_hash_recalc
        // These work on state that one hook sets up.
        {74, {"lwt_seg6local"}},      // lwt_seg6_store_bytes
        {75, {"lwt_seg6local"}},      // lwt_seg6_adjust_srh
        {76, {"lwt_seg6local"}},      // lwt_seg6_action
        {73, {"lwt_in", "lwt_xmit"}}, // lwt_push_encap
        {58, {"kprobe/x"}},           // override_return
        // Helpers that take no context, which no context descriptor confines.
        {51, {"xdp"}},                                     // redirect_map
        {23, {"xdp", "action", "classifier", "lwt_xmit"}}, // redirect
        {152, tc},                                         // redirect_neigh
        {155, tc},                                         // redirect_peer
        {166, {"syscall/x"}},                              // sys_bpf
        {167, {"syscall/x"}},                              // btf_find_by_name_kind
        {168, {"syscall/x"}},                              // sys_close
        {179, {"syscall/x"}},                              // kallsyms_lookup_name
        {4, tracing},                                      // probe_read
        {27, tracing},                                     // get_stackid
    };
    for (const auto& [id, offered] : expectations) {
        for (const std::string& section : sections) {
            CAPTURE(id, section);
            const EbpfProgramType type = g_ebpf_platform_linux.get_program_type(section, "");
            REQUIRE(g_ebpf_platform_linux.is_helper_usable(id, type) == offered.contains(section));
        }
    }
}

TEST_CASE("every program type but lirc_mode2 is offered the helpers of bpf_base_func_proto", "[platform][tables]") {
    for (const char* section : {"socket",
                                "xdp",
                                "cgroup/dev",
                                "cgroup/skb",
                                "cgroup/sock_create",
                                "kprobe/x",
                                "lwt_in",
                                "perf_event",
                                "classifier",
                                "sk_skb",
                                "sockops",
                                "tracepoint/x",
                                "cgroup/getsockopt",
                                "sk_msg",
                                "raw_tp/x",
                                "cgroup/connect4",
                                "sk_reuseport/x",
                                "flow_dissector",
                                "cgroup/sysctl",
                                "freplace/x",
                                "fentry/x",
                                "struct_ops/x",
                                "lsm/x",
                                "sk_lookup/x",
                                "syscall/x",
                                "netfilter/x"}) {
        CAPTURE(section);
        const EbpfProgramType type = g_ebpf_platform_linux.get_program_type(section, "");
        for (const int32_t id : {1, 2, 3, 5, 7, 8, 12, 14, 15, 16, 130, 131, 132}) {
            CAPTURE(id);
            REQUIRE(g_ebpf_platform_linux.is_helper_usable(id, type));
        }
    }
    // lirc_mode2_func_proto() lists what it offers and falls back to nothing.
    const EbpfProgramType lirc = g_ebpf_platform_linux.get_program_type("lirc_mode2", "");
    for (const int32_t id : {1, 2, 3, 5, 6, 7, 12, 77, 78, 92}) {
        CAPTURE(id);
        REQUIRE(g_ebpf_platform_linux.is_helper_usable(id, lirc));
    }
    for (const int32_t id : {8, 14, 15, 16, 130, 131, 132}) {
        CAPTURE(id);
        REQUIRE_FALSE(g_ebpf_platform_linux.is_helper_usable(id, lirc));
    }
}

TEST_CASE("skb_pull_data is refused where the hook does not own skb->cb", "[platform][tables]") {
    // bpf_skb_pull_data(skb, 0) stores the packet pointers into skb->cb. While a socket filter or a cgroup_skb
    // program runs, those bytes belong to the protocol that is receiving the packet.
    const std::vector<std::string> pull_data{"r2 = 0", "call 39", "r0 = 1", "exit"};
    using Catch::Matchers::ContainsSubstring;
    for (const char* section : {"socket", "cgroup/skb", "cgroup_skb/ingress", "cgroup_skb/egress", "flow_dissector"}) {
        CAPTURE(section);
        REQUIRE_THROWS_WITH(verify_lines(section, pull_data),
                            ContainsSubstring("helper function is unavailable on this platform"));
    }
    for (const char* section : {"classifier", "action", "lwt_in", "lwt_out", "lwt_xmit", "sk_skb"}) {
        CAPTURE(section);
        REQUIRE_FALSE(verify_lines(section, pull_data).has_value());
    }
    // An End.BPF program runs with a pointer to the segment routing header kept aside, and the helper may free
    // the packet head that it points into. Linux 6.18 still offers the helper there; later kernels do not.
    REQUIRE_THROWS_WITH(verify_lines("lwt_seg6local", pull_data),
                        ContainsSubstring("helper function is unavailable on this platform"));
}

TEST_CASE("a section that names no program type is offered what some program type is", "[platform][tables]") {
    const EbpfProgramType unknown = g_ebpf_platform_linux.get_program_type("from-netdev", "");
    REQUIRE(unknown.name == linux_unknown_program_type.name);
    // Such sections hold tc programs in the objects of loaders that do not go by section names.
    for (const int32_t id : {1, 9, 23, 26, 39}) {
        CAPTURE(id);
        REQUIRE(g_ebpf_platform_linux.is_helper_usable(id, unknown));
    }
    // An id that stands for functions of different signatures is offered by none of them: which one the
    // program would get depends on the program type.
    for (const int32_t id : {46, 49, 57, 188}) {
        CAPTURE(id);
        REQUIRE_FALSE(g_ebpf_platform_linux.is_helper_usable(id, unknown));
    }
    // The context of the section is an __sk_buff, so a helper for another context stays out of reach.
    REQUIRE_FALSE(g_ebpf_platform_linux.is_helper_usable(44, unknown)); // xdp_adjust_head
    REQUIRE_FALSE(g_ebpf_platform_linux.is_helper_usable(58, unknown)); // override_return
    // Not a helper.
    REQUIRE_FALSE(g_ebpf_platform_linux.is_helper_usable(0, unknown));

    // A program type that the Linux tables do not know is offered nothing.
    EbpfProgramType other = unknown;
    other.name = "no_such_program_type";
    for (int32_t id = 0; id <= 211; ++id) {
        CAPTURE(id);
        REQUIRE_FALSE(g_ebpf_platform_linux.is_helper_usable(id, other));
    }
}

TEST_CASE("new Linux context descriptors keep expected layout constants", "[platform][tables]") {
    REQUIRE(g_sock_addr_descr.size == 72);
    REQUIRE(g_sock_addr_descr.data == -1);
    REQUIRE(g_sock_addr_descr.end == -1);
    REQUIRE(g_sock_addr_descr.meta == -1);

    REQUIRE(g_sockopt_descr.size == 40);
    REQUIRE(g_sockopt_descr.data == -1);
    REQUIRE(g_sockopt_descr.end == -1);
    REQUIRE(g_sockopt_descr.meta == -1);

    REQUIRE(g_sk_lookup_descr.size == 72);
    REQUIRE(g_sk_lookup_descr.data == -1);
    REQUIRE(g_sk_lookup_descr.end == -1);
    REQUIRE(g_sk_lookup_descr.meta == -1);

    REQUIRE(g_sk_reuseport_descr.size == 56);
    REQUIRE(g_sk_reuseport_descr.data == 0);
    REQUIRE(g_sk_reuseport_descr.end == 8);
    REQUIRE(g_sk_reuseport_descr.meta == -1);

    REQUIRE(g_flow_dissector_descr.size == 192);
    REQUIRE(g_flow_dissector_descr.data == 76);
    REQUIRE(g_flow_dissector_descr.end == 80);
    REQUIRE(g_flow_dissector_descr.meta == -1);

    REQUIRE(g_cgroup_sysctl_descr.size == 8);
    REQUIRE(g_cgroup_sysctl_descr.data == -1);
    REQUIRE(g_cgroup_sysctl_descr.end == -1);
    REQUIRE(g_cgroup_sysctl_descr.meta == -1);
}

TEST_CASE("__sk_buff data_meta is a packet pointer for tc programs only", "[platform][tables]") {
    // Store 8 bytes through ctx->data_meta once "data_meta + 8 <= data" holds.
    // Only a program type whose runtime actually computes data_meta may accept this.
    const auto accepts_store_through_data_meta = [](const EbpfProgramType& type) {
        const ProgramInfo info{.platform = &g_ebpf_platform_linux, .type = type};
        InstructionSeq seq;
        const auto add = [&](Instruction ins) {
            seq.emplace_back(Label{gsl::narrow<int>(seq.size())}, std::move(ins), std::nullopt);
        };
        add(Mem{.access = {.width = 4, .basereg = Reg{1}, .offset = 140}, .value = Reg{2}, .is_load = true});
        add(Mem{.access = {.width = 4, .basereg = Reg{1}, .offset = 76}, .value = Reg{3}, .is_load = true});
        add(Bin{.op = Bin::Op::MOV, .dst = Reg{4}, .v = Reg{2}, .is64 = true});
        add(Bin{.op = Bin::Op::ADD, .dst = Reg{4}, .v = Imm{8}, .is64 = true});
        add(Jmp{.cond = Condition{.op = Condition::Op::GT, .left = Reg{4}, .right = Reg{3}, .is64 = true},
                .target = Label{6}});
        add(Mem{.access = {.width = 8, .basereg = Reg{2}, .offset = 0}, .value = Imm{0}, .is_load = false});
        add(Bin{.op = Bin::Op::MOV, .dst = Reg{0}, .v = Imm{0}, .is64 = true});
        add(Exit{});
        return verify(Program::from_sequence(seq, info, {}), {});
    };

    for (const char* section : {"classifier", "action", "tc", "tc/ingress", "tcx/egress"}) {
        const EbpfProgramType type = g_ebpf_platform_linux.get_program_type(section, "");
        CAPTURE(section);
        REQUIRE(type.ctx_descriptor == &g_sk_buff);
        REQUIRE(type.ctx_descriptor->meta == 140);
        REQUIRE(accepts_store_through_data_meta(type));
    }
    const EbpfProgramType lxc_type = g_ebpf_platform_linux.get_program_type("from-container", "cilium/bpf_lxc.o");
    REQUIRE(accepts_store_through_data_meta(lxc_type));

    // Linux rejects data_meta for these; cgroup_skb, sk_skb and socket_filter never even compute it.
    // "unknown" exercises the socket_filter fallback for unrecognized section names.
    for (const char* section : {"socket", "unknown", "cgroup/skb", "sk_skb/stream_verdict", "lwt_in", "lwt_out",
                                "lwt_xmit", "lwt_seg6local"}) {
        const EbpfProgramType type = g_ebpf_platform_linux.get_program_type(section, "");
        CAPTURE(section);
        REQUIRE(type.ctx_descriptor == &g_sk_buff_no_meta);
        REQUIRE(type.ctx_descriptor->size == g_sk_buff.size);
        REQUIRE(type.ctx_descriptor->data == g_sk_buff.data);
        REQUIRE(type.ctx_descriptor->end == g_sk_buff.end);
        REQUIRE(type.ctx_descriptor->meta == -1);
        REQUIRE_FALSE(accepts_store_through_data_meta(type));
    }

    // Dropping data_meta must not take the __sk_buff helpers away.
    for (const char* section : {"classifier", "socket", "cgroup/skb", "sk_skb/stream_verdict", "lwt_in", "lwt_xmit"}) {
        const EbpfProgramType type = g_ebpf_platform_linux.get_program_type(section, "");
        CAPTURE(section);
        REQUIRE(g_ebpf_platform_linux.is_helper_usable(26, type)); // skb_load_bytes
    }
    for (const char* section : {"classifier", "socket", "cgroup/skb", "sk_skb/stream_verdict"}) {
        CAPTURE(section);
        REQUIRE(g_ebpf_platform_linux.is_helper_usable(47, g_ebpf_platform_linux.get_program_type(section, "")));
    }
    REQUIRE_FALSE(g_ebpf_platform_linux.is_helper_usable(26, g_ebpf_platform_linux.get_program_type("xdp", "")));
}

TEST_CASE("linux context sizes do not exceed the context object", "[platform][tables]") {
    // The descriptor size is the upper bound of every context access, so an
    // over-approximation accepts reads and writes past the end of the object.
    struct ContextSizeExpectation {
        const char* section;
        int expected_size;
    };
    const std::array<ContextSizeExpectation, 9> expectations{{
        {"kprobe/test", 168},                         // sizeof(pt_regs) on x86_64
        {"perf_event", 184},                          // sizeof(bpf_perf_event_data) on x86_64
        {"raw_tp/test", 96},                          // u64 args[MAX_BPF_FUNC_ARGS]
        {"raw_tp.w/test", 96},                        // u64 args[MAX_BPF_FUNC_ARGS]
        {"tracepoint/syscalls/sys_enter_getpid", 64}, // sizeof(syscall_tp_t) of perf_call_bpf_enter()
        {"tracepoint/syscalls/sys_exit_getpid", 24},  // sizeof(syscall_tp_t) of perf_call_bpf_exit()
        {"iter/task", 16},                            // sizeof(bpf_iter__task)
        {"iter/tcp", 24},                             // sizeof(bpf_iter__tcp)
        {"iter/udp", 32},                             // sizeof(bpf_iter__udp)
    }};

    for (const auto& [section, expected_size] : expectations) {
        const ProgramInfo info{.platform = &g_ebpf_platform_linux,
                               .type = g_ebpf_platform_linux.get_program_type(section, "")};
        const auto load_u64_passes = [&](const int offset) {
            const InstructionSeq seq{
                {Label{0},
                 Mem{.access = {.width = 8, .basereg = Reg{1}, .offset = offset}, .value = Reg{0}, .is_load = true},
                 std::nullopt},
                {Label{1}, Bin{.op = Bin::Op::MOV, .dst = Reg{0}, .v = Imm{0}, .is64 = true}, std::nullopt},
                {Label{2}, Exit{}, std::nullopt},
            };
            return verify(Program::from_sequence(seq, info, {}), {});
        };
        CAPTURE(section);
        REQUIRE(info.type.ctx_descriptor->size == expected_size);
        REQUIRE(load_u64_passes(expected_size - 8));
        REQUIRE_FALSE(load_u64_passes(expected_size - 7));
        REQUIRE_FALSE(load_u64_passes(expected_size));
    }
}
