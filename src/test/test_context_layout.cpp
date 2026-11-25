// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT

#include <set>
#include <string>
#include <vector>

#include <catch2/catch_all.hpp>

#include "linux/linux_platform.hpp"
#include "platform.hpp"
#include "test/parse.hpp"
#include "verifier.hpp"

using namespace prevail;

namespace {

/// Whether the program `lines; r0 = result; exit` of the given section passes on `platform`.
bool accepts_context_program(const ebpf_platform_t& platform, std::vector<std::string> lines,
                             const std::string& section, const int result = 0) {
    lines.emplace_back("r0 = " + std::to_string(result));
    lines.emplace_back("exit");
    const ProgramInfo info{.platform = &platform, .type = platform.get_program_type(section, "")};
    InstructionSeq instructions;
    for (size_t i = 0; i < lines.size(); ++i) {
        instructions.emplace_back(Label{static_cast<int>(i)}, parse_instruction(lines[i], {}, info.type), std::nullopt);
    }
    return !analyze({Program::from_sequence(instructions, info, {}), {}}).failed;
}

} // namespace

// Linux runs a load from the perf_event context as a load from the object behind the field at its offset:
// a whole word of the interrupted pt_regs, or sample_period or addr, which it loads whole and then narrows
// (pe_prog_is_valid_access, pe_prog_convert_ctx_access). A narrower or unaligned load of a pt_regs word is
// therefore not the load that executes, and its result is not bounded by its own width.
TEST_CASE("Linux perf_event context admits only the accesses of its fields", "[context][platform]") {
    const auto accepts = [](const std::string& access) {
        return accepts_context_program(g_ebpf_platform_linux, {access}, "perf_event");
    };
    SECTION("whole words of pt_regs") {
        CHECK(accepts("r3 = *(u64 *)(r1 + 0)"));
        CHECK(accepts("r3 = *(u64 *)(r1 + 8)"));
        CHECK(accepts("r3 = *(u64 *)(r1 + 160)"));
    }
    SECTION("parts of a pt_regs word") {
        CHECK_FALSE(accepts("r3 = *(u8 *)(r1 + 0)"));
        CHECK_FALSE(accepts("r3 = *(u16 *)(r1 + 8)"));
        CHECK_FALSE(accepts("r3 = *(u32 *)(r1 + 16)"));
        CHECK_FALSE(accepts("r3 = *(u32 *)(r1 + 164)"));
        CHECK_FALSE(accepts("r3 = *(u64 *)(r1 + 4)"));
    }
    SECTION("sample_period and addr, whole or narrowed") {
        CHECK(accepts("r3 = *(u64 *)(r1 + 168)"));
        CHECK(accepts("r3 = *(u32 *)(r1 + 172)"));
        CHECK(accepts("r3 = *(u16 *)(r1 + 176)"));
        CHECK(accepts("r3 = *(u8 *)(r1 + 183)"));
    }
    SECTION("unaligned, straddling and out of bounds") {
        CHECK_FALSE(accepts("r3 = *(u32 *)(r1 + 170)"));
        CHECK_FALSE(accepts("r3 = *(u64 *)(r1 + 172)"));
        CHECK_FALSE(accepts("r3 = *(u64 *)(r1 + 184)"));
    }
    SECTION("stores") { CHECK_FALSE(accepts("*(u64 *)(r1 + 168) = 0")); }
    // A program type without a layout keeps treating its context as memory of the descriptor's size.
    SECTION("a context without a layout") {
        CHECK(accepts_context_program(g_ebpf_platform_linux, {"r3 = *(u8 *)(r1 + 1)"}, "kprobe/x"));
    }
}

namespace {

/// Whether a program of the given section that makes one context access passes on Linux.
/// It returns 1, which every program type lets a program return.
bool accepts(const std::string& section, const std::string& access) {
    return accepts_context_program(g_ebpf_platform_linux, {"r2 = 0", access}, section, 1);
}

std::string store(const int width, const int offset) {
    return "*(u" + std::to_string(width * 8) + " *)(r1 + " + std::to_string(offset) + ") = r2";
}

std::string store_imm(const int width, const int offset) {
    return "*(u" + std::to_string(width * 8) + " *)(r1 + " + std::to_string(offset) + ") = 0";
}

std::string load(const int width, const int offset) {
    return "r3 = *(u" + std::to_string(width * 8) + " *)(r1 + " + std::to_string(offset) + ")";
}

/// Whether a store of `width` bytes at `offset` passes, which must not depend on whether it stores a register
/// or an immediate.
bool accepts_store(const std::string& section, const int width, const int offset) {
    const bool reg = accepts(section, store(width, offset));
    const bool imm = accepts(section, store_imm(width, offset));
    REQUIRE(reg == imm);
    return reg;
}

bool accepts_load(const std::string& section, const int width, const int offset) {
    return accepts(section, load(width, offset));
}

// Sections of the program types whose context is a struct __sk_buff, and one whose name tells no program type.
const std::vector<std::string> sk_buff_sections{
    "socket/s", "classifier/c", "action/a", "cgroup/skb",    "cgroup_skb/egress",
    "lwt_in",   "lwt_out",      "lwt_xmit", "lwt_seg6local", "sk_skb/stream_parser",
    "2/7",
};

bool is_one_of(const std::string& section, const std::set<std::string>& sections) { return sections.contains(section); }

const std::set<std::string> tc_sections{"classifier/c", "action/a"};
const std::set<std::string> cgroup_skb_sections{"cgroup/skb", "cgroup_skb/egress"};
const std::set<std::string> lwt_sections{"lwt_in", "lwt_out", "lwt_xmit", "lwt_seg6local"};
const std::string unknown_section = "2/7";

} // namespace

// Linux does not run a store to a context field as written either. Where the program type may store to the
// field, the store is rewritten into one to the kernel object behind it. Where it may not, there is nothing to
// rewrite it into: bpf_convert_ctx_access() has only the load form for such a field, which would run with the
// operands of the store, loading through the stored value into the context register (ANT-2026-SU06JH96). So a
// store must be one that the is_valid_access() of the program type admits.
TEST_CASE("Linux __sk_buff contexts admit the stores of their program type", "[context][platform]") {
    // Each field that some program type may store to, with the sections that may.
    const struct {
        const char* name;
        int offset;
        int width;
        std::set<std::string> writable_in;
    } fields[] = {
        {"mark",
         8,
         4,
         {"classifier/c", "action/a", "cgroup/skb", "cgroup_skb/egress", "lwt_in", "lwt_out", "lwt_xmit",
          "lwt_seg6local", unknown_section}},
        {"queue_mapping", 12, 4, {"classifier/c", "action/a", unknown_section}},
        {"priority",
         32,
         4,
         {"classifier/c", "action/a", "cgroup/skb", "cgroup_skb/egress", "lwt_in", "lwt_out", "lwt_xmit",
          "lwt_seg6local", "sk_skb/stream_parser", unknown_section}},
        {"tc_index", 44, 4, {"classifier/c", "action/a", "sk_skb/stream_parser", unknown_section}},
        {"cb",
         48,
         4,
         {"socket/s", "classifier/c", "action/a", "cgroup/skb", "cgroup_skb/egress", "lwt_in", "lwt_out", "lwt_xmit",
          "lwt_seg6local", unknown_section}},
        {"tc_classid", 72, 4, {"classifier/c", "action/a", unknown_section}},
        // Linux also lets a cgroup_skb program store to tstamp if its loader has CAP_BPF, which is not known.
        {"tstamp", 152, 8, {"classifier/c", "action/a", unknown_section}},
    };
    for (const std::string& section : sk_buff_sections) {
        CAPTURE(section);
        for (const auto& field : fields) {
            CAPTURE(field.name);
            CHECK(accepts_store(section, field.width, field.offset) == field.writable_in.contains(section));
        }
        // No program type may store to these: len, protocol, hash, napi_id, gso_segs, sk, hwtstamp.
        for (const int offset : {0, 16, 68, 84, 164}) {
            CAPTURE(offset);
            CHECK_FALSE(accepts_store(section, 4, offset));
        }
        CHECK_FALSE(accepts_store(section, 8, 168));
        CHECK_FALSE(accepts_store(section, 8, 184));
    }
}

TEST_CASE("Linux __sk_buff stores have the width of the field", "[context][platform]") {
    const std::string section = "classifier/c";
    // A field that admits narrow loads still admits only a store of all of it.
    CHECK(accepts_load(section, 1, 8));
    CHECK(accepts_load(section, 2, 10));
    CHECK_FALSE(accepts_store(section, 1, 8));
    CHECK_FALSE(accepts_store(section, 2, 8));
    CHECK_FALSE(accepts_store(section, 8, 8));
    CHECK_FALSE(accepts_store(section, 4, 152));
    // The scratch space is memory: any aligned store that lies within its 20 bytes.
    CHECK(accepts_store(section, 1, 51));
    CHECK(accepts_store(section, 2, 50));
    CHECK(accepts_store(section, 4, 64));
    CHECK(accepts_store(section, 8, 48));
    CHECK(accepts_store(section, 8, 56));
    CHECK_FALSE(accepts_store(section, 8, 64));
    CHECK_FALSE(accepts_store(section, 2, 49));
    // An unaligned store at its last byte would run on into the saved data_meta pointer.
    CHECK_FALSE(accepts_store(section, 8, 67));
}

TEST_CASE("Linux __sk_buff contexts admit the loads of their program type", "[context][platform]") {
    for (const std::string& section : sk_buff_sections) {
        if (section == unknown_section) {
            continue;
        }
        CAPTURE(section);
        const bool tc = is_one_of(section, tc_sections);
        const bool cgroup_skb = is_one_of(section, cgroup_skb_sections);
        const bool lwt = is_one_of(section, lwt_sections);
        const bool sk_skb = section == "sk_skb/stream_parser";
        const bool socket = section == "socket/s";

        // Fields that every one of them sees, narrowed as the program likes.
        CHECK(accepts_load(section, 4, 0));
        CHECK(accepts_load(section, 2, 2));
        CHECK(accepts_load(section, 1, 3));
        CHECK_FALSE(accepts_load(section, 8, 0));
        CHECK_FALSE(accepts_load(section, 2, 1));
        CHECK(accepts_load(section, 8, 48));
        CHECK(accepts_load(section, 8, 168));
        CHECK_FALSE(accepts_load(section, 4, 168));
        CHECK_FALSE(accepts_load(section, 4, 172));

        // mark is not a field of an sk_skb program.
        CHECK(accepts_load(section, 4, 8) == !sk_skb);
        // tc_classid and wire_len lie in the part of skb->cb that only tc owns.
        CHECK(accepts_load(section, 4, 72) == tc);
        CHECK(accepts_load(section, 4, 160) == tc);
        // The packet pointers, read whole.
        CHECK(accepts_load(section, 4, 76) == !socket);
        CHECK(accepts_load(section, 4, 80) == !socket);
        CHECK_FALSE(accepts_load(section, 2, 76));
        CHECK_FALSE(accepts_load(section, 1, 80));
        CHECK(accepts_load(section, 4, 140) == tc);
        // The socket fields, family to local_port: the addresses are read whole, the others narrowed.
        const bool socket_fields = cgroup_skb || sk_skb;
        CHECK(accepts_load(section, 4, 88) == socket_fields);
        CHECK(accepts_load(section, 1, 88) == socket_fields);
        CHECK(accepts_load(section, 4, 92) == socket_fields);
        CHECK(accepts_load(section, 4, 112) == socket_fields);
        CHECK(accepts_load(section, 4, 128) == socket_fields);
        CHECK(accepts_load(section, 2, 136) == socket_fields);
        CHECK_FALSE(accepts_load(section, 2, 92));
        CHECK_FALSE(accepts_load(section, 1, 100));
        CHECK_FALSE(accepts_load(section, 8, 104));
        // flow_keys belongs to flow_dissector.
        CHECK_FALSE(accepts_load(section, 8, 144));
        // The timestamps, read whole.
        CHECK(accepts_load(section, 8, 152) == (tc || cgroup_skb));
        CHECK(accepts_load(section, 8, 184) == !(socket || lwt || sk_skb));
        CHECK_FALSE(accepts_load(section, 4, 152));
        CHECK_FALSE(accepts_load(section, 4, 184));
        // tstamp_type is one byte, for tc, and the padding after it is nobody's.
        CHECK(accepts_load(section, 1, 180) == tc);
        CHECK_FALSE(accepts_load(section, 1, 181));
        CHECK_FALSE(accepts_load(section, 2, 180));
        CHECK_FALSE(accepts_load(section, 4, 180));
    }
}

// A socket pointer is accessed by the fields of bpf_sock, as a context of that struct is. Linux matches
// family, state and some others by their offset alone (bpf_sock_is_valid_access()), so it narrows a load of
// one of them at its first byte only.
TEST_CASE("Linux socket pointer admits a narrow load at the start of a field only", "[context][platform]") {
    const auto accepts_socket_load = [](const std::string& load) {
        // bpf_skc_lookup_tcp(ctx, &tuple, sizeof(tuple), netns, flags), then the load through its result.
        return accepts_context_program(g_ebpf_platform_linux,
                                       {"*(u64 *)(r10 - 16) = 0", "*(u64 *)(r10 - 8) = 0", "r2 = r10", "r2 += -16",
                                        "r3 = 12", "r4 = 0", "r5 = 0", "call 99", "assume r0 != 0", load},
                                       "classifier");
    };
    CHECK(accepts_socket_load("r1 = *(u32 *)(r0 + 4)")); // family
    CHECK(accepts_socket_load("r1 = *(u16 *)(r0 + 4)"));
    CHECK(accepts_socket_load("r1 = *(u8 *)(r0 + 4)"));
    CHECK(accepts_socket_load("r1 = *(u8 *)(r0 + 72)")); // state
    CHECK_FALSE(accepts_socket_load("r1 = *(u16 *)(r0 + 6)"));
    CHECK_FALSE(accepts_socket_load("r1 = *(u8 *)(r0 + 5)"));
}

TEST_CASE("Linux cgroup_sock context admits what a socket being created has", "[context][platform]") {
    for (const std::string section : {"cgroup/sock", "cgroup/sock_create", "cgroup/sock_release"}) {
        CAPTURE(section);
        // bound_dev_if, mark and priority may be set, whole.
        for (const int offset : {0, 16, 20}) {
            CAPTURE(offset);
            CHECK(accepts_store(section, 4, offset));
            CHECK(accepts_load(section, 4, offset));
            CHECK_FALSE(accepts_store(section, 2, offset));
            CHECK_FALSE(accepts_load(section, 2, offset));
        }
        // family, type, protocol, state and rx_queue_mapping are read only, narrowed at their start.
        for (const int offset : {4, 8, 12, 72, 76}) {
            CAPTURE(offset);
            CHECK_FALSE(accepts_store(section, 4, offset));
            CHECK(accepts_load(section, 4, offset));
            CHECK(accepts_load(section, 2, offset));
            CHECK(accepts_load(section, 1, offset));
            CHECK_FALSE(accepts_load(section, 2, offset + 2));
            CHECK_FALSE(accepts_load(section, 1, offset + 1));
        }
        // The destination address is read only too, and narrowed anywhere within a word.
        for (const int offset : {52, 56, 68}) {
            CAPTURE(offset);
            CHECK_FALSE(accepts_store(section, 4, offset));
            CHECK(accepts_load(section, 4, offset));
            CHECK(accepts_load(section, 2, offset + 2));
            CHECK(accepts_load(section, 1, offset + 3));
        }
        // The source address and port exist once the socket is bound: they are for the post_bind hooks.
        for (const int offset : {24, 28, 40, 44}) {
            CAPTURE(offset);
            CHECK_FALSE(accepts_load(section, 4, offset));
            CHECK_FALSE(accepts_store(section, 4, offset));
        }
        // dst_port is 16 bits that may also be read as 32, and the padding after it is not a field.
        CHECK(accepts_load(section, 2, 48));
        CHECK(accepts_load(section, 4, 48));
        CHECK(accepts_load(section, 1, 49));
        CHECK_FALSE(accepts_load(section, 2, 50));
        CHECK_FALSE(accepts_load(section, 1, 51));
        CHECK_FALSE(accepts_store(section, 2, 48));
    }
}

TEST_CASE("Linux cgroup_sock_addr context admits the addresses of the hook", "[context][platform]") {
    constexpr int user_family = 0, user_ip4 = 4, user_ip6 = 8, user_port = 24, family = 28, type = 32, protocol = 36;
    constexpr int msg_src_ip4 = 40, msg_src_ip6 = 44, sk = 64;
    const struct {
        const char* section;
        bool ip4;
        bool ip6;
        bool msg_ip4;
        bool msg_ip6;
    } hooks[] = {
        {"cgroup/connect4", true, false, false, false},
        {"cgroup/connect6", false, true, false, false},
        {"cgroup/connect_unix", false, false, false, false},
        {"cgroup/sendmsg4", true, false, true, false},
        {"cgroup/sendmsg6", false, true, false, true},
        {"cgroup/sendmsg_unix", false, false, false, false},
        {"cgroup/bind4", true, false, false, false},
        {"cgroup/bind6", false, true, false, false},
        {"cgroup/recvmsg4", true, false, false, false},
        {"cgroup/recvmsg6", false, true, false, false},
        {"cgroup/recvmsg_unix", false, false, false, false},
        {"cgroup/getpeername4", true, false, false, false},
        {"cgroup/getpeername6", false, true, false, false},
        {"cgroup/getpeername_unix", false, false, false, false},
        {"cgroup/getsockname4", true, false, false, false},
        {"cgroup/getsockname6", false, true, false, false},
        {"cgroup/getsockname_unix", false, false, false, false},
    };
    for (const auto& hook : hooks) {
        const std::string section = hook.section;
        CAPTURE(section);
        // What describes the socket is read whole and never written.
        for (const int offset : {user_family, family, type, protocol}) {
            CAPTURE(offset);
            CHECK(accepts_load(section, 4, offset));
            CHECK_FALSE(accepts_load(section, 2, offset));
            CHECK_FALSE(accepts_store(section, 4, offset));
        }
        CHECK(accepts_load(section, 8, sk));
        CHECK_FALSE(accepts_load(section, 4, sk));
        CHECK_FALSE(accepts_store(section, 8, sk));
        // The port may be rewritten by every hook.
        CHECK(accepts_store(section, 4, user_port));
        CHECK(accepts_load(section, 2, user_port));
        CHECK_FALSE(accepts_store(section, 2, user_port));
        // An address is that of the hook's family, read narrowed and written whole.
        CHECK(accepts_load(section, 4, user_ip4) == hook.ip4);
        CHECK(accepts_load(section, 1, user_ip4 + 3) == hook.ip4);
        CHECK(accepts_store(section, 4, user_ip4) == hook.ip4);
        CHECK_FALSE(accepts_store(section, 2, user_ip4));
        for (const int word : {0, 4, 8, 12}) {
            CAPTURE(word);
            CHECK(accepts_load(section, 4, user_ip6 + word) == hook.ip6);
            CHECK(accepts_load(section, 2, user_ip6 + word + 2) == hook.ip6);
            CHECK(accepts_store(section, 4, user_ip6 + word) == hook.ip6);
            CHECK_FALSE(accepts_store(section, 2, user_ip6 + word));
            CHECK(accepts_load(section, 4, msg_src_ip6 + word) == hook.msg_ip6);
            CHECK(accepts_store(section, 4, msg_src_ip6 + word) == hook.msg_ip6);
            CHECK_FALSE(accepts_store(section, 1, msg_src_ip6 + word));
        }
        // The source address of a message exists only while one is being sent.
        CHECK(accepts_load(section, 4, msg_src_ip4) == hook.msg_ip4);
        CHECK(accepts_store(section, 4, msg_src_ip4) == hook.msg_ip4);
        // An IPv6 address is also accessed eight bytes at a time, where that is aligned.
        CHECK(accepts_load(section, 8, user_ip6) == hook.ip6);
        CHECK(accepts_store(section, 8, user_ip6) == hook.ip6);
        CHECK(accepts_store(section, 8, user_ip6 + 8) == hook.ip6);
        CHECK(accepts_load(section, 8, msg_src_ip6 + 4) == hook.msg_ip6);
        CHECK(accepts_store(section, 8, msg_src_ip6 + 4) == hook.msg_ip6);
        CHECK_FALSE(accepts_store(section, 8, user_port));
        CHECK_FALSE(accepts_store(section, 8, msg_src_ip6 + 12));
        CHECK_FALSE(accepts_load(section, 8, user_family));
    }
}

TEST_CASE("Linux sock_ops context admits stores to reply and sk_txhash only", "[context][platform]") {
    const std::string section = "sockops";
    constexpr int reply = 4, sk_txhash = 164, bytes_received = 168, bytes_acked = 176, sk = 184;
    constexpr int skb_data = 192, skb_data_end = 200, skb_len = 208, skb_tcp_flags = 212, skb_hwtstamp = 216;
    CHECK(accepts_store(section, 4, reply));
    CHECK(accepts_store(section, 4, sk_txhash));
    CHECK_FALSE(accepts_store(section, 2, reply));
    CHECK_FALSE(accepts_store(section, 8, reply));
    // op, the rest of replylong, family, snd_cwnd, sacked_out and what follows sk_txhash.
    for (const int offset : {0, 8, 12, 16, 20, 76, 160, skb_len, skb_tcp_flags}) {
        CAPTURE(offset);
        CHECK_FALSE(accepts_store(section, 4, offset));
    }
    for (const int offset : {bytes_received, bytes_acked, sk, skb_data, skb_data_end, skb_hwtstamp}) {
        CAPTURE(offset);
        CHECK_FALSE(accepts_store(section, 8, offset));
        CHECK(accepts_load(section, 8, offset));
        CHECK_FALSE(accepts_load(section, 4, offset));
    }
    // Every other field is a word that is loaded whole, but for skb_tcp_flags.
    for (int offset = 0; offset < bytes_received; offset += 4) {
        CAPTURE(offset);
        CHECK(accepts_load(section, 4, offset));
        CHECK_FALSE(accepts_load(section, 2, offset));
        CHECK_FALSE(accepts_load(section, 1, offset));
    }
    CHECK_FALSE(accepts_load(section, 8, 0));
    CHECK(accepts_load(section, 4, skb_len));
    CHECK_FALSE(accepts_load(section, 2, skb_len));
    CHECK(accepts_load(section, 4, skb_tcp_flags));
    CHECK(accepts_load(section, 2, skb_tcp_flags));
    CHECK(accepts_load(section, 1, skb_tcp_flags));
    CHECK_FALSE(accepts_load(section, 2, skb_tcp_flags + 2));
    CHECK_FALSE(accepts_load(section, 1, skb_tcp_flags + 1));
}

TEST_CASE("Linux cgroup_sockopt context admits the stores of the hook", "[context][platform]") {
    constexpr int sk = 0, optval = 8, optval_end = 16, level = 24, optname = 28, optlen = 32, retval = 36;
    for (const bool get : {true, false}) {
        const std::string section = get ? "cgroup/getsockopt" : "cgroup/setsockopt";
        CAPTURE(section);
        // A setsockopt hook may redirect the call to another option; a getsockopt hook may replace its result.
        CHECK(accepts_store(section, 4, level) == !get);
        CHECK(accepts_store(section, 4, optname) == !get);
        CHECK(accepts_store(section, 4, optlen));
        CHECK(accepts_store(section, 4, retval) == get);
        // There is no result before the call.
        CHECK(accepts_load(section, 4, retval) == get);
        for (const int offset : {level, optname, optlen}) {
            CAPTURE(offset);
            CHECK(accepts_load(section, 4, offset));
            CHECK_FALSE(accepts_load(section, 2, offset));
            CHECK_FALSE(accepts_store(section, 2, offset));
        }
        for (const int offset : {sk, optval, optval_end}) {
            CAPTURE(offset);
            CHECK(accepts_load(section, 8, offset));
            CHECK_FALSE(accepts_load(section, 4, offset));
            CHECK_FALSE(accepts_store(section, 8, offset));
        }
    }
}

TEST_CASE("Linux cgroup_sysctl context admits a store to file_pos only", "[context][platform]") {
    const std::string section = "cgroup/sysctl";
    constexpr int write = 0, file_pos = 4;
    CHECK(accepts_store(section, 4, file_pos));
    CHECK_FALSE(accepts_store(section, 2, file_pos));
    CHECK_FALSE(accepts_store(section, 4, write));
    CHECK_FALSE(accepts_store(section, 8, write));
    for (const int offset : {write, file_pos}) {
        CAPTURE(offset);
        CHECK(accepts_load(section, 4, offset));
        CHECK(accepts_load(section, 2, offset + 2));
        CHECK(accepts_load(section, 1, offset + 1));
    }
    // Eight bytes at the start would be the 4-byte field and half of the pointer next to it in the kernel.
    CHECK_FALSE(accepts_load(section, 8, write));
}

// The program of the report: the store to __sk_buff.sk would run as `r1 = *(u64 *)(r0 + 24)`, a load through
// r0 into the context register, and the store to mark that follows would then go through whatever it loaded.
TEST_CASE("Store to a context field that has no store form is rejected", "[context][platform]") {
    const std::vector<std::string> program{
        "r2 = 0x414141410000 ll", "*(u64 *)(r10 - 8) = r2",    "r0 = r10", "r0 += -32",
        "*(u64 *)(r1 + 168) = 0", "*(u32 *)(r1 + 8) = 0x1337",
    };
    CHECK_FALSE(accepts_context_program(g_ebpf_platform_linux, program, "classifier/write_anywhere"));
    // The store to mark on its own is an ordinary one.
    CHECK(accepts_context_program(g_ebpf_platform_linux, {"*(u32 *)(r1 + 8) = 0x1337"}, "classifier/store_mark"));

    // A store to a field that the program type may only read, in each kind of context.
    const struct {
        const char* section;
        int offset;
        int width;
    } stores[] = {
        {"classifier/c", 0, 4},         // __sk_buff.len
        {"action/a", 0, 4},             //
        {"socket/s", 0, 4},             //
        {"lwt_in/l", 0, 4},             //
        {"lwt_out/l", 0, 4},            //
        {"lwt_xmit/l", 0, 4},           //
        {"lwt_seg6local/l", 0, 4},      //
        {"sk_skb/stream_parser", 0, 4}, //
        {"unrecognized", 0, 4},         //
        {"cgroup/skb/c", 68, 4},        // __sk_buff.hash
        {"cgroup/sock_create", 4, 4},   // bpf_sock.family
        {"sockops", 20, 4},             // bpf_sock_ops.family
        {"cgroup/connect4", 28, 4},     // bpf_sock_addr.family
        {"cgroup/getsockopt", 0, 8},    // bpf_sockopt.sk
        {"cgroup/sysctl", 0, 4},        // bpf_sysctl.write
    };
    for (const auto& [section, offset, width] : stores) {
        CAPTURE(section);
        CHECK(accepts_load(section, width, offset));
        CHECK_FALSE(accepts_store(section, width, offset));
    }
}

// A section whose name names no program type holds a program of unknown type, checked on an __sk_buff. Its stores
// are held to what some __sk_buff program type may store; its loads are not held to any program type's fields.
TEST_CASE("Linux program in an unrecognized section may store what some __sk_buff program may", "[context][platform]") {
    for (const std::string section : {"2/7", "unrecognized", ".text"}) {
        CAPTURE(section);
        CHECK(g_ebpf_platform_linux.get_program_type(section, "").name == linux_unknown_program_type.name);
        CHECK(accepts_store(section, 4, 44));
        CHECK(accepts_store(section, 8, 152));
        CHECK_FALSE(accepts_store(section, 4, 0));
        CHECK_FALSE(accepts_store(section, 8, 168));
        CHECK_FALSE(accepts_store(section, 2, 44));
        CHECK(accepts_load(section, 8, 112));
        CHECK(accepts_load(section, 4, 140));
        CHECK_FALSE(accepts_load(section, 4, 2));
    }
}

// A context that is a buffer of the caller's, which Linux does not rewrite accesses to, has no layout.
TEST_CASE("Linux syscall context is plain memory", "[context][platform]") {
    CHECK(accepts_store("syscall/s", 8, 0));
    CHECK(accepts_store("syscall/s", 1, 13));
    CHECK(accepts_load("syscall/s", 2, 6));
}

// select_fields() derives the table of one program type from the table of a structure.
namespace {
constexpr std::array test_fields{exact_field(0, 4), narrow_field(4, 4), array_of(exact_field(8, 4), 2)};
constexpr auto selected = select_fields(test_fields, {{8, 16}}, {4});
static_assert(selected[0].span == 4 && selected[0].permission == EbpfStructFieldPermission::read_only);
static_assert(selected[1].permission == EbpfStructFieldPermission::read_write);
static_assert(selected[2].span == 0);
static_assert(join_fields(selected, std::array{exact_field(16, 8)}).size() == 4);
} // namespace
