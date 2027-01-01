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
}

namespace {

/// Whether a program of the given section that makes one context access passes on Linux.
/// It returns 1, which every program type lets a program return but those that must return 0.
bool accepts(const std::string& section, const std::string& access) {
    const bool returns_zero = section.starts_with("fentry") || section.starts_with("fexit");
    return accepts_context_program(g_ebpf_platform_linux, {"r2 = 0", access}, section, returns_zero ? 0 : 1);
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

/// Whether a load of `width` bytes at `offset` that sign-extends its result passes.
bool accepts_signed_load(const std::string& section, const int width, const int offset) {
    return accepts(section, "r3 = *(s" + std::to_string(width * 8) + " *)(r1 + " + std::to_string(offset) + ")");
}

/// The loads that a section admits, among every load of 1, 2, 4 or 8 bytes at an offset in [0, size + 8).
std::set<std::pair<int, int>> admitted_loads(const std::string& section, const int size) {
    std::set<std::pair<int, int>> result;
    for (int offset = 0; offset < size + 8; ++offset) {
        for (const int width : {1, 2, 4, 8}) {
            if (accepts_load(section, width, offset)) {
                result.emplace(offset, width);
            }
        }
    }
    return result;
}

/// Every aligned load of 1, 2, 4 or 8 bytes that lies within [begin, end).
std::set<std::pair<int, int>> aligned_loads(const int begin, const int end, const int max_width = 8) {
    std::set<std::pair<int, int>> result;
    for (int offset = begin; offset < end; ++offset) {
        for (const int width : {1, 2, 4, 8}) {
            if (width <= max_width && offset % width == 0 && offset + width <= end) {
                result.emplace(offset, width);
            }
        }
    }
    return result;
}

/// The union of sets of loads.
std::set<std::pair<int, int>> all_of(const std::initializer_list<std::set<std::pair<int, int>>> sets) {
    std::set<std::pair<int, int>> result;
    for (const auto& set : sets) {
        result.insert(set.begin(), set.end());
    }
    return result;
}

/// The loads of exactly `width` bytes at each of `offsets`.
std::set<std::pair<int, int>> whole(const int width, const std::initializer_list<int> offsets) {
    std::set<std::pair<int, int>> result;
    for (const int offset : offsets) {
        result.emplace(offset, width);
    }
    return result;
}

/// No store of 1, 2, 4 or 8 bytes at the start of a word in [0, size) passes.
bool admits_no_store(const std::string& section, const int size) {
    for (int offset = 0; offset < size; offset += 4) {
        for (const int width : {1, 2, 4, 8}) {
            if (accepts(section, store(width, offset))) {
                return false;
            }
        }
    }
    return !accepts(section, store_imm(4, 0)) && !accepts(section, store_imm(8, 0));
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
        // remote_port is read whole or by the byte: a 2-byte load may yield the port shifted left by 16.
        CHECK(accepts_load(section, 4, 132) == socket_fields);
        CHECK(accepts_load(section, 1, 135) == socket_fields);
        CHECK_FALSE(accepts_load(section, 2, 132));
        CHECK_FALSE(accepts_load(section, 2, 134));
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

namespace {

/// Whether a program passes that makes one access through the non-null result r0 of a helper that returns a socket:
/// a lookup, or, called with the result of bpf_skc_lookup_tcp, another helper.
bool accepts_socket_access(const int helper, const std::string& access) {
    const bool is_lookup = helper == 84 || helper == 85 || helper == 99;
    std::vector<std::string> lines{
        "*(u64 *)(r10 - 16) = 0",
        "*(u64 *)(r10 - 8) = 0",
        "r2 = r10",
        "r2 += -16",
        "r3 = 12",
        "r4 = 0",
        "r5 = 0",
        "call " + std::to_string(is_lookup ? helper : 99),
        "assume r0 != 0",
    };
    if (!is_lookup) {
        lines.insert(lines.end(), {"r1 = r0", "call " + std::to_string(helper), "assume r0 != 0"});
    }
    lines.push_back(access);
    return accepts_context_program(g_ebpf_platform_linux, lines, "classifier");
}

/// The loads that the result of a helper admits, among every load of 1, 2, 4 or 8 bytes at an offset in [0, 120).
std::set<std::pair<int, int>> admitted_socket_loads(const int helper) {
    std::set<std::pair<int, int>> result;
    for (int offset = 0; offset < 120; ++offset) {
        for (const int width : {1, 2, 4, 8}) {
            if (accepts_socket_access(helper, "r3 = *(u" + std::to_string(width * 8) + " *)(r0 + " +
                                                  std::to_string(offset) + ")")) {
                result.emplace(offset, width);
            }
        }
    }
    return result;
}

} // namespace

// Linux decides by the kind of the pointer (check_sock_access()) which structure the program sees through it, and
// matches family, state and some other fields of bpf_sock by their offset alone (bpf_sock_is_valid_access()), so it
// narrows a load of one of them at its first byte only.
TEST_CASE("Linux socket pointers admit the loads of their kind", "[context][platform]") {
    // family; src_ip4 and src_ip6; src_port; dst_port as 16 or 32 bits; dst_ip4 and dst_ip6; state; rx_queue_mapping,
    // but not its 16 bits. bound_dev_if is read whole.
    const auto of_any_socket = all_of({
        whole(4, {0, 4, 44, 48, 72, 76}),
        whole(2, {4, 44, 72}),
        whole(1, {4, 44, 72, 76}),
        aligned_loads(24, 44, 4),
        aligned_loads(48, 50, 2),
        aligned_loads(52, 72, 4),
    });
    // type and protocol, narrowed at their start; mark and priority, whole.
    const auto of_full_socket =
        all_of({of_any_socket, whole(4, {8, 12, 16, 20}), whole(2, {8, 12}), whole(1, {8, 12})});
    // bytes_received and bytes_acked have 64 bits, and the other fields 32. None can be narrowed.
    std::set<std::pair<int, int>> of_tcp_socket = whole(8, {80, 88});
    for (int offset = 0; offset < 112; offset += 4) {
        if (offset < 80 || offset >= 96) {
            of_tcp_socket.emplace(offset, 4);
        }
    }
    SECTION("sock_common") {
        CHECK(admitted_socket_loads(99) == of_any_socket); // skc_lookup_tcp
    }
    SECTION("sock") {
        CHECK(admitted_socket_loads(84) == of_full_socket); // sk_lookup_tcp
        CHECK(admitted_socket_loads(95) == of_full_socket); // sk_fullsock
        CHECK(admitted_socket_loads(98) == of_full_socket); // get_listener_sock
    }
    SECTION("tcp_sock") {
        CHECK(admitted_socket_loads(96) == of_tcp_socket); // tcp_sock
    }
    SECTION("no stores") {
        for (const int helper : {84, 96, 99}) {
            CAPTURE(helper);
            CHECK_FALSE(accepts_socket_access(helper, "*(u32 *)(r0 + 4) = 0"));
            CHECK_FALSE(accepts_socket_access(helper, "*(u64 *)(r0 + 80) = 0"));
        }
    }
}

TEST_CASE("A platform without the layout of a kind of socket admits no load from it", "[context][platform]") {
    auto platform = g_ebpf_platform_linux;
    platform.tcp_sock_layout = nullptr;
    const auto accepts_load_after = [&](const std::string& helper) {
        return accepts_context_program(platform,
                                       {"*(u64 *)(r10 - 16) = 0", "*(u64 *)(r10 - 8) = 0", "r2 = r10", "r2 += -16",
                                        "r3 = 12", "r4 = 0", "r5 = 0", "call 99", "assume r0 != 0", "r1 = r0",
                                        "call " + helper, "assume r0 != 0", "r3 = *(u32 *)(r0 + 4)"},
                                       "classifier");
    };
    CHECK(accepts_load_after("95"));
    CHECK_FALSE(accepts_load_after("96"));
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
        // family, type, protocol, state and rx_queue_mapping are read only, narrowed at their start. The 16 bits of
        // rx_queue_mapping are not to be had: Linux yields a 64-bit -1 for them if no queue is recorded.
        for (const int offset : {4, 8, 12, 72, 76}) {
            CAPTURE(offset);
            CHECK_FALSE(accepts_store(section, 4, offset));
            CHECK(accepts_load(section, 4, offset));
            CHECK(accepts_load(section, 2, offset) == (offset != 76));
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

// A section whose name names no program type holds a program of unknown type, checked on an __sk_buff. Its
// accesses are held to what some __sk_buff program type may do: Linux rewrites an access to a field the same
// way in every one of them, so a load of another width or at another offset is not the load that would run.
TEST_CASE("Linux program in an unrecognized section may access what some __sk_buff program may",
          "[context][platform]") {
    for (const std::string section : {"2/7", "unrecognized", ".text"}) {
        CAPTURE(section);
        CHECK(g_ebpf_platform_linux.get_program_type(section, "").name == linux_unknown_program_type.name);
        CHECK(accepts_store(section, 4, 44));
        CHECK(accepts_store(section, 8, 152));
        CHECK_FALSE(accepts_store(section, 4, 0));
        CHECK_FALSE(accepts_store(section, 8, 168));
        CHECK_FALSE(accepts_store(section, 2, 44));
        // Fields of tc (tc_classid, data_meta, tstamp_type), of cgroup_skb (family, an address) and of all.
        CHECK(accepts_load(section, 4, 72));
        CHECK(accepts_load(section, 4, 140));
        CHECK(accepts_load(section, 1, 180));
        CHECK(accepts_load(section, 1, 88));
        CHECK(accepts_load(section, 4, 112));
        CHECK(accepts_load(section, 2, 2));
        CHECK(accepts_load(section, 8, 48));
        CHECK(accepts_load(section, 4, 76));
        // An address is loaded a whole word at a time, and so are the packet pointers.
        CHECK_FALSE(accepts_load(section, 1, 92));
        CHECK_FALSE(accepts_load(section, 2, 100));
        CHECK_FALSE(accepts_load(section, 8, 112));
        CHECK_FALSE(accepts_load(section, 2, 76));
        CHECK_FALSE(accepts_load(section, 8, 0));
        CHECK_FALSE(accepts_load(section, 4, 2));
        // flow_keys is a flow dissector's, and the padding after tstamp_type is nobody's.
        CHECK_FALSE(accepts_load(section, 8, 144));
        CHECK_FALSE(accepts_load(section, 1, 181));
    }
}

// The narrow load of a word of an address is the case that matters: Linux has no narrow form for it, so it
// would run as the load of the whole word, and its result would not be bounded by its own width.
TEST_CASE("Narrow load of a context field that is loaded whole does not bound an index", "[context][platform]") {
    // remote_ip4 of an __sk_buff, as an index into a 256-byte buffer on the stack.
    const auto indexes_stack_with = [](const std::string& section, const std::string& load) {
        return accepts_context_program(
            g_ebpf_platform_linux, {load, "r2 = r10", "r2 += -256", "r2 += r0", "r3 = 0x41", "*(u8 *)(r2 + 0) = r3"},
            section);
    };
    // A narrow load of a field that is narrowed is bounded: len, in any of them.
    CHECK(indexes_stack_with("cgroup/skb", "r0 = *(u8 *)(r1 + 0)"));
    CHECK(indexes_stack_with("unrecognized", "r0 = *(u8 *)(r1 + 0)"));
    CHECK_FALSE(indexes_stack_with("cgroup/skb", "r0 = *(u8 *)(r1 + 92)"));
    CHECK_FALSE(indexes_stack_with("unrecognized", "r0 = *(u8 *)(r1 + 92)"));
    CHECK_FALSE(indexes_stack_with("sk_msg", "r0 = *(u8 *)(r1 + 20)"));
}

// A context that is a buffer of the caller's: Linux runs an access to it as written, and asks only that it
// is aligned.
TEST_CASE("Linux syscall context is memory that may be stored to", "[context][platform]") {
    CHECK(accepts_store("syscall/s", 8, 0));
    CHECK(accepts_store("syscall/s", 1, 13));
    CHECK(accepts_load("syscall/s", 2, 6));
    CHECK(accepts_load("syscall/s", 8, 65520));
    CHECK_FALSE(accepts_store("syscall/s", 2, 13));
    CHECK_FALSE(accepts_load("syscall/s", 8, 4));
    CHECK_FALSE(accepts_load("syscall/s", 8, 65528));
}

TEST_CASE("Linux xdp context admits whole words, and egress_ifindex in a devmap program", "[context][platform]") {
    constexpr int size = 24, egress_ifindex = 20;
    CHECK(admitted_loads("xdp", size) == whole(4, {0, 4, 8, 12, 16}));
    CHECK(admits_no_store("xdp", size));
    CHECK(admitted_loads("xdp/devmap", size) == whole(4, {0, 4, 8, 12, 16, egress_ifindex}));
    CHECK(admits_no_store("xdp/devmap", size));
    // The other names of the two kinds of program.
    for (const std::string section : {"xdp/prog", "xdp.frags", "xdp/cpumap"}) {
        CAPTURE(section);
        CHECK(accepts_load(section, 4, 16));
        CHECK_FALSE(accepts_load(section, 4, egress_ifindex));
        CHECK_FALSE(accepts_load(section, 2, 16));
    }
    for (const std::string section : {"xdp/devmap/egress", "xdp.frags/devmap", "xdp_devmap/egress"}) {
        CAPTURE(section);
        CHECK(accepts_load(section, 4, egress_ifindex));
        CHECK_FALSE(accepts_load(section, 2, egress_ifindex));
        CHECK_FALSE(accepts_store(section, 4, egress_ifindex));
    }
    // cilium names its xdp programs by the file.
    CHECK(g_ebpf_platform_linux.get_program_type("from-netdev", "cilium/bpf_xdp.o").ctx_layout ==
          g_ebpf_platform_linux.get_program_type("xdp", "").ctx_layout);
}

// Linux runs the load of a packet pointer as the load of a 64-bit pointer whatever the width of the field,
// and would sign-extend that. It admits no such load (ANT-2026-E79771FY).
TEST_CASE("Linux context admits no sign-extending load of a packet pointer", "[context][platform]") {
    // data, data_end and data_meta of xdp_md.
    for (const int offset : {0, 4, 8}) {
        CAPTURE(offset);
        CHECK(accepts_load("xdp", 4, offset));
        CHECK_FALSE(accepts_signed_load("xdp", 4, offset));
    }
    CHECK(accepts_signed_load("xdp", 4, 12));
    // data, data_end and data_meta of __sk_buff, for whoever sees them.
    for (const std::string section : {"classifier/c", "cgroup/skb", "sk_skb/stream_parser", "lwt_in", "2/7"}) {
        CAPTURE(section);
        CHECK(accepts_load(section, 4, 76));
        CHECK_FALSE(accepts_signed_load(section, 4, 76));
        CHECK_FALSE(accepts_signed_load(section, 4, 80));
        // A number is sign-extended like any other, whole or narrowed.
        CHECK(accepts_signed_load(section, 4, 0));
        CHECK(accepts_signed_load(section, 1, 3));
    }
    CHECK(accepts_load("classifier/c", 4, 140));
    CHECK_FALSE(accepts_signed_load("classifier/c", 4, 140));
    CHECK_FALSE(accepts_signed_load("flow_dissector", 4, 76));
    CHECK_FALSE(accepts_signed_load("flow_dissector", 4, 80));
}

TEST_CASE("Linux sk_msg context admits each field whole", "[context][platform]") {
    constexpr int size = 80;
    // data, data_end and sk are pointers. family through size are 14 words.
    CHECK(admitted_loads("sk_msg", size) ==
          all_of({whole(8, {0, 8, 72}), whole(4, {16, 20, 24, 28, 32, 36, 40, 44, 48, 52, 56, 60, 64, 68})}));
    CHECK(admits_no_store("sk_msg", size));
}

TEST_CASE("Linux sk_lookup context admits narrowed loads of all but sk", "[context][platform]") {
    constexpr int size = 72;
    const std::string section = "sk_lookup/s";
    // sk whole; family through remote_ip6 narrowed; remote_port and its padding narrowed within 16 bits each,
    // and remote_port also as 32 bits; local_ip4 through ingress_ifindex narrowed; then padding.
    CHECK(admitted_loads(section, size) ==
          all_of({whole(8, {0}), aligned_loads(8, 36, 4), aligned_loads(36, 38, 2), whole(4, {36}),
                  aligned_loads(38, 40, 2), aligned_loads(40, 68, 4)}));
    CHECK(admits_no_store(section, size));
}

TEST_CASE("Linux sk_reuseport context admits what each field does", "[context][platform]") {
    constexpr int size = 56;
    const std::string section = "sk_reuseport/s";
    // data, data_end, sk and migrating_sk whole. len, ip_protocol and bind_inany narrowed. eth_protocol whole or
    // by halves. hash whole.
    CHECK(admitted_loads(section, size) == all_of({whole(8, {0, 8, 40, 48}), aligned_loads(16, 20, 4), whole(4, {20}),
                                                   whole(2, {20, 22}), aligned_loads(24, 32, 4), whole(4, {32})}));
    CHECK(admits_no_store(section, size));
}

TEST_CASE("Linux flow_dissector context admits the packet pointers and flow_keys", "[context][platform]") {
    constexpr int size = 192;
    CHECK(admitted_loads("flow_dissector", size) == all_of({whole(4, {76, 80}), whole(8, {144})}));
    CHECK(admits_no_store("flow_dissector", size));
}

TEST_CASE("Linux cgroup_device context admits access_type narrowed, major and minor whole", "[context][platform]") {
    constexpr int size = 12;
    CHECK(admitted_loads("cgroup/dev", size) == all_of({aligned_loads(0, 4, 4), whole(4, {4, 8})}));
    CHECK(admits_no_store("cgroup/dev", size));
}

// If no queue is recorded, Linux yields -1 for rx_queue_mapping, with 64 bits before commit 4a4852376e3a.
TEST_CASE("the whole word of rx_queue_mapping may be a 64-bit -1", "[context][platform]") {
    const ProgramInfo info{.platform = &g_ebpf_platform_linux,
                           .type = g_ebpf_platform_linux.get_program_type("cgroup/sock_create", "")};
    InstructionSeq instructions;
    int index = 0;
    for (const std::string line : {"r3 = *(u32 *)(r1 + 76)", "r0 = 1", "exit"}) {
        instructions.emplace_back(Label{index++}, parse_instruction(line, {}, info.type), std::nullopt);
    }
    const AnalysisResult result = analyze({Program::from_sequence(instructions, info, {}), {}});
    REQUIRE_FALSE(result.failed);
    const TypeToNumDomain& after_load = result.invariants.at(Label{1}).pre.state;
    CHECK(after_load.eval_interval(reg_pack(3).svalue).contains(-1));
    CHECK(after_load.eval_interval(reg_pack(3).uvalue).contains(Number{std::numeric_limits<uint64_t>::max()}));
}

TEST_CASE("Linux cgroup_sock context admits what a bound socket has at post_bind", "[context][platform]") {
    constexpr int size = 80;
    // family, type and protocol; src_port; dst_port as 16 or 32 bits; dst_ip4 and dst_ip6; state; rx_queue_mapping,
    // but not its 16 bits. Not bound_dev_if, mark and priority, which only the hooks that may set them see.
    const auto of_any_family = all_of({
        whole(4, {4, 8, 12, 44, 72, 76}),
        whole(2, {4, 8, 12, 44, 72}),
        whole(1, {4, 8, 12, 44, 72, 76}),
        aligned_loads(48, 50, 2),
        whole(4, {48}),
        aligned_loads(52, 72, 4),
    });
    const auto src_ip4 = aligned_loads(24, 28, 4);
    const auto src_ip6 = aligned_loads(28, 44, 4);
    CHECK(admitted_loads("cgroup/post_bind4", size) == all_of({of_any_family, src_ip4}));
    CHECK(admitted_loads("cgroup/post_bind6", size) == all_of({of_any_family, src_ip6}));
    // A section that does not tell the family has the address of neither.
    CHECK(admitted_loads("cgroup/post_bind", size) == of_any_family);
    for (const std::string section : {"cgroup/post_bind4", "cgroup/post_bind6", "cgroup/post_bind"}) {
        CAPTURE(section);
        CHECK(admits_no_store(section, size));
    }
}

TEST_CASE("Linux lirc_mode2 context is one word", "[context][platform]") {
    CHECK(admitted_loads("lirc_mode2", 4) == whole(4, {0}));
    CHECK(admits_no_store("lirc_mode2", 4));
}

TEST_CASE("Linux netfilter context is two pointers", "[context][platform]") {
    CHECK(admitted_loads("netfilter/n", 16) == whole(8, {0, 8}));
    CHECK(admits_no_store("netfilter/n", 16));
}

// Linux runs an access to these contexts as written. Its is_valid_access() still asks that the access is
// aligned to its width, and for some of them withholds part of the context.
TEST_CASE("Linux contexts that are memory admit aligned loads", "[context][platform]") {
    SECTION("kprobe: the pt_regs") {
        CHECK(admitted_loads("kprobe/k", 168) == aligned_loads(0, 168));
        CHECK(admits_no_store("kprobe/k", 168));
        // Every section that libbpf loads as a kprobe program is one. Without a name in the table it would be a
        // program of unknown type, held to the fields of an __sk_buff.
        for (const std::string section : {"kprobe",
                                          "kretprobe",
                                          "kretprobe/k",
                                          "kprobe.multi/k",
                                          "kretprobe.multi/k",
                                          "kprobe.session/k",
                                          "uprobe",
                                          "uprobe//proc/self/exe:f",
                                          "uprobe.s/u",
                                          "uprobe.multi/u",
                                          "uprobe.multi.s/u",
                                          "uprobe.session/u",
                                          "uprobe.session.s/u",
                                          "uretprobe",
                                          "uretprobe/u",
                                          "uretprobe.s/u",
                                          "uretprobe.multi/u",
                                          "uretprobe.multi.s/u",
                                          "ksyscall/kill",
                                          "kretsyscall/kill",
                                          "usdt",
                                          "usdt/libc.so.6:libc:setjmp",
                                          "usdt.s/l:p:n"}) {
            CAPTURE(section);
            const EbpfProgramType type = g_ebpf_platform_linux.get_program_type(section, "");
            CHECK(type.name == "kprobe");
            // The forms that may sleep are checked as programs that may not.
            CHECK_FALSE(type.is_sleepable);
            CHECK(accepts_load(section, 8, 160));
            CHECK(accepts_load(section, 8, 112));
            CHECK(accepts_load(section, 1, 3));
            CHECK_FALSE(accepts_load(section, 4, 2));
            CHECK_FALSE(accepts_load(section, 8, 164));
            CHECK_FALSE(accepts_store(section, 8, 0));
        }
    }
    SECTION("tracepoint: the record, without its first word") {
        const std::string section = "tracepoint/sched/sched_switch";
        CHECK(admitted_loads(section, 64) == aligned_loads(8, 72));
        CHECK(accepts_load(section, 8, 2040));
        CHECK_FALSE(accepts_load(section, 8, 2044));
        CHECK_FALSE(accepts_load(section, 8, 2048));
        CHECK(admits_no_store(section, 64));
    }
    SECTION("tracepoint of a system call: its number, and its six arguments or its result") {
        CHECK(admitted_loads("tracepoint/syscalls/sys_enter_open", 64) == aligned_loads(8, 64));
        CHECK(admits_no_store("tracepoint/syscalls/sys_enter_open", 64));
        CHECK(admitted_loads("tracepoint/syscalls/sys_exit_open", 64) == aligned_loads(8, 24));
        CHECK(admits_no_store("tracepoint/syscalls/sys_exit_open", 24));
        // The events that all system calls share have an ordinary trace record.
        CHECK(accepts_load("tracepoint/raw_syscalls/sys_exit", 8, 24));
    }
    SECTION("raw_tracepoint: twelve arguments") {
        CHECK(admitted_loads("raw_tp/r", 96) == aligned_loads(0, 96));
        CHECK(admits_no_store("raw_tp/r", 96));
        CHECK(accepts_load("raw_tracepoint/r", 2, 6));
        CHECK_FALSE(accepts_load("raw_tracepoint/r", 2, 5));
        CHECK_FALSE(accepts_store("raw_tracepoint/r", 8, 0));
    }
    SECTION("writable raw_tracepoint: the first argument is a pointer, loaded whole") {
        CHECK(admitted_loads("raw_tp.w/r", 96) == all_of({whole(8, {0}), aligned_loads(8, 96)}));
        CHECK(admits_no_store("raw_tp.w/r", 96));
        CHECK(accepts_load("raw_tracepoint.w/r", 8, 0));
        CHECK(accepts_load("raw_tracepoint.w/r", 4, 12));
        CHECK_FALSE(accepts_load("raw_tracepoint.w/r", 4, 0));
        CHECK_FALSE(accepts_load("raw_tracepoint.w/r", 4, 4));
        CHECK_FALSE(accepts_store("raw_tracepoint.w/r", 8, 0));
    }
}

// The arguments of a function with a BTF prototype, one to a word. Linux admits a load at the start of a word:
// of all of it, or of less where the argument is a number. Which arguments are numbers is not known here.
TEST_CASE("Linux contexts of BTF-typed arguments admit loads at the start of a word", "[context][platform]") {
    constexpr int size = 96;
    std::set<std::pair<int, int>> at_start_of_word;
    for (int offset = 0; offset < size; offset += 8) {
        for (const int width : {1, 2, 4, 8}) {
            at_start_of_word.emplace(offset, width);
        }
    }
    CHECK(admitted_loads("fentry/f", size) == at_start_of_word);
    CHECK(admits_no_store("fentry/f", size));
    // Every other kind of program whose context is such an array.
    for (const std::string section :
         {"fentry.s/f", "fexit/f", "fexit.s/f", "fmod_ret/f", "fmod_ret.s/f", "tp_btf/t", "lsm/file_open",
          "lsm.s/bprm_committed_creds", "struct_ops/s", "struct_ops.s/s"}) {
        CAPTURE(section);
        CHECK(accepts_load(section, 8, 0));
        CHECK(accepts_load(section, 8, 88));
        CHECK(accepts_load(section, 4, 16));
        CHECK(accepts_load(section, 1, 8));
        CHECK_FALSE(accepts_load(section, 4, 4));
        CHECK_FALSE(accepts_load(section, 1, 9));
        CHECK_FALSE(accepts_load(section, 2, 14));
        CHECK_FALSE(accepts_load(section, 8, 96));
        CHECK_FALSE(accepts_store(section, 8, 0));
        CHECK_FALSE(accepts_store(section, 4, 8));
    }
}

// The context of an iter program is a struct bpf_iter__<target>, one member to a word, accessed in the same way.
TEST_CASE("Linux iterator contexts have the size of their target", "[context][platform]") {
    const auto check_words = [](const std::string& target, const int words) {
        for (const std::string section : {"iter/" + target, "iter.s/" + target}) {
            CAPTURE(section, words);
            for (int offset = 0; offset < 96; offset += 8) {
                CAPTURE(offset);
                CHECK(accepts_load(section, 8, offset) == (offset < words * 8));
                CHECK(accepts_load(section, 4, offset) == (offset < words * 8));
            }
            CHECK_FALSE(accepts_load(section, 4, 4));
            CHECK_FALSE(accepts_store(section, 8, 0));
        }
    };
    for (const std::string target : {"task", "bpf_map", "bpf_prog", "bpf_link", "cgroup", "ipv6_route", "netlink",
                                     "ksym", "kmem_cache", "dmabuf"}) {
        check_words(target, 2);
    }
    for (const std::string target : {"task_vma", "tcp", "unix"}) {
        check_words(target, 3);
    }
    for (const std::string target : {"bpf_map_elem", "bpf_sk_storage_map", "sockmap", "task_file", "udp"}) {
        check_words(target, 4);
    }
    // Targets that are not known, although their names start like those of others.
    for (const std::string target : {"", "tcp6", "udp_other", "task_file_other", "tcp/x"}) {
        check_words(target, 2);
    }
}

TEST_CASE("Linux program types without a context admit no context access", "[context][platform]") {
    CHECK(admitted_loads("freplace/f", 16).empty());
    CHECK(admits_no_store("freplace/f", 16));
}

namespace {
EbpfProgramType kprobe_without_layout(const std::string&, const std::string&) {
    EbpfProgramType type = g_ebpf_platform_linux.get_program_type("kprobe/k", "");
    type.ctx_layout = nullptr;
    return type;
}
} // namespace

// Where the runtime rewrites context accesses, only the layout says what an access does. A program type
// without one must not fall back to treating its context as memory of the descriptor's size.
TEST_CASE("Program type without a context layout admits no context access where accesses are rewritten",
          "[context][platform]") {
    for (const EbpfProgramType& type : linux_program_types) {
        CAPTURE(type.name, type.section_prefixes);
        CHECK(type.ctx_layout != nullptr);
    }
    CHECK(linux_unknown_program_type.ctx_layout != nullptr);
    CHECK(g_ebpf_platform_linux.get_program_type("from-netdev", "cilium/bpf_xdp.o").ctx_layout != nullptr);
    CHECK(g_ebpf_platform_linux.get_program_type("from-container", "cilium/bpf_lxc.o").ctx_layout != nullptr);

    ebpf_platform_t platform = g_ebpf_platform_linux;
    platform.get_program_type = kprobe_without_layout;
    CHECK_FALSE(accepts_context_program(platform, {"r3 = *(u64 *)(r1 + 0)"}, "kprobe/k"));
    // A context that is not accessed needs no layout.
    CHECK(accepts_context_program(platform, {"r3 = r1"}, "kprobe/k"));
    // A platform that runs context accesses as written has contexts that are memory.
    platform.runs_ctx_access_as_written = true;
    CHECK(accepts_context_program(platform, {"r3 = *(u64 *)(r1 + 0)"}, "kprobe/k"));
    CHECK(accepts_context_program(platform, {"r3 = *(u16 *)(r1 + 3)"}, "kprobe/k"));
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
