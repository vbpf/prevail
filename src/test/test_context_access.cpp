// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT

#include <catch2/catch_all.hpp>

#include "arith/dsl_syntax.hpp"
#include "crab/ebpf_domain.hpp"
#include "platform.hpp"
#include "test/parse.hpp"
#include "verifier.hpp"

using namespace prevail;

namespace {

AnalysisContext context_program(const ebpf_platform_t& platform, const std::vector<std::string>& lines,
                                const std::string& section = "xdp",
                                const std::map<std::string, Label>& extra_labels = {}) {
    const ProgramInfo info{.platform = &platform, .type = platform.get_program_type(section, "")};
    // A line ending in ':' names the instruction that follows it.
    std::map<std::string, Label> labels = extra_labels;
    int index = 0;
    for (const std::string& line : lines) {
        if (line.ends_with(":")) {
            labels.emplace(line.substr(0, line.size() - 1), Label{index});
        } else {
            index++;
        }
    }
    InstructionSeq instructions;
    index = 0;
    for (const std::string& line : lines) {
        if (!line.ends_with(":")) {
            instructions.emplace_back(Label{index++}, parse_instruction(line, labels, info.type), std::nullopt);
        }
    }
    return {Program::from_sequence(instructions, info, {}), {}};
}

// Stores need a program type whose context is writable; Linux keeps the XDP context read-only.
const std::string writable_ctx_section = "classifier";

bool accepts_context_program(const ebpf_platform_t& platform, std::vector<std::string> lines,
                             const std::string& section = "xdp") {
    lines.emplace_back("r0 = 0");
    lines.emplace_back("exit");
    return !analyze(context_program(platform, lines, section)).failed;
}

// `access` through r2, which is the context or a copy of `other`, depending on a context field.
// r5 points to 16 zeroed stack bytes and r3 is 1, for the accesses that use them.
std::vector<std::string> through_ctx_or(const std::string& other, const std::string& access) {
    return {
        "*(u64 *)(r10 - 8) = 0",
        "*(u64 *)(r10 - 16) = 0",
        "r5 = r10",
        "r5 += -16",
        "r3 = 1",
        "r4 = *(u32 *)(r1 + 16)",
        "r2 = " + other,
        "if r4 == 0 goto <access>",
        "r2 = r1",
        "<access>:",
        access,
        "r0 = 0",
        "exit",
    };
}

// A load through r6, which is the socket that bpf_sk_lookup_tcp found or, without one, a pointer to 16 zeroed
// stack bytes.
std::vector<std::string> load_through_socket_or_stack() {
    return {
        "*(u64 *)(r10 - 8) = 0",
        "*(u64 *)(r10 - 16) = 0",
        "r6 = r10",
        "r6 += -16",
        "r2 = r6",
        "r3 = 12",
        "r4 = 0",
        "r5 = 0",
        "call 84",
        "if r0 == 0 goto <access>",
        "r6 = r0",
        "<access>:",
        "r3 = *(u32 *)(r6 + 4)",
        "r0 = 0",
        "exit",
    };
}

// A subprogram that loads through r1, called with the context or a pointer to 16 zeroed stack bytes in r1.
std::vector<std::string> load_in_subprogram(const bool first_is_ctx, const bool second_is_ctx) {
    std::vector<std::string> lines{"r6 = r1", "*(u64 *)(r10 - 8) = 0", "*(u64 *)(r10 - 16) = 0"};
    for (const bool is_ctx : {first_is_ctx, second_is_ctx}) {
        if (is_ctx) {
            lines.emplace_back("r1 = r6");
        } else {
            lines.emplace_back("r1 = r10");
            lines.emplace_back("r1 += -16");
        }
        lines.emplace_back("call <read_field>");
    }
    for (const char* line : {"r0 = 0", "exit", "<read_field>:", "r0 = *(u32 *)(r1 + 12)", "exit"}) {
        lines.emplace_back(line);
    }
    return lines;
}

bool accepts_program(const ebpf_platform_t& platform, const std::vector<std::string>& lines,
                     const std::string& section = "xdp") {
    return !analyze(context_program(platform, lines, section)).failed;
}

bool rejects_mixed_bases(const ebpf_platform_t& platform, const std::vector<std::string>& lines,
                         const std::string& section = "xdp") {
    const auto error = analyze(context_program(platform, lines, section)).find_first_error();
    return error && error->message.find("Same instruction cannot be used with base pointers") != std::string::npos;
}

} // namespace

TEST_CASE("Linux context accesses require an unshifted base", "[context][platform]") {
    const auto& platform = g_ebpf_platform_linux;
    SECTION("issue 1256 register offset") {
        CHECK_FALSE(accepts_context_program(platform, {"r2 = 8", "r1 += r2", "r3 = *(u32 *)(r1 + 0)"}));
    }
    SECTION("immediate offset") {
        CHECK_FALSE(accepts_context_program(platform, {"r1 += 8", "r3 = *(u32 *)(r1 + 0)"}));
    }
    SECTION("instruction offset cannot cancel a shifted base") {
        CHECK_FALSE(accepts_context_program(platform, {"r1 += 8", "r3 = *(u32 *)(r1 - 8)"}));
    }
    SECTION("copy of a shifted base") {
        CHECK_FALSE(accepts_context_program(platform, {"r1 += 8", "r2 = r1", "r3 = *(u32 *)(r2 + 0)"}));
    }
    SECTION("store through a shifted base") {
        CHECK_FALSE(accepts_context_program(platform, {"r1 += 12", "*(u32 *)(r1 + 0) = 0"}, writable_ctx_section));
    }
    SECTION("atomic through a shifted base") {
        CHECK_FALSE(accepts_context_program(platform, {"r1 += 16", "r2 = 1", "lock *(u32 *)(r1 + 0) += r2"},
                                            writable_ctx_section));
    }
    SECTION("atomic through an unshifted base") {
        // Only plain loads and stores are lowered: an atomic would run on the runtime object itself.
        CHECK_FALSE(accepts_context_program(platform, {"r2 = 1", "lock *(u32 *)(r1 + 8) += r2"}, writable_ctx_section));
        CHECK_FALSE(
            accepts_context_program(platform, {"r2 = 0", "lock *(u64 *)(r1 + 48) += r2 fetch"}, writable_ctx_section));
        CHECK_FALSE(
            accepts_context_program(platform, {"r2 = 1", "lock *(u64 *)(r1 + 48) x= r2"}, writable_ctx_section));
        CHECK_FALSE(accepts_context_program(platform, {"r0 = 0", "r2 = 1", "lock *(u64 *)(r1 + 48) cx= r2"},
                                            writable_ctx_section));
    }
    SECTION("atomic on memory that is not lowered") {
        CHECK(accepts_context_program(platform, {"r2 = 1", "*(u64 *)(r10 - 8) = r2", "lock *(u64 *)(r10 - 8) += r2"},
                                      writable_ctx_section));
    }
    SECTION("constant instruction offset") { CHECK(accepts_context_program(platform, {"r3 = *(u32 *)(r1 + 8)"})); }
    SECTION("unshifted store") {
        CHECK(accepts_context_program(platform, {"*(u32 *)(r1 + 12) = 0"}, writable_ctx_section));
    }
    SECTION("unmodified copy") { CHECK(accepts_context_program(platform, {"r2 = r1", "r3 = *(u32 *)(r2 + 8)"})); }
    SECTION("zero register offset") {
        CHECK(accepts_context_program(platform, {"r2 = 0", "r1 += r2", "r3 = *(u32 *)(r1 + 8)"}));
    }
    SECTION("restored base") {
        CHECK(accepts_context_program(platform, {"r1 += 8", "r1 -= 8", "r3 = *(u32 *)(r1 + 8)"}));
    }
}

TEST_CASE("Linux context accesses require a context base in every state", "[context][platform]") {
    const auto& platform = g_ebpf_platform_linux;
    SECTION("load through context or stack") {
        CHECK(rejects_mixed_bases(platform, through_ctx_or("r5", "r3 = *(u32 *)(r2 + 12)")));
    }
    SECTION("store through context or stack") {
        CHECK(rejects_mixed_bases(platform, through_ctx_or("r5", "*(u32 *)(r2 + 8) = 0"), writable_ctx_section));
    }
    SECTION("atomic through context or stack") {
        // An atomic may not target the context at all, so this one is rejected by its base type first.
        CHECK_FALSE(
            accepts_program(platform, through_ctx_or("r5", "lock *(u32 *)(r2 + 8) += r3"), writable_ctx_section));
    }
    SECTION("load through socket or stack") { CHECK(rejects_mixed_bases(platform, load_through_socket_or_stack())); }
    SECTION("one load in a subprogram called with context and with stack") {
        // Each inlined copy of the load has a single base type; the instruction has two.
        CHECK(rejects_mixed_bases(platform, load_in_subprogram(false, true)));
        CHECK(rejects_mixed_bases(platform, load_in_subprogram(true, false)));
    }
    SECTION("one load in a subprogram called with the same kind of base") {
        CHECK(accepts_program(platform, load_in_subprogram(true, true)));
        CHECK(accepts_program(platform, load_in_subprogram(false, false)));
    }
    SECTION("context on every path") {
        CHECK(accepts_program(platform, through_ctx_or("r1", "r3 = *(u32 *)(r2 + 12)")));
    }
}

TEST_CASE("Linux context offset guard checks all possible base offsets", "[context][platform]") {
    using namespace dsl_syntax;
    const auto context = context_program(g_ebpf_platform_linux, {"r0 = 0", "exit"});
    const auto pre = EbpfDomain::from_constraints({{Reg{1}, TypeSet{T_CTX}}},
                                                  {reg_pack(1).ctx_offset >= 0, reg_pack(1).ctx_offset <= 4});
    const ValidAccess access{1, Reg{1}, 0, Imm{4}, false, AccessType::read};
    const auto error = ebpf_domain_check(pre, access, Label{0}, context);
    REQUIRE(error.has_value());
    CHECK(error->message.find("Nonzero context offset") != std::string::npos);

    // Width-zero assertions model pointer comparisons, not context field lowering.
    const ValidAccess comparison{1, Reg{1}, 0, Imm{0}, false};
    CHECK_FALSE(ebpf_domain_check(pre, comparison, Label{0}, context).has_value());
}

TEST_CASE("Flat context platforms retain shifted base accesses", "[context][platform]") {
    CHECK_FALSE(g_ebpf_platform_linux.runs_ctx_access_as_written);
    auto flat = g_ebpf_platform_linux;
    flat.runs_ctx_access_as_written = true;
    CHECK(accepts_context_program(flat, {"r2 = 8", "r1 += r2", "r3 = *(u32 *)(r1 + 0)"}));
    CHECK(accepts_context_program(flat, {"r1 += 12", "*(u32 *)(r1 + 0) = 0"}, writable_ctx_section));
    // A flat context is laid out as described, so an atomic may target it like any other store.
    CHECK(accepts_context_program(flat, {"r2 = 1", "lock *(u32 *)(r1 + 8) += r2"}, writable_ctx_section));
}

TEST_CASE("A four-byte load is bounded by its width only if it runs as written", "[context][platform]") {
    // At offset 76 is rx_queue_mapping. Linux replaces the load of it, and older versions yield a 64-bit -1.
    const auto loaded = [](const ebpf_platform_t& platform, const std::string& load) {
        const ProgramInfo info{.platform = &platform, .type = platform.get_program_type("cgroup/sock_create", "")};
        InstructionSeq instructions;
        int index = 0;
        for (const std::string& line :
             {std::string{"*(u64 *)(r10 - 8) = r1"}, std::string{"r2 = 0"}, std::string{"*(u64 *)(r10 - 16) = r2"},
              std::string{"call 7"}, std::string{"*(u64 *)(r10 - 16) = r0"}, std::string{"r1 = *(u64 *)(r10 - 8)"},
              load, std::string{"r0 = 1"}, std::string{"exit"}}) {
            instructions.emplace_back(Label{index++}, parse_instruction(line, {}, info.type), std::nullopt);
        }
        const AnalysisResult result = analyze({Program::from_sequence(instructions, info, {}), {}});
        REQUIRE_FALSE(result.failed);
        return result.invariants.at(Label{7}).pre.state.eval_interval(reg_pack(3).svalue);
    };
    auto flat = g_ebpf_platform_linux;
    flat.runs_ctx_access_as_written = true;
    const Interval word = Interval::unsigned_int(32);

    const Interval from_context = loaded(g_ebpf_platform_linux, "r3 = *(u32 *)(r1 + 76)");
    CHECK(from_context.contains(-1));
    CHECK(from_context.contains(Number{1} << 32));
    CHECK(loaded(flat, "r3 = *(u32 *)(r1 + 76)") == word);
    CHECK(loaded(g_ebpf_platform_linux, "r3 = *(u32 *)(r10 - 16)") == word);

    // A narrower load is masked, and a program extends the sign itself.
    CHECK(loaded(g_ebpf_platform_linux, "r3 = *(u8 *)(r1 + 76)") == Interval::unsigned_int(8));
}

TEST_CASE("A platform that states no permission grants none", "[context][platform]") {
    // An embedder that fills these structures in field by field, or that was written before a field existed, gets the
    // value a field has when nobody states it. That value must be the one that refuses.
    CHECK_FALSE(ebpf_platform_t{}.runs_ctx_access_as_written);
    CHECK_FALSE(EbpfProgramType{}.is_privileged);
    CHECK_FALSE(EbpfProgramType{}.ctx_writable);
    CHECK_FALSE(EbpfProgramType{}.legacy_packet_access);
    CHECK_FALSE(EbpfProgramType{}.packet_writable);
    CHECK_FALSE(EbpfMapType{}.usable_in_sleepable);
    CHECK(rewrites_ctx_access(ProgramInfo{}));

    // Not only are the defaults false: the checks refuse because of them.
    const ebpf_platform_t& linux_platform = g_ebpf_platform_linux;
    const std::vector<std::string> store_ctx{"*(u32 *)(r1 + 8) = 0"};
    const std::vector<std::string> shifted_load{"r1 += 12", "r3 = *(u32 *)(r1 + 0)"};
    CHECK(accepts_context_program(linux_platform, store_ctx, writable_ctx_section));
    CHECK_FALSE(accepts_context_program(linux_platform, shifted_load, writable_ctx_section));
    ebpf_platform_t silent = linux_platform;
    silent.get_program_type = [](const std::string& section, const std::string& path) {
        EbpfProgramType type = g_ebpf_platform_linux.get_program_type(section, path);
        type.ctx_writable = EbpfProgramType{}.ctx_writable;
        return type;
    };
    CHECK_FALSE(accepts_context_program(silent, store_ctx, writable_ctx_section));
}

namespace {

// A program that first runs `guard`, which tests the context pointer against null and jumps to
// <out> (the final `r0 = 0`) when it is non-null, so `behind` runs only on the null edge.
AnalysisSummary summarize_behind_null_context(const std::string& section, const std::vector<std::string>& guard,
                                              const std::string& behind) {
    std::vector<std::string> lines = guard;
    lines.emplace_back("r2 = 0x41414141");
    lines.emplace_back(behind);
    const std::map<std::string, Label> labels{{"<out>", Label{static_cast<int>(lines.size())}}};
    lines.emplace_back("r0 = 0");
    lines.emplace_back("exit");
    return summarize(context_program(g_ebpf_platform_linux, lines, section, labels));
}

bool accepts_behind_null_context(const std::string& section, const std::vector<std::string>& guard,
                                 const std::string& behind) {
    return !summarize_behind_null_context(section, guard, behind).failed;
}

} // namespace

TEST_CASE("Code behind a null test of the context is verified", "[context][platform]") {
    // Linux starts syscall and raw tracepoint programs with r1 == 0 when BPF_PROG_RUN is given no
    // context, so the null edge of the test is live. The entry state used to assume r1 >= 1, which
    // made that edge bottom: every assertion behind it held vacuously and a store through an
    // arbitrary scalar passed (ANT-2026-G2LJNAOQ).
    const std::vector<std::vector<std::string>> guards{
        {"if r1 != 0 goto <out>"},
        {"r3 = r1", "if r3 != 0 goto <out>"},
        {"r4 = 0", "if r1 != r4 goto <out>"},
        {"*(u64 *)(r10 - 8) = r1", "r5 = *(u64 *)(r10 - 8)", "if r5 != 0 goto <out>"},
    };
    // The non-null fact is dropped for every program type: where the hook always supplies a
    // context (XDP) the null edge is dead at run time, and checking it is merely conservative.
    for (const std::string section : {"syscall/", "raw_tp/", "xdp"}) {
        for (const auto& guard : guards) {
            CAPTURE(section, guard);
            CHECK_FALSE(accepts_behind_null_context(section, guard, "*(u64 *)(r2 + 0) = r2"));
            CHECK(accepts_behind_null_context(section, guard, "*(u64 *)(r10 - 16) = r2"));
        }
    }
}

TEST_CASE("Context accesses behind a null test rely on the runtime contract", "[context][platform]") {
    // A context access is checked through ctx_offset alone, so it is accepted even on the edge
    // where r1 == 0. That is sound only because a runtime does not start a program that accesses
    // its context without one (Linux: ctx_size_in >= max_ctx_offset). This case pins down that
    // reliance, so that changing it is a deliberate decision.
    for (const std::string section : {"syscall/", "raw_tp/"}) {
        CAPTURE(section);
        const std::vector<std::string> guard{"if r1 != 0 goto <out>"};
        const AnalysisSummary access = summarize_behind_null_context(section, guard, "r3 = *(u64 *)(r1 + 0)");
        CHECK_FALSE(access.failed);
        // The result tells the runtime which programs these are.
        CHECK(access.required_context_size == 8);
        const AnalysisSummary no_access = summarize_behind_null_context(section, guard, "*(u64 *)(r10 - 16) = r2");
        CHECK_FALSE(no_access.failed);
        CHECK(no_access.required_context_size == 0);
    }
}

namespace {

// The size of the context that a program needs, which consists of `lines` and then returns 0.
int required_context_size(const std::string& section, std::vector<std::string> lines,
                          const ebpf_platform_t& platform = g_ebpf_platform_linux) {
    lines.emplace_back("r0 = 0");
    lines.emplace_back("exit");
    const AnalysisSummary summary = summarize(context_program(platform, lines, section));
    REQUIRE_FALSE(summary.failed);
    return summary.required_context_size;
}

} // namespace

TEST_CASE("The analysis reports how much context a program needs", "[context][platform]") {
    SECTION("the end of the access, not its start") {
        CHECK(required_context_size("fentry/f", {"r2 = *(u64 *)(r1 + 8)"}) == 16);
        CHECK(required_context_size("fentry/f", {"r2 = *(u32 *)(r1 + 8)"}) == 12);
        CHECK(required_context_size("classifier", {"*(u32 *)(r1 + 8) = 0"}) == 12);
    }
    SECTION("the last one of several") {
        CHECK(required_context_size("fentry/f", {"r2 = *(u64 *)(r1 + 24)", "r2 = *(u64 *)(r1 + 0)"}) == 32);
        CHECK(required_context_size("fentry/f", {"r2 = *(u64 *)(r1 + 0)", "r2 = *(u64 *)(r1 + 24)"}) == 32);
    }
    SECTION("up to the most that the checks admit") {
        // The number is what tells apart a program that is safe on every function from one that is safe on few.
        CHECK(required_context_size("fentry/f", {"r2 = *(u64 *)(r1 + 88)"}) == 96);
        CHECK(required_context_size("tracepoint/sched/sched_switch", {"r2 = *(u64 *)(r1 + 2040)"}) == 2048);
    }
    SECTION("on any path") {
        CHECK(required_context_size("fentry/f", {"r2 = *(u64 *)(r1 + 0)", "if r2 == 0 goto <skip>",
                                                 "r2 = *(u64 *)(r1 + 40)", "<skip>:", "r3 = *(u64 *)(r1 + 8)"}) == 48);
    }
    SECTION("but not on a path that no run takes") {
        CHECK(required_context_size("fentry/f", {"r2 = 0", "if r2 == 0 goto <skip>", "r2 = *(u64 *)(r1 + 40)",
                                                 "<skip>:", "r3 = *(u64 *)(r1 + 8)"}) == 16);
    }
    SECTION("through a copy that was moved") {
        CHECK(required_context_size("xdp", {"r2 = r1", "r2 += 8", "r2 -= 8", "r3 = *(u32 *)(r2 + 8)"}) == 12);
    }
    SECTION("in a subprogram") {
        const AnalysisSummary summary =
            summarize(context_program(g_ebpf_platform_linux, load_in_subprogram(true, true)));
        CHECK_FALSE(summary.failed);
        CHECK(summary.required_context_size == 16);
    }
    SECTION("nothing, if the program only compares the pointer or passes it on") {
        CHECK(required_context_size("fentry/f", {}) == 0);
        CHECK(required_context_size("fentry/f", {"if r1 == 0 goto <out>", "r2 = 1", "<out>:"}) == 0);
        CHECK(required_context_size("fentry/f", {"call 173"}) == 0); // bpf_get_func_ip(ctx)
    }
}

TEST_CASE("The context that a program needs covers every offset of an access", "[context][platform]") {
    // A runtime with a flat context and no layout admits an access whose offset is not a constant.
    auto flat = g_ebpf_platform_linux;
    flat.runs_ctx_access_as_written = true;
    flat.get_program_type = [](const std::string& section, const std::string& path) {
        EbpfProgramType type = g_ebpf_platform_linux.get_program_type(section, path);
        type.ctx_layout = nullptr;
        return type;
    };
    SECTION("unknown offset") {
        CHECK(required_context_size("fentry/f", {"r6 = r1", "call 7", "r0 &= 15", "r6 += r0", "r2 = *(u8 *)(r6 + 4)"},
                                    flat) == 20);
    }
    SECTION("in a loop") {
        // The analysis tries wider ranges of r6 before it finds that r6 is at most 9. The first test keeps the access
        // within the context even then. Only what the analysis finds in the end is reported.
        CHECK(required_context_size("fentry/f",
                                    {"r6 = 0", "<loop>:", "if r6 > 50 goto <out>", "r2 = r1", "r2 += r6",
                                     "r3 = *(u8 *)(r2 + 0)", "r6 += 1", "if r6 < 10 goto <loop>", "<out>:"},
                                    flat) == 10);
    }
}

TEST_CASE("Flat context platforms retain accesses through a context or other base", "[context][platform]") {
    auto flat = g_ebpf_platform_linux;
    flat.runs_ctx_access_as_written = true;
    CHECK(accepts_program(flat, through_ctx_or("r5", "r3 = *(u32 *)(r2 + 12)")));
    CHECK(accepts_program(flat, through_ctx_or("r5", "*(u32 *)(r2 + 8) = 0"), writable_ctx_section));
    CHECK(accepts_program(flat, load_through_socket_or_stack()));
    CHECK(accepts_program(flat, load_in_subprogram(false, true)));
}
