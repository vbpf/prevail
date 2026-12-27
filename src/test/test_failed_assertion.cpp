// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT

// After an assertion that fails, the analysis goes on with the states in which it holds. What was checked before must
// hold in them too, since the semantics of the instruction rely on it.

#include <catch2/catch_all.hpp>

#include "arith/dsl_syntax.hpp"
#include "crab/ebpf_domain.hpp"
#include "ir/program.hpp"
#include "platform.hpp"
#include "verifier.hpp"

using namespace prevail;

namespace {

AnalysisContext exit_context() {
    const VerifierOptions options{};
    const ProgramInfo info{.platform = &g_ebpf_platform_linux,
                           .type = g_ebpf_platform_linux.get_program_type("unspec", "unspec")};
    const InstructionSeq sequence{{Label{0}, Exit{}, std::nullopt}};
    return AnalysisContext{Program::from_sequence(sequence, info, options), options};
}

/// r2 points into the packet, with at least 5 bytes behind it, or to the start of a map value of 16 bytes that may be
/// read-only. `types` says which of the two are possible.
EbpfDomain packet_or_map_value(const AnalysisContext& context, const TypeSet types) {
    using namespace dsl_syntax;
    const RegPack r2 = reg_pack(2);
    const Variable packet_size = variable_registry.packet_size();
    EbpfDomain dom = EbpfDomain::top(context);
    dom.state.restrict_to(Reg{2}, types);
    dom.state.assign(variable_registry.meta_offset(), 0);
    dom.state.set(packet_size, Interval{5, 9});
    if (types.contains(T_PACKET)) {
        dom.state.set(r2.packet_offset, Interval{0, 4});
        dom.state.add_unguarded(r2.packet_offset + 5 <= packet_size);
    }
    dom.state.assign(r2.shared_offset, 0);
    dom.state.assign(r2.shared_region_size, 16);
    dom.state.set(r2.shared_access, Interval{-1, 0});
    return dom;
}

Assertion access_r2(const uint64_t width, const AccessType access_type) {
    return ValidAccess{
        .call_stack_depth = 1, .reg = Reg{2}, .offset = 0, .width = Imm{width}, .access_type = access_type};
}

} // namespace

TEST_CASE("an assumption does not lose what was checked before", "[failed_assertion]") {
    const AnalysisContext context = exit_context();
    const Assertion read = access_r2(4, AccessType::read);
    const Assertion write = access_r2(1, AccessType::write);
    const auto holds = [&](const EbpfDomain& dom, const Assertion& assertion) {
        return !ebpf_domain_check(dom, assertion, Label{0}, context);
    };

    SECTION("one type: the map value is writable") {
        const EbpfDomain before = packet_or_map_value(context, TypeSet{T_SHARED});
        REQUIRE(holds(before, read));
        REQUIRE_FALSE(holds(before, write));

        EbpfDomain after = before;
        REQUIRE(ebpf_domain_assume(after, write, context));
        CHECK_FALSE(after.is_bottom());
        CHECK(after <= before);
        CHECK(holds(after, write));
        CHECK(holds(after, read));
    }
    SECTION("two types: the map value is writable, but how many bytes the packet has is lost") {
        // The read of 4 bytes needs the relation of the offset to the size of the packet. The states in which r2 points
        // into the packet are split from the others, and the relation is lost when they are joined again.
        const EbpfDomain before = packet_or_map_value(context, TypeSet{T_PACKET, T_SHARED});
        REQUIRE(holds(before, read));
        REQUIRE_FALSE(holds(before, write));

        TypeToNumDomain assumed = before.state;
        using namespace dsl_syntax;
        assumed.assume(reg_pack(2).shared_access >= 0);
        REQUIRE_FALSE(assumed <= before.state);

        // If a more precise domain keeps the relation, the assumption may succeed.
        EbpfDomain after = before;
        CHECK_FALSE(ebpf_domain_assume(after, write, context));
    }
}
