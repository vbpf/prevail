// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT

// This file is eBPF-specific, not derived from CRAB.

#include <array>
#include <bitset>
#include <optional>
#include <utility>
#include <variant>

#include "arith/dsl_syntax.hpp"
#include "config.hpp"
#include "crab/array_domain.hpp"
#include "crab/ebpf_domain.hpp"
#include "crab/region_semantics.hpp"
#include "crab/var_registry.hpp"
#include "ir/call_resolver.hpp"
#include "ir/program.hpp"
#include "ir/syntax.hpp"
#include "platform.hpp"

namespace prevail {

namespace {
// Internal control-flow signal used by EbpfChecker to abort the current
// assertion check. Caught only inside ebpf_domain_check, where it is
// converted into a VerificationError value. Not part of the public API.
struct VerificationFailureSignal final : std::runtime_error {
    /// The constraint that the state does not entail, if that is what the assertion lacks.
    std::optional<LinearConstraint> missing;

    explicit VerificationFailureSignal(const std::string& what, std::optional<LinearConstraint> missing = {})
        : std::runtime_error(what), missing(std::move(missing)) {}
};

bool is_power_of_two(const int size) { return size > 0 && (size & (size - 1)) == 0; }

bool field_is_present(const EbpfStructFieldDescriptor& field) { return field.offset >= 0 && field.span > 0; }

/// One past the last byte of a field, over all of its elements.
int field_end(const EbpfStructFieldDescriptor& field) { return field.offset + field.span * field.count; }

bool field_allows_access(EbpfStructFieldDescriptor field, const int offset, const int size,
                         const AccessType access_type, const bool sign_extending) {
    if (!field_is_present(field) || (sign_extending && field.no_sign_extension)) {
        return false;
    }
    if (field.count != 1) {
        // An array: the access is judged against the element that holds its first byte.
        if (field.count < 1 || offset < field.offset || offset >= field_end(field)) {
            return false;
        }
        field.offset += (offset - field.offset) / field.span * field.span;
        field.count = 1;
    }
    if (access_type == AccessType::write && field.permission == EbpfStructFieldPermission::read_only) {
        return false;
    }
    const bool narrow = access_type == AccessType::write ? field.allow_narrow_store : field.allow_narrow_access;
    if (narrow) {
        if (size <= field.max_access_width && is_power_of_two(size) && offset >= field.offset &&
            offset + size <= field.offset + field.span) {
            return true;
        }
    } else if (offset == field.offset && size == field.max_access_width) {
        return true;
    }
    return access_type == AccessType::read && is_power_of_two(size) && (field.extra_read_widths_at_start & size) != 0 &&
           offset == field.offset;
}

/// Whether a field of `descriptor` admits the access. `sign_extending` says that it is a load whose result
/// is sign-extended from `size` bytes.
bool is_valid_struct_access(const EbpfStructDescriptor& descriptor, const int offset, const int size,
                            const AccessType access_type, const bool sign_extending) {
    if (!descriptor.fields || size <= 0 || offset < 0 || offset >= descriptor.size || offset + size > descriptor.size ||
        offset % size != 0) {
        return false;
    }
    for (size_t i = 0; i < descriptor.field_count; ++i) {
        if (field_allows_access(descriptor.fields[i], offset, size, access_type, sign_extending)) {
            return true;
        }
    }
    return false;
}

template <size_t N>
bool write_may_touch_readonly_field(const TypeToNumDomain& state, const LinearExpression& lb,
                                    const LinearExpression& ub,
                                    const std::array<EbpfStructFieldDescriptor, N>& fields) {
    using namespace dsl_syntax;
    for (const EbpfStructFieldDescriptor& field : fields) {
        if (!field_is_present(field) || field.permission != EbpfStructFieldPermission::read_only) {
            continue;
        }
        if (state.intersect(ub > LinearExpression{field.offset}) &&
            state.intersect(lb < LinearExpression{field_end(field)})) {
            return true;
        }
    }
    return false;
}
} // namespace

class EbpfChecker final {
  public:
    explicit EbpfChecker(const EbpfDomain& dom, Assertion assertion, const AnalysisContext& context,
                         int& required_context_size)
        : assertion{std::move(assertion)}, dom(dom), context(context), required_context_size(required_context_size) {}

    void visit() { std::visit(*this, assertion); }

    void operator()(const Addable&) const;
    void operator()(const BoundedLoopCount&) const;
    void operator()(const Comparable&) const;
    void operator()(const FuncConstraint&) const;
    void operator()(const ValidDivisor&) const;
    void operator()(const TypeConstraint&) const;
    void operator()(const ValidAccess&) const;
    void operator()(const ValidCallbackTarget&) const;
    void operator()(const ValidMapKeyValue&) const;
    void operator()(const ValidMapType&) const;
    void operator()(const ValidSize&) const;
    void operator()(const ValidArgZero&) const;
    void operator()(const ValidReturnValue&) const;
    void operator()(const ValidStore&) const;
    void operator()(const ZeroCtxOffset&) const;

  private:
    /// `cst` must hold wherever its variables have a meaning.
    void require(const LinearConstraint& cst, const std::string& msg) const {
        if (!dom.state.entail(cst)) {
            throw_fail(msg, cst);
        }
    }

    [[noreturn]]
    void throw_fail(const std::string& msg, std::optional<LinearConstraint> missing = {}) const {
        throw VerificationFailureSignal(msg + " (" + to_string(assertion) + ")", std::move(missing));
    }

    /// The bytes [lb, ub) that a pointer refers to must lie in the memory it points into.
    void require_within(const RegionExtent& region, const LinearExpression& lb, const LinearExpression& ub,
                        const bool is_comparison) const {
        using namespace dsl_syntax;
        require(lb >= region.floor.value, "Lower bound must be at least " + to_string(region.floor));
        const bool may_exceed =
            is_comparison && region.comparison_ceiling && !dom.state.entail(ub <= region.ceiling.value);
        const PositionBound& ceiling = may_exceed ? *region.comparison_ceiling : region.ceiling;
        require(ub <= ceiling.value, "Upper bound must be at most " + to_string(ceiling));
    }

    /// Whether the region lets the program access it at all, wherever in it that is.
    void require_access_right(const Reg& pointer, const TypeEncoding type, const AccessType access_type) const {
        using namespace dsl_syntax;
        const bool reads = access_type == AccessType::read;
        const bool writes = access_type == AccessType::write;
        if (type == T_PACKET && writes && !context.program_info().type.packet_writable) {
            throw_fail("Packet is read-only");
        }
        if (type == T_SOCKET && writes) {
            throw_fail("Socket memory is read-only");
        }
        // Map memory may be read or written only as the map lets the program (see EbpfMapAccess).
        if (type == T_SHARED && reads) {
            require(reg_pack(pointer).shared_access <= 0, "Shared memory is write-only");
        }
        if (type == T_SHARED && writes) {
            require(reg_pack(pointer).shared_access >= 0, "Shared memory is read-only");
        }
    }

    /// The access must be one that a field of a structure of the runtime admits.
    void require_field_access(const EbpfStructDescriptor& layout, const ValidAccess& s, const LinearExpression& lb,
                              const std::string& what) const;

    void require_ctx_access(const ValidAccess& s, const RegionExtent& region, const LinearExpression& lb,
                            const LinearExpression& ub, bool is_comparison) const;

    const Assertion assertion;

    const EbpfDomain& dom;
    const AnalysisContext& context;

    /// Raised to the end of each access to the context that is admitted.
    int& required_context_size;
};

/// The base register of an instruction that accesses memory through one, if it is such an instruction.
static std::optional<Reg> memory_base(const Instruction& ins) {
    if (const auto* mem = std::get_if<Mem>(&ins)) {
        return mem->access.basereg;
    }
    if (const auto* atomic = std::get_if<Atomic>(&ins)) {
        return atomic->access.basereg;
    }
    return {};
}

TypeSet ebpf_domain_memory_base_types(const EbpfDomain& state, const Instruction& ins) {
    const auto base = memory_base(ins);
    return base && !state.is_bottom() ? state.state.types_of(*base) : TypeSet{};
}

std::optional<VerificationError> ebpf_domain_check_instruction(const TypeSet base_types,
                                                               const AnalysisContext& context) {
    // A runtime that lowers context and socket fields per instruction (see
    // ebpf_platform_t::runs_ctx_access_as_written) lowers each load or store once, whatever state
    // it runs in. So a base that is such a structure in one state must be the same kind of pointer in all
    // of them. ValidAccess accepts each possible type of a base on its own, and sees one state of one copy.
    if (!rewrites_ctx_access(context.program_info())) {
        return {};
    }
    const TypeSet lowered{T_CTX, T_SOCKET};
    if ((base_types & lowered).is_empty() || base_types.is_singleton()) {
        return {};
    }
    return VerificationError{"Same instruction cannot be used with base pointers of types " + base_types.to_string()};
}

std::optional<VerificationError> ebpf_domain_check(const EbpfDomain& dom, const Assertion& assertion,
                                                   const Label& where, const AnalysisContext& context) {
    int unused{};
    return ebpf_domain_check(dom, assertion, where, context, unused);
}

std::optional<VerificationError> ebpf_domain_check(const EbpfDomain& dom, const Assertion& assertion,
                                                   const Label& where, const AnalysisContext& context,
                                                   int& required_context_size) {
    if (dom.is_bottom()) {
        return {};
    }
    try {
        EbpfChecker{dom, assertion, context, required_context_size}.visit();
    } catch (const VerificationFailureSignal& signal) {
        VerificationError error(signal.what());
        error.where = where;
        return {std::move(error)};
    }
    return {};
}

bool ebpf_domain_assume(EbpfDomain& dom, const Assertion& assertion, const AnalysisContext& context) {
    // Each round makes the state entail one more of the constraints that the assertion requires. No round loses one
    // that the state has entailed before, and an assertion requires finitely many, so this ends.
    int unused{};
    while (!dom.is_bottom()) {
        try {
            EbpfChecker{dom, assertion, context, unused}.visit();
            return true;
        } catch (const VerificationFailureSignal& signal) {
            if (!signal.missing) {
                return false;
            }
            // If a register may have several types, assume() splits the state and joins the parts again, and may lose a
            // relation. The result is of use only if it is within the state before: otherwise a check that has passed,
            // of this assertion or of an earlier one, might not pass in it.
            TypeToNumDomain next = dom.state;
            next.assume(*signal.missing);
            if (!next.entail(*signal.missing) || !(next <= dom.state)) {
                return false;
            }
            dom.state = std::move(next);
        }
    }
    return false;
}

void EbpfChecker::operator()(const Comparable& s) const {
    using namespace dsl_syntax;
    if (dom.state.same_type(s.r1, s.r2)) {
        // Same type. If both are numbers, that's okay. Otherwise:
        const TypeSet pointer_types = dom.state.types_of(s.r1) & ~TS_NUM;
        // We must check that they belong to a singleton region:
        if (!pointer_types.is_subset_of(TS_SINGLETON_PTR) && !pointer_types.is_subset_of(TS_MAP)) {
            throw_fail("Cannot subtract pointers to non-singleton regions");
        }
        // Two stack pointers must be into the same frame: only then is their distance their offsets'.
        if (pointer_types.contains(T_STACK)) {
            require(eq(reg_pack(s.r1).stack_frame_top, reg_pack(s.r2).stack_frame_top),
                    "Cannot subtract pointers to different stack frames");
        }
        // And, to avoid wraparound errors, they must be within bounds.
        this->operator()(ValidAccess{context.runtime().max_call_stack_frames, s.r1, 0, Imm{0}, false});
        this->operator()(ValidAccess{context.runtime().max_call_stack_frames, s.r2, 0, Imm{0}, false});
    } else if (s.or_r2_is_number) {
        // _Maybe_ different types, so r2 must be a number.
        // We checked in a previous assertion that r1 is a pointer or a number.
        if (!dom.state.is_in_group(s.r2, TS_NUM)) {
            throw_fail("Cannot subtract pointers to different regions");
        }
    } else {
        // _Maybe_ different types. A pointer compared with a number is a null check, so the
        // number must be exactly zero: any other value would be compared with an address.
        if (!dom.state.is_in_group(s.r2, TS_NUM) || !dom.state.entail(reg_pack(s.r2).svalue == 0)) {
            throw_fail("Cannot compare values of different types");
        }
    }
}

void EbpfChecker::operator()(const Addable& s) const {
    if (!dom.state.types().given(s.ptr, TS_POINTER).is_in_group(s.num, TS_NUM)) {
        throw_fail("Only numbers can be added to pointers");
    }
}

// Whether the low half of a register can be zero. Zero has the same representation in the
// signed and the unsigned view, so either view excluding it proves the low half nonzero.
// Consulting both matters: a range like [1, 0xffffffff] crosses the 32-bit sign boundary,
// so sign-extending it yields the whole signed range, while zero-extending keeps it exact.
static bool may_be_zero_at_32_bits(const TypeToNumDomain& state, const RegPack& reg) {
    return state.eval_interval(reg.uvalue).zero_extend(32).contains(0) &&
           state.eval_interval(reg.svalue).sign_extend(32).contains(0);
}

void EbpfChecker::operator()(const ValidDivisor& s) const {
    using namespace dsl_syntax;
    if (const auto imm = std::get_if<Imm>(&s.divisor)) {
        // As for a register below, a 32-bit division divides by the immediate's low half.
        const uint64_t divisor = s.is64 ? imm->v : gsl::narrow_cast<uint32_t>(imm->v);
        if (!context.runtime().allow_division_by_zero && divisor == 0) {
            throw_fail("Possible division by zero");
        }
        return;
    }
    // The divisor's type is checked by the TypeConstraint emitted alongside this assertion.
    const Reg divisor_reg = std::get<Reg>(s.divisor);
    if (!context.runtime().allow_division_by_zero) {
        const auto reg = reg_pack(divisor_reg);
        if (s.is64) {
            const auto v = s.is_signed ? reg.svalue : reg.uvalue;
            require(v != 0, "Possible division by zero");
        } else if (may_be_zero_at_32_bits(dom.state, reg)) {
            // A 32-bit division divides by the register's low half, the same view the
            // transformer divides by. Testing all 64 bits instead would accept a divisor
            // like 0x1'0000'0000, whose low half -- the actual divisor -- is zero.
            throw_fail("Possible division by zero");
        }
    }
}

void EbpfChecker::operator()(const ValidStore& s) const {
    if (!dom.state.types().given(s.mem, ~TypeSet{T_STACK}).is_in_group(s.val, TS_NUM)) {
        throw_fail("Only numbers can be stored to externally-visible regions");
    }
}

void EbpfChecker::operator()(const TypeConstraint& s) const {
    const TypeSet required = to_typeset(s.types);
    if (dom.state.is_in_group(s.reg, required)) {
        return;
    }
    // A pointer that may be null is also a number (see TypeToNumDomain::assign_pointer). If that is all that is
    // wrong with it, say so: what the program lacks is a null check.
    if (dom.state.is_nullable_pointer(s.reg) && dom.state.is_in_group(s.reg, required | TS_NUM)) {
        switch (s.types) {
        case TypeGroup::dereferenceable: throw_fail("Possible null access"); // A load, a store or an atomic.
        case TypeGroup::ctx: throw_fail("Possible null pointer"); // An argument, or r6 of a legacy packet load.
        default: throw_fail("Possible null argument");            // Only calls ask for any other pointer type.
        }
    }
    throw_fail("Invalid type");
}

void EbpfChecker::operator()(const BoundedLoopCount& s) const {
    // Enforces an upper bound on loop iterations by checking that the loop counter
    // does not exceed the specified limit
    using namespace dsl_syntax;
    const auto counter = variable_registry.loop_counter(to_string(s.name));
    require(counter <= s.limit, "Loop counter is too large (max_loop_iterations)");
}

void EbpfChecker::operator()(const FuncConstraint& s) const {
    // Look up the helper function id.
    if (dom.state.is_bottom()) {
        return;
    }
    const auto src_interval = dom.state.eval_interval(reg_pack(s.reg).uvalue);
    if (const auto sn = src_interval.singleton()) {
        if (sn->fits<int32_t>()) {
            // We can now process it as if the id was immediate.
            const int32_t imm = sn->cast_to<int32_t>();
            if (!context.is_helper_usable(imm)) {
                throw_fail("invalid helper function id " + std::to_string(imm));
            }
            const Call call{.func = imm, .kind = CallKind::helper};
            // The id was unknown to cfg_builder::check_instruction_feature_support, so apply its gate here:
            // an unsupported call has an empty contract and would produce no preconditions below.
            const ResolvedCall resolved = resolve(call, context.program_info());
            if (!resolved.is_supported) {
                throw_fail(resolved.unsupported_reason);
            }
            // Likewise the limit on the stack that a tail call may leave to its callers, which the CFG
            // builder applies to a call whose helper is named in the instruction.
            if (resolved.contract.is_tail_call) {
                if (const auto violation = tail_call_stack_violation(s.call_stack_depth, context.runtime())) {
                    throw_fail(*violation);
                }
            }
            for (const Assertion& sub_assertion : get_assertions(call, context.program_info(), context.runtime(), {})) {
                // TODO: create explicit sub assertions elsewhere
                EbpfChecker{dom, sub_assertion, context, required_context_size}.visit();
            }
            return;
        }
    }
    throw_fail("callx helper function id is not a valid singleton");
}

void EbpfChecker::operator()(const ValidSize& s) const {
    using namespace dsl_syntax;
    const auto r = reg_pack(s.reg);
    require(s.can_be_zero ? r.svalue >= 0 : r.svalue > 0, "Invalid size");
}

void EbpfChecker::operator()(const ValidArgZero& s) const {
    using namespace dsl_syntax;
    const auto r = reg_pack(s.reg);
    require(r.svalue == 0, "Argument must be zero");
}

void EbpfChecker::operator()(const ValidReturnValue& s) const {
    using namespace dsl_syntax;
    // The whole register is held to the range, whichever part of it the runtime reads.
    const auto r = reg_pack(R0_RETURN_VALUE);
    require(r.svalue >= s.min, "Invalid return value for the program type");
    require(r.svalue <= s.max, "Invalid return value for the program type");
}

void EbpfChecker::operator()(const ValidCallbackTarget& s) const {
    const auto callback_interval = dom.state.eval_interval(reg_pack(s.reg).func_offset);
    const auto callback_target = callback_interval.singleton();
    if (!callback_target.has_value() || !callback_target->fits<int32_t>()) {
        throw_fail("callback function pointer must be a singleton code address");
    }

    const int32_t callback_label = callback_target->cast_to<int32_t>();
    if (!context.program.callback_target_labels().contains(callback_label)) {
        throw_fail("callback function pointer does not reference a valid callback entry");
    }
    if (!context.program.callback_targets_with_exit().contains(callback_label)) {
        throw_fail("callback function does not have a reachable exit");
    }
}

// Join of max_entries over the array maps the fd register may name, or nullopt if none of them is an array.
// The key must be proved in range for every array map the register may hold, so a single array in a
// mixed-type range is enough to require the check, and an unknown range counts as an unbounded array.
static std::optional<Interval> array_map_max_entries(const EbpfDomain& dom, const Reg& map_fd_reg,
                                                     const AnalysisContext& context) {
    const auto maps = dom.maps_of(map_fd_reg, context);
    if (!maps) {
        return Interval::top();
    }
    std::optional<Interval> result;
    for (const EbpfMapDescriptor* map : *maps) {
        if (context.platform().get_map_type(map->type).is_array) {
            result = result.value_or(Interval::bottom()) | Interval{map->max_entries};
        }
    }
    return result;
}

void EbpfChecker::operator()(const ValidMapKeyValue& s) const {
    using namespace dsl_syntax;

    // In strict mode, an array-map key must be a known in-range index.
    const std::optional<Interval> array_max_entries =
        context.runtime().strict && s.key ? array_map_max_entries(dom, s.map_fd_reg, context) : std::nullopt;

    const std::string what = s.key ? "Map key size" : "Map value size";
    const auto width =
        dom.map_attribute(s.map_fd_reg, context, s.key ? &EbpfMapDescriptor::key_size : &EbpfMapDescriptor::value_size)
            .singleton();
    if (!width) {
        throw_fail(what + " is not singleton");
    }
    if (!width->fits<uint32_t>()) {
        throw_fail(what + " is out of supported range");
    }

    for (const TypeEncoding type : dom.state.iterate_types(s.access_reg)) {
        if (type != T_STACK && type != T_PACKET && type != T_SHARED) {
            throw_fail("Only stack, packet, or shared can be used as a parameter");
        }
        // The helper reads or writes all `width` bytes through the pointer, so the whole range
        // must lie inside the region, as for a direct dereference.
        const RegionExtent region = *region_extent(context, s.access_reg, type);
        const Variable lb = region.position;
        if (type == T_STACK) {
            require_within(live_stack_extent(context, s.access_reg), lb, lb + *width, false);
        }
        require_within(region, lb, lb + *width, false);
        require_access_right(s.access_reg, type, s.access_type);
        if (type == T_STACK) {
            if (!dom.holds_numbers(s.access_reg, 0, *width)) {
                const Interval offset = dom.state.eval_interval(lb);
                const auto bound = [](const std::optional<Number>& n, const std::string& infinity) {
                    return n && n->fits<int32_t>() ? std::to_string(n->narrow<int32_t>()) : infinity;
                };
                throw_fail("Illegal map update with a non-numerical value [" + bound(offset.lb().number(), "-oo") +
                           "-" + bound((offset + Interval{*width}).ub().number(), "oo") + ")");
            }
        }
        if (array_max_entries) {
            if (type != T_STACK) {
                // The contents of other regions are not tracked, so the index cannot be bounded.
                throw_fail("Array index must be on the stack");
            }
            const std::optional<Number> offset = dom.state.eval_interval(lb).singleton();
            if (!offset) {
                throw_fail("Pointer must be a singleton");
            }
            // Look up the value pointed to by the key pointer.
            const Variable key_value = Location::cell(offset->narrow<uint64_t>(), sizeof(uint32_t))[DataKind::svalues];
            const auto max_entries = array_max_entries->lb().number();
            if (!max_entries) {
                throw_fail("Max entries is not finite");
            }
            require(key_value < *max_entries, "Array index overflow");
            require(key_value >= 0, "Array index underflow");
        }
    }
}

void EbpfChecker::operator()(const ValidMapType& s) const {
    if (dom.state.is_bottom()) {
        return;
    }
    // The register may refer to any map in its fd range, so every one of them must be allowed;
    // an unknown range cannot be proven compatible.
    const auto maps = dom.maps_of(s.map_fd_reg, context);
    if (!maps) {
        const int max_maps = context.runtime().max_map_fd_range;
        const auto span = dom.state.eval_interval(reg_pack(s.map_fd_reg).map_fd).finite_size();
        if (span && *span >= max_maps) {
            throw_fail("map fd range exceeds " + std::to_string(max_maps) + " maps (max_map_fd_range) for " +
                       s.helper_name);
        }
        throw_fail("map type is not known for " + s.helper_name);
    }
    for (const EbpfMapDescriptor* map : *maps) {
        if (s.modifies_map && map->program_access == EbpfMapAccess::read_only) {
            throw_fail("Map is read-only for " + s.helper_name);
        }
        if (s.allowed_map_types == 0) {
            continue;
        }
        const uint32_t map_type = map->type;
        // UNSPEC (0) means the ELF metadata did not say; allow it rather than reject every such program.
        if (map_type == 0) {
            continue;
        }
        if (map_type >= 64) {
            throw_fail("map type " + std::to_string(map_type) + " is out of supported range for " + s.helper_name);
        }
        if ((s.allowed_map_types & (uint64_t{1} << map_type)) == 0) {
            throw_fail("map type " + std::to_string(map_type) + " is not allowed for " + s.helper_name);
        }
    }
}

void EbpfChecker::require_field_access(const EbpfStructDescriptor& layout, const ValidAccess& s,
                                       const LinearExpression& lb, const std::string& what) const {
    const std::string title = static_cast<char>(std::toupper(what.front())) + what.substr(1);
    const auto* width = std::get_if<Imm>(&s.width);
    if (!width) {
        throw_fail(title + " access size must be constant");
    }
    const auto offset = dom.state.eval_interval(lb).singleton();
    if (!offset || !offset->fits_cast_to<int32_t>()) {
        throw_fail(title + " access offset must be precise");
    }
    if (!is_valid_struct_access(layout, offset->cast_to<int32_t>(), static_cast<int>(width->v), s.access_type,
                                s.sign_extending)) {
        throw_fail("Invalid " + what + " access");
    }
}

void EbpfChecker::require_ctx_access(const ValidAccess& s, const RegionExtent& region, const LinearExpression& lb,
                                     const LinearExpression& ub, const bool is_comparison) const {
    using namespace dsl_syntax;
    const bool rewrites_access = rewrites_ctx_access(context.program_info());
    if (!is_comparison && rewrites_access) {
        // Linux rewrites a context access according to its instruction
        // offset alone. A shifted base would select a different runtime
        // field than the total offset used by our abstract transformer.
        require(region.position == 0, "Nonzero context offset");
        // The rewrite also needs the base to be the context in every state in which
        // the instruction runs. One state cannot show that: see
        // ebpf_domain_check_instruction().
    }
    const auto* desc = context.program_info().type.ctx_descriptor;
    if (s.access_type == AccessType::write && desc->end >= 0) {
        const int field_width = desc->end - desc->data;
        if (field_width <= 0) {
            throw_fail("Cannot write to context with unexpected pointer-field layout");
        }
        const auto pointer_field = [&](const int offset) {
            return EbpfStructFieldDescriptor{.offset = offset,
                                             .span = field_width,
                                             .permission = EbpfStructFieldPermission::read_only,
                                             .max_access_width = field_width};
        };
        const std::array packet_pointer_fields{pointer_field(desc->data), pointer_field(desc->end),
                                               pointer_field(desc->meta)};
        if (write_may_touch_readonly_field(dom.state, lb, ub, packet_pointer_fields)) {
            throw_fail("Cannot write to context pointer field");
        }
    }
    require_within(region, lb, ub, is_comparison);
    // Being in bounds does not make a store safe when the context is live kernel
    // state (the pt_regs of a probed function, the saved arguments of a traced one).
    if (s.access_type == AccessType::write && !context.program_info().type.ctx_writable) {
        throw_fail("Context is read-only");
    }
    if (is_comparison) {
        return;
    }
    // Where the runtime rewrites a context access by the field it names, being in bounds is not
    // enough: what executes is an access to whatever backs that field, of the width the runtime
    // chooses. So the access must be one that a field of the layout admits, which takes a known
    // offset and width.
    if (const auto* layout = context.program_info().type.ctx_layout) {
        require_field_access(*layout, s, lb, "context");
    } else if (rewrites_access) {
        // Such a runtime does not run the access as written, and without a layout nothing says what
        // it runs instead: the bounds above describe memory that the context is not.
        throw_fail("Context layout is unavailable");
    }
    // T_CTX: no null test. The context may be null (see may_be_address_zero() in
    // ebpf_transformer.cpp), but the access is still sound under the runtime contract:
    // a program is started only on a context of at least required_context_size bytes (Linux
    // refuses the run unless ctx_size_in >= max_ctx_offset), so an access here
    // never executes with a null base.
    //
    // This is the only place that admits an access to the context, so none is missed. That the
    // access ends within the region was checked above, whether or not the bounds of `ub` show it.
    const auto end = dom.state.eval_interval(ub).ub().number();
    const bool is_known = end && *end >= 0 && *end <= desc->size;
    required_context_size = std::max(required_context_size, is_known ? end->narrow<int>() : desc->size);
}

void EbpfChecker::operator()(const ValidAccess& s) const {
    using namespace dsl_syntax;
    // An access of no bytes stands for a comparison: what matters is the address alone.
    const bool is_comparison = s.width == Value{Imm{0}};
    const LinearExpression width = std::holds_alternative<Imm>(s.width)
                                       ? LinearExpression{std::get<Imm>(s.width).v}
                                       : LinearExpression{reg_pack(std::get<Reg>(s.width)).svalue};
    for (const TypeEncoding type : dom.state.iterate_types(s.reg)) {
        if (const auto region = region_extent(context, s.reg, type)) {
            const LinearExpression lb = region->position + s.offset;
            const LinearExpression ub = lb + width;
            if (type == T_CTX) {
                require_ctx_access(s, *region, lb, ub, is_comparison);
                continue;
            }
            if (type == T_STACK) {
                // Its frame is a part of the stack. An access outside of the stack altogether is reported as that.
                require_within(live_stack_extent(context, s.reg), lb, ub, is_comparison);
            }
            require_within(*region, lb, ub, is_comparison);
            require_access_right(s.reg, type, s.access_type);
            if (type == T_STACK && s.access_type == AccessType::read && !dom.holds_numbers(s.reg, s.offset, width) &&
                !(s.is_load && dom.holds_value(s.reg, s.offset, width))) {
                throw_fail("Stack content is not numeric");
            }
            if (type == T_SOCKET && !is_comparison) {
                require_field_access(*context.platform().sock_common_layout, s, lb, "socket");
            }
            continue;
        }
        // There is no memory of a known extent there.
        if (type == T_UNINIT) {
            throw_fail("Invalid type");
        }
        if (type == T_SOCKET) {
            throw_fail("Socket layout is unavailable");
        }
        if (is_comparison) {
            continue;
        }
        switch (type) {
        case T_NUM:
            // This includes the null alternative of a pointer that may be null.
            if (!s.or_null) {
                throw_fail("Only pointers can be dereferenced");
            }
            require(reg_pack(s.reg).svalue == 0, "Non-null number");
            require(width == 0, "Non-zero access size with null pointer");
            break;
        case T_MAP:
        case T_MAP_PROGRAMS: throw_fail("FDs cannot be dereferenced directly");
        case T_FUNC: throw_fail("Function pointers cannot be dereferenced");
        // TODO: implement proper access checks for T_BTF_ID.
        default: throw_fail("Unsupported pointer type for memory access");
        }
    }
}

void EbpfChecker::operator()(const ZeroCtxOffset& s) const {
    using namespace dsl_syntax;
    const auto reg = reg_pack(s.reg);
    // A field is only meaningful on the paths where the register has that type:
    // after a join of ctx and number, ctx_offset says nothing about the number paths and
    // svalue nothing about the ctx paths. So, as in ValidAccess, every possible type is
    // checked against its own variable rather than relying on ctx_offset alone.
    for (const auto type : dom.state.iterate_types(s.reg)) {
        switch (type) {
        case T_CTX: require(reg.ctx_offset == 0, "Nonzero context offset"); break;
        case T_NUM:
            if (!s.or_null) {
                throw_fail("Invalid type");
            }
            require(reg.svalue == 0, "Non-null number");
            break;
        default: throw_fail("Invalid type");
        }
    }
}

} // namespace prevail
