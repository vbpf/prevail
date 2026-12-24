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
    using std::runtime_error::runtime_error;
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
bool write_may_touch_readonly_field(const NumAbsDomain& values, const LinearExpression& lb, const LinearExpression& ub,
                                    const std::array<EbpfStructFieldDescriptor, N>& fields) {
    using namespace dsl_syntax;
    for (const EbpfStructFieldDescriptor& field : fields) {
        if (!field_is_present(field) || field.permission != EbpfStructFieldPermission::read_only) {
            continue;
        }
        if (values.intersect(ub > LinearExpression{field.offset}) &&
            values.intersect(lb < LinearExpression{field_end(field)})) {
            return true;
        }
    }
    return false;
}
} // namespace

class EbpfChecker final {
  public:
    explicit EbpfChecker(const EbpfDomain& dom, Assertion assertion, const AnalysisContext& context)
        : assertion{std::move(assertion)}, dom(dom), context(context) {}

    void visit() { std::visit(*this, assertion); }

    void operator()(const Addable&) const;
    void operator()(const BoundedLoopCount&) const;
    void operator()(const Comparable&) const;
    void operator()(const FuncConstraint&) const;
    void operator()(const NonNull&) const;
    void operator()(const ValidDivisor&) const;
    void operator()(const TypeConstraint&) const;
    void operator()(const ValidAccess&) const;
    void operator()(const ValidCallbackTarget&) const;
    void operator()(const ValidMapKeyValue&) const;
    void operator()(const ValidMapType&) const;
    void operator()(const ValidSize&) const;
    void operator()(const ValidArgZero&) const;
    void operator()(const ValidArgNonNull&) const;
    void operator()(const ValidReturnValue&) const;
    void operator()(const ValidStore&) const;
    void operator()(const ZeroCtxOffset&) const;

  private:
    void require_value(const TypeToNumDomain& inv, const LinearConstraint& cst, const std::string& msg) const {
        if (!inv.values.entail(cst)) {
            throw_fail(msg);
        }
    }

    [[noreturn]]
    void throw_fail(const std::string& msg) const {
        throw VerificationFailureSignal(msg + " (" + to_string(assertion) + ")");
    }

    // Per-region bounds checks compose two primitives at each call site, so
    // the floor and ceiling for a given access are spelled out where they
    // are checked rather than picked by a dispatcher.
    void require_lower_bound(const LinearExpression& access_lb, const LinearExpression& floor,
                             const std::string& msg) const {
        using namespace dsl_syntax;
        require_value(dom.state, access_lb >= floor, msg);
    }
    void require_upper_bound(const LinearExpression& access_ub, const LinearExpression& ceiling,
                             const std::string& msg) const {
        using namespace dsl_syntax;
        require_value(dom.state, access_ub <= ceiling, msg);
    }

    // An access through a stack pointer must lie within the call frame that the pointer was derived from
    // (see RegPack::stack_frame_top). The frames share one axis of stack_offsets, a frame apart, but that
    // is bookkeeping: where a runtime puts a callee's frame relative to its caller's is its own choice,
    // so the bytes just above a function's r10 are not known to be its caller's, and a pointer moved out
    // of its frame is not a pointer into the next one.
    void require_within_stack_frame(const RegPack& reg, const LinearExpression& lb, const LinearExpression& ub) const {
        using namespace dsl_syntax;
        const std::string frame_top = variable_registry.name(reg.stack_frame_top);
        require_lower_bound(lb, reg.stack_frame_top - context.runtime().subprogram_stack_size,
                            "Lower bound must be at least " + frame_top + " - subprogram_stack_size");
        require_upper_bound(ub, reg.stack_frame_top, "Upper bound must be at most " + frame_top);
    }

    // Map memory may be read or written only as the map lets the program (see EbpfMapAccess).
    void require_shared_access(const RegPack& reg, const AccessType access_type) const {
        using namespace dsl_syntax;
        switch (access_type) {
        case AccessType::compare: break;
        case AccessType::read: require_value(dom.state, reg.shared_access <= 0, "Shared memory is write-only"); break;
        case AccessType::write: require_value(dom.state, reg.shared_access >= 0, "Shared memory is read-only"); break;
        }
    }

    // A null pointer access is only valid with zero width.
    void require_zero_width(const Value& width) const {
        using namespace dsl_syntax;
        if (std::holds_alternative<Imm>(width)) {
            if (std::get<Imm>(width).v != 0) {
                throw_fail("Non-zero access size with null pointer");
            }
        } else {
            require_value(dom.state, reg_pack(std::get<Reg>(width)).svalue == 0,
                          "Non-zero access size with null pointer");
        }
    }

    // A nullable pointer (e.g. an unchecked map lookup result) keeps its pointer type,
    // so null is ruled out by value. Where null is admitted, a pointer that may be null
    // is held to the same rule as a literal null: the access width must be zero.
    void require_non_null_or_zero_width(const ValidAccess& s) const {
        using namespace dsl_syntax;
        const auto non_null = reg_pack(s.reg).uvalue > 0;
        if (s.or_null && !dom.state.values.entail(non_null)) {
            require_zero_width(s.width);
        } else {
            require_value(dom.state, non_null, "Possible null access");
        }
    }

    const Assertion assertion;

    const EbpfDomain& dom;
    const AnalysisContext& context;

  public:
    /// The types that `reg` may have in any of `states`.
    static TypeSet types_over(const std::vector<const EbpfDomain*>& states, const Reg& reg) {
        TypeSet types;
        for (const EbpfDomain* state : states) {
            for (const TypeEncoding type : state->state.enumerate_types(reg)) {
                types |= TypeSet{type};
            }
        }
        return types;
    }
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

std::optional<VerificationError> ebpf_domain_check_instruction(const std::vector<const EbpfDomain*>& states,
                                                               const Instruction& ins, const AnalysisContext& context) {
    // A runtime that lowers context and socket fields per instruction (see
    // ebpf_platform_t::runs_ctx_access_as_written) lowers each load or store once, whatever state
    // it runs in. So a base that is such a structure in one state must be the same kind of pointer in all
    // of them. ValidAccess accepts each possible type of a base on its own, and sees one state of one copy.
    if (!rewrites_ctx_access(context.program_info())) {
        return {};
    }
    const auto base = memory_base(ins);
    if (!base) {
        return {};
    }
    const TypeSet lowered{T_CTX, T_SOCKET};
    const TypeSet base_types = EbpfChecker::types_over(states, *base);
    if ((base_types & lowered).is_empty() || base_types.is_singleton()) {
        return {};
    }
    return VerificationError{"Same instruction cannot be used with base pointers of types " + base_types.to_string()};
}

std::optional<VerificationError> ebpf_domain_check(const EbpfDomain& dom, const Assertion& assertion,
                                                   const Label& where, const AnalysisContext& context) {
    if (dom.is_bottom()) {
        return {};
    }
    try {
        EbpfChecker{dom, assertion, context}.visit();
    } catch (const VerificationFailureSignal& signal) {
        VerificationError error(signal.what());
        error.where = where;
        return {std::move(error)};
    }
    return {};
}

void EbpfChecker::operator()(const Comparable& s) const {
    using namespace dsl_syntax;
    if (dom.state.same_type(s.r1, s.r2)) {
        // Same type. If both are numbers, that's okay. Otherwise:
        TypeDomain non_number_types = dom.state.types;
        non_number_types.remove_type(reg_type(s.r2), T_NUM);
        // We must check that they belong to a singleton region:
        if (!non_number_types.is_in_group(s.r1, TS_SINGLETON_PTR) && !non_number_types.is_in_group(s.r1, TS_MAP)) {
            throw_fail("Cannot subtract pointers to non-singleton regions");
        }
        // Two stack pointers must be into the same frame: only then is their distance their offsets'.
        if (non_number_types.may_have_type(s.r1, T_STACK)) {
            require_value(dom.state, eq(reg_pack(s.r1).stack_frame_top, reg_pack(s.r2).stack_frame_top),
                          "Cannot subtract pointers to different stack frames");
        }
        // And, to avoid wraparound errors, they must be within bounds.
        this->operator()(ValidAccess{context.runtime().max_call_stack_frames, s.r1, 0, Imm{0}, false});
        this->operator()(ValidAccess{context.runtime().max_call_stack_frames, s.r2, 0, Imm{0}, false});
    } else if (s.or_r2_is_number) {
        // _Maybe_ different types, so r2 must be a number.
        // We checked in a previous assertion that r1 is a pointer or a number.
        if (!dom.state.entail_type(reg_type(s.r2), T_NUM)) {
            throw_fail("Cannot subtract pointers to different regions");
        }
    } else {
        // _Maybe_ different types. A pointer compared with a number is a null check, so the
        // number must be exactly zero: any other value would be compared with an address.
        if (!dom.state.entail_type(reg_type(s.r2), T_NUM) || !dom.state.values.entail(reg_pack(s.r2).svalue == 0)) {
            throw_fail("Cannot compare values of different types");
        }
    }
}

void EbpfChecker::operator()(const Addable& s) const {
    if (!dom.state.implies_superset(s.ptr, TS_POINTER, s.num, TS_NUM)) {
        throw_fail("Only numbers can be added to pointers");
    }
}

void EbpfChecker::operator()(const NonNull& s) const {
    using namespace dsl_syntax;
    // Numbers and pointers to the singleton regions need no null check. Stack and packet
    // pointers are never null; the context pointer may be null at entry, but it is never
    // dereferenced then (see the T_CTX case of ValidAccess). Any other pointer is null unless
    // uvalue > 0 has been established, the same fact a dereference requires.
    if (dom.state.is_in_group(s.reg, TS_NUM | TS_SINGLETON_PTR)) {
        return;
    }
    require_value(dom.state, reg_pack(s.reg).uvalue > 0, "Pointer arithmetic on a possibly null pointer");
}

// Whether the low half of a register can be zero. Zero has the same representation in the
// signed and the unsigned view, so either view excluding it proves the low half nonzero.
// Consulting both matters: a range like [1, 0xffffffff] crosses the 32-bit sign boundary,
// so sign-extending it yields the whole signed range, while zero-extending keeps it exact.
static bool may_be_zero_at_32_bits(const TypeToNumDomain& state, const RegPack& reg) {
    return state.values->eval_interval(reg.uvalue, 32).contains(0) &&
           state.values->eval_interval(reg.svalue, 32).contains(0);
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
            require_value(dom.state, v != 0, "Possible division by zero");
        } else if (may_be_zero_at_32_bits(dom.state, reg)) {
            // A 32-bit division divides by the register's low half, the same view the
            // transformer divides by. Testing all 64 bits instead would accept a divisor
            // like 0x1'0000'0000, whose low half -- the actual divisor -- is zero.
            throw_fail("Possible division by zero");
        }
    }
}

void EbpfChecker::operator()(const ValidStore& s) const {
    if (!dom.state.implies_not_type(s.mem, T_STACK, s.val, TS_NUM)) {
        throw_fail("Only numbers can be stored to externally-visible regions");
    }
}

void EbpfChecker::operator()(const TypeConstraint& s) const {
    if (!dom.state.is_in_group(s.reg, to_typeset(s.types))) {
        throw_fail("Invalid type");
    }
}

void EbpfChecker::operator()(const BoundedLoopCount& s) const {
    // Enforces an upper bound on loop iterations by checking that the loop counter
    // does not exceed the specified limit
    using namespace dsl_syntax;
    const auto counter = variable_registry.loop_counter(to_string(s.name));
    require_value(dom.state, counter <= s.limit, "Loop counter is too large (max_loop_iterations)");
}

void EbpfChecker::operator()(const FuncConstraint& s) const {
    // Look up the helper function id.
    if (dom.state.is_bottom()) {
        return;
    }
    const auto src_interval = dom.state.values.eval_interval(reg_pack(s.reg).uvalue);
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
                EbpfChecker{dom, sub_assertion, context}.visit();
            }
            return;
        }
    }
    throw_fail("callx helper function id is not a valid singleton");
}

void EbpfChecker::operator()(const ValidSize& s) const {
    using namespace dsl_syntax;
    const auto r = reg_pack(s.reg);
    require_value(dom.state, s.can_be_zero ? r.svalue >= 0 : r.svalue > 0, "Invalid size");
}

void EbpfChecker::operator()(const ValidArgZero& s) const {
    using namespace dsl_syntax;
    const auto r = reg_pack(s.reg);
    require_value(dom.state, r.svalue == 0, "Argument must be zero");
}

void EbpfChecker::operator()(const ValidArgNonNull& s) const {
    using namespace dsl_syntax;
    const auto r = reg_pack(s.reg);
    require_value(dom.state, r.uvalue > 0, "Possible null argument");
}

void EbpfChecker::operator()(const ValidReturnValue& s) const {
    using namespace dsl_syntax;
    // The whole register is held to the range, whichever part of it the runtime reads.
    const auto r = reg_pack(R0_RETURN_VALUE);
    require_value(dom.state, r.svalue >= s.min, "Invalid return value for the program type");
    require_value(dom.state, r.svalue <= s.max, "Invalid return value for the program type");
}

void EbpfChecker::operator()(const ValidCallbackTarget& s) const {
    const auto callback_interval = dom.state.values.eval_interval(reg_pack(s.reg).func_offset);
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
    int32_t start_fd, end_fd;
    if (!dom.get_map_fd_range(map_fd_reg, context, &start_fd, &end_fd)) {
        return Interval::top();
    }

    std::optional<Interval> result;
    for (int32_t map_fd = start_fd; map_fd <= end_fd; map_fd++) {
        const auto& map = context.map_descriptor(map_fd);
        if (context.platform().get_map_type(map.type).is_array) {
            result = result.has_value() ? *result | Interval{map.max_entries} : Interval{map.max_entries};
        }
    }
    return result;
}

void EbpfChecker::operator()(const ValidMapKeyValue& s) const {
    using namespace dsl_syntax;

    // In strict mode, an array-map key must be a known in-range index.
    const std::optional<Interval> array_max_entries =
        context.runtime().strict ? array_map_max_entries(dom, s.map_fd_reg, context) : std::nullopt;

    const auto access_reg = reg_pack(s.access_reg);
    Number width;
    if (s.key) {
        const auto key_size = dom.get_map_key_size(s.map_fd_reg, context).singleton();
        if (!key_size.has_value()) {
            throw_fail("Map key size is not singleton");
        }
        if (!key_size->fits<uint32_t>()) {
            throw_fail("Map key size is out of supported range");
        }
        width = *key_size;
    } else {
        const auto value_size = dom.get_map_value_size(s.map_fd_reg, context).singleton();
        if (!value_size.has_value()) {
            throw_fail("Map value size is not singleton");
        }
        if (!value_size->fits<uint32_t>()) {
            throw_fail("Map value size is out of supported range");
        }
        width = *value_size;
    }

    for (const auto access_reg_type : dom.state.enumerate_types(s.access_reg)) {
        switch (access_reg_type) {
        case T_STACK: {
            // The helper reads or writes all `width` bytes through the pointer, so the whole range
            // must lie inside the stack, with the same floor and ceiling as a direct dereference.
            // all_num_width() alone is not enough: it clips the range to the stack before testing it.
            Variable lb = access_reg.stack_offset;
            LinearExpression ub = LinearExpression{lb} + LinearExpression{width};
            require_lower_bound(lb, reg_pack(R10_STACK_POINTER).stack_offset - context.runtime().subprogram_stack_size,
                                "Lower bound must be at least r10.stack_offset - subprogram_stack_size");
            require_upper_bound(ub, LinearExpression{context.runtime().total_stack_size()},
                                "Upper bound must be at most total_stack_size");
            require_within_stack_frame(access_reg, lb, ub);
            Interval offset = dom.state.values.eval_interval(access_reg.stack_offset);
            if (!dom.stack->all_num_width(offset, Interval{width})) {
                auto lb_is = offset.lb().number();
                std::string lb_s = lb_is && lb_is->fits<int32_t>() ? std::to_string(lb_is->narrow<int32_t>()) : "-oo";
                Interval ub = offset + Interval{width};
                auto ub_is = ub.ub().number();
                std::string ub_s = ub_is && ub_is->fits<int32_t>() ? std::to_string(ub_is->narrow<int32_t>()) : "oo";
                require_value(dom.state, LinearConstraint::false_const(),
                              "Illegal map update with a non-numerical value [" + lb_s + "-" + ub_s + ")");
            } else if (array_max_entries.has_value()) {
                // Get offset value.
                Variable key_ptr = access_reg.stack_offset;
                std::optional<Number> offset_num = dom.state.values.eval_interval(key_ptr).singleton();
                if (!offset_num.has_value()) {
                    throw_fail("Pointer must be a singleton");
                } else if (s.key) {
                    // Look up the value pointed to by the key pointer.
                    Variable key_value =
                        variable_registry.cell_var(DataKind::svalues, offset_num.value(), sizeof(uint32_t));

                    if (auto max_entries = array_max_entries->lb().number()) {
                        require_value(dom.state, key_value < *max_entries, "Array index overflow");
                    } else {
                        throw_fail("Max entries is not finite");
                    }
                    require_value(dom.state, key_value >= 0, "Array index underflow");
                }
            }
            break;
        }
        case T_PACKET: {
            Variable lb = access_reg.packet_offset;
            LinearExpression ub = LinearExpression{lb} + LinearExpression{width};
            require_lower_bound(lb, variable_registry.meta_offset(), "Lower bound must be at least meta_offset");
            require_upper_bound(ub, variable_registry.packet_size(), "Upper bound must be at most packet_size");
            if (s.access_type == AccessType::write && !context.program_info().type.packet_writable) {
                throw_fail("Packet is read-only");
            }
            if (array_max_entries.has_value() && s.key) {
                // Packet contents are not tracked, so the index cannot be bounded.
                throw_fail("Array index must be on the stack");
            }
            break;
        }
        case T_SHARED: {
            Variable lb = access_reg.shared_offset;
            LinearExpression ub = LinearExpression{lb} + LinearExpression{width};
            require_lower_bound(lb, LinearExpression{0}, "Lower bound must be at least 0");
            require_upper_bound(ub, access_reg.shared_region_size,
                                "Upper bound must be at most " + variable_registry.name(access_reg.shared_region_size));
            require_value(dom.state, access_reg.uvalue > 0, "Possible null access");
            // Shared memory is zero-initialized when created, so it may be read and written as the map allows.
            require_shared_access(access_reg, s.access_type);
            if (array_max_entries.has_value() && s.key) {
                // Shared memory contents are not tracked, so the index cannot be bounded.
                throw_fail("Array index must be on the stack");
            }
            break;
        }
        default: throw_fail("Only stack, packet, or shared can be used as a parameter");
        }
    }
}

void EbpfChecker::operator()(const ValidMapType& s) const {
    if (dom.state.is_bottom()) {
        return;
    }
    // The register may refer to any map in its fd range, so every one of them must be allowed;
    // an unknown range cannot be proven compatible.
    int32_t start_fd, end_fd;
    if (!dom.get_map_fd_range(s.map_fd_reg, context, &start_fd, &end_fd)) {
        const int max_maps = context.runtime().max_map_fd_range;
        const auto span = dom.state.values.eval_interval(reg_pack(s.map_fd_reg).map_fd).finite_size();
        if (span && *span >= max_maps) {
            throw_fail("map fd range exceeds " + std::to_string(max_maps) + " maps (max_map_fd_range) for " +
                       s.helper_name);
        }
        throw_fail("map type is not known for " + s.helper_name);
    }
    for (int32_t map_fd = start_fd; map_fd <= end_fd; map_fd++) {
        const EbpfMapDescriptor& map = context.map_descriptor(map_fd);
        if (s.modifies_map && map.program_access == EbpfMapAccess::read_only) {
            throw_fail("Map is read-only for " + s.helper_name);
        }
        if (s.allowed_map_types == 0) {
            continue;
        }
        const uint32_t map_type = map.type;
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

static std::tuple<LinearExpression, LinearExpression> lb_ub_access_pair(const ValidAccess& s,
                                                                        const Variable offset_var) {
    using namespace dsl_syntax;
    LinearExpression lb = offset_var + s.offset;
    LinearExpression ub = std::holds_alternative<Imm>(s.width) ? lb + std::get<Imm>(s.width).v
                                                               : lb + reg_pack(std::get<Reg>(s.width)).svalue;
    return {lb, ub};
}

void EbpfChecker::operator()(const ValidAccess& s) const {
    using namespace dsl_syntax;

    const bool is_comparison_check = s.width == Value{Imm{0}};

    const auto reg = reg_pack(s.reg);
    for (const auto type : dom.state.enumerate_types(s.reg)) {
        switch (type) {
        case T_STACK: {
            const auto [lb, ub] = lb_ub_access_pair(s, reg.stack_offset);
            require_lower_bound(lb, reg_pack(R10_STACK_POINTER).stack_offset - context.runtime().subprogram_stack_size,
                                "Lower bound must be at least r10.stack_offset - subprogram_stack_size");
            require_upper_bound(ub, LinearExpression{context.runtime().total_stack_size()},
                                "Upper bound must be at most total_stack_size");
            require_within_stack_frame(reg, lb, ub);
            // Stack reads must hit known-numeric bytes.
            if (s.access_type == AccessType::read &&
                !dom.stack->all_num_lb_ub(dom.state.values.eval_interval(lb), dom.state.values.eval_interval(ub))) {
                if (s.offset < 0) {
                    throw_fail("Stack content is not numeric");
                } else {
                    LinearExpression w = std::holds_alternative<Imm>(s.width)
                                             ? LinearExpression{std::get<Imm>(s.width).v}
                                             : reg_pack(std::get<Reg>(s.width)).svalue;
                    require_value(dom.state, w <= reg.stack_numeric_size - s.offset, "Stack content is not numeric");
                }
            }
            break;
        }
        case T_CTX: {
            if (!is_comparison_check && rewrites_ctx_access(context.program_info())) {
                // Linux rewrites a context access according to its instruction
                // offset alone. A shifted base would select a different runtime
                // field than the total offset used by our abstract transformer.
                require_value(dom.state, reg.ctx_offset == 0, "Nonzero context offset");
                // The rewrite also needs the base to be the context in every state in which
                // the instruction runs. One state cannot show that: see
                // ebpf_domain_check_instruction().
            }
            const auto* desc = context.program_info().type.ctx_descriptor;
            const auto [lb, ub] = lb_ub_access_pair(s, reg.ctx_offset);
            if (s.access_type == AccessType::write && desc->end >= 0) {
                const int field_width = desc->end - desc->data;
                if (field_width <= 0) {
                    throw_fail("Cannot write to context with unexpected pointer-field layout");
                }
                const std::array packet_pointer_fields{
                    EbpfStructFieldDescriptor{.offset = desc->data,
                                              .span = field_width,
                                              .permission = EbpfStructFieldPermission::read_only,
                                              .max_access_width = field_width},
                    EbpfStructFieldDescriptor{.offset = desc->end,
                                              .span = field_width,
                                              .permission = EbpfStructFieldPermission::read_only,
                                              .max_access_width = field_width},
                    EbpfStructFieldDescriptor{.offset = desc->meta,
                                              .span = field_width,
                                              .permission = EbpfStructFieldPermission::read_only,
                                              .max_access_width = field_width},
                };
                if (write_may_touch_readonly_field(dom.state.values, lb, ub, packet_pointer_fields)) {
                    throw_fail("Cannot write to context pointer field");
                }
            }
            const auto ctx_size = desc->size;
            require_lower_bound(lb, LinearExpression{0}, "Lower bound must be at least 0");
            require_upper_bound(ub, LinearExpression{ctx_size},
                                "Upper bound must be at most " + std::to_string(ctx_size));
            // Being in bounds does not make a store safe when the context is live kernel
            // state (the pt_regs of a probed function, the saved arguments of a traced one).
            if (s.access_type == AccessType::write && !context.program_info().type.ctx_writable) {
                throw_fail("Context is read-only");
            }
            // Where the runtime rewrites a context access by the field it names, being in bounds is not
            // enough: what executes is an access to whatever backs that field, of the width the runtime
            // chooses. So the access must be one that a field of the layout admits, which takes a known
            // offset and width.
            if (const auto* layout = context.program_info().type.ctx_layout; layout && !is_comparison_check) {
                if (!std::holds_alternative<Imm>(s.width)) {
                    throw_fail("Context access size must be constant");
                }
                const auto exact_offset = dom.state.values.eval_interval(lb).singleton();
                if (!exact_offset || !exact_offset->fits_cast_to<int32_t>()) {
                    throw_fail("Context access offset must be precise");
                }
                const auto width = static_cast<int>(std::get<Imm>(s.width).v);
                if (!is_valid_struct_access(*layout, exact_offset->cast_to<int32_t>(), width, s.access_type,
                                            s.sign_extending)) {
                    throw_fail("Invalid context access");
                }
            } else if (!layout && !is_comparison_check && rewrites_ctx_access(context.program_info())) {
                // Such a runtime does not run the access as written, and without a layout nothing says what
                // it runs instead: the bounds above describe memory that the context is not.
                throw_fail("Context layout is unavailable");
            }
            // T_CTX: no null test. The entry state admits a null context (see
            // EbpfDomain::setup_entry), but the access is still sound under the runtime
            // contract: a program is started without a context only if it accesses none of it
            // (Linux refuses the run unless ctx_size_in >= max_ctx_offset), so an access here
            // never executes with a null base.
            break;
        }
        case T_PACKET: {
            const auto [lb, ub] = lb_ub_access_pair(s, reg.packet_offset);
            require_lower_bound(lb, variable_registry.meta_offset(), "Lower bound must be at least meta_offset");
            // Pointer-comparison checks (width == 0) may legitimately reach
            // past the runtime packet_size, as `data + 14 > data_end` does.
            // Such an operand must stay within max_packet_size of data so
            // that its address cannot wrap around. An operand provably
            // inside the packet (data_end itself, or a pointer already
            // checked against it) is a real address in the packet buffer
            // and cannot wrap, whatever the packet's length, which
            // max_packet_size does not bound (see do_load_ctx).
            // Real dereferences must be bounded by the runtime packet_size.
            if (is_comparison_check) {
                if (!dom.state.values.entail(ub <= variable_registry.packet_size())) {
                    const auto max = context.runtime().max_packet_size;
                    require_upper_bound(ub, LinearExpression{max},
                                        "Upper bound must be at most " + std::to_string(max));
                }
            } else {
                require_upper_bound(ub, variable_registry.packet_size(), "Upper bound must be at most packet_size");
            }
            if (s.access_type == AccessType::write && !context.program_info().type.packet_writable) {
                throw_fail("Packet is read-only");
            }
            break;
        }
        case T_SHARED: {
            const auto [lb, ub] = lb_ub_access_pair(s, reg.shared_offset);
            require_lower_bound(lb, LinearExpression{0}, "Lower bound must be at least 0");
            require_upper_bound(ub, reg.shared_region_size,
                                "Upper bound must be at most " + variable_registry.name(reg.shared_region_size));
            require_shared_access(reg, s.access_type);
            if (!is_comparison_check) {
                require_non_null_or_zero_width(s);
            }
            break;
        }
        case T_SOCKET: {
            const ebpf_platform_t* platform = context.program_info().platform;
            if (!platform || !platform->sock_common_layout) {
                throw_fail("Socket layout is unavailable");
            }
            const EbpfStructDescriptor& socket_layout = *platform->sock_common_layout;
            const auto [lb, ub] = lb_ub_access_pair(s, reg.socket_offset);
            require_lower_bound(lb, LinearExpression{0}, "Lower bound must be at least 0");
            require_upper_bound(ub, LinearExpression{socket_layout.size},
                                "Upper bound must be at most " + std::to_string(socket_layout.size));
            if (!is_comparison_check) {
                if (s.access_type == AccessType::write) {
                    throw_fail("Socket memory is read-only");
                }
                if (!std::holds_alternative<Imm>(s.width)) {
                    throw_fail("Socket access size must be constant");
                }
                const Interval offset = dom.state.values.eval_interval(lb);
                const auto exact_offset = offset.singleton();
                if (!exact_offset || !exact_offset->fits_cast_to<int32_t>()) {
                    throw_fail("Socket access offset must be precise");
                }
                const auto width = static_cast<int>(std::get<Imm>(s.width).v);
                if (!is_valid_struct_access(socket_layout, exact_offset->cast_to<int32_t>(), width, s.access_type,
                                            s.sign_extending)) {
                    throw_fail("Invalid socket access");
                }
                require_non_null_or_zero_width(s);
            }
            break;
        }
        case T_ALLOC_MEM: {
            const auto [lb, ub] = lb_ub_access_pair(s, reg.alloc_mem_offset);
            require_lower_bound(lb, LinearExpression{0}, "Lower bound must be at least 0");
            require_upper_bound(ub, reg.alloc_mem_size,
                                "Upper bound must be at most " + variable_registry.name(reg.alloc_mem_size));
            if (!is_comparison_check) {
                require_non_null_or_zero_width(s);
            }
            break;
        }
        case T_NUM:
            if (!is_comparison_check) {
                if (s.or_null) {
                    require_value(dom.state, reg.svalue == 0, "Non-null number");
                    require_zero_width(s.width);
                } else {
                    throw_fail("Only pointers can be dereferenced");
                }
            }
            break;
        case T_MAP: [[fallthrough]];
        case T_MAP_PROGRAMS:
            if (!is_comparison_check) {
                throw_fail("FDs cannot be dereferenced directly");
            }
            break;
        case T_BTF_ID:
            // TODO: implement proper access checks for these pointer types.
            if (!is_comparison_check) {
                throw_fail("Unsupported pointer type for memory access");
            }
            break;
        case T_FUNC:
            if (!is_comparison_check) {
                throw_fail("Function pointers cannot be dereferenced");
            }
            break;
        default: throw_fail("Invalid type");
        }
    }
}

void EbpfChecker::operator()(const ZeroCtxOffset& s) const {
    using namespace dsl_syntax;
    const auto reg = reg_pack(s.reg);
    // A kind variable is only meaningful on the paths where the register has that type:
    // after a join of ctx and number, ctx_offset says nothing about the number paths and
    // svalue nothing about the ctx paths. So, as in ValidAccess, every possible type is
    // checked against its own variable rather than relying on ctx_offset alone.
    for (const auto type : dom.state.enumerate_types(s.reg)) {
        switch (type) {
        case T_CTX: require_value(dom.state, reg.ctx_offset == 0, "Nonzero context offset"); break;
        case T_NUM:
            if (!s.or_null) {
                throw_fail("Invalid type");
            }
            require_value(dom.state, reg.svalue == 0, "Non-null number");
            break;
        default: throw_fail("Invalid type");
        }
    }
}

} // namespace prevail
