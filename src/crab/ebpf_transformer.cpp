// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT

// This file is eBPF-specific, not derived from CRAB.

#include <bitset>
#include <cassert>
#include <optional>
#include <utility>
#include <vector>

#include "boost/endian/conversion.hpp"

#include "arith/dsl_syntax.hpp"
#include "config.hpp"
#include "crab/array_domain.hpp"
#include "crab/ebpf_domain.hpp"
#include "crab/region_semantics.hpp"
#include "crab/var_registry.hpp"
#include "crab_utils/num_safety.hpp"
#include "ir/call_resolver.hpp"
#include "platform.hpp"
#include "string_constraints.hpp"

namespace prevail {
class EbpfTransformer final {
    EbpfDomain& dom;
    const AnalysisContext& context;
    // shorthands:
    ArrayDomain& stack;

  public:
    // Precondition: `_dom` is non-bottom, so `_dom.stack` has a value.
    // The transformer is constructed inside ebpf_domain_transform after a
    // bottom check, so the deref here is safe.
    explicit EbpfTransformer(EbpfDomain& _dom, const AnalysisContext& context)
        : dom(_dom), context(context), stack(*_dom.stack) {}

    // abstract transformers
    void operator()(const Assume&);

    void operator()(const Atomic&);

    void operator()(const Bin&);

    void operator()(const Call&);

    void operator()(const CallLocal&);

    void operator()(const Callx&);
    void operator()(const CallBtf&);

    void operator()(const Exit&);

    void operator()(const IncrementLoopCounter&);

    void operator()(const Jmp&) const;

    void operator()(const LoadMapFd&);

    void operator()(const LoadMapAddress&);
    void operator()(const LoadPseudo&);

    void operator()(const Mem&);

    void operator()(const Packet&);

    void operator()(const Un&);

    void operator()(const Undefined&);

    void initialize_loop_counter(const Label& label);

  private:
    /// Forget everything about all offset variables for a given register.
    void scratch_caller_saved_registers();

    void save_callee_saved_registers(const std::string& prefix);

    void restore_callee_saved_registers(const std::string& prefix);

    void havoc_subprogram_stack(const std::string& prefix);
    void move_stack_pointer(int distance);
    void forget_pointers_into_returning_frame();

    void forget_packet_pointers();

    void do_load_mapfd(const Reg& dst_reg, int mapfd, bool maybe_null);

    void do_load_map_address(const Reg& dst_reg, int mapfd, int32_t offset);

    void assign_valid_ptr(const Reg& dst_reg, bool maybe_null);

    void recompute_stack_numeric_size(TypeToNumDomain& state, const Reg& reg);

    void recompute_stack_numeric_size(TypeToNumDomain& state, Variable type_variable);

    void advance_stack_numeric_size(TypeToNumDomain& state, const Reg& reg, const LinearExpression& advance);

    void do_load_stack(TypeToNumDomain& state, const Reg& target_reg, const LinearExpression& addr, int width,
                       const Reg& src_reg, int offset);

    void do_load(const Mem& b, const Reg& target_reg);

    void do_store_stack(TypeToNumDomain& state, const LinearExpression& symb_addr, int exact_width,
                        const LinearExpression& val_svalue, const LinearExpression& val_uvalue,
                        const std::optional<Reg>& opt_val_reg);

    void do_mem_store(const Mem& b, const LinearExpression& val_svalue, const LinearExpression& val_uvalue,
                      const std::optional<Reg>& opt_val_reg);

    void add(const Reg& dst_reg, int64_t imm, int finite_width);

    void shl(const Reg& dst_reg, int imm, int finite_width);

    void lshr(const Reg& dst_reg, int imm, int finite_width);

    void ashr(const Reg& dst_reg, const LinearExpression& right_svalue, int finite_width);
}; // end EbpfDomain

void ebpf_domain_transform(EbpfDomain& inv, const Instruction& ins, const AnalysisContext& context) {
    if (inv.is_bottom()) {
        return;
    }
    const auto pre = inv;
    std::visit(EbpfTransformer{inv, context}, ins);
    if (inv.is_bottom()) {
        // Internal transformer mutations (e.g. Assume driving values to bottom)
        // can leave state bottom but stack still materialized. Restore the
        // invariant that bottom reduces all fields to bottom.
        inv.set_to_bottom();
        if (!std::holds_alternative<Assume>(ins)) {
            // Fail. raise an exception to stop the analysis.
            std::stringstream msg;
            msg << "Bug! pre-invariant:\n"
                << pre << "\n followed by instruction: " << ins << "\n"
                << "leads to bottom";
            CRAB_ERROR(msg.str());
        }
    }
}

void EbpfTransformer::scratch_caller_saved_registers() {
    for (uint8_t i = R1_ARG; i <= R5_ARG; i++) {
        dom.state.havoc_register(Reg{i});
    }
}

static std::vector<std::pair<Variable, Variable>> callee_saved_renaming(const std::string& prefix) {
    std::vector<std::pair<Variable, Variable>> pairs;
    for (const uint8_t r : {R6, R7, R8, R9}) {
        for (const DataKind kind : iterate_kinds(KIND_MIN, KIND_MAX)) {
            pairs.emplace_back(kind == DataKind::types ? variable_registry.type_reg(r) : variable_registry.reg(kind, r),
                               variable_registry.stack_frame_var(kind, r, prefix));
        }
    }
    return pairs;
}

void EbpfTransformer::save_callee_saved_registers(const std::string& prefix) {
    for (const Reg r : {Reg{R6}, Reg{R7}, Reg{R8}, Reg{R9}}) {
        if (dom.state.is_initialized(r)) {
            const Variable type_var = variable_registry.type_reg(r.v);
            const Variable frame_type_var = variable_registry.stack_frame_var(DataKind::types, r.v, prefix);
            dom.state.forget_type_dependent_values(frame_type_var);
            dom.state.assign_type(frame_type_var, type_var);
            for (const TypeEncoding type : dom.state.iterate_types(r)) {
                auto kinds = type_to_kinds.at(type);
                kinds.push_back(DataKind::uvalues);
                for (const DataKind kind : kinds) {
                    const Variable src_var = variable_registry.reg(kind, r.v);
                    const Variable dst_var = variable_registry.stack_frame_var(kind, r.v, prefix);
                    dom.state.values.assign(dst_var, src_var);
                }
            }
        }
    }
}

void EbpfTransformer::restore_callee_saved_registers(const std::string& prefix) {
    // Havoc any callee-created r6-r9 variables before restoring the saved ones.
    for (const uint8_t r : {R6, R7, R8, R9}) {
        dom.state.havoc_register(Reg{r});
    }
    const auto pairs = callee_saved_renaming(prefix);
    std::vector<std::pair<Variable, Variable>> reverse_pairs;
    reverse_pairs.reserve(pairs.size());
    for (const auto& [reg_var, frame_var] : pairs) {
        reverse_pairs.emplace_back(frame_var, reg_var);
    }
    dom.state.rename(reverse_pairs);
}

void EbpfTransformer::havoc_subprogram_stack(const std::string& prefix) {
    const Variable r10_stack_offset = reg_pack(R10_STACK_POINTER).stack_offset;
    const auto intv = dom.state.values.eval_interval(r10_stack_offset);
    if (!intv.is_singleton()) {
        return;
    }
    const auto frame_size = context.runtime().subprogram_stack_size;
    const int64_t stack_start = intv.singleton()->cast_to<int64_t>() - frame_size;
    stack.havoc_type(dom.state.types, Interval{stack_start}, Interval{frame_size});
    for (const DataKind kind : iterate_kinds()) {
        stack.havoc(dom.state.values, kind, Interval{stack_start}, Interval{frame_size}, context.runtime().big_endian);
    }

    // A pointer into the frame can outlive it (in r0, in a saved r6-r9, or spilled in a caller's frame) and be in
    // bounds again in the next callee, which reuses these offsets. Its stack_numeric_size no longer describes the
    // stack, so forget it as after a non-numeric store (see do_store_stack).
    for (const Variable type_variable : dom.state.types.variables_with_type(T_STACK)) {
        const Variable stack_offset_variable = variable_registry.kind_var(DataKind::stack_offsets, type_variable);
        const Variable stack_numeric_size_variable =
            variable_registry.kind_var(DataKind::stack_numeric_sizes, type_variable);

        using namespace dsl_syntax;
        if (dom.state.values.intersect(stack_start < stack_offset_variable + stack_numeric_size_variable) &&
            dom.state.values.intersect(stack_offset_variable < stack_start + frame_size)) {
            dom.state.values.havoc(stack_numeric_size_variable);
            recompute_stack_numeric_size(dom.state, type_variable);
        }
    }
}

// Move r10 to the frame of the function that runs from here on. r10 is the top of that frame, so the
// frame it points into moves with it.
void EbpfTransformer::move_stack_pointer(const int distance) {
    constexpr Reg r10_reg{R10_STACK_POINTER};
    add(r10_reg, distance, 64);
    dom.state.values->add(reg_pack(r10_reg).stack_frame_top, distance);
}

// A frame ends when its function returns, and a pointer into it then points nowhere. Such a pointer can
// outlive the frame: in r0, spilled into a caller's frame through a pointer the caller passed, or in a
// register the caller gets back. The next callee is given a frame at the same stack_offsets, so the pointer
// would pass for a pointer into that frame, which need not lie where the old one did. So every location
// that may hold a pointer into the returning frame, or into one below it, is forgotten.
// Called while r10 is still the callee's.
void EbpfTransformer::forget_pointers_into_returning_frame() {
    using namespace dsl_syntax;
    const Variable returning_frame_top = reg_pack(R10_STACK_POINTER).stack_offset;
    for (const Variable type_variable : dom.state.types.variables_with_type(T_STACK)) {
        if (type_variable == reg_type(Reg{R10_STACK_POINTER})) {
            continue;
        }
        const Variable frame_top = variable_registry.kind_var(DataKind::stack_frame_tops, type_variable);
        if (dom.state.values.intersect(frame_top <= returning_frame_top)) {
            dom.state.types.havoc_type(type_variable);
            dom.state.values.havoc(variable_registry.kind_var(DataKind::uvalues, type_variable));
            dom.state.forget_type_dependent_values(type_variable);
        }
    }
}

void EbpfTransformer::forget_packet_pointers() {
    dom.state.havoc_all_locations_having_type(T_PACKET);
    dom.initialize_packet(context);
}

/** Linear constraint for a pointer comparison.
 */
static LinearConstraint assume_cst_offsets_reg(const Condition::Op op, const Variable dst_offset,
                                               const Variable src_offset) {
    using namespace dsl_syntax;
    using Op = Condition::Op;
    switch (op) {
    case Op::EQ: return eq(dst_offset, src_offset);
    case Op::NE: return neq(dst_offset, src_offset);
    case Op::GE: return dst_offset >= src_offset;
    case Op::LE: return dst_offset <= src_offset;
    case Op::GT: return dst_offset > src_offset;
    // Note: reverse the test as a workaround strange lookup:
    case Op::LT: return src_offset > dst_offset; // FIX unsigned
    default: return dst_offset - dst_offset == 0;
    }
}

/// Whether comparing two pointers of type `type` by their primary kind variable (the offset in the region,
/// or the descriptor of a map) decides the comparison.
///
/// It does for the singleton regions only: the context, the packet and a frame of the stack each have one
/// base per run, so two pointers into one of them are ordered, and equal, exactly as their offsets are
/// (while both lie within the region, see is_within_region()). Two stack pointers must be into the same
/// frame: where the frame of a callee lies relative to its caller's is the runtime's choice.
///
/// It decides nothing for any other type, because the kind variable does not say which object is pointed to:
/// - An offset into a map value, allocated memory, a socket or a kernel object is relative to whichever
///   object the register points into, and two registers may point into different ones. Equal offsets are
///   then different addresses, and unequal offsets may be one address: the elements of an array map lie
///   back to back, so one past the end of an element (offset = value size) is the start of the next
///   (offset 0).
/// - A map descriptor names a shape, not a map. The result of a lookup in a map of maps carries the
///   descriptor of the inner-map template whichever map the slot holds, so equal descriptors may be
///   different maps (or one of them null), and maps looked up in two outer maps with different templates
///   may be the same map (or both null).
static bool offsets_decide_pointer_comparison(const TypeToNumDomain& state, const TypeEncoding type, const Reg& left,
                                              const Reg& right) {
    using namespace dsl_syntax;
    if (type == T_STACK) {
        return state.values.entail(eq(reg_pack(left).stack_frame_top, reg_pack(right).stack_frame_top));
    }
    return TS_SINGLETON_PTR.contains(type);
}

/// Whether the pointer in `reg`, when it is a `type`, is known to lie within its region or one past its end.
///
/// Only there does what the analysis tracks of a pointer stand for its address. A region is an object in
/// memory: it does not contain address zero and it does not wrap around the address space. So within it
/// two pointers are ordered, and equal, as their offsets are, and a pointer is null only if it was null
/// when the program got it. An offset, though, is an unbounded integer, while the address is the base plus
/// the offset modulo 2^64. Outside the region two different offsets may be one address (r10 + 2^63 + 2^63
/// is r10), the larger offset may be the lower address, and a pointer that was not null may be zero
/// (r1 + -r1).
///
/// The bounds are at least as wide as those the checker requires of a pointer that an unprivileged program
/// compares (ValidAccess of width zero), so a comparison that the checker lets through is decided here as
/// before. They are stated again because the checker requires nothing of a privileged program's
/// comparisons: this is what keeps the transformer sound on its own.
///
/// A packet pointer may be compared past the end of the packet, as `data + 14 > data_end` is, so its
/// ceiling is max_packet_size, a distance from the start over which a packet address is taken not to wrap.
/// A pointer known to be inside the packet is a real address whatever the packet's length.
///
/// Only arithmetic moves a pointer, and arithmetic is admitted on these four types alone (TS_POINTER: the
/// type constraints of Bin, which every program gets). A pointer of any other type is where the runtime
/// put it.
static bool is_within_region(const TypeToNumDomain& state, const AnalysisContext& context, const Reg& reg,
                             const TypeEncoding type) {
    using namespace dsl_syntax;
    const RegPack r = reg_pack(reg);
    const auto between = [&](const Variable offset, const LinearExpression& floor, const LinearExpression& ceiling) {
        return state.values.entail(offset >= floor) && state.values.entail(offset <= ceiling);
    };
    switch (type) {
    case T_STACK:
        // The frame that the pointer was derived from. The frames of other functions are other objects,
        // which need not lie next to it.
        return between(r.stack_offset, r.stack_frame_top - context.runtime().subprogram_stack_size, r.stack_frame_top);
    case T_CTX: return between(r.ctx_offset, 0, context.program_info().type.ctx_descriptor->size);
    case T_PACKET:
        return between(r.packet_offset, variable_registry.meta_offset(), variable_registry.packet_size()) ||
               between(r.packet_offset, variable_registry.meta_offset(), context.runtime().max_packet_size);
    case T_SHARED: return between(r.shared_offset, 0, r.shared_region_size);
    default: return true;
    }
}

/// Narrow a pointer compared with zero: the comparison tests whether it is null, provided the pointer is
/// within its region (see is_within_region()). Otherwise both outcomes remain.
/// Nullness is decided by uvalue alone. svalue is a kind variable of T_NUM (type_to_kinds): for a pointer it is
/// meaningless, and join, meet and subsumption treat it so. Whatever it still holds, from when the register was
/// a number or from a stack slot, is forgotten first, so that it cannot decide the branch.
static void assume_pointer_null_check(TypeToNumDomain& state, const AnalysisContext& context, const Condition& cond,
                                      const TypeEncoding dst_type) {
    const RegPack dst = reg_pack(cond.left);
    if (admits_pointer_operands(cond) && is_within_region(state, context, cond.left, dst_type)) {
        state.values.havoc(dst.svalue);
        for (const LinearConstraint& cst :
             state.values->assume_cst_imm(cond.op, cond.is64, dst.svalue, dst.uvalue, 0)) {
            state.values.add_constraint(cst);
        }
    }
}

// The checker restricts which comparisons unprivileged programs may make, but privileged programs
// are not checked, so each case below narrows only what holds regardless of where regions lie.
// A pointer compared with anything but a same-region pointer or zero yields no information, and
// neither does a pointer that may have left its region (see is_within_region()).
void EbpfTransformer::operator()(const Assume& s) {
    if (dom.is_bottom()) {
        return;
    }
    const Condition cond = s.cond;
    const auto dst = reg_pack(cond.left);
    if (const auto psrc_reg = std::get_if<Reg>(&cond.right)) {
        const auto src_reg = *psrc_reg;
        const auto src = reg_pack(src_reg);
        dom.state = dom.state.join_over_types(cond.left, [&](TypeToNumDomain& state, const TypeEncoding dst_type) {
            state = state.join_over_types(src_reg, [&](TypeToNumDomain& state, const TypeEncoding src_type) {
                if (dst_type == T_NUM && src_type == T_NUM) {
                    for (const LinearConstraint& cst : state.values->assume_cst_reg(
                             cond.op, cond.is64, dst.svalue, dst.uvalue, src.svalue, src.uvalue)) {
                        state.values.add_constraint(cst);
                    }
                } else if (dst_type == src_type) {
                    if (admits_pointer_operands(cond) &&
                        offsets_decide_pointer_comparison(state, dst_type, cond.left, src_reg) &&
                        is_within_region(state, context, cond.left, dst_type) &&
                        is_within_region(state, context, src_reg, src_type)) {
                        const auto dst_offset = primary_kind_variable_for_type(cond.left, dst_type);
                        const auto src_offset = primary_kind_variable_for_type(src_reg, src_type);
                        if (dst_offset && src_offset) {
                            state.values.add_constraint(
                                assume_cst_offsets_reg(cond.op, dst_offset.value(), src_offset.value()));
                        }
                    }
                } else if (src_type == T_NUM) {
                    using namespace dsl_syntax;
                    if (state.values.entail(src.svalue == 0)) {
                        assume_pointer_null_check(state, context, cond, dst_type);
                    }
                }
            });
        });
    } else {
        const int64_t imm = gsl::narrow_cast<int64_t>(std::get<Imm>(cond.right).v);
        dom.state = dom.state.join_over_types(cond.left, [&](TypeToNumDomain& state, const TypeEncoding dst_type) {
            if (dst_type == T_NUM) {
                for (const LinearConstraint& cst :
                     state.values->assume_cst_imm(cond.op, cond.is64, dst.svalue, dst.uvalue, imm)) {
                    state.values.add_constraint(cst);
                }
            } else if (imm == 0) {
                assume_pointer_null_check(state, context, cond, dst_type);
            }
        });
    }
}

void EbpfTransformer::operator()(const Undefined& a) {}

// Rejected before abstract interpretation by cfg_builder::check_instruction_feature_support.
void EbpfTransformer::operator()(const CallBtf&) {
    assert(false && "CallBtf should be rejected before abstract transformation");
}

void EbpfTransformer::operator()(const LoadPseudo& pseudo) {
    switch (pseudo.addr.kind) {
    case PseudoAddress::Kind::CODE_ADDR: {
        // The register holds the address of a function, which is never null and which the program
        // must not learn: like any pointer, its uvalue says only that. Which function it is, by the
        // label of its first instruction, is kept apart in func_offset. Holding the label in uvalue
        // made a pointer to the function at label 0 look null, and its null check prune live code.
        const auto dst = reg_pack(pseudo.dst);
        dom.state.forget_type_dependent_values(pseudo.dst);
        dom.state.assign_type(pseudo.dst, T_FUNC);
        assign_valid_ptr(pseudo.dst, false);
        dom.state.values.assign(dst.func_offset, pseudo.addr.imm);
        return;
    }
    case PseudoAddress::Kind::FUNC_ADDR:
        // The address of a function that the loader did not resolve to a label: a function pointer, so not
        // null and not a number, whose func_offset is unknown. It can be tested, copied and spilled, but
        // it is not a valid callback target.
        dom.state.forget_type_dependent_values(pseudo.dst);
        dom.state.assign_type(pseudo.dst, T_FUNC);
        assign_valid_ptr(pseudo.dst, false);
        return;
    case PseudoAddress::Kind::EXTERN_ADDR:
        // The address of an extern symbol that the loader resolves: any number.
        dom.state.havoc_register(pseudo.dst);
        dom.state.assign_type(pseudo.dst, T_NUM);
        return;
    case PseudoAddress::Kind::VARIABLE_ADDR:
    case PseudoAddress::Kind::MAP_BY_IDX:
    case PseudoAddress::Kind::MAP_VALUE_BY_IDX:
        assert(false && "unexpected LoadPseudo kind during abstract transformation");
        return;
    }
}

// Simple truncation function usable with swap_endianness().
template <class T>
constexpr T truncate(T x) noexcept {
    return x;
}

void EbpfTransformer::operator()(const Un& stmt) {
    if (dom.is_bottom()) {
        return;
    }
    const auto dst = reg_pack(stmt.dst);
    auto swap_endianness = [&](const Variable v, auto be_or_le) {
        if (dom.state.is_in_group(stmt.dst, TS_NUM)) {
            if (const auto n = dom.state.values.eval_interval(v).singleton()) {
                if (n->fits_cast_to<int64_t>()) {
                    dom.state.values.set(v, Interval{be_or_le(n->cast_to<int64_t>())});
                    return;
                }
            }
        }
        dom.state.values.havoc(v);
        dom.state.havoc_offsets(stmt.dst);
    };
    // Swap bytes if needed.  For 64-bit types we need the weights to fit in a
    // signed int64, but for smaller types we don't want sign extension,
    // so we use unsigned which still fits in a signed int64.
    switch (stmt.op) {
    case Un::Op::BE16:
        if (!context.runtime().big_endian) {
            swap_endianness(dst.svalue, boost::endian::endian_reverse<uint16_t>);
            swap_endianness(dst.uvalue, boost::endian::endian_reverse<uint16_t>);
        } else {
            swap_endianness(dst.svalue, truncate<uint16_t>);
            swap_endianness(dst.uvalue, truncate<uint16_t>);
        }
        break;
    case Un::Op::BE32:
        if (!context.runtime().big_endian) {
            swap_endianness(dst.svalue, boost::endian::endian_reverse<uint32_t>);
            swap_endianness(dst.uvalue, boost::endian::endian_reverse<uint32_t>);
        } else {
            swap_endianness(dst.svalue, truncate<uint32_t>);
            swap_endianness(dst.uvalue, truncate<uint32_t>);
        }
        break;
    case Un::Op::BE64:
        if (!context.runtime().big_endian) {
            swap_endianness(dst.svalue, boost::endian::endian_reverse<int64_t>);
            swap_endianness(dst.uvalue, boost::endian::endian_reverse<uint64_t>);
        }
        break;
    case Un::Op::LE16:
        if (context.runtime().big_endian) {
            swap_endianness(dst.svalue, boost::endian::endian_reverse<uint16_t>);
            swap_endianness(dst.uvalue, boost::endian::endian_reverse<uint16_t>);
        } else {
            swap_endianness(dst.svalue, truncate<uint16_t>);
            swap_endianness(dst.uvalue, truncate<uint16_t>);
        }
        break;
    case Un::Op::LE32:
        if (context.runtime().big_endian) {
            swap_endianness(dst.svalue, boost::endian::endian_reverse<uint32_t>);
            swap_endianness(dst.uvalue, boost::endian::endian_reverse<uint32_t>);
        } else {
            swap_endianness(dst.svalue, truncate<uint32_t>);
            swap_endianness(dst.uvalue, truncate<uint32_t>);
        }
        break;
    case Un::Op::LE64:
        if (context.runtime().big_endian) {
            swap_endianness(dst.svalue, boost::endian::endian_reverse<int64_t>);
            swap_endianness(dst.uvalue, boost::endian::endian_reverse<uint64_t>);
        }
        break;
    case Un::Op::SWAP16:
        swap_endianness(dst.svalue, boost::endian::endian_reverse<uint16_t>);
        swap_endianness(dst.uvalue, boost::endian::endian_reverse<uint16_t>);
        break;
    case Un::Op::SWAP32:
        swap_endianness(dst.svalue, boost::endian::endian_reverse<uint32_t>);
        swap_endianness(dst.uvalue, boost::endian::endian_reverse<uint32_t>);
        break;
    case Un::Op::SWAP64:
        swap_endianness(dst.svalue, boost::endian::endian_reverse<int64_t>);
        swap_endianness(dst.uvalue, boost::endian::endian_reverse<uint64_t>);
        break;
    case Un::Op::NEG:
        dom.state.values->neg(dst.svalue, dst.uvalue, stmt.is64 ? 64 : 32);
        dom.state.havoc_offsets(stmt.dst);
        break;
    }
}

void EbpfTransformer::operator()(const Exit& a) {
    if (dom.is_bottom()) {
        return;
    }
    if (a.after_tail_call) {
        constexpr Reg r0_reg{R0_RETURN_VALUE};
        dom.state.havoc_register_except_type(r0_reg);
        dom.state.assign_type(r0_reg, T_NUM);
    }
    // Clean up any state for the current stack frame.
    const std::string prefix = a.stack_frame_prefix;
    if (prefix.empty()) {
        return;
    }
    havoc_subprogram_stack(prefix);
    forget_pointers_into_returning_frame();
    restore_callee_saved_registers(prefix);

    // Restore r10.
    move_stack_pointer(context.runtime().subprogram_stack_size);

    // Scratch r1-r5: the callee may have clobbered them (caller-saved per BPF ABI).
    scratch_caller_saved_registers();
}

void EbpfTransformer::operator()(const Jmp&) const {
    // This is a NOP. It only exists to hold the jump preconditions.
}

void EbpfTransformer::operator()(const Packet& a) {
    if (dom.is_bottom()) {
        return;
    }
    constexpr Reg r0_reg{R0_RETURN_VALUE};
    dom.state.havoc_register_except_type(r0_reg);
    dom.state.assign_type(r0_reg, T_NUM);
    scratch_caller_saved_registers();
}

void EbpfTransformer::do_load_stack(TypeToNumDomain& state, const Reg& target_reg, const LinearExpression& symb_addr,
                                    const int width, const Reg& src_reg, const int offset) {
    const Interval addr = state.values.eval_interval(symb_addr);
    using namespace dsl_syntax;
    // stack_numeric_size counts numeric bytes from src_reg.stack_offset upwards, while the load starts `offset`
    // bytes away from it: it says nothing about the bytes below, and only size - offset bytes remain above.
    if (offset >= 0 && state.values.entail(width <= reg_pack(src_reg).stack_numeric_size - offset)) {
        state.assign_type(target_reg, T_NUM);
    } else {
        state.assign_type(target_reg, stack.load_type(addr, width));
        if (!state.is_initialized(target_reg)) {
            // We don't know what we loaded, so just havoc the destination register.
            state.havoc_register(target_reg);
            return;
        }
    }

    const RegPack& target = reg_pack(target_reg);
    if (width == 1 || width == 2 || width == 4 || width == 8) {
        // Use the addr before we havoc the destination register since we might be getting the
        // addr from that same register.
        const bool big_endian = context.runtime().big_endian;
        const std::optional<LinearExpression> sresult =
            stack.load(state.values, DataKind::svalues, addr, width, big_endian);
        const std::optional<LinearExpression> uresult =
            stack.load(state.values, DataKind::uvalues, addr, width, big_endian);
        state.havoc_register_except_type(target_reg);
        state.values.assign(target.svalue, sresult);
        state.values.assign(target.uvalue, uresult);
        for (const TypeEncoding type : state.iterate_types(target_reg)) {
            for (const auto& kind : type_to_kinds.at(type)) {
                const Variable dst_var = variable_registry.reg(kind, target_reg.v);
                state.values.assign(dst_var, stack.load(state.values, kind, addr, width, big_endian));
            }
        }
    } else {
        state.havoc_register_except_type(target_reg);
    }
}

// Narrow the destination of a width-N load to the range implied by that width.
// Zero-extending loads constrain both svalue and uvalue. Signed loads havoc
// uvalue: a negative sign-extended value's unsigned 64-bit view is not a single
// interval, so it cannot be represented. The caller must ensure the type is T_NUM.
static void narrow_num_by_load_width(TypeToNumDomain& state, const RegPack& target, const int width,
                                     const bool is_signed) {
    if (is_signed && (width == 1 || width == 2 || width == 4)) {
        state.values.set(target.svalue, Interval::signed_int(width * 8));
        state.values.havoc(target.uvalue);
    } else if (width == 1 || width == 2) {
        const Interval full = Interval::unsigned_int(width * 8);
        state.values.set(target.svalue, full);
        state.values.set(target.uvalue, full);
    }
}

// The byte range a load of `width` bytes reads, over every address the load may use.
static Interval read_range(const Interval& addr, const int width) {
    return addr + Interval{Number{0}, Number{width - 1}};
}

// Whether a load covering `bytes` can see any byte of the inline pointer slot at
// `field_offset`. A field the context descriptor does not define is negative.
static bool may_read_ptr_field(const Interval& bytes, const int field_offset, const int offset_width) {
    if (field_offset < 0) {
        return false;
    }
    const Interval field{Number{field_offset}, Number{field_offset + offset_width - 1}};
    return !(bytes & field).is_bottom();
}

static void do_load_ctx(TypeToNumDomain& state, const AnalysisContext& context, const Reg& target_reg,
                        const LinearExpression& addr_vague, const int width, const bool is_signed) {
    using namespace dsl_syntax;
    if (state.values.is_bottom()) {
        return;
    }

    const ebpf_ctx_descriptor_t* desc = context.program_info().type.ctx_descriptor;

    const RegPack target = variable_registry.reg_pack(target_reg.v);

    if (desc->end < 0) {
        state.havoc_register(target_reg);
        state.assign_type(target_reg, T_NUM);
        narrow_num_by_load_width(state, target, width, is_signed);
        return;
    }

    const Interval interval = state.values.eval_interval(addr_vague);
    const std::optional<Number> maybe_addr = interval.singleton();
    state.havoc_register(target_reg);

    // We use offsets for packet data, data_end, and meta during verification,
    // but at runtime they will be 64-bit pointers.  We can use the offset values
    // for verification like we use map_fd's as a proxy for maps which
    // at runtime are actually 64-bit memory pointers.
    const int offset_width = desc->end - desc->data;

    // A load that reads even one byte of a pointer slot yields pointer bytes, so its
    // result must not be typed as a number: a partial or straddling read would
    // otherwise launder a real pointer into a scalar the program can leak.
    const Interval bytes = read_range(interval, width);
    const bool may_touch_ptr = may_read_ptr_field(bytes, desc->data, offset_width) ||
                               may_read_ptr_field(bytes, desc->meta, offset_width) ||
                               may_read_ptr_field(bytes, desc->end, offset_width);

    if (!maybe_addr) {
        if (may_touch_ptr) {
            state.havoc_type(target_reg);
        } else {
            state.assign_type(target_reg, T_NUM);
            narrow_num_by_load_width(state, target, width, is_signed);
        }
        return;
    }

    const Number& addr = *maybe_addr;

    if (addr == desc->data) {
        if (width == offset_width) {
            state.values.assign(target.packet_offset, 0);
        }
    } else if (addr == desc->end) {
        if (width == offset_width) {
            state.values.assign(target.packet_offset, variable_registry.packet_size());
            // The packet is not bounded by max_packet_size. Helpers that reallocate it set its length
            // from their arguments (bpf_msg_pull_data, bpf_msg_push_data, bpf_skb_pull_data), and XDP
            // and tc see 65549-byte frames from ordinary loopback traffic. Bounding packet_offset by
            // max_packet_size here would make the code behind `data_end - data > max_packet_size`
            // unreachable, and so never checked. max_packet_size only limits comparison operands that
            // are not known to lie inside the packet (see EbpfChecker's ValidAccess).
            //
            // The one bound kept is the 32-bit cap the model puts on every pointer (see ptr_max): the
            // linear part of a packet is one kernel allocation, and the largest one Linux can make
            // (KMALLOC_MAX_SIZE: 4 MiB with 4 KiB pages) is far below 2 GiB. It keeps
            // `data_end - data` a number that fits a signed 32-bit register, so `(u32)len` is exact.
            state.values.add_constraint(target.packet_offset <= std::numeric_limits<int32_t>::max());
        }
    } else if (addr == desc->meta) {
        if (width == offset_width) {
            // The field holds data_meta_offset, which need not be meta_offset (the lowest accessible
            // offset): aliasing the two would make data_meta > data unreachable and leave whatever a
            // program hides behind that guard unchecked. Every load reads the same field value.
            state.values.assign(target.packet_offset, variable_registry.data_meta_offset());
        }
    } else {
        if (may_touch_ptr) {
            state.havoc_type(target_reg);
        } else {
            // Inline ctx field (not data/data_end/meta): a plain scalar.
            state.assign_type(target_reg, T_NUM);
            narrow_num_by_load_width(state, target, width, is_signed);
        }
        return;
    }
    if (width == offset_width) {
        state.assign_type(target_reg, T_PACKET);
        // The pointer may be null: Linux hands sk_msg programs data == data_end == NULL when the
        // payload is shared with user space (sendpage/sendfile). A positive lower bound would make
        // the fall-through edge of a `data == 0` test bottom and leave the code behind it unchecked.
        // Packet accesses are bounded through packet_offset/packet_size, not through uvalue.
        state.values.add_constraint(0 <= target.uvalue);
        state.values.add_constraint(target.uvalue <= ptr_max(context.runtime().max_packet_size));
    }
}

static void do_load_packet_or_shared(TypeToNumDomain& state, const Reg& target_reg, const int width,
                                     const bool is_signed) {
    if (state.values.is_bottom()) {
        return;
    }
    const RegPack target = reg_pack(target_reg);

    state.havoc_register(target_reg);
    state.assign_type(target_reg, T_NUM);

    // Small copies can be range-limited and useful for later arithmetic.
    narrow_num_by_load_width(state, target, width, is_signed);
}

void EbpfTransformer::do_load(const Mem& b, const Reg& target_reg) {
    using namespace dsl_syntax;

    const auto mem_reg = reg_pack(b.access.basereg);
    const int width = b.access.width;
    const int offset = b.access.offset;

    if (b.access.basereg.v == R10_STACK_POINTER) {
        const LinearExpression addr = mem_reg.stack_offset + offset;
        do_load_stack(dom.state, target_reg, addr, width, b.access.basereg, offset);
        return;
    }
    dom.state = dom.state.join_over_types(b.access.basereg, [&](TypeToNumDomain& state, const TypeEncoding type) {
        switch (type) {
        case T_CTX: do_load_ctx(state, context, target_reg, mem_reg.ctx_offset + offset, width, b.is_signed); break;
        case T_STACK:
            do_load_stack(state, target_reg, mem_reg.stack_offset + offset, width, b.access.basereg, offset);
            break;
        case T_PACKET:
        case T_SHARED:
        case T_ALLOC_MEM:
        case T_SOCKET:
        case T_BTF_ID:
            // Loadable but contents are not tracked: havoc the destination.
            // T_BTF_ID dereferences are rejected by the checker (see
            // ebpf_checker.cpp ValidAccess), so reaching that type here means
            // the checker was bypassed; havoc is the sound fallback.
            // T_ALLOC_MEM remains a TODO for proper load semantics
            // (offset-tracked content).
            do_load_packet_or_shared(state, target_reg, width, b.is_signed);
            break;
        case T_UNINIT:
        case T_MAP:
        case T_MAP_PROGRAMS:
        case T_NUM:
        case T_FUNC:
            // ebpf_checker.cpp ValidAccess rejects dereferences of each of
            // these types, so the transformer can soundly treat them as a
            // no-op here: a well-formed program has already cleared the
            // checker, and an ill-formed program won't reach this branch
            // with a real load (the checker would have thrown). Keeping the
            // no-op explicit documents the invariant and avoids UB if the
            // checker is ever weakened.
            break;
        }
    });
}

void EbpfTransformer::do_store_stack(TypeToNumDomain& state, const LinearExpression& symb_addr, const int exact_width,
                                     const LinearExpression& val_svalue, const LinearExpression& val_uvalue,
                                     const std::optional<Reg>& opt_val_reg) {
    const Interval addr = state.values.eval_interval(symb_addr);
    const Interval width{exact_width};
    const bool big_endian = context.runtime().big_endian;
    // no aliasing of val - we don't move from stack to stack, so we can just havoc first
    stack.havoc_type(state.types, addr, width);
    for (const DataKind kind : iterate_kinds()) {
        if (kind == DataKind::svalues || kind == DataKind::uvalues) {
            continue;
        }
        stack.havoc(state.values, kind, addr, width, context.runtime().big_endian);
    }
    bool must_be_num = false;
    if (opt_val_reg && !state.is_initialized(*opt_val_reg)) {
        // The register may hold anything, including a pointer, so treat this as a non-numeric store of unknown
        // type: every byte the store may reach must stop being numeric. havoc_type above only clears num_bytes
        // for a constant address; store_type also covers the whole range of a non-constant one. The type cell it
        // returns, if any, is left unconstrained.
        stack.store_type(state.types, addr, width, must_be_num);
        stack.havoc(state.values, DataKind::svalues, addr, width, big_endian);
        stack.havoc(state.values, DataKind::uvalues, addr, width, big_endian);
    } else {
        // opt_val_reg is unset when storing an immediate value.
        must_be_num = !opt_val_reg || state.is_in_group(*opt_val_reg, TS_NUM);
        const LinearExpression val_type =
            must_be_num ? LinearExpression{T_NUM} : variable_registry.type_reg(opt_val_reg->v);
        state.assign_type(stack.store_type(state.types, addr, width, must_be_num), val_type);

        // Forget both numeric views before either strong update below. Killing a cell of one
        // numeric kind also forgets that cell's other numeric kind, so a strong update over a
        // still-present cell of the other kind would erase the value just assigned to the first.
        // This must follow store_type, which marks the written bytes numeric so that the
        // numeric cells partially overlapping them can be split.
        stack.havoc(state.values, DataKind::svalues, addr, width, big_endian);
        stack.havoc(state.values, DataKind::uvalues, addr, width, big_endian);
        if (exact_width == 8) {
            state.values.assign(stack.store(state.values, DataKind::svalues, addr, width, big_endian), val_svalue);
            state.values.assign(stack.store(state.values, DataKind::uvalues, addr, width, big_endian), val_uvalue);

            if (!must_be_num) {
                for (TypeEncoding type : state.iterate_types(*opt_val_reg)) {
                    for (const DataKind kind : type_to_kinds.at(type)) {
                        const Variable src_var = variable_registry.reg(kind, opt_val_reg->v);
                        state.values.assign(stack.store(state.values, kind, addr, width, big_endian), src_var);
                    }
                }
            }
        } else if ((exact_width == 1 || exact_width == 2 || exact_width == 4) && must_be_num) {
            // Keep track of numbers on the stack that might be used as array indices.
            if (const auto stack_svalue = stack.store(state.values, DataKind::svalues, addr, width, big_endian)) {
                state.values.assign(stack_svalue, val_svalue);
                state.values->overflow_bounds(*stack_svalue, exact_width * 8, true);
            }
            if (const auto stack_uvalue = stack.store(state.values, DataKind::uvalues, addr, width, big_endian)) {
                state.values.assign(stack_uvalue, val_uvalue);
                state.values->overflow_bounds(*stack_uvalue, exact_width * 8, false);
            }
        }
    }

    // Update stack_numeric_size for any stack type variables.
    // stack_numeric_size holds the number of continuous bytes starting from stack_offset that are known to be numeric.
    for (const Variable type_variable : state.types.variables_with_type(T_STACK)) {
        if (!state.is_initialized(type_variable)) {
            continue;
        }
        const Variable stack_offset_variable = variable_registry.kind_var(DataKind::stack_offsets, type_variable);
        const Variable stack_numeric_size_variable =
            variable_registry.kind_var(DataKind::stack_numeric_sizes, type_variable);

        // See if the variable's numeric interval may overlap with changed bytes.
        // Compare interval bounds instead of calling intersect(): intersect() copies the whole
        // numeric domain, and this loop runs on every stack store for every stack-typed variable,
        // including every stack pointer spilled to the stack. The bounds over-approximate the
        // relational answer, so no required update is skipped; a spurious overlap only recomputes.
        const Interval numeric_start = state.values.eval_interval(stack_offset_variable);
        const Interval numeric_end = numeric_start + state.values.eval_interval(stack_numeric_size_variable);
        if (addr.lb() <= numeric_end.ub() && (addr + width).ub() >= numeric_start.lb()) {
            if (!must_be_num) {
                state.values.havoc(stack_numeric_size_variable);
            }
            recompute_stack_numeric_size(state, type_variable);
        }
    }
}

void EbpfTransformer::operator()(const Mem& b) {
    if (dom.is_bottom()) {
        return;
    }
    if (const auto preg = std::get_if<Reg>(&b.value)) {
        if (b.is_load) {
            do_load(b, *preg);
            if (b.is_signed) {
                Bin::Op op{};
                // MEMSX decode only allows widths 1/2/4. Programmatic Mem construction paths
                // (for example from Atomic lowering) do not set is_signed=true.
                switch (b.access.width) {
                case 1: op = Bin::Op::MOVSX8; break;
                case 2: op = Bin::Op::MOVSX16; break;
                case 4: op = Bin::Op::MOVSX32; break;
                default: CRAB_ERROR("unexpected MEMSX width", b.access.width);
                }
                (*this)(Bin{.op = op, .dst = *preg, .v = *preg, .is64 = true, .lddw = false});
            }
        } else {
            const auto data_reg = reg_pack(*preg);
            do_mem_store(b, data_reg.svalue, data_reg.uvalue, *preg);
        }
    } else {
        const uint64_t imm = std::get<Imm>(b.value).v;
        do_mem_store(b, to_signed(imm), imm, {});
    }
}

void EbpfTransformer::do_mem_store(const Mem& b, const LinearExpression& val_svalue, const LinearExpression& val_uvalue,
                                   const std::optional<Reg>& opt_val_reg) {
    if (dom.is_bottom()) {
        return;
    }
    const int width = b.access.width;
    const Number offset{b.access.offset};
    if (b.access.basereg.v == R10_STACK_POINTER) {
        const auto r10_stack_offset = reg_pack(b.access.basereg).stack_offset;
        const auto r10_interval = dom.state.values.eval_interval(r10_stack_offset);
        if (r10_interval.is_singleton()) {
            const int32_t stack_offset = r10_interval.singleton()->cast_to<int32_t>();
            const Number base_addr{stack_offset};
            do_store_stack(dom.state, base_addr + offset, width, val_svalue, val_uvalue, opt_val_reg);
            return;
        }
    }
    if (!dom.state.may_have_type(b.access.basereg, T_STACK)) {
        return;
    }
    // do_store_stack marks the written bytes numeric in the stack domain, which is shared by
    // every type branch and not re-joined by join_over_types. When the base may also be a
    // non-stack pointer, the stack is unchanged on that path, so join the pre-store stack back in.
    std::optional<ArrayDomain> pre_stack;
    for (const TypeEncoding type : dom.state.iterate_types(b.access.basereg)) {
        if (type != T_STACK) {
            pre_stack = stack;
            break;
        }
    }
    dom.state = dom.state.join_over_types(b.access.basereg, [&](TypeToNumDomain& state, const TypeEncoding type) {
        if (type == T_STACK) {
            const auto base_addr = LinearExpression(reg_pack(b.access.basereg).stack_offset);
            do_store_stack(state, dsl_syntax::operator+(base_addr, offset), width, val_svalue, val_uvalue, opt_val_reg);
        }
        // do nothing for any other type
    });
    if (pre_stack) {
        stack |= std::move(*pre_stack);
    }
}

// Construct a Bin operation that does the main operation that a given Atomic operation does atomically.
static Bin atomic_to_bin(const Atomic& a) {
    Bin bin{.dst = Reg{R11_ATOMIC_SCRATCH}, .v = a.valreg, .is64 = a.access.width == sizeof(uint64_t), .lddw = false};
    switch (a.op) {
    case Atomic::Op::ADD: bin.op = Bin::Op::ADD; break;
    case Atomic::Op::OR: bin.op = Bin::Op::OR; break;
    case Atomic::Op::AND: bin.op = Bin::Op::AND; break;
    case Atomic::Op::XOR: bin.op = Bin::Op::XOR; break;
    case Atomic::Op::XCHG:
    case Atomic::Op::CMPXCHG: bin.op = Bin::Op::MOV; break;
    default: throw std::exception();
    }
    return bin;
}

void EbpfTransformer::operator()(const Atomic& a) {
    if (dom.is_bottom()) {
        return;
    }
    if (!dom.state.is_in_group(a.access.basereg, TS_DEREFERENCEABLE) || !dom.state.is_in_group(a.valreg, TS_NUM)) {
        return;
    }
    if (!dom.state.may_have_type(a.access.basereg, T_STACK)) {
        // Non-stack memory contents are not tracked here. A fetch/CMPXCHG
        // therefore reads an unknown old value into the result register.
        if (a.op == Atomic::Op::CMPXCHG) {
            dom.state.havoc_register_except_type(Reg{R0_RETURN_VALUE});
        } else if (a.fetch) {
            dom.state.havoc_register_except_type(a.valreg);
        }
        return;
    }

    // Fetch the current value into the R11 pseudo-register.
    constexpr Reg r11{R11_ATOMIC_SCRATCH};
    (*this)(Mem{.access = a.access, .value = r11, .is_load = true});

    // Compute the new value in R11.
    (*this)(atomic_to_bin(a));

    if (a.op == Atomic::Op::CMPXCHG) {
        // For CMPXCHG, store the original value in r0.
        (*this)(Mem{.access = a.access, .value = Reg{R0_RETURN_VALUE}, .is_load = true});

        // For the destination, there are 3 possibilities:
        // 1) dst.value == r0.value : set R11 to valreg
        // 2) dst.value != r0.value : don't modify R11
        // 3) dst.value may or may not == r0.value : set R11 to the union of R11 and valreg
        // For now we just havoc the value of R11.
        dom.state.havoc_register_except_type(r11);
    } else if (a.fetch) {
        // For other FETCH operations, store the original value in the src register.
        (*this)(Mem{.access = a.access, .value = a.valreg, .is_load = true});
    }

    // Store the new value back in the original shared memory location.
    // Note that do_mem_store() currently doesn't track shared memory values,
    // but stack memory values are tracked and are legal here.
    (*this)(Mem{.access = a.access, .value = r11, .is_load = false});

    // Clear the R11 pseudo-register.
    dom.state.havoc_register(r11);
}

void EbpfTransformer::operator()(const Call& call) {
    using namespace dsl_syntax;
    if (dom.is_bottom()) {
        return;
    }
    const ResolvedCall resolved = resolve(call, context.program_info());
    // Precondition: cfg_builder::check_instruction_feature_support rejects
    // unsupported Calls before CFG construction, and the Callx transformer
    // does not dispatch to an unsupported target. If that ever drifts, an
    // unsupported call here would silently fall through the empty-contract
    // path and yield T_NUM on r0 with no diagnostic.
    assert(resolved.is_supported && "unsupported Call reached transformer; cfg_builder should have rejected it");
    std::optional<Reg> maybe_fd_reg{};
    for (ArgSingle param : resolved.contract.singles) {
        switch (param.kind) {
        case ArgSingle::Kind::MAP_FD: maybe_fd_reg = param.reg; break;
        case ArgSingle::Kind::ANYTHING:
        case ArgSingle::Kind::MAP_FD_PROGRAMS:
        case ArgSingle::Kind::PTR_TO_MAP_KEY:
        case ArgSingle::Kind::PTR_TO_MAP_VALUE:
        case ArgSingle::Kind::PTR_TO_FUNC:
        case ArgSingle::Kind::PTR_TO_CTX:
        case ArgSingle::Kind::PTR_TO_SOCKET:
        case ArgSingle::Kind::PTR_TO_BTF_ID:
        case ArgSingle::Kind::PTR_TO_ALLOC_MEM:
        case ArgSingle::Kind::PTR_TO_SPIN_LOCK:
        case ArgSingle::Kind::PTR_TO_TIMER:
        case ArgSingle::Kind::CONST_SIZE_OR_ZERO:
            // Do nothing. We don't track the content of relevant memory regions.
            break;
        case ArgSingle::Kind::PTR_TO_STACK:
            // Do nothing; the stack is passed as context, not to be modified.
            break;
        case ArgSingle::Kind::PTR_TO_WRITABLE_MAP_VALUE: {
            // Map-value-sized writable pointer: the helper may store a number at the pointed-to location.
            // ValidMapKeyValue already requires these bytes to be numeric, and they remain so whether or
            // not the helper writes them; only their previous contents must be forgotten.
            const Interval w = maybe_fd_reg ? dom.get_map_value_size(*maybe_fd_reg, context) : Interval::top();
            dom.state = dom.state.join_over_types(param.reg, [&](TypeToNumDomain& state, const TypeEncoding type) {
                if (type == T_STACK) {
                    const auto offset = primary_kind_variable_for_type(param.reg, type);
                    if (!offset.has_value()) {
                        return;
                    }
                    const Interval addr = state.values.eval_interval(*offset);
                    for (const DataKind kind : iterate_kinds()) {
                        stack.havoc(state.values, kind, addr, w, context.runtime().big_endian);
                    }
                }
            });
            break;
        }
        case ArgSingle::Kind::PTR_TO_WRITABLE_LONG:
        case ArgSingle::Kind::PTR_TO_WRITABLE_INT: {
            // Fixed-width writable pointer: the helper may store a number at the pointed-to location.
            const int width = param.kind == ArgSingle::Kind::PTR_TO_WRITABLE_LONG ? 8 : 4;
            Interval w{width};
            bool only_stack = true;
            std::optional<Interval> stack_addr;
            dom.state = dom.state.join_over_types(param.reg, [&](TypeToNumDomain& state, const TypeEncoding type) {
                // Branch over possible pointer *types* for this register. This is separate from
                // uncertainty over regions/offsets within one type (e.g., many shared regions).
                if (type == T_STACK) {
                    const auto offset = primary_kind_variable_for_type(param.reg, type);
                    if (!offset.has_value()) {
                        only_stack = false;
                        return;
                    }
                    const Interval addr = state.values.eval_interval(*offset);
                    stack_addr = addr;
                    for (const DataKind kind : iterate_kinds()) {
                        stack.havoc(state.values, kind, addr, w, context.runtime().big_endian);
                    }
                    // iterate_kinds() covers the value kinds only; forget the type cells as well
                    // (see PTR_TO_WRITABLE_MEM below).
                    stack.havoc_type(state.types, addr, w);
                } else {
                    only_stack = false;
                }
            });
            // As for PTR_TO_WRITABLE_MEM below: store_numbers mutates the shared stack domain,
            // so it runs only when the pointer is definitely stack.
            if (only_stack && stack_addr) {
                stack.store_numbers(*stack_addr, w);
            }
            break;
        }
        }
    }
    for (ArgPair param : resolved.contract.pairs) {
        switch (param.kind) {
        case ArgPair::Kind::PTR_TO_READABLE_MEM:
            // Do nothing. No side effect allowed.
            break;

        case ArgPair::Kind::PTR_TO_WRITABLE_MEM:
        case ArgPair::Kind::PTR_TO_READWRITE_MEM: {
            // The called function may overwrite the pointed-to memory, so a stack-typed
            // pointer requires havocing the covered stack cells. Compute the stack address
            // per type inside join_over_types (mirroring PTR_TO_WRITABLE_LONG/INT above):
            // the checker only requires mem in {stack, packet, shared}, so param.mem's type
            // need not be a singleton. Havocing per type fixes the stale-value leak for a
            // non-singleton type such as {stack, shared} (the previous no-type lookup bailed
            // on nullopt and never havoced, leaving stale stack values a later load could read).
            const Interval width = dom.state.values.eval_interval(reg_pack(param.size).svalue);
            bool only_stack = true;
            std::optional<Interval> stack_addr;
            dom.state = dom.state.join_over_types(param.mem, [&](TypeToNumDomain& state, const TypeEncoding type) {
                if (type == T_STACK) {
                    const auto offset = primary_kind_variable_for_type(param.mem, type);
                    if (!offset.has_value()) {
                        only_stack = false;
                        return;
                    }
                    const Interval addr = state.values.eval_interval(*offset);
                    stack_addr = addr;
                    for (const DataKind kind : iterate_kinds()) {
                        stack.havoc(state.values, kind, addr, width, context.runtime().big_endian);
                    }
                    // iterate_kinds() covers the value kinds only. The type cells must go too:
                    // store_numbers below only marks the bytes numeric for a constant address and
                    // width, so otherwise a spilled pointer would keep its type after the helper
                    // overwrote its bytes. This must follow the value havoc, which can only split a
                    // partially overwritten numeric cell while its bytes are still marked numeric.
                    stack.havoc_type(state.types, addr, width);
                } else {
                    only_stack = false;
                }
            });
            // store_numbers marks the covered stack cells initialized-numeric. Unlike the
            // per-type havoc above, it mutates the shared stack domain that join_over_types
            // does not re-join, so it must run only when mem is definitely stack -- otherwise
            // a {stack, shared} pointer would mark the stack numeric even on the shared path,
            // letting a later stack read wrongly pass ValidAccess.
            if (only_stack && stack_addr) {
                stack.store_numbers(*stack_addr, width);
            }
        }
        }
    }

    constexpr Reg r0_reg{R0_RETURN_VALUE};
    const auto r0_pack = reg_pack(r0_reg);
    dom.state.values.havoc(r0_pack.stack_numeric_size);
    // Set r0 as a nullable T_SHARED pointer at offset 0.
    auto assign_nullable_shared_pointer = [&] {
        dom.state.forget_type_dependent_values(r0_reg);
        dom.state.assign_type(r0_reg, T_SHARED);
        assign_valid_ptr(r0_reg, true);
        dom.state.values.assign(r0_pack.shared_offset, 0);
    };
    // r0 points into a region of unknown size and access; havoc both to prevent stale values.
    auto assign_unknown_shared_value = [&] {
        assign_nullable_shared_pointer();
        dom.state.values.havoc(r0_pack.shared_region_size);
        dom.state.values.havoc(r0_pack.shared_access);
    };
    // r0 points into a value of one of the maps that fd_reg may refer to.
    auto assign_map_value = [&](const Reg& fd_reg) {
        assign_nullable_shared_pointer();
        dom.state.values.set(r0_pack.shared_region_size, dom.get_map_value_size(fd_reg, context));
        dom.state.values.set(r0_pack.shared_access, dom.get_map_program_access(fd_reg, context));
    };
    auto resolve_map_lookup = [&] {
        // Map lookup is the only way to get a null pointer.
        if (!maybe_fd_reg) {
            assign_unknown_shared_value();
            return;
        }
        const auto map_type = dom.get_map_type(*maybe_fd_reg, context);
        if (!map_type) {
            assign_unknown_shared_value();
            return;
        }
        if (context.platform().get_map_type(*map_type).value_type == EbpfMapValueType::MAP) {
            // Map-of-maps: r0 is an inner map fd if known, otherwise an opaque shared pointer.
            if (const auto inner_map_fd = dom.get_map_inner_map_fd(*maybe_fd_reg, context)) {
                do_load_mapfd(r0_reg, *inner_map_fd, true);
            } else {
                assign_unknown_shared_value();
            }
            return;
        }
        // Regular map: r0 is a shared pointer with known value size.
        assign_map_value(*maybe_fd_reg);
    };
    if (resolved.contract.is_map_lookup) {
        resolve_map_lookup();
    } else if (resolved.contract.return_arg.has_value()) {
        // r0 is the argument itself, so it keeps the argument's type and offsets.
        dom.state.assign(r0_reg, *resolved.contract.return_arg);
    } else if (resolved.contract.return_ptr_type.has_value()) {
        dom.state.forget_type_dependent_values(r0_reg);
        dom.state.assign_type(r0_reg, *resolved.contract.return_ptr_type);
        assign_valid_ptr(r0_reg, resolved.contract.return_nullable);
        if (*resolved.contract.return_ptr_type == T_ALLOC_MEM && resolved.contract.alloc_size_reg.has_value()) {
            // Propagate allocation bounds: offset starts at 0, size is the allocation size argument.
            dom.state.values.assign(r0_pack.alloc_mem_offset, 0);
            const auto size_value = dom.state.values.eval_interval(reg_pack(*resolved.contract.alloc_size_reg).uvalue);
            dom.state.values.set(r0_pack.alloc_mem_size, size_value);
        } else if (*resolved.contract.return_ptr_type == T_SOCKET) {
            dom.state.values.assign(r0_pack.socket_offset, 0);
        } else {
            dom.state.havoc_offsets(r0_reg);
        }
    } else if (resolved.contract.return_void) {
        // The call may fall through without writing r0 (a failed tail call), so r0 still holds whatever it
        // held before and must not be retyped as a number: treat it like the scratched r1-r5.
        dom.state.havoc_register(r0_reg);
    } else {
        dom.state.havoc_register_except_type(r0_reg);
        dom.state.assign_type(r0_reg, T_NUM);
        // dom.state.values.add_constraint(r0_pack.value < 0); for INTEGER_OR_NO_RETURN_IF_SUCCEED.
    }
    scratch_caller_saved_registers();
    if (resolved.contract.reallocate_packet) {
        forget_packet_pointers();
    }
}

void EbpfTransformer::operator()(const CallLocal& call) {
    using namespace dsl_syntax;
    if (dom.is_bottom()) {
        return;
    }
    save_callee_saved_registers(call.stack_frame_prefix);

    // Update r10: the callee runs in a frame of its own, below the caller's.
    move_stack_pointer(-context.runtime().subprogram_stack_size);
}

void EbpfTransformer::operator()(const Callx& callx) {
    using namespace dsl_syntax;
    if (dom.is_bottom()) {
        return;
    }

    // Look up the helper function id.
    const RegPack& reg = reg_pack(callx.func);
    const auto src_interval = dom.state.values.eval_interval(reg.uvalue);
    if (const auto sn = src_interval.singleton()) {
        if (sn->fits<int32_t>()) {
            // We can now process it as if the id was immediate.
            const int32_t imm = sn->cast_to<int32_t>();
            const Call call{.func = imm, .kind = CallKind::helper};
            if (!resolve(call, context.program_info()).is_supported) {
                return;
            }
            (*this)(call);
        }
    }
}

void EbpfTransformer::do_load_mapfd(const Reg& dst_reg, const int mapfd, const bool maybe_null) {
    const auto& desc = context.map_descriptor(mapfd);
    const EbpfMapType& type = context.platform().get_map_type(desc.type);
    const RegPack& dst = reg_pack(dst_reg);
    dom.state.forget_type_dependent_values(dst_reg);
    if (type.value_type == EbpfMapValueType::PROGRAM) {
        dom.state.assign_type(dst_reg, T_MAP_PROGRAMS);
        dom.state.values.assign(dst.map_fd_programs, mapfd);
    } else {
        dom.state.assign_type(dst_reg, T_MAP);
        dom.state.values.assign(dst.map_fd, mapfd);
    }
    assign_valid_ptr(dst_reg, maybe_null);
}

void EbpfTransformer::operator()(const LoadMapFd& ins) {
    if (dom.is_bottom()) {
        return;
    }
    do_load_mapfd(ins.dst, ins.mapfd, false);
}

void EbpfTransformer::do_load_map_address(const Reg& dst_reg, const int mapfd, const int32_t offset) {
    const auto& desc = context.map_descriptor(mapfd);
    const EbpfMapType& type = context.platform().get_map_type(desc.type);

    // A map of maps stores map references, which a later lookup is modelled to return as typed map fds
    // (see resolve_map_lookup); handing out a data pointer to the same slot would let the program forge
    // them. Only maps whose values are plain data may have their address taken.
    if (type.value_type != EbpfMapValueType::ANY) {
        throw std::invalid_argument("Cannot load address of a value of map type " + type.name +
                                    " - only data maps are supported");
    }

    // Set the shared region size and offset for the map.
    dom.state.forget_type_dependent_values(dst_reg);
    dom.state.assign_type(dst_reg, T_SHARED);
    const RegPack& dst = reg_pack(dst_reg);
    dom.state.values.assign(dst.shared_offset, offset);
    dom.state.values.assign(dst.shared_region_size, desc.value_size);
    dom.state.values.assign(dst.shared_access, static_cast<int>(desc.program_access));
    assign_valid_ptr(dst_reg, false);
}

void EbpfTransformer::operator()(const LoadMapAddress& ins) {
    if (dom.is_bottom()) {
        return;
    }
    do_load_map_address(ins.dst, ins.mapfd, ins.offset);
}

void EbpfTransformer::assign_valid_ptr(const Reg& dst_reg, const bool maybe_null) {
    using namespace dsl_syntax;
    const RegPack& reg = reg_pack(dst_reg);
    dom.state.values.havoc(reg.uvalue);
    if (maybe_null) {
        dom.state.values.add_constraint(0 <= reg.uvalue);
    } else {
        dom.state.values.add_constraint(0 < reg.uvalue);
    }
    dom.state.values.add_constraint(reg.uvalue <= ptr_max(context.runtime().max_packet_size));
}

// If nothing is known of the stack_numeric_size,
// try to recompute the stack_numeric_size.
void EbpfTransformer::recompute_stack_numeric_size(TypeToNumDomain& state, const Variable type_variable) {
    const Variable stack_numeric_size_variable =
        variable_registry.kind_var(DataKind::stack_numeric_sizes, type_variable);

    if (state.may_have_type(type_variable, T_STACK)) {
        const int numeric_size =
            stack.min_all_num_size(state.values, variable_registry.kind_var(DataKind::stack_offsets, type_variable));
        if (numeric_size > 0) {
            state.values.assign(stack_numeric_size_variable, numeric_size);
        }
    }
}

void EbpfTransformer::recompute_stack_numeric_size(TypeToNumDomain& state, const Reg& reg) {
    recompute_stack_numeric_size(state, reg_type(reg));
}

// Move a stack pointer's stack_numeric_size along with the pointer, which has advanced by `advance` bytes.
// Precondition: `advance` >= 0 in every state of `state`; the callers havoc the size when the pointer may move down.
//
// Invariant: every constraint on a register's (or a spilled cell's) stack_numeric_size held by the numeric domain is
// true of N, the length of the run of numeric bytes that starts at its stack_offset. The domain keeps no constant upper
// bound on these variables (VariableRegistry::is_min_only), since a constant is only ever proved as a lower bound on N,
// but it does keep relations between them, such as the equality a register copy creates. Join, meet and widening are
// sound for such true facts, so the transfer functions must not record a relation that can be false.
//
// Let N be the run at the old offset and N' the run at the new one. If the `advance` skipped bytes are all numeric
// (advance <= N), then N' = N - advance exactly, and recording that equality is sound. Otherwise N' is unrelated to N:
// a skipped byte may be a pointer and any number of numeric bytes may follow. Recording N' = N - advance then would
// bound N from below by N' + advance, so a later proof of numeric bytes at the new pointer (in a meet) would raise the
// size of the old one, e.g., of a copy that still points at a spilled pointer (ANT-2026-5BZGMKXJ). In that case forget
// the size and recompute what the stack contents prove.
void EbpfTransformer::advance_stack_numeric_size(TypeToNumDomain& state, const Reg& reg,
                                                 const LinearExpression& advance) {
    using namespace dsl_syntax;
    const Variable size = reg_pack(reg).stack_numeric_size;
    if (state.values.entail(advance <= size)) {
        state.values.assign(size, size - advance);
    } else {
        state.values.havoc(size);
        recompute_stack_numeric_size(state, reg);
    }
}

void EbpfTransformer::add(const Reg& dst_reg, const int64_t imm, const int finite_width) {
    const auto dst = reg_pack(dst_reg);
    if (dom.state.is_in_group(dst_reg, TS_NUM)) {
        dom.state.values->add_overflow(dst.svalue, dst.uvalue, imm, finite_width);
    } else if (dom.state.may_have_type(dst_reg, T_NUM)) {
        // The destination may also be a pointer (a {number, pointer} union). svalue describes
        // only the numeric alternative while uvalue is shared by every alternative, so advance
        // each on its own: add_overflow() would recompute uvalue from svalue and thereby drop
        // the pointer's address from it.
        dom.state.values->apply(ArithBinOp::ADD, dst.svalue, dst.svalue, imm, finite_width);
        dom.state.values->apply(ArithBinOp::ADD, dst.uvalue, dst.uvalue, imm, finite_width);
        dom.state.values->overflow_bounds(dst.svalue, dst.uvalue, finite_width);
        // This path does not advance any pointer offset, so invalidate them rather than
        // leaving a stale offset that a later bounds check would reason from.
        dom.state.havoc_offsets(dst_reg);
    } else {
        // Advance the primary kind variable of every type the register may have. Each such
        // variable is meaningful only while the register has its type, so advancing all of them
        // is exact for every alternative and relates no variable to another type's.
        for (const TypeEncoding type : dom.state.iterate_types(dst_reg)) {
            if (const auto kind = primary_kind_variable_for_type(dst_reg, type)) {
                dom.state.values->add(*kind, imm);
            }
        }
        dom.state.values->apply_unsigned(ArithBinOp::ADD, dst.svalue, dst.uvalue, dst.uvalue, imm, finite_width);
        dom.state.values.havoc(dst.svalue); // A pointer has no svalue.
    }
    if (dom.state.may_have_type(dst_reg, T_STACK)) {
        if (imm > 0) {
            advance_stack_numeric_size(dom.state, dst_reg, LinearExpression{imm});
        } else if (imm < 0) {
            dom.state.values.havoc(dst.stack_numeric_size);
        }
        recompute_stack_numeric_size(dom.state, dst_reg);
    }
}

void EbpfTransformer::shl(const Reg& dst_reg, int imm, const int finite_width) {
    dom.state.havoc_offsets(dst_reg);

    // The BPF ISA requires masking the imm.
    imm &= finite_width - 1;
    const RegPack dst = reg_pack(dst_reg);
    if (dom.state.is_in_group(dst_reg, TS_NUM)) {
        dom.state.values->shl(dst.svalue, dst.uvalue, imm, finite_width);
    } else {
        dom.state.values.havoc(dst.svalue);
        dom.state.values.havoc(dst.uvalue);
    }
}

void EbpfTransformer::lshr(const Reg& dst_reg, int imm, const int finite_width) {
    dom.state.havoc_offsets(dst_reg);

    // The BPF ISA requires masking the imm.
    imm &= finite_width - 1;
    const RegPack dst = reg_pack(dst_reg);
    if (dom.state.is_in_group(dst_reg, TS_NUM)) {
        dom.state.values->lshr(dst.svalue, dst.uvalue, imm, finite_width);
    } else {
        dom.state.values.havoc(dst.svalue);
        dom.state.values.havoc(dst.uvalue);
    }
}

void EbpfTransformer::ashr(const Reg& dst_reg, const LinearExpression& right_svalue, const int finite_width) {
    dom.state.havoc_offsets(dst_reg);

    const RegPack dst = reg_pack(dst_reg);
    if (dom.state.is_in_group(dst_reg, TS_NUM)) {
        dom.state.values->ashr(dst.svalue, dst.uvalue, right_svalue, finite_width);
    } else {
        dom.state.values.havoc(dst.svalue);
        dom.state.values.havoc(dst.uvalue);
    }
}

static int _movsx_bits(const Bin::Op op) {
    switch (op) {
    case Bin::Op::MOVSX8: return 8;
    case Bin::Op::MOVSX16: return 16;
    case Bin::Op::MOVSX32: return 32;
    default: throw std::exception();
    }
}

void EbpfTransformer::operator()(const Bin& bin) {
    if (dom.is_bottom()) {
        return;
    }
    using namespace dsl_syntax;

    auto dst = reg_pack(bin.dst);
    int finite_width = bin.is64 ? 64 : 32;

    // TODO: Unusable states and values should be better handled.
    //       Probably by propagating an error state.
    if (!dom.state.is_initialized(bin.dst) &&
        !std::set{Bin::Op::MOV, Bin::Op::MOVSX8, Bin::Op::MOVSX16, Bin::Op::MOVSX32}.contains(bin.op)) {
        dom.state.havoc_register(bin.dst);
        return;
    }
    if (auto pimm = std::get_if<Imm>(&bin.v)) {
        // dst += K
        int64_t imm;
        if (bin.is64) {
            // Use the full signed value.
            imm = to_signed(pimm->v);
        } else {
            // Use only the low 32 bits of the value.
            imm = gsl::narrow_cast<int32_t>(pimm->v);
            // If this is a 32-bit operation and the destination is not proven a number, forget the register.
            if (dom.state.is_in_group(bin.dst, TS_NUM)) {
                // Safe to zero-extend the low 32 bits; even if it's also bin.src, only the 32-bit value is used.
                dom.state.values->bitwise_and(dst.svalue, dst.uvalue, std::numeric_limits<uint32_t>::max());
            } else {
                dom.state.havoc_register(bin.dst);
            }
        }
        switch (bin.op) {
        case Bin::Op::MOV:
            dom.state.values.assign(dst.svalue, imm);
            dom.state.values.assign(dst.uvalue, imm);
            dom.state.values->overflow_bounds(dst.uvalue, bin.is64 ? 64 : 32, false);
            dom.state.assign_type(bin.dst, T_NUM);
            dom.state.havoc_offsets(bin.dst);
            break;
        case Bin::Op::MOVSX8: [[fallthrough]];
        case Bin::Op::MOVSX16: [[fallthrough]];
        case Bin::Op::MOVSX32: CRAB_ERROR("Unsupported operation");
        case Bin::Op::ADD:
            if (imm == 0) {
                return;
            }
            add(bin.dst, imm, finite_width);
            break;
        case Bin::Op::SUB:
            if (imm == 0) {
                return;
            }
            // Negate in 64 bits: imm is a sign-extended 32-bit value, so -INT32_MIN
            // is representable here even though it does not fit in an int.
            add(bin.dst, -imm, finite_width);
            break;
        case Bin::Op::MUL:
            dom.state.values->mul(dst.svalue, dst.uvalue, imm, finite_width);
            dom.state.havoc_offsets(bin.dst);
            break;
        case Bin::Op::UDIV:
            dom.state.values->udiv(dst.svalue, dst.uvalue, imm, finite_width);
            dom.state.havoc_offsets(bin.dst);
            break;
        case Bin::Op::UMOD:
            dom.state.values->urem(dst.svalue, dst.uvalue, imm, finite_width);
            dom.state.havoc_offsets(bin.dst);
            break;
        case Bin::Op::SDIV:
            dom.state.values->sdiv(dst.svalue, dst.uvalue, imm, finite_width);
            dom.state.havoc_offsets(bin.dst);
            break;
        case Bin::Op::SMOD:
            dom.state.values->srem(dst.svalue, dst.uvalue, imm, finite_width);
            dom.state.havoc_offsets(bin.dst);
            break;
        case Bin::Op::OR:
            dom.state.values->bitwise_or(dst.svalue, dst.uvalue, imm);
            dom.state.havoc_offsets(bin.dst);
            break;
        case Bin::Op::AND:
            // FIX: what to do with ptr&-8 as in counter/simple_loop_unrolled?
            dom.state.values->bitwise_and(dst.svalue, dst.uvalue, imm);
            if (gsl::narrow<int32_t>(imm) > 0) {
                // AND with immediate is only a 32-bit operation so svalue and uvalue are the same.
                dom.state.values.add_constraint(dst.svalue <= imm);
                dom.state.values.add_constraint(dst.uvalue <= imm);
                dom.state.values.add_constraint(0 <= dst.svalue);
                dom.state.values.add_constraint(0 <= dst.uvalue);
            }
            dom.state.havoc_offsets(bin.dst);
            break;
        case Bin::Op::LSH: shl(bin.dst, gsl::narrow<int32_t>(imm), finite_width); break;
        case Bin::Op::RSH: lshr(bin.dst, gsl::narrow<int32_t>(imm), finite_width); break;
        case Bin::Op::ARSH: ashr(bin.dst, gsl::narrow<int32_t>(imm), finite_width); break;
        case Bin::Op::XOR:
            dom.state.values->bitwise_xor(dst.svalue, dst.uvalue, imm);
            dom.state.havoc_offsets(bin.dst);
            break;
        }
    } else {
        // dst op= src
        auto src_reg = std::get<Reg>(bin.v);
        auto src = reg_pack(src_reg);
        if (!dom.state.is_initialized(src_reg)) {
            dom.state.havoc_register(bin.dst);
            return;
        }
        switch (bin.op) {
        case Bin::Op::ADD: {
            if (dom.state.same_type(bin.dst, std::get<Reg>(bin.v))) {
                // both must have been checked to be numbers
                dom.state.values->add_overflow(dst.svalue, dst.uvalue, src.svalue, finite_width);
            } else {
                // Here we're not sure that lhs and rhs are the same type; they might be.
                // But previous assertions should fail unless we know that exactly one of lhs or rhs is a pointer.
                dom.state =
                    dom.state.join_over_types(bin.dst, [&](TypeToNumDomain& state, const TypeEncoding dst_type) {
                        state =
                            state.join_over_types(src_reg, [&](TypeToNumDomain& state, const TypeEncoding src_type) {
                                if (dst_type == T_NUM && src_type != T_NUM) {
                                    // num += ptr
                                    state.assign_type(bin.dst, src_type);
                                    if (const auto dst_offset = primary_kind_variable_for_type(bin.dst, src_type)) {
                                        state.values->apply(ArithBinOp::ADD, dst_offset.value(), dst.svalue,
                                                            primary_kind_variable_for_type(src_reg, src_type).value());
                                    }
                                    state.values->apply_unsigned(ArithBinOp::ADD, dst.svalue, dst.uvalue, dst.uvalue,
                                                                 src.uvalue, finite_width);
                                    state.values.havoc(dst.svalue); // A pointer has no svalue.
                                    if (src_type == T_SHARED) {
                                        state.values.assign(dst.shared_region_size, src.shared_region_size);
                                        state.values.assign(dst.shared_access, src.shared_access);
                                    }
                                    if (src_type == T_STACK) {
                                        state.values.assign(dst.stack_frame_top, src.stack_frame_top);
                                    }
                                } else if (dst_type != T_NUM && src_type == T_NUM) {
                                    // ptr += num
                                    state.assign_type(bin.dst, dst_type);
                                    if (const auto dst_offset = primary_kind_variable_for_type(bin.dst, dst_type)) {
                                        state.values->apply(ArithBinOp::ADD, dst_offset.value(), dst_offset.value(),
                                                            src.svalue);
                                        if (dst_type == T_STACK) {
                                            // Reduce the numeric size.
                                            using namespace dsl_syntax;
                                            if (state.values.intersect(src.svalue < 0)) {
                                                state.values.havoc(dst.stack_numeric_size);
                                                recompute_stack_numeric_size(state, bin.dst);
                                            } else {
                                                advance_stack_numeric_size(state, bin.dst, src.svalue);
                                            }
                                        }
                                    }
                                    state.values->apply_unsigned(ArithBinOp::ADD, dst.svalue, dst.uvalue, dst.uvalue,
                                                                 src.uvalue, finite_width);
                                    state.values.havoc(dst.svalue); // A pointer has no svalue.
                                } else if (dst_type == T_NUM && src_type == T_NUM) {
                                    state.values->apply_signed(ArithBinOp::ADD, dst.svalue, dst.uvalue, dst.svalue,
                                                               src.svalue, finite_width);
                                } else {
                                    state.values.set_to_bottom();
                                }
                            });
                    });
            }
            break;
        }
        case Bin::Op::SUB: {
            if (dom.state.same_type(bin.dst, std::get<Reg>(bin.v))) {
                // src and dest have the same type.
                TypeDomain tmp_m_type_inv = dom.state.types;
                dom.state = dom.state.join_over_types(bin.dst, [&](TypeToNumDomain& state, const TypeEncoding type) {
                    switch (type) {
                    case T_NUM:
                        // This is: sub_overflow(inv, dst.value, src.value, finite_width);
                        state.values->apply_signed(ArithBinOp::SUB, dst.svalue, dst.uvalue, dst.svalue, src.svalue,
                                                   finite_width);
                        state.assign_type(bin.dst, T_NUM);
                        state.havoc_offsets(bin.dst);
                        break;
                    default:
                        // ptr -= ptr
                        // Assertions should make sure we only perform this on non-shared pointers.
                        if (const auto dst_offset = primary_kind_variable_for_type(bin.dst, type)) {
                            state.values->apply_signed(ArithBinOp::SUB, dst.svalue, dst.uvalue, dst_offset.value(),
                                                       primary_kind_variable_for_type(src_reg, type).value(),
                                                       finite_width);
                            state.values.havoc(dst_offset.value());
                        }
                        state.havoc_offsets(bin.dst);
                        state.assign_type(bin.dst, T_NUM);
                        break;
                    }
                });
            } else {
                // We're not sure that lhs and rhs are the same type.
                // Either they're different, or at least one is not a singleton.
                if (dom.state.is_in_group(std::get<Reg>(bin.v), TS_NUM)) {
                    if (dom.state.is_in_group(bin.dst, TS_NUM)) {
                        dom.state.values->sub_overflow(dst.svalue, dst.uvalue, src.svalue, finite_width);
                    } else if (dom.state.may_have_type(bin.dst, T_NUM)) {
                        // {number, pointer} union: advance the number-only svalue and the shared
                        // uvalue each on its own, and invalidate the pointer offsets, which are
                        // not advanced, rather than leaving a stale offset (see add()).
                        dom.state.values->apply(ArithBinOp::SUB, dst.svalue, dst.svalue, src.svalue, finite_width);
                        dom.state.values->apply(ArithBinOp::SUB, dst.uvalue, dst.uvalue, src.uvalue, finite_width);
                        dom.state.values->overflow_bounds(dst.svalue, dst.uvalue, finite_width);
                        dom.state.havoc_offsets(bin.dst);
                    } else {
                        if (const auto kind = dom.state.primary_kind_variable_for_type(bin.dst)) {
                            dom.state.values->sub(*kind, src.svalue);
                        } else {
                            // Non-singleton typeset: no single offset variable to update.
                            // Invalidate all offsets rather than leaving them stale (see add()).
                            dom.state.havoc_offsets(bin.dst);
                        }
                        dom.state.values->apply_unsigned(ArithBinOp::SUB, dst.svalue, dst.uvalue, dst.uvalue,
                                                         src.uvalue, finite_width);
                        dom.state.values.havoc(dst.svalue); // A pointer has no svalue.
                    }
                    if (dom.state.may_have_type(bin.dst, T_STACK)) {
                        using namespace dsl_syntax;
                        if (dom.state.values.intersect(src.svalue > 0)) {
                            dom.state.values.havoc(dst.stack_numeric_size);
                            recompute_stack_numeric_size(dom.state, bin.dst);
                        } else {
                            using namespace dsl_syntax;
                            advance_stack_numeric_size(dom.state, bin.dst, -LinearExpression{src.svalue});
                        }
                    }
                } else {
                    dom.state.havoc_register(bin.dst);
                }
            }
            break;
        }
        case Bin::Op::MUL:
            dom.state.values->mul(dst.svalue, dst.uvalue, src.svalue, finite_width);
            dom.state.havoc_offsets(bin.dst);
            break;
        case Bin::Op::UDIV:
            dom.state.values->udiv(dst.svalue, dst.uvalue, src.uvalue, finite_width);
            dom.state.havoc_offsets(bin.dst);
            break;
        case Bin::Op::UMOD:
            dom.state.values->urem(dst.svalue, dst.uvalue, src.uvalue, finite_width);
            dom.state.havoc_offsets(bin.dst);
            break;
        case Bin::Op::SDIV:
            dom.state.values->sdiv(dst.svalue, dst.uvalue, src.svalue, finite_width);
            dom.state.havoc_offsets(bin.dst);
            break;
        case Bin::Op::SMOD:
            dom.state.values->srem(dst.svalue, dst.uvalue, src.svalue, finite_width);
            dom.state.havoc_offsets(bin.dst);
            break;
        case Bin::Op::OR:
            dom.state.values->bitwise_or(dst.svalue, dst.uvalue, src.uvalue, finite_width);
            dom.state.havoc_offsets(bin.dst);
            break;
        case Bin::Op::AND:
            dom.state.values->bitwise_and(dst.svalue, dst.uvalue, src.uvalue, finite_width);
            dom.state.havoc_offsets(bin.dst);
            break;
        case Bin::Op::LSH:
            if (dom.state.is_in_group(src_reg, TS_NUM)) {
                auto src_interval = dom.state.values.eval_interval(src.uvalue).truncate_to<uint64_t>();
                if (std::optional<Number> sn = src_interval.singleton()) {
                    // truncate to uint64?
                    uint64_t imm = sn->cast_to<uint64_t>() & (bin.is64 ? 63 : 31);
                    if (imm <= std::numeric_limits<int32_t>::max()) {
                        if (!bin.is64) {
                            // Use only the low 32 bits of the value.
                            dom.state.values->bitwise_and(dst.svalue, dst.uvalue, std::numeric_limits<uint32_t>::max());
                        }
                        shl(bin.dst, gsl::narrow_cast<int32_t>(imm), finite_width);
                        break;
                    }
                }
            }
            dom.state.values->shl_overflow(dst.svalue, dst.uvalue, src.uvalue);
            dom.state.havoc_offsets(bin.dst);
            break;
        case Bin::Op::RSH:
            if (dom.state.is_in_group(src_reg, TS_NUM)) {
                auto src_interval = dom.state.values.eval_interval(src.uvalue).truncate_to<uint64_t>();
                if (std::optional<Number> sn = src_interval.singleton()) {
                    uint64_t imm = sn->cast_to<uint64_t>() & (bin.is64 ? 63 : 31);
                    if (imm <= std::numeric_limits<int32_t>::max()) {
                        if (!bin.is64) {
                            // Use only the low 32 bits of the value.
                            dom.state.values->bitwise_and(dst.svalue, dst.uvalue, std::numeric_limits<uint32_t>::max());
                        }
                        lshr(bin.dst, gsl::narrow_cast<int32_t>(imm), finite_width);
                        break;
                    }
                }
            }
            dom.state.havoc_register_except_type(bin.dst);
            break;
        case Bin::Op::ARSH:
            if (dom.state.is_in_group(src_reg, TS_NUM)) {
                ashr(bin.dst, src.svalue, finite_width);
                break;
            }
            dom.state.havoc_register_except_type(bin.dst);
            break;
        case Bin::Op::XOR:
            dom.state.values->bitwise_xor(dst.svalue, dst.uvalue, src.uvalue, finite_width);
            dom.state.havoc_offsets(bin.dst);
            break;
        case Bin::Op::MOVSX8:
        case Bin::Op::MOVSX16:
        case Bin::Op::MOVSX32: {
            const int source_width = _movsx_bits(bin.op);
            // Keep relational information if operation is a no-op.
            // Only when the result is 64 bits wide: a 32-bit MOVSX must still zero-extend its
            // 32-bit result into the upper half, and returning here would skip the truncation
            // applied at the end of this function.
            // Only for a proven number: svalue is the kind variable of T_NUM, so for a register
            // that may also be a pointer it bounds the numeric alternative alone and says nothing
            // about the pointer, which sign extension does not preserve. The MOVSX that models a
            // sign-extending load (see Mem) arrives here with no number TypeConstraint on it.
            if (bin.is64 && dst.svalue == src.svalue && dom.state.is_in_group(src_reg, TS_NUM) &&
                dom.state.values.eval_interval(dst.svalue) <= Interval::signed_int(source_width)) {
                return;
            }
            if (dom.state.is_in_group(src_reg, TS_NUM)) {
                dom.state.havoc_offsets(bin.dst);
                dom.state.assign_type(bin.dst, T_NUM);
                dom.state.values->sign_extend(dst.svalue, dst.uvalue, src.svalue, finite_width, source_width);
                break;
            }
            dom.state.havoc_register(bin.dst);
            break;
        }
        case Bin::Op::MOV:
            // Keep relational information if operation is a no-op.
            if (bin.is64 || dom.state.is_in_group(src_reg, TS_NUM)) {
                if (bin.dst != src_reg) {
                    // the 32bit case is handled below
                    dom.state.assign(bin.dst, src_reg);
                }
            } else {
                // If src is not a number, we don't know how to truncate a pointer.
                dom.state.havoc_register(bin.dst);
            }
            break;
        }
    }
    if (!bin.is64) {
        if (dom.state.is_in_group(bin.dst, TS_NUM)) {
            // A genuine scalar: the 32-bit result is zero-extended, so masking off the upper
            // half models it precisely.
            dom.state.values->bitwise_and(dst.svalue, dst.uvalue, std::numeric_limits<uint32_t>::max());
        } else {
            // The input may be a pointer, so a 32-bit op yields the low 32 bits of a (possibly
            // kernel) address. That value is neither a usable pointer (the upper half is gone)
            // nor a safe-to-leak scalar (it carries pointer bits), and this type model has no
            // "tainted scalar". Retyping it as T_NUM would launder the address into a number
            // that could be stored or returned, leaking kernel addresses; keeping it a pointer
            // would let a later dereference pass. So forget it entirely (unknown type): a later
            // dereference then fails as a non-pointer and a later leak fails as a non-number,
            // matching the kernel, which forbids the operation outright. Mirrors the immediate
            // ADD/SUB and MOV paths.
            dom.state.havoc_register(bin.dst);
        }
    }
}

void EbpfTransformer::initialize_loop_counter(const Label& label) {
    dom.state.values.assign(variable_registry.loop_counter(to_string(label)), 0);
}

void EbpfTransformer::operator()(const IncrementLoopCounter& ins) {
    if (dom.is_bottom()) {
        return;
    }
    const auto counter = variable_registry.loop_counter(to_string(ins.name));
    dom.state.values->add(counter, 1);
}

void ebpf_domain_initialize_loop_counter(EbpfDomain& dom, const Label& label, const AnalysisContext& context) {
    // EbpfTransformer's ctor dereferences `dom.stack`, which only has a value
    // when `dom` is non-bottom. Skip bottom domains before constructing one.
    if (dom.is_bottom()) {
        return;
    }
    EbpfTransformer{dom, context}.initialize_loop_counter(label);
}
} // namespace prevail
