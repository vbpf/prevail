// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT

// This file is eBPF-specific, not derived from CRAB.

#include <bitset>
#include <cassert>
#include <limits>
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

  public:
    // Precondition: `_dom` is non-bottom, so it has a stack.
    // The transformer is constructed inside ebpf_domain_transform after a
    // bottom check.
    explicit EbpfTransformer(EbpfDomain& _dom, const AnalysisContext& context) : dom(_dom), context(context) {}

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
    void scratch_caller_saved_registers();

    void save_callee_saved_registers(const std::string& prefix);

    void restore_callee_saved_registers(const std::string& prefix);

    void havoc_subprogram_stack();
    void move_stack_pointer(int distance);
    void forget_pointers_into_returning_frame();

    void forget_packet_pointers();

    /// The type of a register that holds the map `fd`.
    [[nodiscard]]
    TypeEncoding type_of_map(int fd) const;

    void do_load_map_address(const Reg& dst_reg, int mapfd, int32_t offset);

    void do_load(const Mem& b, const Reg& target_reg);

    void do_store(const Deref& access, const Value& value);

    /// A helper writes numbers to the `width` bytes at `pointer`.
    void do_helper_write(const Reg& pointer, const Interval& width, bool surely);

    /// dst += n or dst -= n, for a number `n`. The destination may be a pointer.
    void add(const Reg& dst, const Value& n, bool subtract, int finite_width);
};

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
        dom.state.havoc(Reg{i});
    }
}

void EbpfTransformer::save_callee_saved_registers(const std::string& prefix) {
    for (const Reg r : {Reg{R6}, Reg{R7}, Reg{R8}, Reg{R9}}) {
        dom.state.assign(variable_registry.saved_reg(prefix, r), r);
    }
}

void EbpfTransformer::restore_callee_saved_registers(const std::string& prefix) {
    std::vector<std::pair<Location, Location>> renaming;
    for (const Reg r : {Reg{R6}, Reg{R7}, Reg{R8}, Reg{R9}}) {
        dom.state.havoc(r); // Whatever the callee left there.
        renaming.emplace_back(variable_registry.saved_reg(prefix, r), r);
    }
    dom.state.rename(renaming);
}

void EbpfTransformer::havoc_subprogram_stack() {
    const auto r10_offset = dom.state.eval_interval(reg_pack(R10_STACK_POINTER).stack_offset).singleton();
    if (!r10_offset) {
        return;
    }
    const Interval frame_size{context.runtime().subprogram_stack_size};
    const Interval frame_start = Interval{*r10_offset} - frame_size;
    dom.havoc_stack(frame_start, frame_size, context.runtime().big_endian);
}

// Move r10 to the frame of the function that runs from here on. r10 is the top of that frame, so the
// frame it points into moves with it.
void EbpfTransformer::move_stack_pointer(const int distance) {
    using namespace dsl_syntax;
    constexpr Reg r10_reg{R10_STACK_POINTER};
    const Variable frame_top = reg_pack(r10_reg).stack_frame_top;
    dom.move_pointer(r10_reg, T_STACK, distance);
    dom.state.assign(frame_top, frame_top + distance);
}

// A frame ends when its function returns, and a pointer into it then points nowhere. Such a pointer can
// outlive the frame: in r0, spilled into a caller's frame through a pointer the caller passed, or in a
// register the caller gets back. The next callee is given a frame at the same stack_offsets, so the pointer
// would pass for a pointer into that frame, which need not lie where the old one did. So every location
// that may hold a pointer into the returning frame, or into one below it, is forgotten.
// Called while r10 is still the callee's.
void EbpfTransformer::forget_pointers_into_returning_frame() {
    using namespace dsl_syntax;
    constexpr Reg r10_reg{R10_STACK_POINTER};
    const Variable returning_frame_top = reg_pack(r10_reg).stack_offset;
    for (const Location& location : dom.state.types().locations_with_type(T_STACK)) {
        if (location != Location{r10_reg} &&
            dom.state.intersect(location[DataKind::stack_frame_tops] <= returning_frame_top)) {
            dom.state.havoc(location);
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

/// Whether comparing two pointers of type `type` by their positions (the offset in the region,
/// or the descriptor of a map) decides the comparison.
///
/// It does for the singleton regions only: the context, the packet and a frame of the stack each have one
/// base per run, so two pointers into one of them are ordered, and equal, exactly as their offsets are
/// (while both lie within the region, see is_within_region()). Two stack pointers must be into the same
/// frame: where the frame of a callee lies relative to its caller's is the runtime's choice.
///
/// It decides nothing for any other type, because the position does not say which object is pointed to:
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
        return state.entail(eq(reg_pack(left).stack_frame_top, reg_pack(right).stack_frame_top));
    }
    return TS_SINGLETON_PTR.contains(type);
}

/// Whether the pointer in `reg`, when it is a `type`, is known to lie within its region or one past its end.
///
/// Only there does what the analysis tracks of a pointer stand for its address. A region is an object in
/// memory: it does not contain address zero and it does not wrap around the address space. So within it
/// two pointers are ordered, and equal, as their offsets are, and a pointer that was not null when the
/// program got it is not null. An offset, though, is an unbounded integer, while the address is the base plus
/// the offset modulo 2^64. Outside the region two different offsets may be one address (r10 + 2^63 + 2^63
/// is r10), the larger offset may be the lower address, and a pointer that was not null may be zero
/// (r1 + -r1).
///
/// The checker requires as much, or more, of a pointer that an unprivileged program compares (ValidAccess of width
/// zero), so a comparison that the checker lets through is decided here. The question is asked again because the
/// checker requires nothing of a privileged program's comparisons: this is what keeps the transformer sound on its own.
///
/// Only arithmetic moves a pointer, and arithmetic is admitted on four types alone (TS_POINTER: the type constraints of
/// Bin, which every program gets). A pointer of any other type is where the runtime put it.
static bool is_within_region(const TypeToNumDomain& state, const AnalysisContext& context, const Reg& reg,
                             const TypeEncoding type) {
    using namespace dsl_syntax;
    if (!TS_POINTER.contains(type)) {
        return true;
    }
    const auto region = region_extent(context, reg, type);
    return region && state.entail(region->position >= region->floor.value) &&
           (state.entail(region->position <= region->ceiling.value) ||
            (region->comparison_ceiling && state.entail(region->position <= region->comparison_ceiling->value)));
}

/// Whether the unsigned comparison `address op 0` holds, given whether the address is zero.
static bool holds_against_zero(const Condition::Op op, const bool is_zero) {
    using Op = Condition::Op;
    switch (op) {
    case Op::EQ:
    case Op::LE: return is_zero;
    case Op::NE:
    case Op::GT: return !is_zero;
    case Op::LT:
    case Op::SET: return false;
    case Op::GE:
    case Op::NSET: return true;
    default: CRAB_ERROR("Signed comparison of a pointer");
    }
}

/// Whether `reg`, when it is a `type` other than a number, may hold zero.
///
/// The null alternative of a nullable pointer is not a pointer here but the number 0 (see
/// TypeToNumDomain::assign_pointer), so a pointer is not null, with these exceptions:
/// - A pointer to the context or to the packet may be null without saying so in its type, because no access
///   depends on it. Linux starts syscall and raw tracepoint programs with r1 == 0 when BPF_PROG_RUN is given no
///   context, and hands sk_msg programs data == data_end == NULL when the payload is shared with user space
///   (sendpage/sendfile). Context accesses are safe by a runtime contract (see the T_CTX case of ValidAccess),
///   and packet accesses are bounded by packet_size, which is then 0.
/// - Arithmetic may have moved the pointer out of its region, and there to address zero.
/// - T_UNINIT stands for a register of which nothing is known, not for a pointer. The checker does not keep a
///   privileged program from comparing one, so it is decided here.
static bool may_be_address_zero(const TypeToNumDomain& state, const AnalysisContext& context, const Reg& reg,
                                const TypeEncoding type) {
    return type == T_UNINIT || type == T_CTX || type == T_PACKET || !is_within_region(state, context, reg, type);
}

/// Narrow a pointer, of type `dst_type`, that is compared with zero. The outcome is known, or nothing is learned:
/// the state is infeasible if the comparison holds for no address that the pointer may be.
static void assume_pointer_null_check(TypeToNumDomain& state, const AnalysisContext& context, const Condition& cond,
                                      const TypeEncoding dst_type) {
    if (!admits_pointer_operands(cond)) {
        return;
    }
    if (holds_against_zero(cond.op, false)) {
        return;
    }
    if (holds_against_zero(cond.op, true) && may_be_address_zero(state, context, cond.left, dst_type)) {
        return;
    }
    state.set_to_bottom();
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
    const auto left = reg_pack(cond.left);
    if (const auto right_reg = std::get_if<Reg>(&cond.right)) {
        const auto right = reg_pack(*right_reg);
        split_by_type(dom.state, cond.left, [&](TypeToNumDomain& state, const TypeEncoding left_type) {
            split_by_type(state, *right_reg, [&](TypeToNumDomain& state, const TypeEncoding right_type) {
                if (left_type == T_NUM && right_type == T_NUM) {
                    for (const LinearConstraint& cst : state.numbers(cond.left, {*right_reg})
                                                           .assume_cst_reg(cond.op, cond.is64, left.svalue, left.uvalue,
                                                                           right.svalue, right.uvalue)) {
                        state.assume(cst);
                    }
                } else if (left_type == right_type) {
                    if (admits_pointer_operands(cond) &&
                        offsets_decide_pointer_comparison(state, left_type, cond.left, *right_reg) &&
                        is_within_region(state, context, cond.left, left_type) &&
                        is_within_region(state, context, *right_reg, right_type)) {
                        state.assume(assume_cst_offsets_reg(cond.op, position_of(cond.left, left_type),
                                                            position_of(*right_reg, right_type)));
                    }
                } else if (right_type == T_NUM) {
                    using namespace dsl_syntax;
                    if (state.entail(right.svalue == 0)) {
                        assume_pointer_null_check(state, context, cond, left_type);
                    }
                }
            });
        });
    } else {
        const int64_t imm = gsl::narrow_cast<int64_t>(std::get<Imm>(cond.right).v);
        split_by_type(dom.state, cond.left, [&](TypeToNumDomain& state, const TypeEncoding left_type) {
            if (left_type == T_NUM) {
                for (const LinearConstraint& cst :
                     state.numbers(cond.left).assume_cst_imm(cond.op, cond.is64, left.svalue, left.uvalue, imm)) {
                    state.assume(cst);
                }
            } else if (imm == 0) {
                assume_pointer_null_check(state, context, cond, left_type);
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
        // The register holds the address of a function, which is never null and which the program must not
        // learn. Which function it is, is known by the label of its first instruction.
        dom.state.assign_reference(pseudo.dst, T_FUNC, {pseudo.addr.imm});
        return;
    }
    case PseudoAddress::Kind::FUNC_ADDR:
        // The address of a function that the loader did not resolve to a label: a function pointer, so not
        // null and not a number, whose target is unknown. It can be tested, copied and spilled, but
        // it is not a valid callback target.
        dom.state.assign_pointer(pseudo.dst, T_FUNC);
        return;
    case PseudoAddress::Kind::EXTERN_ADDR:
        // The address of an extern symbol that the loader resolves: any number.
        dom.state.assign_number(pseudo.dst);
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
    if (!dom.state.is_in_group(stmt.dst, TS_NUM)) {
        dom.state.havoc(stmt.dst);
        return;
    }
    const auto dst = reg_pack(stmt.dst);
    auto swap_endianness = [&](const Variable v, auto be_or_le) {
        const auto n = dom.state.eval_interval(v).singleton();
        if (n && n->fits_cast_to<int64_t>()) {
            dom.state.set(v, Interval{be_or_le(n->cast_to<int64_t>())});
        } else {
            dom.state.havoc(v);
        }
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
    case Un::Op::NEG: dom.state.numbers(stmt.dst).neg(dst.svalue, dst.uvalue, stmt.is64 ? 64 : 32); break;
    }
}

void EbpfTransformer::operator()(const Exit& a) {
    if (dom.is_bottom()) {
        return;
    }
    if (a.after_tail_call) {
        dom.state.assign_number(Reg{R0_RETURN_VALUE});
    }
    // Clean up any state for the current stack frame.
    const std::string prefix = a.stack_frame_prefix;
    if (prefix.empty()) {
        return;
    }
    havoc_subprogram_stack();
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
    dom.state.assign_number(Reg{R0_RETURN_VALUE});
    scratch_caller_saved_registers();
}

// The target of a load of `width` bytes that hold a number of which nothing else is known: any number of that width.
// A negative number that is sign-extended has an unsigned 64-bit view that is not one interval, so it is not kept.
static void assign_loaded_number(TypeToNumDomain& state, const Reg& target_reg, const int width, const bool is_signed) {
    const RegPack target = reg_pack(target_reg);
    state.assign_number(target_reg);
    if (is_signed && (width == 1 || width == 2 || width == 4)) {
        state.set(target.svalue, Interval::signed_int(width * 8));
    } else if (width == 1 || width == 2) {
        const Interval full = Interval::unsigned_int(width * 8);
        state.set(target.svalue, full);
        state.set(target.uvalue, full);
    }
}

static void do_load_ctx(TypeToNumDomain& state, const AnalysisContext& context, const Reg& target, const Interval& addr,
                        const int width, const bool is_signed) {
    using namespace dsl_syntax;
    // The context has inline slots for pointers to the packet. Each is of the same width.
    // The offset of a field that the context descriptor does not define is negative.
    const ebpf_ctx_descriptor_t* desc = context.program_info().type.ctx_descriptor;
    const int slot_width = desc->end - desc->data;
    const Interval bytes = addr + Interval{0, width - 1};
    const auto may_read_slot = [&](const int slot) {
        return slot >= 0 && !(bytes & Interval{slot, slot + slot_width - 1}).is_bottom();
    };
    if (desc->end < 0 || !(may_read_slot(desc->data) || may_read_slot(desc->meta) || may_read_slot(desc->end))) {
        assign_loaded_number(state, target, width, is_signed);
        return;
    }

    // We use offsets for packet data, data_end, and meta during verification,
    // but at runtime they will be 64-bit pointers.  We can use the offset values
    // for verification like we use map_fd's as a proxy for maps which
    // at runtime are actually 64-bit memory pointers.
    const std::optional<Number> slot = addr.singleton();
    const Variable packet_offset = reg_pack(target).packet_offset;
    if (slot && width == slot_width && *slot == desc->data) {
        state.assign_pointer(target, T_PACKET); // Possibly null, see may_be_address_zero().
        state.assign(packet_offset, 0);
    } else if (slot && width == slot_width && *slot == desc->end) {
        state.assign_pointer(target, T_PACKET);
        state.assign(packet_offset, variable_registry.packet_size());
        // The packet is not bounded by max_packet_size. Helpers that reallocate it set its length
        // from their arguments (bpf_msg_pull_data, bpf_msg_push_data, bpf_skb_pull_data), and XDP
        // and tc see 65549-byte frames from ordinary loopback traffic. Bounding packet_offset by
        // max_packet_size here would make the code behind `data_end - data > max_packet_size`
        // unreachable, and so never checked. max_packet_size only limits comparison operands that
        // are not known to lie inside the packet (see region_extent).
        //
        // The one bound kept is 2 GiB: the linear part of a packet is one kernel allocation, and the
        // largest one Linux can make (KMALLOC_MAX_SIZE: 4 MiB with 4 KiB pages) is far smaller. It keeps
        // `data_end - data` a number that fits a signed 32-bit register, so `(u32)len` is exact.
        state.assume(packet_offset <= std::numeric_limits<int32_t>::max());
    } else if (slot && width == slot_width && *slot == desc->meta) {
        state.assign_pointer(target, T_PACKET);
        // The field holds data_meta_offset, which need not be meta_offset (the lowest accessible
        // offset): aliasing the two would make data_meta > data unreachable and leave whatever a
        // program hides behind that guard unchecked. Every load reads the same field value.
        state.assign(packet_offset, variable_registry.data_meta_offset());
    } else {
        // A load that reads even one byte of a pointer slot yields pointer bytes, so its
        // result must not be typed as a number: a partial or straddling read would
        // otherwise launder a real pointer into a scalar the program can leak.
        state.havoc(target);
    }
}

void EbpfTransformer::do_load(const Mem& b, const Reg& target) {
    using namespace dsl_syntax;
    const auto base = reg_pack(b.access.basereg);
    const int width = b.access.width;
    const int offset = b.access.offset;
    split_by_type(dom, b.access.basereg, [&](EbpfDomain& part, const TypeEncoding type) {
        TypeToNumDomain& state = part.state;
        switch (type) {
        case T_CTX:
            do_load_ctx(state, context, target, state.eval_interval(base.ctx_offset + offset), width, b.is_signed);
            break;
        case T_STACK: part.load(target, b.access, context.runtime().big_endian); break;
        case T_PACKET:
        case T_SHARED:
        case T_ALLOC_MEM:
            // The contents are not tracked. Only numbers are ever stored there (ValidStore).
            // T_ALLOC_MEM remains a TODO for proper load semantics (offset-tracked content).
            assign_loaded_number(state, target, width, b.is_signed);
            break;
        case T_SOCKET:
            // A runtime rewrites this load into one of the kernel field behind the offset, and T_SOCKET does not tell
            // which structure that is. For a bpf_sock, Linux masks a narrow load to its width; for a bpf_tcp_sock it
            // loads the whole field and does not, because its own verifier admits no narrow load there. So the width
            // of the load says nothing about the number. (A sign-extending load is extended by operator()(Mem).)
            state.assign_number(target);
            break;
        case T_UNINIT:
        case T_MAP:
        case T_MAP_PROGRAMS:
        case T_NUM:
        case T_FUNC:
        case T_BTF_ID:
            // ValidAccess rejects a dereference of each of these types, so no program that is accepted gets here.
            state.havoc(target);
            break;
        }
    });
}

void EbpfTransformer::operator()(const Mem& b) {
    if (dom.is_bottom()) {
        return;
    }
    if (!b.is_load) {
        do_store(b.access, b.value);
        return;
    }
    const Reg target = std::get<Reg>(b.value);
    do_load(b, target);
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
        (*this)(Bin{.op = op, .dst = target, .v = target, .is64 = true, .lddw = false});
    }
}

void EbpfTransformer::do_store(const Deref& access, const Value& value) {
    using namespace dsl_syntax;
    if (!dom.state.may_have_type(access.basereg, T_STACK)) {
        return; // Only the contents of the stack are tracked.
    }
    split_by_type(dom, access.basereg, [&](EbpfDomain& part, const TypeEncoding type) {
        if (type != T_STACK) {
            return;
        }
        part.store(access, value, context.runtime().big_endian);
    });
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
            dom.state.assign_number(Reg{R0_RETURN_VALUE});
        } else if (a.fetch) {
            dom.state.assign_number(a.valreg);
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
        // For now we just havoc the value of R11. It is a number: what was read is one, and so is valreg.
        dom.state.assign_number(r11);
    } else if (a.fetch) {
        // For other FETCH operations, store the original value in the src register.
        (*this)(Mem{.access = a.access, .value = a.valreg, .is_load = true});
    }

    // Store the new value back in the original shared memory location.
    // Note that do_store() currently doesn't track shared memory values,
    // but stack memory values are tracked and are legal here.
    (*this)(Mem{.access = a.access, .value = r11, .is_load = false});

    // Clear the R11 pseudo-register.
    dom.state.havoc(r11);
}

// A helper may write numbers to the `width` bytes at `pointer`, or surely writes all of them.
void EbpfTransformer::do_helper_write(const Reg& pointer, const Interval& width, const bool surely) {
    if (!dom.state.may_have_type(pointer, T_STACK)) {
        return; // Only the contents of the stack are tracked.
    }
    split_by_type(dom, pointer, [&](EbpfDomain& part, const TypeEncoding type) {
        if (type == T_STACK) {
            part.store_numbers(pointer, width, surely, context.runtime().big_endian);
        }
    });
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
            const Interval w = maybe_fd_reg ? dom.map_attribute(*maybe_fd_reg, context, &EbpfMapDescriptor::value_size)
                                            : Interval::top();
            do_helper_write(param.reg, w, false);
            break;
        }
        // Fixed-width writable pointer: the helper may store a number at the pointed-to location.
        case ArgSingle::Kind::PTR_TO_WRITABLE_LONG: do_helper_write(param.reg, Interval{8}, true); break;
        case ArgSingle::Kind::PTR_TO_WRITABLE_INT: do_helper_write(param.reg, Interval{4}, true); break;
        }
    }
    for (ArgPair param : resolved.contract.pairs) {
        switch (param.kind) {
        case ArgPair::Kind::PTR_TO_READABLE_MEM:
            // Do nothing. No side effect allowed.
            break;

        case ArgPair::Kind::PTR_TO_WRITABLE_MEM:
        case ArgPair::Kind::PTR_TO_READWRITE_MEM:
            do_helper_write(param.mem, dom.state.eval_interval(reg_pack(param.size).svalue), true);
            break;
        }
    }

    constexpr Reg r0_reg{R0_RETURN_VALUE};
    const auto r0_pack = reg_pack(r0_reg);
    // r0 is null or points to the start of a region of unknown size and access.
    auto assign_unknown_shared_value = [&] {
        dom.state.assign_pointer(r0_reg, T_SHARED, true);
        dom.state.assign(r0_pack.shared_offset, 0);
    };
    // r0 is null or the result of a lookup in a map that the state does not determine: a pointer of one of `types`.
    // Every type that the pointer may really have must be there. A more precise state, which a loop reaches when its
    // invariant is refined, gives the same pointer one of these types, and the meet of the two keeps only the types
    // that both have: with none in common, the pointer would vanish, and the code that uses it with it.
    auto assign_unresolved_lookup_result = [&](const TypeSet types) { dom.state.assign_pointer(r0_reg, types, true); };
    const TypeSet inner_map_types{T_MAP, T_MAP_PROGRAMS};
    if (resolved.contract.is_map_lookup) {
        const auto attribute = [&](const auto member) {
            return maybe_fd_reg ? dom.map_attribute(*maybe_fd_reg, context, member) : Interval::top();
        };
        // The maps that the register may refer to must agree on what a value is: memory, or another map.
        const auto map_type = attribute(&EbpfMapDescriptor::type).singleton();
        if (map_type &&
            context.platform().get_map_type(map_type->cast_to<uint32_t>()).value_type == EbpfMapValueType::MAP) {
            // Map-of-maps: r0 is one of the inner maps, if all are known. Some may be maps and others maps of programs.
            const auto outer_maps = dom.maps_of(*maybe_fd_reg, context).value();
            const bool all_known = std::ranges::none_of(
                outer_maps, [](const EbpfMapDescriptor* map) { return map->inner_map_fd == NO_INNER_MAP_FD; });
            if (all_known) {
                std::map<TypeEncoding, TargetDomain::Targets> inner_maps;
                for (const EbpfMapDescriptor* map : outer_maps) {
                    inner_maps[type_of_map(map->inner_map_fd)].push_back(map->inner_map_fd);
                }
                dom.state.assign_reference(r0_reg, std::move(inner_maps), true);
            } else {
                assign_unresolved_lookup_result(inner_map_types);
            }
        } else {
            const Interval value_size = attribute(&EbpfMapDescriptor::value_size);
            const Interval access = attribute(&EbpfMapDescriptor::program_access);
            if (map_type) {
                assign_unknown_shared_value();
                dom.state.set(r0_pack.shared_region_size, value_size);
                dom.state.set(r0_pack.shared_access, access);
            } else {
                assign_unresolved_lookup_result(inner_map_types | TypeSet{T_SHARED});
            }
        }
    } else if (resolved.contract.return_arg.has_value()) {
        // r0 is the argument itself, so it keeps the argument's type and offsets.
        dom.state.assign(r0_reg, *resolved.contract.return_arg);
    } else if (resolved.contract.return_ptr_type.has_value()) {
        dom.state.assign_pointer(r0_reg, *resolved.contract.return_ptr_type, resolved.contract.return_nullable);
        if (*resolved.contract.return_ptr_type == T_ALLOC_MEM && resolved.contract.alloc_size_reg.has_value()) {
            // Propagate allocation bounds: offset starts at 0, size is the allocation size argument.
            dom.state.assign(r0_pack.alloc_mem_offset, 0);
            const auto size_value = dom.state.eval_interval(reg_pack(*resolved.contract.alloc_size_reg).uvalue);
            dom.state.set(r0_pack.alloc_mem_size, size_value);
        } else if (*resolved.contract.return_ptr_type == T_SOCKET) {
            dom.state.assign(r0_pack.socket_offset, 0);
        }
    } else if (resolved.contract.return_void) {
        // The call may fall through without writing r0 (a failed tail call), so r0 still holds whatever it
        // held before and must not be retyped as a number: treat it like the scratched r1-r5.
        dom.state.havoc(r0_reg);
    } else {
        dom.state.assign_number(r0_reg);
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

    // The callee is passed r1-r5 and a stack frame, and nothing else. What r0 and r6-r9 hold on entry is up to the
    // runtime, and need not be what the caller left there. The caller gets its r6-r9 back at Exit.
    for (const Reg r : {Reg{R0_RETURN_VALUE}, Reg{R6}, Reg{R7}, Reg{R8}, Reg{R9}}) {
        dom.state.havoc(r);
    }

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
    const auto src_interval = dom.state.eval_interval(reg.uvalue);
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

TypeEncoding EbpfTransformer::type_of_map(const int fd) const {
    const EbpfMapType& map_type = context.platform().get_map_type(context.map_descriptor(fd).type);
    return map_type.value_type == EbpfMapValueType::PROGRAM ? T_MAP_PROGRAMS : T_MAP;
}

void EbpfTransformer::operator()(const LoadMapFd& ins) {
    if (dom.is_bottom()) {
        return;
    }
    dom.state.assign_reference(ins.dst, type_of_map(ins.mapfd), {ins.mapfd});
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
    dom.state.assign_pointer(dst_reg, T_SHARED);
    const RegPack& dst = reg_pack(dst_reg);
    dom.state.assign(dst.shared_offset, offset);
    dom.state.assign(dst.shared_region_size, desc.value_size);
    dom.state.assign(dst.shared_access, static_cast<int>(desc.program_access));
}

void EbpfTransformer::operator()(const LoadMapAddress& ins) {
    if (dom.is_bottom()) {
        return;
    }
    do_load_map_address(ins.dst, ins.mapfd, ins.offset);
}

void EbpfTransformer::add(const Reg& dst_reg, const Value& n, const bool subtract, const int finite_width) {
    using namespace dsl_syntax;
    const auto dst = reg_pack(dst_reg);
    if (const auto* src_reg = std::get_if<Reg>(&n); src_reg && !dom.state.is_in_group(*src_reg, TS_NUM)) {
        // The operand may be a pointer.
        constexpr Reg scratch{R11_ATOMIC_SCRATCH};
        split_by_type(dom, *src_reg, [&](EbpfDomain& part, const TypeEncoding type) {
            EbpfTransformer transform{part, context};
            if (type == T_NUM) {
                transform.add(dst_reg, n, subtract, finite_width);
            } else if (has_position(type) && !subtract && part.state.is_in_group(dst_reg, TS_NUM)) {
                // number + pointer: the pointer, moved by the number.
                part.state.assign(scratch, dst_reg);
                part.state.assign(dst_reg, *src_reg);
                part.move_pointer(dst_reg, type, reg_pack(scratch).svalue);
                part.state.havoc(scratch);
            } else if (has_position(type) && subtract && part.state.get_type(dst_reg) == type) {
                // pointer - pointer: the distance between their positions.
                // Assertions should make sure we only perform this on non-shared pointers.
                const auto distance = reg_pack(scratch);
                part.state.assign_number(scratch);
                part.state.numbers(scratch).apply_signed(ArithBinOp::SUB, distance.svalue, distance.uvalue,
                                                         position_of(dst_reg, type), position_of(*src_reg, type),
                                                         finite_width);
                part.state.assign(dst_reg, scratch);
                part.state.havoc(scratch);
            } else {
                // The checker has rejected this: Addable, Comparable.
                part.state.havoc(dst_reg);
            }
        });
        return;
    }

    // Add a number, to whatever the register may be. This changes the fields of each of its types, by an amount that
    // has a meaning in all of them, so there is no need to look at the types one at a time.
    const std::vector<TypeEncoding> types = dom.state.iterate_types(dst_reg);
    if (!std::ranges::all_of(types, [](const TypeEncoding type) { return type == T_NUM || has_position(type); })) {
        // The checker has rejected this. What is next to a map or a function is neither.
        dom.state.havoc(dst_reg);
        return;
    }
    for (const TypeEncoding type : types) {
        if (const auto* src_reg = std::get_if<Reg>(&n)) {
            const Variable amount = reg_pack(*src_reg).svalue;
            if (type != T_NUM) {
                dom.move_pointer(dst_reg, type, subtract ? -LinearExpression{amount} : LinearExpression{amount});
            } else if (subtract) {
                dom.state.numbers(dst_reg, {*src_reg}).sub_overflow(dst.svalue, dst.uvalue, amount, finite_width);
            } else {
                dom.state.numbers(dst_reg, {*src_reg}).add_overflow(dst.svalue, dst.uvalue, amount, finite_width);
            }
        } else {
            // As a sign-extended 32-bit value, INT32_MIN can be negated here.
            const int64_t imm = to_signed(std::get<Imm>(n).v);
            const int64_t amount = subtract ? -imm : imm;
            if (type != T_NUM) {
                dom.move_pointer(dst_reg, type, amount);
            } else {
                dom.state.numbers(dst_reg).add_overflow(dst.svalue, dst.uvalue, amount, finite_width);
            }
        }
    }
}

// The number of bits that a sign-extending move extends, or 0 for any other operation.
static int movsx_bits(const Bin::Op op) {
    switch (op) {
    case Bin::Op::MOVSX8: return 8;
    case Bin::Op::MOVSX16: return 16;
    case Bin::Op::MOVSX32: return 32;
    default: return 0;
    }
}

// dst op= imm, for numbers.
static void apply_imm(FiniteDomain& values, const Bin::Op op, const RegPack& dst, const int64_t imm,
                      const int finite_width) {
    using namespace dsl_syntax;
    // The BPF ISA requires masking the shift count.
    const int shift = gsl::narrow_cast<int>(imm & (finite_width - 1));
    switch (op) {
    case Bin::Op::MUL: values.mul(dst.svalue, dst.uvalue, imm, finite_width); break;
    case Bin::Op::UDIV: values.udiv(dst.svalue, dst.uvalue, imm, finite_width); break;
    case Bin::Op::UMOD: values.urem(dst.svalue, dst.uvalue, imm, finite_width); break;
    case Bin::Op::SDIV: values.sdiv(dst.svalue, dst.uvalue, imm, finite_width); break;
    case Bin::Op::SMOD: values.srem(dst.svalue, dst.uvalue, imm, finite_width); break;
    case Bin::Op::OR: values.bitwise_or(dst.svalue, dst.uvalue, imm); break;
    case Bin::Op::XOR: values.bitwise_xor(dst.svalue, dst.uvalue, imm); break;
    case Bin::Op::AND:
        values.bitwise_and(dst.svalue, dst.uvalue, imm);
        if (imm > 0) {
            // The immediate has 32 bits, so the result is the same number as signed and as unsigned.
            values.add_constraint(dst.svalue <= imm);
            values.add_constraint(dst.uvalue <= imm);
            values.add_constraint(0 <= dst.svalue);
            values.add_constraint(0 <= dst.uvalue);
        }
        break;
    case Bin::Op::LSH: values.shl(dst.svalue, dst.uvalue, shift, finite_width); break;
    case Bin::Op::RSH: values.lshr(dst.svalue, dst.uvalue, shift, finite_width); break;
    case Bin::Op::ARSH: values.ashr(dst.svalue, dst.uvalue, shift, finite_width); break;
    default: CRAB_ERROR("Unsupported operation");
    }
}

// dst op= src, for numbers.
static void apply_reg(FiniteDomain& values, const Bin::Op op, const RegPack& dst, const RegPack& src,
                      const int finite_width) {
    switch (op) {
    case Bin::Op::MUL: values.mul(dst.svalue, dst.uvalue, src.svalue, finite_width); break;
    case Bin::Op::UDIV: values.udiv(dst.svalue, dst.uvalue, src.uvalue, finite_width); break;
    case Bin::Op::UMOD: values.urem(dst.svalue, dst.uvalue, src.uvalue, finite_width); break;
    case Bin::Op::SDIV: values.sdiv(dst.svalue, dst.uvalue, src.svalue, finite_width); break;
    case Bin::Op::SMOD: values.srem(dst.svalue, dst.uvalue, src.svalue, finite_width); break;
    case Bin::Op::OR: values.bitwise_or(dst.svalue, dst.uvalue, src.uvalue, finite_width); break;
    case Bin::Op::AND: values.bitwise_and(dst.svalue, dst.uvalue, src.uvalue, finite_width); break;
    case Bin::Op::XOR: values.bitwise_xor(dst.svalue, dst.uvalue, src.uvalue, finite_width); break;
    case Bin::Op::LSH:
    case Bin::Op::RSH:
        if (const auto count = values.eval_interval(src.uvalue).truncate_to<uint64_t>().singleton()) {
            if (finite_width == 32) {
                // Use only the low 32 bits of the value.
                values.bitwise_and(dst.svalue, dst.uvalue, std::numeric_limits<uint32_t>::max());
            }
            apply_imm(values, op, dst, to_signed(count->cast_to<uint64_t>()), finite_width);
        } else if (op == Bin::Op::LSH) {
            values.shl_overflow(dst.svalue, dst.uvalue, src.uvalue);
        } else {
            values.havoc(dst.svalue);
            values.havoc(dst.uvalue);
        }
        break;
    case Bin::Op::ARSH: values.ashr(dst.svalue, dst.uvalue, src.svalue, finite_width); break;
    default: CRAB_ERROR("Unsupported operation");
    }
}

void EbpfTransformer::operator()(const Bin& bin) {
    if (dom.is_bottom()) {
        return;
    }
    TypeToNumDomain& state = dom.state;
    const auto dst = reg_pack(bin.dst);
    const int finite_width = bin.is64 ? 64 : 32;
    const auto* src_reg = std::get_if<Reg>(&bin.v);
    // An immediate is a sign-extended 32-bit value.
    const int64_t imm = src_reg    ? 0
                        : bin.is64 ? to_signed(std::get<Imm>(bin.v).v)
                                   : gsl::narrow_cast<int32_t>(std::get<Imm>(bin.v).v);

    const auto truncate = [&] {
        if (state.is_in_group(bin.dst, TS_NUM)) {
            // The 32-bit result is zero-extended, so masking off the upper half models it precisely.
            state.numbers(bin.dst).bitwise_and(dst.svalue, dst.uvalue, std::numeric_limits<uint32_t>::max());
        } else {
            // The input may be a pointer, so a 32-bit op yields the low 32 bits of a (possibly
            // kernel) address. That value is neither a usable pointer (the upper half is gone)
            // nor a safe-to-leak scalar (it carries pointer bits), and this type model has no
            // "tainted scalar". Retyping it as T_NUM would launder the address into a number
            // that could be stored or returned, leaking kernel addresses; keeping it a pointer
            // would let a later dereference pass. So forget it entirely (unknown type): a later
            // dereference then fails as a non-pointer and a later leak fails as a non-number,
            // matching the kernel, which forbids the operation outright.
            state.havoc(bin.dst);
        }
    };

    const int source_bits = movsx_bits(bin.op);
    if (bin.op == Bin::Op::MOV) {
        if (src_reg) {
            state.assign(bin.dst, *src_reg);
        } else {
            state.assign_number(bin.dst);
            state.assign(dst.svalue, imm);
            state.assign(dst.uvalue, imm);
            state.numbers(bin.dst).overflow_bounds(dst.uvalue, finite_width, false);
        }
    } else if (bin.op == Bin::Op::ADD || bin.op == Bin::Op::SUB) {
        if (!src_reg && imm == 0 && bin.is64) {
            return;
        }
        if (!src_reg && !bin.is64) {
            truncate();
        }
        add(bin.dst, src_reg ? bin.v : Value{Imm{to_unsigned(imm)}}, bin.op == Bin::Op::SUB, finite_width);
    } else if ((src_reg && !state.is_in_group(*src_reg, TS_NUM)) ||
               (source_bits == 0 && !state.is_in_group(bin.dst, TS_NUM))) {
        // Every other operation is one on numbers. The checker rejects it for anything else, with one exception: the
        // sign extension that models the end of a sign-extending load, which may have loaded a pointer.
        state.havoc(bin.dst);
    } else if (source_bits != 0) {
        if (!src_reg) {
            CRAB_ERROR("Unsupported operation");
        }
        const Variable value = reg_pack(*src_reg).svalue;
        // Keep relational information if the operation changes nothing. A 32-bit MOVSX zero-extends its result.
        if (bin.is64 && bin.dst == *src_reg && state.eval_interval(value) <= Interval::signed_int(source_bits)) {
            return;
        }
        if (bin.dst != *src_reg) {
            state.assign_number(bin.dst);
        }
        state.numbers(bin.dst, {*src_reg}).sign_extend(dst.svalue, dst.uvalue, value, finite_width, source_bits);
    } else if (src_reg) {
        apply_reg(state.numbers(bin.dst, {*src_reg}), bin.op, dst, reg_pack(*src_reg), finite_width);
    } else {
        if (!bin.is64) {
            truncate();
        }
        apply_imm(state.numbers(bin.dst), bin.op, dst, imm, finite_width);
    }
    if (!bin.is64) {
        truncate();
    }
}

void EbpfTransformer::initialize_loop_counter(const Label& label) {
    dom.state.assign(variable_registry.loop_counter(to_string(label)), 0);
}

void EbpfTransformer::operator()(const IncrementLoopCounter& ins) {
    if (dom.is_bottom()) {
        return;
    }
    const auto counter = variable_registry.loop_counter(to_string(ins.name));
    using namespace dsl_syntax;
    dom.state.assign(counter, counter + 1);
}

void ebpf_domain_initialize_loop_counter(EbpfDomain& dom, const Label& label, const AnalysisContext& context) {
    // EbpfTransformer works on a non-bottom state only.
    if (dom.is_bottom()) {
        return;
    }
    EbpfTransformer{dom, context}.initialize_loop_counter(label);
}
} // namespace prevail
