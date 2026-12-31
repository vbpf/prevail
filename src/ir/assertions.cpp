// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#include <cassert>
#include <cinttypes>
#include <utility>
#include <vector>

#include "config.hpp"
#include "crab_utils/debug.hpp"
#include "ir/call_resolver.hpp"
#include "ir/syntax.hpp"
#include "platform.hpp"

using std::string;
using std::to_string;
using std::vector;

namespace prevail {
class AssertExtractor {
    const ProgramInfo& info;
    const RuntimeConfig& runtime;
    const std::optional<Label>& current_label; ///< Pre-simplification label this assert is part of.

    static Imm imm(const Value& v) { return std::get<Imm>(v); }

    static vector<Assertion> zero_offset_ctx(const Reg reg, const bool or_null) {
        vector<Assertion> res;
        res.emplace_back(TypeConstraint{reg, or_null ? TypeGroup::ctx_or_num : TypeGroup::ctx});
        res.emplace_back(ZeroCtxOffset{reg, or_null});
        return res;
    }

    [[nodiscard]]
    ValidAccess make_valid_access(const Reg reg, const int32_t offset = {}, const Value& width = Imm{0},
                                  const bool or_null = {}, const AccessType access_type = {}) const {
        const int depth = current_label.has_value() ? current_label.value().call_stack_depth() : 1;
        return ValidAccess{depth, reg, offset, width, or_null, access_type};
    }

  public:
    explicit AssertExtractor(const ProgramInfo& info, const RuntimeConfig& runtime, const std::optional<Label>& label)
        : info{info}, runtime{runtime}, current_label{label} {}

    vector<Assertion> operator()(const Undefined&) const { return {}; }

    vector<Assertion> operator()(const IncrementLoopCounter& ipc) const {
        return {{BoundedLoopCount{ipc.name, runtime.max_loop_iterations}}};
    }

    vector<Assertion> operator()(const LoadMapFd&) const { return {}; }
    vector<Assertion> operator()(const LoadMapAddress&) const { return {}; }
    vector<Assertion> operator()(const LoadPseudo& pseudo) const {
        switch (pseudo.addr.kind) {
        case PseudoAddress::Kind::CODE_ADDR:
        case PseudoAddress::Kind::EXTERN_ADDR:
        case PseudoAddress::Kind::FUNC_ADDR:
            // Type/offset semantics are handled during abstract transformation.
            return {};
        case PseudoAddress::Kind::VARIABLE_ADDR: [[fallthrough]];
        case PseudoAddress::Kind::MAP_BY_IDX: [[fallthrough]];
        case PseudoAddress::Kind::MAP_VALUE_BY_IDX:
            assert(false && "unexpected LoadPseudo kind after CFG construction");
            return {};
        }
        return {};
    }

    /// Packet access implicitly uses R6, so verify that R6 still has a pointer to the context.
    /// The indirect form (LD_IND) also reads an index register, which must hold a number.
    vector<Assertion> operator()(const Packet& ins) const {
        vector<Assertion> res = zero_offset_ctx({6}, false);
        if (ins.regoffset) {
            res.emplace_back(TypeConstraint{*ins.regoffset, TypeGroup::number});
        }
        return res;
    }

    vector<Assertion> operator()(const Exit&) const {
        vector<Assertion> res;
        // A missing label denotes the top-level frame, consistent with make_valid_access.
        if (!current_label || current_label->stack_frame_prefix.empty()) {
            // Verify that Exit returns a number.
            res.emplace_back(TypeConstraint{Reg{R0_RETURN_VALUE}, TypeGroup::number});
            // Where the runtime gives that number a meaning, it must be one of the values it expects.
            if (const auto& range = info.type.return_range) {
                res.emplace_back(ValidReturnValue{range->min, range->max});
            }
        }
        return res;
    }

    vector<Assertion> operator()(const Call& call) const {
        // Invariant: cfg_builder::check_instruction_feature_support (or, for a
        // callx target, EbpfChecker's FuncConstraint check) has already
        // rejected unsupported calls, so resolved.contract below is the real
        // contract for this (func, kind) key. An unsupported call would have
        // an empty contract and produce no preconditions here -- sound only
        // because those gates ensure we never reach that state.
        const ResolvedCall resolved = resolve(call, info);
        // A helper that may reallocate the packet can do so before it dereferences its memory arguments
        // (e.g. bpf_skb_store_bytes makes the packet writable before reading its source), so a packet
        // pointer passed to it is as stale as one used after the call and must not be accepted here.
        const bool reallocates = resolved.contract.reallocate_packet;
        const TypeGroup mem = reallocates ? TypeGroup::stack_or_shared : TypeGroup::mem;
        const TypeGroup mem_or_num = reallocates ? TypeGroup::stack_or_shared_or_num : TypeGroup::mem_or_num;
        vector<Assertion> res;
        std::optional<Reg> map_fd_reg;
        for (ArgSingle arg : resolved.contract.singles) {
            switch (arg.kind) {
            case ArgSingle::Kind::ANYTHING:
                // avoid pointer leakage:
                if (!info.type.is_privileged) {
                    res.emplace_back(TypeConstraint{arg.reg, TypeGroup::number});
                }
                break;
            case ArgSingle::Kind::MAP_FD_PROGRAMS:
                res.emplace_back(TypeConstraint{arg.reg, TypeGroup::map_fd_programs});
                // Do not update map_fd_reg
                break;
            case ArgSingle::Kind::MAP_FD:
                res.emplace_back(TypeConstraint{arg.reg, TypeGroup::map_fd});
                map_fd_reg = arg.reg;
                break;
            case ArgSingle::Kind::PTR_TO_MAP_KEY: [[fallthrough]];
            case ArgSingle::Kind::PTR_TO_MAP_VALUE: [[fallthrough]];
            case ArgSingle::Kind::PTR_TO_WRITABLE_MAP_VALUE:
                // process_arg() refuses to build such a contract, but kfunc/builtin
                // contracts come from the platform; never size the access against
                // an unrelated register.
                if (!map_fd_reg) {
                    CRAB_ERROR("map key/value argument without a preceding map argument: ", resolved.name);
                }
                res.emplace_back(TypeConstraint{arg.reg, mem});
                // The output buffer is an input as well: map_peek_elem reads it on bloom filters, and the transformer
                // relies on it staying numeric.
                for (const AccessType access_type : {AccessType::read, AccessType::write}) {
                    if (access_type == AccessType::write && arg.kind != ArgSingle::Kind::PTR_TO_WRITABLE_MAP_VALUE) {
                        continue;
                    }
                    res.emplace_back(ValidMapKeyValue{
                        .access_reg = arg.reg,
                        .map_fd_reg = *map_fd_reg,
                        .key = arg.kind == ArgSingle::Kind::PTR_TO_MAP_KEY,
                        .access_type = access_type,
                    });
                }
                break;
            case ArgSingle::Kind::PTR_TO_STACK:
                res.emplace_back(TypeConstraint{arg.reg, arg.or_null ? TypeGroup::stack_or_num : TypeGroup::stack});
                // TODO: check 0 when null
                break;
            case ArgSingle::Kind::PTR_TO_FUNC:
                // Not reached at present: a function that takes a callback is rejected when its call is
                // resolved (process_arg), because callback bodies are not analyzed. These checks on the
                // argument are necessary for such a call but would not be sufficient.
                res.emplace_back(TypeConstraint{arg.reg, TypeGroup::func});
                res.emplace_back(ValidCallbackTarget{arg.reg});
                break;
            case ArgSingle::Kind::PTR_TO_CTX:
                for (const Assertion& a : zero_offset_ctx(arg.reg, arg.or_null)) {
                    res.emplace_back(a);
                }
                break;
            // The type constraint also requires a null check of a *_OR_NULL helper result
            // (socket lookups, bpf_skc_to_*, ringbuf_reserve): null is a number.
            case ArgSingle::Kind::PTR_TO_SOCKET: res.emplace_back(TypeConstraint{arg.reg, TypeGroup::socket}); break;
            case ArgSingle::Kind::PTR_TO_BTF_ID: res.emplace_back(TypeConstraint{arg.reg, TypeGroup::btf_id}); break;
            case ArgSingle::Kind::PTR_TO_ALLOC_MEM:
                res.emplace_back(TypeConstraint{arg.reg, TypeGroup::alloc_mem});
                break;
            case ArgSingle::Kind::PTR_TO_SPIN_LOCK:
                // A struct bpf_spin_lock (4 bytes) lives only inside a map value, and the helper
                // reads and writes it: require a non-null map-value pointer with the whole object in bounds.
                res.emplace_back(TypeConstraint{arg.reg, TypeGroup::shared});
                res.emplace_back(make_valid_access(arg.reg, 0, Imm{4}, false, AccessType::read));
                res.emplace_back(make_valid_access(arg.reg, 0, Imm{4}, false, AccessType::write));
                break;
            case ArgSingle::Kind::PTR_TO_TIMER:
                // Same for a struct bpf_timer (16 bytes).
                res.emplace_back(TypeConstraint{arg.reg, TypeGroup::shared});
                res.emplace_back(make_valid_access(arg.reg, 0, Imm{16}, false, AccessType::read));
                res.emplace_back(make_valid_access(arg.reg, 0, Imm{16}, false, AccessType::write));
                break;
            case ArgSingle::Kind::CONST_SIZE_OR_ZERO:
                res.emplace_back(TypeConstraint{arg.reg, TypeGroup::number});
                res.emplace_back(ValidSize{arg.reg, true});
                break;
            case ArgSingle::Kind::PTR_TO_WRITABLE_LONG:
                res.emplace_back(TypeConstraint{arg.reg, mem});
                res.emplace_back(make_valid_access(arg.reg, 0, Imm{8}, false, AccessType::write));
                break;
            case ArgSingle::Kind::PTR_TO_WRITABLE_INT:
                // The mtu_len argument of check_mtu, which the helper reads, and leaves as it was on an error. The
                // read check requires a number there, so there is a number there after the call either way.
                res.emplace_back(TypeConstraint{arg.reg, mem});
                res.emplace_back(make_valid_access(arg.reg, 0, Imm{4}, false, AccessType::read));
                res.emplace_back(make_valid_access(arg.reg, 0, Imm{4}, false, AccessType::write));
                break;
            }
        }
        if (map_fd_reg && (resolved.contract.allowed_map_types != 0 || resolved.contract.modifies_map)) {
            res.emplace_back(ValidMapType{.map_fd_reg = *map_fd_reg,
                                          .allowed_map_types = resolved.contract.allowed_map_types,
                                          .helper_name = resolved.name,
                                          .modifies_map = resolved.contract.modifies_map});
        }
        for (ArgPair arg : resolved.contract.pairs) {
            const auto group = arg.or_null ? mem_or_num : mem;
            res.emplace_back(TypeConstraint{arg.size, TypeGroup::number});
            res.emplace_back(ValidSize{arg.size, arg.can_be_zero});
            res.emplace_back(TypeConstraint{arg.mem, group});
            // An in/out buffer (PTR_TO_READWRITE_MEM) must be initialized like a readable one
            // and writable like an output one, so it gets both checks.
            if (arg.kind != ArgPair::Kind::PTR_TO_WRITABLE_MEM) {
                res.emplace_back(make_valid_access(arg.mem, 0, arg.size, arg.or_null, AccessType::read));
            }
            if (arg.kind != ArgPair::Kind::PTR_TO_READABLE_MEM) {
                res.emplace_back(make_valid_access(arg.mem, 0, arg.size, arg.or_null, AccessType::write));
            }
            // TODO: reg is constant (or maybe it's not important)
        }
        for (uint8_t i = 0; i < 5; ++i) {
            if (resolved.contract.zero_args_mask & (1 << i)) {
                const Reg arg_reg{static_cast<uint8_t>(i + 1)};
                res.emplace_back(TypeConstraint{arg_reg, TypeGroup::number});
                res.emplace_back(ValidArgZero{arg_reg});
            }
        }
        return res;
    }

    vector<Assertion> operator()(const CallLocal&) const { return {}; }

    vector<Assertion> operator()(const Callx& callx) const {
        vector<Assertion> res;
        res.emplace_back(TypeConstraint{callx.func, TypeGroup::number});
        const int depth = current_label.has_value() ? current_label.value().call_stack_depth() : 1;
        res.emplace_back(FuncConstraint{callx.func, depth});
        return res;
    }

    // Rejected before assertion extraction by cfg_builder::check_instruction_feature_support.
    vector<Assertion> operator()(const CallBtf&) const {
        assert(false && "CallBtf should be rejected before assertion extraction");
        return {};
    }

    [[nodiscard]]
    vector<Assertion> explicate(const Condition& cond) const {
        vector<Assertion> res;
        if (info.type.is_privileged) {
            return res;
        }
        if (const auto pimm = std::get_if<Imm>(&cond.right)) {
            if (pimm->v != 0) {
                // no need to check for valid access, it must be a number
                res.emplace_back(TypeConstraint{cond.left, TypeGroup::number});
            } else {
                if (!admits_pointer_operands(cond)) {
                    res.emplace_back(TypeConstraint{cond.left, TypeGroup::number});
                }

                res.emplace_back(make_valid_access(cond.left));
                // OK - map_fd is just another pointer
                // Anything can be compared to 0
            }
        } else {
            const auto reg_right = get<Reg>(cond.right);
            res.emplace_back(make_valid_access(cond.left));
            res.emplace_back(make_valid_access(reg_right));
            if (!admits_pointer_operands(cond)) {
                res.emplace_back(TypeConstraint{cond.left, TypeGroup::number});
                res.emplace_back(TypeConstraint{reg_right, TypeGroup::number});
            } else if (cond.op != Condition::Op::EQ && cond.op != Condition::Op::NE) {
                res.emplace_back(TypeConstraint{cond.left, TypeGroup::ptr_or_num});
            }
            res.emplace_back(Comparable{.r1 = cond.left, .r2 = reg_right, .or_r2_is_number = false});
        }
        return res;
    }

    vector<Assertion> operator()(const Assume& ins) const {
        if (!ins.is_implicit) {
            return explicate(ins.cond);
        }
        return {};
    }

    vector<Assertion> operator()(const Jmp& ins) const {
        if (!ins.cond) {
            return {};
        }
        return explicate(*ins.cond);
    }

    vector<Assertion> operator()(const Mem& ins) const {
        vector<Assertion> res;
        const Reg basereg = ins.access.basereg;
        Imm width{gsl::narrow<uint32_t>(ins.access.width)};
        const int offset = ins.access.offset;
        if (basereg.v == R10_STACK_POINTER) {
            // We know we are accessing the stack.
            if (offset < -runtime.subprogram_stack_size || offset + static_cast<int>(width.v) > 0) {
                // This assertion will fail
                res.emplace_back(make_valid_access(basereg, offset, width, false,
                                                   ins.is_load ? AccessType::read : AccessType::write));
            } else if (ins.is_load) {
                // This assertion is not for bound checks but for reading initialized memory.
                // TODO: avoid load assertions: use post-assertion to check that the loaded value is initialized
                // res.emplace_back(make_valid_access(basereg, offset, width, false, AccessType::read));
            }
        } else {
            res.emplace_back(TypeConstraint{basereg, TypeGroup::dereferenceable});
            ValidAccess access =
                make_valid_access(basereg, offset, width, false, ins.is_load ? AccessType::read : AccessType::write);
            access.sign_extending = ins.is_load && ins.is_signed;
            res.emplace_back(access);
            if (!info.type.is_privileged && !ins.is_load) {
                if (const auto preg = std::get_if<Reg>(&ins.value)) {
                    if (width.v != 8) {
                        res.emplace_back(TypeConstraint{*preg, TypeGroup::number});
                    } else {
                        res.emplace_back(ValidStore{ins.access.basereg, *preg});
                    }
                }
            }
        }
        return res;
    }

    vector<Assertion> operator()(const Atomic& ins) const {
        const Imm width{static_cast<uint32_t>(ins.access.width)};

        // An atomic is a read-modify-write: model it as a write so that, like a plain
        // store, it is rejected against read-only context pointer fields (a non-write
        // access_type would let an atomic corrupt e.g. ctx->data unchecked), and also
        // as a read so that the old value it operates on is a number: a spilled pointer
        // would otherwise undergo arithmetic that Bin forbids on the same register.
        vector<Assertion> res{
            Assertion{TypeConstraint{ins.valreg, TypeGroup::number}},
            Assertion{TypeConstraint{ins.access.basereg, TypeGroup::dereferenceable}},
            Assertion{make_valid_access(ins.access.basereg, ins.access.offset, width, false, AccessType::write)},
            Assertion{make_valid_access(ins.access.basereg, ins.access.offset, width, false, AccessType::read)},
        };
        if (rewrites_ctx_access(info)) {
            // A runtime that lowers context accesses rewrites plain loads and stores only. An atomic
            // executes as written, on the object the context register really points to, whose layout
            // is not the one the context descriptor describes: it must not target the context.
            res.emplace_back(TypeConstraint{ins.access.basereg, TypeGroup::plain_mem});
        }
        if (ins.op == Atomic::Op::CMPXCHG) {
            // R0 is an implicit operand: compared with the old value, then replaced by it.
            res.emplace_back(TypeConstraint{Reg{R0_RETURN_VALUE}, TypeGroup::number});
        }
        return res;
    }

    vector<Assertion> operator()(const Un& ins) const {
        return {Assertion{TypeConstraint{ins.dst, TypeGroup::number}}};
    }

    vector<Assertion> operator()(const Bin& ins) const {
        switch (ins.op) {
        case Bin::Op::MOV:
            if (const auto src = std::get_if<Reg>(&ins.v)) {
                if (!ins.is64) {
                    return {Assertion{TypeConstraint{*src, TypeGroup::number}}};
                }
            }
            return {};
        case Bin::Op::MOVSX8:
        case Bin::Op::MOVSX16:
        case Bin::Op::MOVSX32:
            if (const auto src = std::get_if<Reg>(&ins.v)) {
                return {Assertion{TypeConstraint{*src, TypeGroup::number}}};
            }
            return {};
        // A pointer operand may be null: null is the number 0, so moving it gives a number, which a later null check
        // does not take for a pointer.
        case Bin::Op::ADD: {
            if (const auto src = std::get_if<Reg>(&ins.v)) {
                return {Assertion{TypeConstraint{ins.dst, TypeGroup::ptr_or_num}},
                        Assertion{TypeConstraint{*src, TypeGroup::ptr_or_num}}, Assertion{Addable{*src, ins.dst}},
                        Assertion{Addable{ins.dst, *src}}};
            }
            return {Assertion{TypeConstraint{ins.dst, TypeGroup::ptr_or_num}}};
        }
        case Bin::Op::SUB: {
            if (const auto reg = std::get_if<Reg>(&ins.v)) {
                // disallow map-map since same type does not mean same offset
                // TODO: map identities
                return {TypeConstraint{ins.dst, TypeGroup::ptr_or_num},
                        Comparable{.r1 = ins.dst, .r2 = *reg, .or_r2_is_number = true}};
            }
            return {Assertion{TypeConstraint{ins.dst, TypeGroup::ptr_or_num}}};
        }
        case Bin::Op::UDIV:
        case Bin::Op::UMOD:
        case Bin::Op::SDIV:
        case Bin::Op::SMOD: {
            const bool is_signed = (ins.op == Bin::Op::SDIV || ins.op == Bin::Op::SMOD);
            if (const auto src = std::get_if<Reg>(&ins.v)) {
                // The divisor must be a number like any other arithmetic source; ValidDivisor only
                // checks its value. A pointer-typed divisor (map_fd, socket, alloc_mem, ...) would
                // otherwise leak its modelled address into the numeric quotient.
                return {Assertion{TypeConstraint{ins.dst, TypeGroup::number}},
                        Assertion{TypeConstraint{*src, TypeGroup::number}},
                        Assertion{ValidDivisor{.divisor = ins.v, .is_signed = is_signed, .is64 = ins.is64}}};
            }
            // An immediate divisor carries the same obligation as a register: it can be zero too.
            return {Assertion{TypeConstraint{ins.dst, TypeGroup::number}},
                    Assertion{ValidDivisor{.divisor = ins.v, .is_signed = is_signed, .is64 = ins.is64}}};
        }
            // For all other binary operations, the destination register must be a number and the source must either be
            // an immediate or a number.
        default:
            if (const auto src = std::get_if<Reg>(&ins.v)) {
                return {Assertion{TypeConstraint{ins.dst, TypeGroup::number}},
                        Assertion{TypeConstraint{*src, TypeGroup::number}}};
            } else {
                return {Assertion{TypeConstraint{ins.dst, TypeGroup::number}}};
            }
        }
        std::unreachable();
    }
};

/// Annotate the CFG by adding explicit assertions for all the preconditions
/// of any instruction. For example, jump instructions are asserted not to
/// compare numbers and pointers, or pointers to potentially distinct memory
/// regions. The verifier will use these assertions to treat the program as
/// unsafe unless it can prove that the assertions can never fail.
vector<Assertion> get_assertions(const Instruction& ins, const ProgramInfo& info, const RuntimeConfig& runtime,
                                 const std::optional<Label>& label) {
    return std::visit(AssertExtractor{info, runtime, label}, ins);
}
} // namespace prevail
