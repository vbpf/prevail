// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#pragma once

#include <optional>
#include <ostream>
#include <string>
#include <tuple>
#include <utility>
#include <variant>
#include <vector>

#include "cfg/label.hpp"
#include "crab/type_encoding.hpp"
#include "crab_utils/num_safety.hpp"
#include "spec/type_descriptors.hpp"

// Assembly syntax.
namespace prevail {

/// Immediate argument.
struct Imm {
    uint64_t v{};
    constexpr bool operator==(const Imm&) const = default;
};

/// Register argument.
struct Reg {
    uint8_t v{};
    constexpr bool operator==(const Reg&) const = default;
    constexpr auto operator<=>(const Reg&) const = default;
};

using Value = std::variant<Imm, Reg>;

/// Binary operation.
struct Bin {
    enum class Op {
        MOV,
        ADD,
        SUB,
        MUL,
        UDIV,
        UMOD,
        OR,
        AND,
        LSH,
        RSH,
        ARSH,
        XOR,
        SDIV,
        SMOD,
        MOVSX8,
        MOVSX16,
        MOVSX32,
    };

    Op op;
    Reg dst; ///< Destination.
    Value v;
    bool is64{};
    bool lddw{};
    constexpr bool operator==(const Bin&) const = default;
};

/// Unary operation.
struct Un {
    enum class Op {
        BE16,   // dst = htobe16(dst)
        BE32,   // dst = htobe32(dst)
        BE64,   // dst = htobe64(dst)
        LE16,   // dst = htole16(dst)
        LE32,   // dst = htole32(dst)
        LE64,   // dst = htole64(dst)
        SWAP16, // dst = bswap16(dst)
        SWAP32, // dst = bswap32(dst)
        SWAP64, // dst = bswap64(dst)
        NEG,    // dst = -dst
    };

    Op op{};
    Reg dst;
    bool is64{};
    constexpr bool operator==(const Un&) const = default;
};

/// This instruction is encoded similarly to LDDW.
/// See comment in makeLddw() at unmarshal.cpp
struct LoadMapFd {
    Reg dst;
    int32_t mapfd{};
    constexpr bool operator==(const LoadMapFd&) const = default;
};

// Load the address of a map value into a register.
struct LoadMapAddress {
    Reg dst;          // Destination register to store the address of the map value.
    int32_t mapfd{};  // File descriptor of the map to load the address from.
    int32_t offset{}; // Offset within the map, must be within bounds.

    constexpr bool operator==(const LoadMapAddress&) const = default;
};

/// Addressing payload for LDDW pseudo forms.
struct PseudoAddress {
    enum class Kind {
        VARIABLE_ADDR,    // src=3
        CODE_ADDR,        // src=4; imm holds the label of the target, not the encoded relative offset
        MAP_BY_IDX,       // src=5
        MAP_VALUE_BY_IDX, // src=6
        EXTERN_ADDR,      // src=0 at an index in ProgramInfo::extern_address_offsets: an unknown number
        FUNC_ADDR,        // src=0 at an index in ProgramInfo::func_address_offsets: some function's address
    } kind{};
    int32_t imm{};
    int32_t next_imm{};
    constexpr bool operator==(const PseudoAddress&) const = default;
};

/// This instruction is encoded similarly to LDDW pseudo forms.
struct LoadPseudo {
    Reg dst;
    PseudoAddress addr;
    constexpr bool operator==(const LoadPseudo&) const = default;
};

struct Condition {
    enum class Op {
        EQ,
        NE,
        SET,
        NSET, // NSET does not exist in ebpf
        LT,
        LE,
        GT,
        GE,
        SLT,
        SLE,
        SGT,
        SGE,
    };

    Op op;
    Reg left;
    Value right;
    bool is64{};
    constexpr bool operator==(const Condition&) const = default;
};

/// Whether a comparison may take a pointer operand. Only a 64-bit unsigned or equality comparison
/// has an outcome determined by pointer offsets within one region, or by a pointer being null:
/// a signed or 32-bit view of an address depends on where the region lies, which is unknown.
constexpr bool admits_pointer_operands(const Condition& cond) {
    using enum Condition::Op;
    switch (cond.op) {
    case SLT:
    case SLE:
    case SGT:
    case SGE: return false;
    default: return cond.is64;
    }
}

struct Jmp {
    std::optional<Condition> cond;
    Label target;
    bool operator==(const Jmp&) const = default;
};

struct ArgSingle {
    enum class Kind {
        MAP_FD,
        MAP_FD_PROGRAMS,
        PTR_TO_MAP_KEY,
        PTR_TO_MAP_VALUE,
        PTR_TO_WRITABLE_MAP_VALUE,
        PTR_TO_CTX,
        PTR_TO_STACK,
        PTR_TO_FUNC,
        ANYTHING,
        PTR_TO_SOCKET,
        PTR_TO_BTF_ID,
        PTR_TO_ALLOC_MEM,
        PTR_TO_SPIN_LOCK,
        PTR_TO_TIMER,
        CONST_SIZE_OR_ZERO,
        PTR_TO_WRITABLE_LONG,
        PTR_TO_WRITABLE_INT,
    } kind{};
    bool or_null{}; ///< true for PTR_TO_CTX_OR_NULL
    Reg reg;
    constexpr bool operator==(const ArgSingle&) const = default;
};

/// Pair of arguments to a function for pointer and size.
struct ArgPair {
    enum class Kind {
        PTR_TO_READABLE_MEM,  ///< Read by the callee; contents are preserved.
        PTR_TO_WRITABLE_MEM,  ///< Fully initialized by the callee; may be uninitialized before the call.
        PTR_TO_READWRITE_MEM, ///< Read and possibly overwritten by the callee; must be initialized before the call.
    } kind{};
    bool or_null{}; ///< true for the PTR_TO_{READABLE,WRITABLE,READWRITE}_MEM_OR_NULL tags
    Reg mem;        ///< Pointer.
    Reg size;       ///< Size of space pointed to.
    bool can_be_zero{};
    constexpr bool operator==(const ArgPair&) const = default;
};

enum class CallKind {
    helper,  ///< Resolved via platform.get_helper_prototype(func, program_type).
    kfunc,   ///< Resolved via platform.resolve_kfunc_call(btf_id, module, program_type).
    builtin, ///< Resolved via platform.get_builtin_call(func). Used for compiler
             ///< intrinsics (memset/memcpy/...) emitted at specific PCs where the
             ///< ELF loader flagged the call as a relocation target.
};

/// Static call to a helper / kfunc / compiler intrinsic. Pure key: the triple
/// (func, kind, module) identifies the target given a ProgramInfo, and
/// `resolve(call, info)` produces the full ResolvedCall with name, support
/// status, and contract. Sibling key-only call instructions are `Callx`
/// (register-indirect) and `CallBtf` (pre-resolution kfunc).
///
/// `module` is only meaningful when `kind == CallKind::kfunc`: it carries the
/// `CallBtf::module` from which this call was lowered, so that two kfuncs
/// sharing the same BTF id across distinct kernel modules remain
/// distinguishable. For helper and builtin calls the field is unused (0).
struct Call {
    int32_t func{};
    CallKind kind{CallKind::helper};
    int16_t module{};

    constexpr bool operator==(const Call&) const = default;
};

/// What a helper / kfunc / builtin requires of its arguments and how it
/// shapes its return. Lives inside `ResolvedCall`; consumed by assertion
/// extraction and the abstract transformer.
struct CallContract {
    std::vector<ArgSingle> singles;
    std::vector<ArgPair> pairs;
    std::optional<TypeEncoding> return_ptr_type{}; ///< Non-integer return pointer type, if any.
    bool return_nullable{};                        ///< Whether the return pointer may be null.
    bool return_void{};                            ///< Whether the call may leave r0 unwritten (failed tail call).
    std::optional<Reg> return_arg{};               ///< Argument register the call returns unchanged, if any.
    bool is_map_lookup{};
    bool reallocate_packet{};
    bool is_tail_call{}; ///< Whether the call, if it succeeds, replaces the calling function by another program.
    std::optional<Reg> alloc_size_reg{}; ///< Register holding allocation size (for T_ALLOC_MEM returns).
    uint8_t zero_args_mask{};            ///< Bitmask of arg positions (0-4 for R1-R5) that must be zero.
    uint64_t allowed_map_types{};        ///< Bitmask of allowed map types for the MAP_FD argument (0 = any).
    bool modifies_map{};                 ///< Whether the helper adds, replaces or removes elements of that map.
};

/// Resolved form of a Call: the key (via `call`) plus everything derivable
/// from resolving that key against a ProgramInfo (platform + program type).
///
/// Produced by `resolve(Call, ProgramInfo)`; consumed by assertion extraction,
/// the abstract transformer, the reject gate in cfg_builder, and the rich
/// printer.
struct ResolvedCall {
    Call call;
    std::string name;
    bool is_supported{true};
    std::string unsupported_reason;
    CallContract contract;
};

/// Result of classifying an ABI call return type.
struct CallReturnTypeInfo {
    std::optional<TypeEncoding> pointer_type{}; ///< Empty for scalar/map-lookup-style returns.
    bool pointer_nullable{};
    bool is_void{}; ///< The call may leave r0 unwritten; r0 is unreadable afterwards.
};

/// Shared helper/kfunc return-type mapping used by unmarshal and kfunc lowering.
[[nodiscard]]
inline std::optional<CallReturnTypeInfo> classify_call_return_type(const ebpf_return_type_t return_type) {
    switch (return_type) {
    case EBPF_RETURN_TYPE_INTEGER:
    case EBPF_RETURN_TYPE_PTR_TO_MAP_VALUE_OR_NULL:
    case EBPF_RETURN_TYPE_INTEGER_OR_NO_RETURN_IF_SUCCEED: return CallReturnTypeInfo{};
    case EBPF_RETURN_TYPE_VOID_OR_NO_RETURN_IF_SUCCEED: return CallReturnTypeInfo{.is_void = true};
    case EBPF_RETURN_TYPE_PTR_TO_SOCK_COMMON_OR_NULL:
    case EBPF_RETURN_TYPE_PTR_TO_SOCKET_OR_NULL:
    case EBPF_RETURN_TYPE_PTR_TO_TCP_SOCKET_OR_NULL: return CallReturnTypeInfo{T_SOCKET, true};
    case EBPF_RETURN_TYPE_PTR_TO_ALLOC_MEM_OR_NULL: return CallReturnTypeInfo{T_ALLOC_MEM, true};
    case EBPF_RETURN_TYPE_PTR_TO_BTF_ID_OR_NULL:
    case EBPF_RETURN_TYPE_PTR_TO_MEM_OR_BTF_ID_OR_NULL: return CallReturnTypeInfo{T_BTF_ID, true};
    case EBPF_RETURN_TYPE_PTR_TO_BTF_ID:
    case EBPF_RETURN_TYPE_PTR_TO_MEM_OR_BTF_ID: return CallReturnTypeInfo{T_BTF_ID, false};
    default: return std::nullopt;
    }
}

/// Call a "function" (macro) within the same program.
struct CallLocal {
    Label target;
    std::string stack_frame_prefix; ///< Variable prefix to be used within the call.
    bool operator==(const CallLocal& other) const noexcept = default;
};

struct Exit {
    std::string stack_frame_prefix; ///< Variable prefix to clean up when exiting.
    /// Control returns here from a program reached by a tail call, not from this frame's own code,
    /// so r0 holds that program's return value: some number.
    bool after_tail_call = false;
    bool operator==(const Exit& other) const noexcept = default;
};

/// Experimental callx instruction.
struct Callx {
    Reg func;
    constexpr bool operator==(const Callx&) const = default;
};

/// Call helper by BTF ID (CALL src=2).
/// The module field (int16_t, matching BPF instruction offset width) identifies
/// which kernel module provides the kfunc; 0 means vmlinux (the default).
/// Equality compares both btf_id and module, distinguishing calls to different modules.
struct CallBtf {
    int32_t btf_id{};
    int16_t module{};
    constexpr bool operator==(const CallBtf&) const = default;
};

struct Deref {
    int32_t width{};
    Reg basereg;
    int32_t offset{};
    constexpr bool operator==(const Deref&) const = default;
};

/// Load/store instruction.
struct Mem {
    Deref access;
    Value value;
    bool is_load{};
    bool is_signed{};
    constexpr bool operator==(const Mem&) const = default;
};

/// A deprecated instruction for checked access to packets; it is actually a
/// function call, and analyzed as one, e.g., by scratching caller-saved
/// registers after it is performed.
struct Packet {
    int32_t width{};
    int32_t offset{};
    std::optional<Reg> regoffset;
    constexpr bool operator==(const Packet&) const = default;
};

/// Special instruction for atomically updating values inside shared memory.
/// The analysis just treats an atomic operation as a series of consecutive
/// operations, and the atomicity itself is not significant.
struct Atomic {
    enum class Op {
        ADD = 0x00,
        OR = 0x40,
        AND = 0x50,
        XOR = 0xa0,
        XCHG = 0xe0,    // Only valid with fetch=true.
        CMPXCHG = 0xf0, // Only valid with fetch=true.
    };

    Op op{};
    bool fetch{};
    Deref access;
    Reg valreg;
    constexpr bool operator==(const Atomic&) const = default;
};

/// Not an instruction, just used for failure cases.
struct Undefined {
    int opcode{};
    constexpr bool operator==(const Undefined&) const = default;
};

/// When a CFG is translated to its nondeterministic form, Conditional Jump
/// instructions are replaced by two Assume instructions, immediately after
/// the branch and before each jump target.
struct Assume {
    Condition cond;

    // True if the condition is implicitly written in the program (False for tests).
    bool is_implicit{true};

    constexpr bool operator==(const Assume&) const = default;
};

struct IncrementLoopCounter {
    Label name;
    bool operator==(const IncrementLoopCounter&) const = default;
};

using Instruction = std::variant<Undefined, Bin, Un, LoadMapFd, LoadMapAddress, LoadPseudo, Call, CallLocal, Callx,
                                 CallBtf, Exit, Jmp, Mem, Packet, Atomic, Assume, IncrementLoopCounter>;

using LabeledInstruction = std::tuple<Label, Instruction, std::optional<btf_line_info_t>>;
using InstructionSeq = std::vector<LabeledInstruction>;

/// Condition check whether something is a valid size.
struct ValidSize {
    Reg reg;
    bool can_be_zero{};
    constexpr bool operator==(const ValidSize&) const = default;
};

/// Condition check whether two registers can be compared with each other.
/// For example, one is not allowed to compare a number with a pointer,
/// or compare pointers to different memory regions.
struct Comparable {
    Reg r1;
    Reg r2;
    bool or_r2_is_number{}; ///< true for subtraction, false for comparison
    constexpr bool operator==(const Comparable&) const = default;
};

// ptr: ptr -> num : num
struct Addable {
    Reg ptr;
    Reg num;
    constexpr bool operator==(const Addable&) const = default;
};

/// Condition check that a pointer operand of arithmetic has been null-checked. A nullable
/// pointer (map value, socket, allocated memory) records "may be null" only as 0 being a
/// possible value; moving it would move that value along with the offset, after which
/// neither a dereference nor a comparison with 0 can tell the null case apart.
struct NonNull {
    Reg reg;
    constexpr bool operator==(const NonNull&) const = default;
};

// Condition check whether a divisor -- a register or an immediate -- is a non-zero number.
// `is64` is the width of the division that consumes it: a 32-bit division divides by the
// divisor's low half, so only those bytes have to be non-zero.
struct ValidDivisor {
    Value divisor;
    bool is_signed{};
    bool is64{};
    constexpr bool operator==(const ValidDivisor&) const = default;
};

enum class AccessType {
    compare,
    read,  // Memory pointed to must be initialized.
    write, // Memory pointed to must be writable.
};

struct ValidAccess {
    int call_stack_depth{};
    Reg reg;
    int32_t offset{};
    Value width{Imm{0}};
    bool or_null{};
    AccessType access_type{};
    // The access is a load that sign-extends what it reads. That is as valid as the plain load wherever the
    // load runs as written. Where the runtime rewrites the load (a field of the context), the field decides.
    bool sign_extending{};
    constexpr bool operator==(const ValidAccess&) const = default;
};

/// Condition check whether something is a valid key value.
struct ValidMapKeyValue {
    Reg access_reg;
    Reg map_fd_reg;
    bool key{};
    AccessType access_type{AccessType::read}; // write when the helper stores a map value there.
    constexpr bool operator==(const ValidMapKeyValue&) const = default;
};

/// Condition check whether a callback target register holds a valid top-level code label.
struct ValidCallbackTarget {
    Reg reg;
    constexpr bool operator==(const ValidCallbackTarget&) const = default;
};

// "if mem is not stack, val is num"
struct ValidStore {
    Reg mem;
    Reg val;
    constexpr bool operator==(const ValidStore&) const = default;
};

struct TypeConstraint {
    Reg reg;
    TypeGroup types;
    constexpr bool operator==(const TypeConstraint&) const = default;
};

struct FuncConstraint {
    Reg reg;
    int call_stack_depth{1}; ///< Of the function making the call (1 for the entry function).
    constexpr bool operator==(const FuncConstraint&) const = default;
};

/// Condition check whether something is a valid size.
struct ZeroCtxOffset {
    Reg reg;
    bool or_null{};
    constexpr bool operator==(const ZeroCtxOffset&) const = default;
};

struct BoundedLoopCount {
    Label name;
    // The most iterations the loop may make (RuntimeConfig::max_loop_iterations): checked on arrival at the
    // head against the count of earlier arrivals. A loop whose counter cannot be proved to stay at or below
    // it might not terminate, and is rejected.
    int limit;
    bool operator==(const BoundedLoopCount&) const = default;
};

/// Checks that a register value is provably zero.
struct ValidArgZero {
    Reg reg;
    constexpr bool operator==(const ValidArgZero&) const = default;
};

/// Checks that a pointer argument is provably non-null. Helper results such as a ringbuf
/// record, a looked-up socket or an inner map are modeled as possibly null until the
/// program tests them; a helper whose prototype requires the pointer must not get that case.
struct ValidArgNonNull {
    Reg reg;
    constexpr bool operator==(const ValidArgNonNull&) const = default;
};

/// Checks that the map type passed to a helper is in its allowed set, and that the program may modify the map
/// if the helper does.
struct ValidMapType {
    Reg map_fd_reg;
    uint64_t allowed_map_types{};
    std::string helper_name;
    bool modifies_map{};
    bool operator==(const ValidMapType&) const = default;
};

/// Checks that the value returned by the program is provably one its program type may return.
struct ValidReturnValue {
    int32_t min{};
    int32_t max{};
    constexpr bool operator==(const ValidReturnValue&) const = default;
};

using Assertion = std::variant<Comparable, Addable, NonNull, ValidDivisor, ValidAccess, ValidStore, ValidSize,
                               ValidMapKeyValue, ValidCallbackTarget, TypeConstraint, FuncConstraint, ZeroCtxOffset,
                               BoundedLoopCount, ValidArgZero, ValidArgNonNull, ValidMapType, ValidReturnValue>;

std::ostream& operator<<(std::ostream& os, Instruction const& ins);
std::string to_string(Instruction const& ins);

std::ostream& operator<<(std::ostream& os, Bin::Op op);
std::ostream& operator<<(std::ostream& os, Condition::Op op);

inline std::ostream& operator<<(std::ostream& os, const Imm imm) { return os << to_signed(imm.v); }
inline std::ostream& operator<<(std::ostream& os, Reg const& a) { return os << "r" << gsl::narrow<int>(a.v); }
inline std::ostream& operator<<(std::ostream& os, Value const& a) {
    if (const auto pa = std::get_if<Imm>(&a)) {
        return os << *pa;
    }
    return os << std::get<Reg>(a);
}

std::ostream& operator<<(std::ostream& os, const Assertion& a);
std::string to_string(const Assertion& constraint);

struct ProgramInfo;
/// Prints an InstructionSeq. When `info` is non-null, Call instructions are
/// resolved for a rich helper-name + arg-list render; otherwise they print
/// cheaply as "r0 = call:<func>".
void print(const InstructionSeq& insts, std::ostream& out, const std::optional<const Label>& label_to_print,
           bool print_line_info = false, const ProgramInfo* info = nullptr);

int size(const Instruction& inst);

template <class... Ts>
struct Overloaded : Ts... {
    using Ts::operator()...;
};

} // namespace prevail
