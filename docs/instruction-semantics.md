# Instruction Semantics

This document describes how Prevail models eBPF instruction semantics.

`EbpfTransformer` (`src/crab/ebpf_transformer.cpp`) has one function per instruction. The fragments below are shortened
versions of them. They are written in the operations of [`TypeToNumDomain`](abstract-domains.md), which `state` is: an
operation on a register (`assign`, `assign_number`, `assign_pointer`, `havoc`) replaces its value, type and all, and one
on a field of a register (`dst.svalue`) changes what is known of the value while its type stays. By the time the
transformer sees an instruction, the checker has accepted its assertions, so where they rule out a type, the transformer
only has to forget the result.

## Instruction Representation

**File**: `src/ir/syntax.hpp`

eBPF instructions are represented as a variant type:

```cpp
using Instruction = std::variant<
    Undefined,            // Unknown/unimplemented instruction
    Bin,                  // Binary operations
    Un,                   // Unary operations
    LoadMapFd,            // Load map file descriptor
    LoadMapAddress,       // Load map address
    LoadPseudo,           // LDDW pseudo forms (src=3,4,5,6)
    Call,                 // Helper function call
    CallLocal,            // Local function call
    Callx,                // Indirect call
    CallBtf,              // Call helper by BTF ID (src=2)
    Exit,                 // Program exit
    Jmp,                  // Jump (control flow)
    Mem,                  // Memory operations
    Packet,               // Legacy packet access
    Atomic,               // Atomic memory operations
    Assume,               // Branch condition assumption
    IncrementLoopCounter  // Loop termination tracking
>;
```

## Binary Operations (Bin)

Binary operations take two operands and produce a result:

```cpp
struct Bin {
    enum class Op {
        MOV, ADD, SUB, MUL, UDIV, UMOD,  // Arithmetic
        SDIV, SMOD,                        // Signed arithmetic
        OR, AND, XOR, LSH, RSH, ARSH,     // Bitwise
        MOVSX8, MOVSX16, MOVSX32          // Sign extension
    };
    
    Op op;
    Reg dst;              // Destination register
    Value src;            // Source: register or immediate
    bool is64;            // 64-bit (true) or 32-bit (false)
    bool lddw;            // Wide load (64-bit immediate)
};
```

### Arithmetic Semantics

**ADD**: `dst = dst + src`. Adding a number changes the fields of every type that `dst` may have, each by the same
amount:

```cpp
for (const TypeEncoding type : state.iterate_types(dst)) {
    if (type == T_NUM) {
        state.numbers(dst, {src}).apply(Bin::Op::ADD, dst.svalue, src.svalue, finite_width);
    } else {
        move_pointer(dst, type, src.svalue); // The position of the pointer, and what depends on it.
    }
}
```

If `src` may be a pointer, what happens depends on its type, so the state is split by it: a number plus a pointer is the
pointer, moved by the number, and the difference of two pointers into one region is a number.

```cpp
split_by_type(dom, src, [&](EbpfDomain& part, const TypeEncoding type) { ... });
```

The other operations have a meaning for numbers only. With any other operand, the result is a value of which nothing is
known.

**SDIV/SMOD**: Signed division with zero-divisor handling

Per RFC 9669, division/modulo by zero produces:
- SDIV: `dst = 0`
- SMOD: `dst = dst` (unchanged)

The numeric domain does this (`FiniteDomain::apply`), for registers whose divisor may be zero. Whether the program
is allowed to divide by zero is up to the checker (`ValidDivisor`).

### 32-bit Operations

32-bit operations zero the upper 32 bits. The result is therefore the same number in both views, between 0 and
0xFFFFFFFF: after `w1 = -1`, `r1.svalue` and `r1.uvalue` are both 4294967295. This is so whatever the operands were, so
the result has these bounds even if nothing is known of them. The same is true of every number narrower than a register
that is zero-extended: one that is loaded from 1, 2 or 4 bytes, and the result of a byte swap of 16 or 32 bits.

A load says this only if it runs as it is written. Linux replaces a load from a context or a socket by a load of the
kernel field behind it, whose result need not fit the width of the load that it replaces. So nothing is known of a
number from a socket, or of one that is loaded from four bytes of a context.

### Sign Extension (MOVSX)

Sign extension takes the low 8, 16 or 32 bits of the source as a signed number:

```cpp
state.assign_number(dst);
state.numbers(dst, {src}).apply(Bin::Op::MOVSX8, dst.svalue, src.svalue, finite_width);
```

As for every 32-bit operation, the upper 32 bits of a 32-bit result are zero.

## Unary Operations (Un)

```cpp
struct Un {
    enum class Op {
        NEG,          // Negation
        LE16, LE32, LE64,  // Little-endian conversion
        BE16, BE32, BE64,  // Big-endian conversion
        SWAP16, SWAP32, SWAP64  // Byte swap
    };
    
    Op op;
    Reg dst;
    bool is64;
};
```

### Negation

```cpp
state.numbers(dst).negate(dst.svalue, finite_width);
```

### Byte Swaps

The result of a byte swap is computed if the number is known. Otherwise only its width is known: a swap of 16 or 32 bits
clears the bits above them. Where the byte order is already the wanted one, `be16` and its kin only clear those bits.

## Memory Operations (Mem)

```cpp
struct Mem {
    struct MemAccess {
        Reg basereg;        // Base register (pointer)
        int offset;         // Constant offset
        int width;          // Access width: 1, 2, 4, or 8 bytes
    };
    
    MemAccess access;
    Reg valuereg;           // Value register (for load/store)
    bool is_load;           // true = load, false = store
};
```

### Load Semantics

What a load yields depends on where the pointer points, so the state is split by the type of the base register:

```cpp
split_by_type(dom, base, [&](EbpfDomain& part, const TypeEncoding type) {
    switch (type) {
    case T_STACK:
        // A copy of what was stored there: a value of any type.
        part.stack->load(part.state, target, addr, width, is_num, big_endian);
        break;
    case T_CTX:
        // A packet pointer, if the field is one; a number for other fields.
        do_load_ctx(part.state, context, target, addr, width, is_signed);
        break;
    case T_PACKET:
    case T_SHARED:
    case T_ALLOC_MEM:
    case T_SOCKET:
        // The contents are not tracked. The program can store only numbers there.
        assign_loaded_number(part.state, target, width, is_signed);
        break;
    default:
        part.state.havoc(target); // The checker has rejected the access.
    }
});
```

### Store Semantics

Only the contents of the stack are tracked, so a store changes the states in which the pointer points there:

```cpp
split_by_type(dom, base, [&](EbpfDomain& part, const TypeEncoding type) {
    if (type == T_STACK) {
        // The stack says which cell holds the bytes now, if there is one. It is a location like a register.
        if (const auto cell = part.stack->store(part.state, addr, width, is_num, big_endian)) {
            part.state.assign(*cell, value);
        }
    }
});
```

A pointer has a cell only if all of it is stored. The bytes of a part of one are not a value of any type.

## Jump Operations (Jmp)

Jumps don't modify state directly but affect control flow:

```cpp
struct Condition {
    enum class Op {
        EQ, NE,
        SET, NSET,           // (left & right) != 0, and its negation, which eBPF does not have
        LT, LE, GT, GE,      // Unsigned comparisons
        SLT, SLE, SGT, SGE   // Signed comparisons
    };

    Op op;
    Reg left;
    Value right;
    bool is64;               // 64-bit comparison
};

struct Jmp {
    std::optional<Condition> cond;  // None for an unconditional jump
    Label target;
};
```

### Assume (Branch Conditions)

When a branch is taken, the condition is assumed:

```cpp
struct Assume {
    Condition cond;
    bool is64;
};
```

The condition is assumed of the alternatives in which it has a meaning, one at a time if there are several. For two
numbers, `FiniteDomain::assume` keeps those that satisfy it. A 32-bit condition is about the low halves of the registers.
It says something about the registers themselves if their upper halves are known, as they are after a 32-bit operation.

For two pointers into one region, the condition compares their positions. A pointer is compared with a number only to
check whether it is null: null is the number 0, so `if r0 == 0` keeps the numbers in one branch, and what is not the
number 0 in the other.

## Function Calls (Call)

```cpp
struct Call {
    int func;           // Helper function number
};
```

### Calling Convention

Before call:
- R1-R5 contain arguments
- R0 will be return value
- R1-R5 are caller-saved (clobbered)
- R6-R9 are callee-saved (preserved)

The registers r1 to r5 hold anything after the call (`state.havoc(r)`), and r0 holds what the contract of the helper
says.

### Helper Contracts

Different helpers have different postconditions:

Helper prototypes that declare a writable memory output, such as `PTR_TO_WRITABLE_MEM` and
`PTR_TO_WRITABLE_MEM_OR_NULL`, must initialize the entire writable region described by the paired size argument
unconditionally before returning. This includes failure returns. The verifier treats the declared region as initialized
after the helper call, so a platform helper that only conditionally writes the region must use a different contract.

Helpers that read the region and may also overwrite any part of it, such as `bpf_fib_lookup`, declare it as
`PTR_TO_READWRITE_MEM` or `PTR_TO_READWRITE_MEM_OR_NULL`. The region must be initialized before the call, and the
verifier forgets its previous contents after the call.

The value of r0 depends on the declared return type:

```cpp
// bpf_map_lookup_elem: a pointer to the start of a map value, or null, which is the number 0.
state.assign_pointer(r0, T_SHARED, /*maybe_null=*/true);
state.assign(r0.shared_offset, 0);
state.set(r0.shared_region_size, value_size); // An interval: the register may refer to one of several maps.

// bpf_get_prandom_u32: a number.
state.assign_number(r0);
```

## Atomic Operations (Atomic)

```cpp
struct Atomic {
    enum class Op {
        ADD, OR, AND, XOR,  // Atomic RMW
        XCHG,               // Exchange
        CMPXCHG             // Compare and exchange
    };
    
    Op op;
    MemAccess access;
    Reg valreg;
    bool fetch;         // Return old value in valreg
};
```

### Atomic Semantics

On the stack, an atomic operation is a load, the operation, and a store, with a register that programs do not have for
the result. `CMPXCHG` stores a number of which nothing is known. The contents of other memory are not tracked, so there
only the register that receives the old value changes: it holds a number.

## Register Model

Each register (R0-R10) is tracked with multiple variables:

```cpp
struct RegPack {
    // The value of a number. Nothing holds the address of a pointer
    Var svalue;              // For T_NUM: signed interpretation
    Var uvalue;              // For T_NUM: unsigned interpretation of the same bits

    // Type-specific offsets
    Var ctx_offset;          // For T_CTX
    Var stack_offset;        // For T_STACK
    Var packet_offset;       // For T_PACKET
    Var shared_offset;       // For T_SHARED
    Var socket_offset;       // For T_SOCKET
    Var btf_id_offset;       // For T_BTF_ID
    Var alloc_mem_offset;    // For T_ALLOC_MEM
    Var func_offset;         // For T_FUNC: label of the function

    // Size tracking
    Var shared_region_size;  // For T_SHARED
    Var shared_access;       // For T_SHARED
    Var stack_numeric_size;  // For T_STACK: numeric bytes from the pointer on
    Var stack_frame_top;     // For T_STACK: top of the call frame it points into
    Var alloc_mem_size;      // For T_ALLOC_MEM

    // Map-related
    Var map_fd;              // For T_MAP
    Var map_fd_programs;     // For T_MAP_PROGRAMS
};
```

### Dual Value Tracking

A number has a signed and an unsigned interpretation. The domain stores the first and derives the second from it (see
[Two Views of One Number](abstract-domains.md#two-views-of-one-number)):

```cpp
// Example: after "r1 = -1"
R1.svalue = [-1, -1]
R1.uvalue = [0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF]

// Example: after "w1 = -1"
R1.svalue = [0xFFFFFFFF, 0xFFFFFFFF]
R1.uvalue = [0xFFFFFFFF, 0xFFFFFFFF]  // Upper bits zeroed
```

## Assertions Generated

Each instruction type generates specific assertions:

| Instruction | Assertions |
|-------------|------------|
| Load/Store | `ValidAccess` (bounds check) |
| Store | `ValidStore` (only numbers leave the stack) |
| DIV/MOD | `ValidDivisor` (non-zero, unless division by zero is allowed) |
| Call | Type/size/map assertions for helper arguments |
| Pointer arith | `Addable` (valid operands) |
| Comparison | `Comparable` (compatible types) |

`ValidCall` was removed as a separate assertion kind, but its safety role is preserved by explicit per-argument checks.
`TypeConstraint` still enforces helper argument/register type classes, `ValidAccess` enforces pointer-based size/bounds
requirements for memory arguments, and `ValidMapKeyValue` enforces map key/value presence and map-fd consistency.
CFG-construction-time checks reject unsupported call forms before analysis. Under the same input assumptions
(well-formed decoded call instructions and platform helper prototypes), these checks preserve the same invariants that
`ValidCall` used to represent (argument typing, size/bounds, and map argument validity), while keeping each obligation
auditable at the assertion site that enforces it.

Example:

```cpp
void generate_assertions(const Mem& mem) {
    if (mem.is_load) {
        add_assertion(ValidAccess{
            .reg = mem.access.basereg,
            .offset = mem.access.offset,
            .width = mem.access.width,
            .access_type = AccessType::READ
        });
    } else {
        add_assertion(ValidAccess{...});
        add_assertion(ValidStore{
            .mem_reg = mem.access.basereg,
            .val_reg = mem.valuereg
        });
    }
}
```
