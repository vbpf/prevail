# Instruction Semantics

This document describes how Prevail models eBPF instruction semantics.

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

**ADD**: `dst = dst + src`

```cpp
void EbpfTransformer::operator()(const Bin& bin) {
    if (bin.op == Bin::Op::ADD) {
        // Get source value
        auto src_val = get_value(bin.src);
        
        // For pointers: add to offset
        if (is_pointer(bin.dst)) {
            add_to_offset(bin.dst, src_val);
        } else {
            // For numbers: update svalue and uvalue
            inv.add(dst.svalue, dst.svalue, src_val);
            inv.add(dst.uvalue, dst.uvalue, src_val);
        }
    }
}
```

**SDIV/SMOD**: Signed division with zero-divisor handling

Per RFC 9669, division/modulo by zero produces:
- SDIV: `dst = 0`
- SMOD: `dst = dst` (unchanged)

```cpp
void do_signed_div_mod(const Bin& bin) {
    if (bin.op == Bin::Op::SDIV) {
        // dst = (src != 0) ? (dst / src) : 0
        assume_nonzero_or_zero_result(bin.src, bin.dst);
    } else if (bin.op == Bin::Op::SMOD) {
        // dst = (src != 0) ? (dst % src) : dst
        assume_nonzero_or_unchanged(bin.src, bin.dst);
    }
}
```

### 32-bit Operations

32-bit operations zero the upper 32 bits. The result is therefore the same number in both views, between 0 and
0xFFFFFFFF: after `w1 = -1`, `r1.svalue` and `r1.uvalue` are both 4294967295.

### Sign Extension (MOVSX)

Sign extension expands smaller values:

```cpp
void do_movsx(const Bin& bin) {
    switch (bin.op) {
        case MOVSX8:  // Sign-extend 8-bit to 32 or 64
            inv.sign_extend(dst, src, 8, bin.is64 ? 64 : 32);
            break;
        case MOVSX16: // Sign-extend 16-bit
            inv.sign_extend(dst, src, 16, bin.is64 ? 64 : 32);
            break;
        case MOVSX32: // Sign-extend 32-bit to 64
            inv.sign_extend(dst, src, 32, 64);
            break;
    }
    
    if (!bin.is64) {
        // 32-bit MOVSX: upper 32 bits are zeroed
        apply_32bit(dst);
    }
}
```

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
void operator()(const Un& un) {
    if (un.op == Un::Op::NEG) {
        // dst = -dst
        inv.neg(dst.svalue, dst.svalue);
        inv.neg(dst.uvalue, dst.uvalue);  // Two's complement
    }
}
```

### Byte Swaps

Byte swaps are conservatively handled:

```cpp
void do_byte_swap(const Un& un) {
    // Result bounds depend on input
    // For BE16/LE16: result ∈ [0, 0xFFFF]
    // For BE32/LE32: result ∈ [0, 0xFFFFFFFF]
    // For BE64/LE64: full range
    
    havoc(dst);
    apply_width_constraint(dst, width);
}
```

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

```cpp
void do_load(const Mem& mem) {
    Type ptr_type = inv.get_type(mem.access.basereg);
    int offset = mem.access.offset;
    int width = mem.access.width;
    
    switch (ptr_type) {
        case T_STACK:
            // Read from stack array domain
            inv.load_from_stack(mem.valuereg, offset, width);
            break;
            
        case T_CTX:
            // Read from context - result type depends on field
            inv.load_from_context(mem.valuereg, offset, width);
            break;
            
        case T_PACKET:
            // Read from packet - numeric value
            inv.assign_type(mem.valuereg, T_NUM);
            inv.havoc(mem.valuereg);  // Unknown value
            break;
            
        case T_SHARED:
            // Read from a map value - numeric value
            inv.assign_type(mem.valuereg, T_NUM);
            inv.havoc(mem.valuereg);  // Unknown value
            break;
    }
}
```

### Store Semantics

```cpp
void do_store(const Mem& mem) {
    Type ptr_type = inv.get_type(mem.access.basereg);
    
    if (ptr_type == T_STACK) {
        // Store to stack array domain
        inv.store_to_stack(
            get_offset(mem.access.basereg) + mem.access.offset,
            mem.access.width,
            mem.valuereg
        );
    } else {
        // Other pointer types: just verify access is valid
        // (no need to track values)
    }
}
```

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

void operator()(const Assume& a) {
    // Refine domain with condition
    switch (a.cond.op) {
        case Condition::Op::EQ:
            inv.assume(left == right);
            break;
        case Condition::Op::GT:
            inv.assume(left.uvalue > right);
            break;
        case Condition::Op::SGT:
            inv.assume(left.svalue > right);
            break;
        // ... etc
    }
}
```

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

```cpp
void operator()(const Call& call) {
    // Save callee-saved registers (R6-R9)
    // They're already preserved - no action needed
    
    // Havoc caller-saved registers
    for (r in {R1, R2, R3, R4, R5}) {
        inv.havoc(r);
        inv.assign_type(r, T_UNINIT);
    }
    
    // Set return value based on helper semantics
    apply_helper_contract(call.func);
}
```

### Helper Contracts

Different helpers have different postconditions:

Helper prototypes that declare a writable memory output, such as `PTR_TO_WRITABLE_MEM` and
`PTR_TO_WRITABLE_MEM_OR_NULL`, must initialize the entire writable region described by the paired size argument
unconditionally before returning. This includes failure returns. The verifier treats the declared region as initialized
after the helper call, so a platform helper that only conditionally writes the region must use a different contract.

Helpers that read the region and may also overwrite any part of it, such as `bpf_fib_lookup`, declare it as
`PTR_TO_READWRITE_MEM` or `PTR_TO_READWRITE_MEM_OR_NULL`. The region must be initialized before the call, and the
verifier forgets its previous contents after the call.

```cpp
void apply_helper_contract(int func) {
    switch (func) {
        case BPF_FUNC_map_lookup_elem:
            // Returns a pointer to a map value, or NULL, which is the number 0
            inv.assign_type(R0, {T_NUM, T_SHARED});
            inv.assign(R0.svalue, 0);
            inv.assign(R0.uvalue, 0);
            inv.assign(R0.shared_offset, 0);
            inv.assign(R0.shared_region_size, value_size);
            break;
            
        case BPF_FUNC_get_prandom_u32:
            // Returns random 32-bit value
            inv.assign_type(R0, T_NUM);
            inv.assume(R0.uvalue <= 0xFFFFFFFF);
            break;
            
        // ... many more helpers
    }
}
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

```cpp
void operator()(const Atomic& atomic) {
    // Memory location is updated atomically
    // For FETCH variants, old value is returned in valreg (CMPXCHG: in R0)
    
    if (atomic.fetch) {
        inv.havoc(atomic.valreg);
        inv.assign_type(atomic.valreg, T_NUM);
    }
    
    // Stack content at access location becomes unknown
    inv.havoc_stack_range(
        get_offset(atomic.access.basereg) + atomic.access.offset,
        atomic.access.width
    );
}
```

## Register Model

Each register (R0-R10) is tracked with multiple variables:

```cpp
struct RegPack {
    // The value of a number. Nothing holds the address of a pointer
    Var svalue;              // For T_NUM: signed interpretation
    Var uvalue;              // For T_NUM: unsigned interpretation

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
    Var alloc_mem_size;      // For T_ALLOC_MEM

    // Map-related
    Var map_fd;              // For T_MAP
    Var map_fd_programs;     // For T_MAP_PROGRAMS
};
```

### Dual Value Tracking

Both signed and unsigned interpretations are tracked:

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
