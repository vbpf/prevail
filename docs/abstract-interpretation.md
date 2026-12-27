# Abstract Interpretation

This document explains the abstract interpretation framework used by Prevail.

## What is Abstract Interpretation?

Abstract interpretation is a theory of sound approximation of program semantics. Instead of executing a program with concrete values, we execute it with *abstract values* that represent sets of concrete values. See the [Wikipedia article](https://en.wikipedia.org/wiki/Abstract_interpretation) for a general introduction.

**Example**: Instead of tracking that `x = 5`, we might track that `x ∈ [0, 10]` (an interval).

### Key Properties

1. **Soundness**: If the abstract execution says a property holds, it holds for all concrete executions
2. **Over-approximation**: Abstract values may include more behaviors than actually possible
3. **Termination**: Guaranteed to terminate via widening operators

## Fixpoint Computation

The goal is to find program invariants—properties that hold at each program point across all possible executions.

### Forward Analysis

Prevail performs forward analysis starting from the program entry:

```text
entry_state = { R1 = ctx_pointer, R10 = stack_pointer, ... }

for each instruction in execution order:
    pre_state = join(post_states of all predecessors)
    post_state = transfer(pre_state, instruction)
```

### The Fixpoint Problem

Loops create cycles in the CFG. Naive iteration might not terminate:

```
// This loop has unbounded iterations
while (x < 1000000) {
    x = x + 1;  // x keeps growing, intervals keep widening
}
```

### Widening and Narrowing

**Widening** (`∇`) accelerates convergence by jumping to a stable approximation:

```
[0,0] -> [0,1] -> [0,2] -> ...
       widening kicks in
[0,0] -> [0,1] -> [0,+oo]  // Stable after widening
```

**Narrowing** (`Δ`) recovers precision after widening:

```
[0,+oo] ∩ (x < 1000000) -> [0,999999]  // Narrowing refines
```

### Iteration Strategy

Prevail uses interleaved widening/narrowing:

```cpp
// Extrapolator::compute_fixpoint, in outline. step() runs the loop body, and returns the new state at the head.
AscendingSequence sequence{state_on_entry};
while (!sequence.covers(new_pre = step(sequence.state()))) {
    if (first_iteration) {
        sequence.join(new_pre);
    } else {
        sequence.widen(new_pre, limits); // the first widening adds the limits that hold
    }
}
// Narrowing: new_pre is an invariant, and running the loop body from it may give a better one
```

**Limits.** Widening drops a bound that has moved, although the loop may respect a wider one. So the first widening adds
bounds that are likely to be useful, such as the range of a 32-bit number, or that a loop counter does not exceed a
register (`WideningLimits`). It adds only those that hold in the states seen so far:

```asm
    r6 = 5
    r1 = 0
loop:
    r1 += 1
    if r1 < 10 goto loop
```

The counter of this loop does not exceed `r6` while it is small. If `counter <= 5` were imposed when it has been 6
already, the next pass would bring 6 back, the bound would be dropped, and no other would take its place.

**Kept constraints.** What a sequence of widenings goes on from is not its last state, but the constraints that it has
kept (`WideningBasis`). The state has in addition what follows from them, and that can bring back a constraint that was
just dropped, with a slightly larger bound. See [Convergence Guarantees](#convergence-guarantees).

## Weak Topological Ordering (WTO)

WTO is an ordering of CFG nodes that enables efficient fixpoint computation.

### The Problem with Naive Ordering

Consider this CFG:

```text
    ┌─────────────────────┐
    │                     │
    ▼                     │
1 -> 2 -> 3 -> 4 -> 5 -> 6 ────┘
        ▲       │
        └───────┘
```

There are two loops: (2,3,4,5,6) and (3,4,5). Naive iteration processes all nodes equally, but we should:
1. Stabilize inner loop (3,4,5) first
2. Then stabilize outer loop (2)

### WTO Representation

WTO represents this as nested components:

```text
1 (2 (3 4 5) 6) exit

Where:
- (3 4 5) is an inner cycle with head 3
- (2 ... 6) is an outer cycle with head 2
```

### Bourdoncle's Algorithm

**File**: `src/cfg/wto.cpp`

The algorithm:
1. Compute strongly connected components (SCCs)
2. For each SCC, identify the head (entry point)
3. Recursively decompose the SCC minus the head
4. Produce a hierarchical representation

```cpp
WtoBuilder::Component(vertex v) {
    PartitionElement partition;
    for (each successor u of v) {
        if (not visited u) {
            visit(u);
            if (dfn[u] <= head[v]) {
                head[v] = dfn[u];
                partition.push_back(u);
            }
        }
    }
    if (head[v] == dfn[v]) {
        // v is the head of an SCC
        if (partition not empty) {
            // Recursive decomposition
            for (u in partition)
                Component(u);
        }
    }
}
```

### WTO Nesting

Each node knows its nesting depth—the loop heads that contain it:

```cpp
struct WtoNesting {
    std::vector<Label> heads;  // Containing loop heads, innermost first
};
```

This enables:
- Widening only at loop heads
- Controlled iteration of nested loops

## Domain Operations

### Lattice Structure

Abstract domains form a lattice:

```
        ⊤ (top = no information)
       / \
      /   \
   [0,10] [5,15]
      \   /
       \ /
      [5,10]
       / \
      /   \
    [5,5] [10,10]
       \ /
        ⊥ (bottom = unreachable)
```

### Join (⊔)

Combines information from multiple paths:

```cpp
EbpfDomain operator|(const EbpfDomain& a, const EbpfDomain& b) {
    // Result must include all behaviors of both a and b
    return EbpfDomain{
        a.state | b.state,      // Join type-numeric domain
        a.stack | b.stack   // Join array domain
    };
}
```

### Meet (⊓)

Refines information (intersection):

```cpp
EbpfDomain operator&(const EbpfDomain& a, const EbpfDomain& b) {
    // Result must satisfy both a and b
    return EbpfDomain{
        a.state & b.state,
        a.stack & b.stack
    };
}
```

### Ordering (⊑)

Checks if one state is more precise than another:

```cpp
bool operator<=(const EbpfDomain& a, const EbpfDomain& b) {
    // a is more precise if it represents fewer concrete states
    return a.state <= b.state && a.stack <= b.stack;
}
```

## Transfer Functions

Transfer functions model how instructions affect abstract state.

### Example: Addition

```cpp
void EbpfTransformer::operator()(const Bin& bin) {
    if (bin.op == Bin::Op::ADD) {
        // dst.svalue = dst.svalue + src.svalue
        // Also update uvalue with wrapping arithmetic
        // If either is a pointer, update offset instead
    }
}
```

### Example: Memory Load

```cpp
void EbpfTransformer::do_load(const Mem& mem, const Reg& data_reg) {
    Type ptr_type = inv.get_type(mem.access.basereg);
    
    if (ptr_type == T_STACK) {
        // Read from array domain
        inv.stack.load(data_reg, offset, width);
    } else if (ptr_type == T_CTX) {
        // Read from context - a packet pointer or a number, depending on the field
        inv.load_context_field(data_reg, offset, width);
    }
}
```

## Assertion Checking

Safety properties are checked via domain entailment:

```cpp
void EbpfChecker::operator()(const ValidAccess& va) {
    if (inv.may_have_type(va.reg, T_STACK)) {
        // Check: r10.stack_offset - subprogram_stack_size <= access_offset
        // Check: access_offset + access_width <= total_stack_size
        if (!inv.entails(access_in_bounds)) {
            throw VerificationError("stack out of bounds");
        }
    }
}
```

### Entailment

`domain.entails(constraint)` returns true if all concrete states in the domain satisfy the constraint:

```cpp
bool NumAbsDomain::entails(Condition cond) {
    // Check if cond holds for all values in the domain
    // E.g., if domain says x ∈ [5, 10], then x >= 3 is entailed
}
```

## Convergence Guarantees

The analysis is guaranteed to terminate because:

1. **Finite height or widening**: Abstract domains have finite ascending chains, or widening enforces termination for infinite-height domains
2. **Widening**: Each widening keeps only constraints that it had before, and drops at least one, or else the state is stable. This holds because the next widening starts from the constraints that were kept, not from what follows from them. A few steps may add constraints, but there are finitely many of these: the first widening, one for each type that becomes possible for a register or a stack cell, and one for each variable that disappears
3. **Iteration limits**: The ascending and the descending sequence of a loop take at most 32 steps each by default (`--max-widening-iterations`, `--max-narrowing-iterations`). Widening bounds how often one constraint changes, not how many steps pass before the last constraint changes for the first time: a loop that hands a value from each stack cell to the next changes one more cell per step, for as many cells as the program has written. A loop whose invariant is still growing after 32 widening steps is rejected (`Loop is too complex to analyze`), because none of the states reached is an invariant. A descending sequence simply stops after 32 refinements: each of its states is an invariant, so stopping costs precision only. The loops of the sample programs need at most 5 and 2 steps

## Example Analysis

```asm
; Program: Increment counter in context
mov r2, 0           ; r2 = 0
ldxw r3, [r1+0]     ; r3 = ctx->counter
add r3, r2          ; r3 = r3 + r2 (no change since r2=0)
stxw [r1+0], r3     ; ctx->counter = r3
mov r0, 0           ; return 0
exit
```

**Analysis trace**:

```
Entry:
  R1: type=CTX, ctx_offset=0
  R10: type=STACK, stack_offset=512

After mov r2, 0:
  R2: type=NUM, svalue=[0,0], uvalue=[0,0]

After ldxw r3, [r1+0]:
  [Check: ValidAccess(R1, offset=0, width=4)]
  R3: type=NUM, svalue=[-2^31, 2^31-1]  (unknown 32-bit)

After add r3, r2:
  R3: type=NUM, svalue=[-2^31, 2^31-1]  (unchanged, adding 0)

After stxw [r1+0], r3:
  [Check: ValidAccess(R1, offset=0, width=4)]
  [Check: ValidStore(R1, R3)]

After mov r0, 0:
  R0: type=NUM, svalue=[0,0]

Exit:
  Result: R0 ∈ [0, 0]
  Verification: PASS
```
