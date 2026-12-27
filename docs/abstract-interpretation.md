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
// In fwd_analyzer.cpp
if (iteration < 2) {
    // Join without widening
    new_pre = old_pre | computed_pre;
} else if (iteration == 2) {
    // Apply widening
    new_pre = old_pre.widen(computed_pre);
} else {
    // Narrowing phase
    new_pre = old_pre & computed_pre.widen(old_pre);
}
```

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

## Errors in Loops

Before each instruction its assertions are checked (see [Assertion Checking](#assertion-checking)). If one fails, the
analysis reports it, and goes on with the runs in which it holds. This matters most in loops. Narrowing recovers what
widening has lost, so the states of the first passes over a loop are wider than those that remain in the end, and an
instruction may fail in such a state although it is safe:

```c
r6 = 0
loop:
r1 = r10
r1 += r6
*(u8 *)(r1 - 16) = 0       // after widening r6 is in [0, +oo], and this may be above the stack
r6 += 1
if r6 < 10 goto loop       // so in the end, r6 is in [0, 9] at the head
```

In the runs in which the store is within the stack, `r6` is at most 15, and the condition of the loop then leads back to
the head with `[1, 9]`. The next pass has no error. Two rules make this sound (`InterleavedFwdFixpointIterator::solve`
in `src/fwd_analyzer.cpp`):

1. **Only the last pass counts.** Each pass over the body checks every instruction again, and replaces what the pass
   before it has found.
2. **A pass with an error proves nothing.** It has left out the runs that fail. A loop is accepted only if a pass over
   its body has no error and leads back to a state within the one that it started from. Such a pass has left out no run,
   so the state that it started from is an invariant, whatever led to it. After that pass, the loop may be refined
   further as usual, as long as there is no error. If there is no such pass, the last error stands.

## Keeping States Apart

The state before an instruction is the join of the states of all paths to it. This loses how two values belong together.
Compilers produce code that depends on it, because they note a decision as a number and test the number later:

```c
    if r1 > r2 goto bad        // r1 is a position in the packet, r2 is the end of it
    r4 = 0
    goto join
bad:
    r4 = 1
join:                          // joined: r4 is in [0, 1], and r1 may be past the end
    if r4 != 0 goto out
    r0 = *(u64 *)(r1 - 8)      // safe, but the joined state cannot tell
```

If such a program is rejected, the analysis runs once more, with several states for each instruction (`SplitState` in
`src/crab/split_state.hpp`). Here it keeps two states at `join`, one in which `r4` is 0 and `r1` is within the packet, and
one in which `r4` is 1. Each of them takes the branch that its value of `r4` leads to, so only the first one gets to the
access.

**Which states are kept apart.** Two states before an instruction are kept apart if they differ in what they know of a
*tested value*: a register or a stack slot that the program may still compare with a constant. What counts is the number
that it is, if that is known, and its set of types, since a comparison with 0 tells a pointer from null. All other states
are joined. `find_tested_values` (`src/ir/tested_values.hpp`) finds the tested values by going backwards from the
comparisons, through copies, spills, and arithmetic with constants. In the example, `r4` is one between its assignment
and the comparison. After it, there is nothing left to tell the states by, and they are joined where they meet.

**Why this is sound.** Each run that reaches an instruction is in at least one of its states. The assertions are checked,
and the instruction is applied, in each of them. Joining two states covers the runs of both, so it does not matter which
of them are joined. In particular, a mistake in the choice of the tested values can make the analysis less precise or
slower, and nothing else. Both analyses cover all runs, so it is enough if one of them finds no error.

**Loops.** The states that reach the head of a loop are always joined. The invariant of a loop is one state, and widening
and the rules in [Errors in Loops](#errors-in-loops) apply to it as they are. Within the body states are kept apart as
elsewhere. So a value that is set before a loop and tested in it does not help.

**Cost.** A program that is accepted at first is not analyzed again. In the second analysis there are at most 16 states
before each instruction (`--max-split-states`); further ones are joined into the last. Each evaluation counts for the
limit on the work spent on loops. If the second analysis reaches that limit, the result of the first one stands.
Otherwise the errors and the states are those of the second analysis. The states that `-v` prints are the joins of those
that were kept apart, so the state that it prints before an error may contain runs in which there is none.

With `--max-split-states 1`, there is no second analysis.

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
        // dst.svalue = dst.svalue + src.svalue, modulo 2^32 or 2^64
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

### After a Failure

A program with an assertion that fails is rejected, whatever follows. The analysis still goes on, with the runs in which
the assertion holds (`ebpf_domain_assume`), so that it finds the errors that do not merely follow from the first one:

```c
r2 = *(u32 *)(r1 + 0)      // fails if fewer than 4 bytes of the packet are known to be there
r3 = *(u32 *)(r1 + 0)      // no second error: in the runs that get here, the 4 bytes are there
```

This takes an assertion that can be expressed as constraints, such as the bounds of an access. If a register may have a
wrong type, for example, the analysis does not go on after the instruction. It does not go on either if the domain loses
something when it assumes the constraint, as it may for a register with several possible types: the instruction relies on
all of its assertions, so those that were checked before must still hold.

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
2. **Widening**: Jumps to stable approximations after bounded iterations
3. **Iteration limits**: The ascending and the descending sequence of a loop take at most 32 steps each by default (`--max-widening-iterations`, `--max-narrowing-iterations`). Widening bounds how often one constraint changes, not how many steps pass before the last constraint changes for the first time: a loop that hands a value from each stack cell to the next changes one more cell per step, for as many cells as the program has written. A loop whose invariant is still growing after 32 widening steps is rejected (`Loop is too complex to analyze`), because none of the states reached is an invariant. A descending sequence simply stops after 32 refinements. This costs precision only: each of its states is an invariant, or, if an assertion has failed on the way, the loop is accepted only after a pass that proves it (see [Errors in Loops](#errors-in-loops)). The loops of the sample programs need at most 5 and 2 steps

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
