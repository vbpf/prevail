# Abstract Domains

This document describes the abstract domain hierarchy used in Prevail.

## Domain Hierarchy

Prevail uses a composite domain structure:

```text
EbpfDomain
├── TypeToNumDomain (what is known of the value at each location)
│   ├── TypeDomain (pointer type tracking)
│   └── NumAbsDomain = AddBottom<FiniteDomain>
│       └── FiniteDomain (finite-width arithmetic)
│           └── ZoneDomain (Variable↔VertId mapping)
│               └── splitdbm::SplitDBM (Split Difference Bound Matrix)
└── ArrayDomain (which bytes of the stack are numbers, and which cells are tracked)
```

## EbpfDomain

**File**: `src/crab/ebpf_domain.hpp`

The state of the program at one point, as the analysis knows it:

```cpp
class EbpfDomain {
    TypeToNumDomain state;             // The values in registers, in stack cells, and saved for a caller
    std::optional<ArrayDomain> stack;  // The layout of the stack. Absent exactly if the state is Bottom
};
```

### Entry State Setup

`EbpfDomain::setup_entry` builds the state at the start of a program. It knows only this:

- `r1` is a context pointer with offset 0. It may be null.
- `r10` is a stack pointer whose offset is the size of the whole stack.
- `packet_size` is not negative, and `meta_offset` is 0 unless the program type has a `data_meta` field.

Nothing is known about any other register or about the contents of the stack, so the program may not read them.

## TypeToNumDomain (The Values of a Program)

**Files**: `src/crab/type_to_num.hpp`, `src/crab/location.hpp`

This is the domain that the checker and the transformer speak to. Its operations are about values, not about the two
domains it is made of. This section describes the terms, and the two rules that make them safe to use.

### Terms

| Term | In the code | Example |
|------|-------------|---------|
| A **location** holds one value: a register, a cell of the stack, or a register that a call has saved | `Location` | `r1`, `s[4088...4095]`, `12/r6` |
| A value has one of a set of **types**, its alternatives | `TypeSet` | `r1.type in {number, packet}` |
| Each type has **fields**, which describe a value of that type | `type_to_kinds` | `packet_offset` of `packet` |
| A field of a location is a **variable** of the numeric domain | `location[kind]` | `r1.packet_offset` |
| A few variables are **quantities** of the program, and belong to no location | `variable_registry` | `packet_size` |
| A pointer has a **position** in a region with a floor and a ceiling | `region_extent()` | `r1.packet_offset`, from `meta_offset` to `packet_size` |

[Type system](type-system.md#fields) lists the fields of each type.

So a value is a tagged union: its type is the tag, and the fields of the type are the payload.

### What a constraint says

A field has a meaning only where its location has the type that the field belongs to. A numeric constraint is therefore
a conditional statement. The condition, its *guard*, is not written, because the variables imply it:

```text
r1.packet_offset + 4 <= packet_size    reads    r1 is a packet pointer  →  r1.packet_offset + 4 <= packet_size
r1.svalue <= r2.svalue                 reads    r1 and r2 are numbers   →  r1.svalue <= r2.svalue
```

Precisely: the state contains a program state if *there are* values for the fields that have no meaning in it with
which all constraints hold.

### Two rules

`TypeToNumDomain` keeps both, so its callers need not.

1. **Whatever replaces a value forgets every field of the old one.** The new value may have a type that the old one had,
   and then a leftover would be a false statement about it. Whatever only rules out a type forgets the fields of that type
   too. This is not a matter of soundness, since a constraint whose guard is false says nothing. But it would still take
   part in the numeric operations, where it can only do harm. So a field of a type that its location cannot have is
   always unconstrained (normal form).

2. **A constraint is added only where its guard holds.** Suppose `r0` is a number or the context, and the program learns
   `r1 <= r0` and `r0 <= r2`, as numbers. Adding both constraints to the numeric domain as they are would also make
   `r1 <= r2` true where `r0` is the context, and there it need not be. `assume()` therefore splits the state by the type
   of `r0`, adds the constraint to one part, and joins the parts.

Proving is easier than assuming. If the state entails a constraint, then the constraint holds wherever its guard does.
That is all that a check needs, so **a check never splits**.

### Operations

| To | Use |
|----|-----|
| Ask what a value may be | `types_of`, `is_in_group`, `may_have_type`, `is_nullable_pointer` |
| Ask about one value where another has certain types | `types().given(location, types)` |
| Ask about fields, where they have a meaning | `entail`, `intersect`, `eval_interval` |
| Keep the states in which something holds | `restrict_to(location, types)`, `assume_eq_types(a, b)`, `assume(constraint)` |
| Replace a value | `assign(to, from)`, `assign_number`, `assign_pointer`, `havoc(location)` |
| Change one field of a value | `assign(field, expression)`, `set(field, interval)`, `havoc(field)`, `move_pointer` |
| Compute with numbers | `numbers(result, {operands})`, which is the arithmetic of `FiniteDomain` |
| Treat each type of a value in its own way | `split_by_type(state, location, transition)` |

A transfer function reads as what the instruction does. This is a load of the pointer to the end of the packet:

```cpp
state.assign_pointer(target, T_PACKET);
state.assign(reg_pack(target).packet_offset, variable_registry.packet_size());
```

`EbpfDomain` puts the stack next to these values, and has the operations that need both:

| To | Use |
|----|-----|
| Read or write the stack | `load(target, access)`, `store(access, value)`, `store_numbers(pointer, width)`, `havoc_stack` |
| Move a pointer, of any type | `move_pointer(reg, type, n)` |
| Ask whether bytes are numbers | `holds_numbers(reg, offset, width)` |

A stack pointer carries `stack_numeric_size`, the number of bytes from its position upwards that are numbers. So a write
to the stack changes what is true of the pointers into it. These operations keep the two in step, and nothing else
changes the stack.

There is one question about numeric bytes, because it has two sources. The stack knows which bytes are numbers on every
path. `stack_numeric_size` knows it relative to a pointer, and is the better of the two after a merge: if one path makes
a map key at `r10 - 48` and the other at `r10 - 32`, then neither range is numeric on both paths, but the 8 bytes at `r2`
are.

`split_by_type` works on an `EbpfDomain` too. Then the parts have their own stack, so a store through a pointer that may
point elsewhere changes the stack only in the part in which it points there. A value with one possible type is not
copied, and that is nearly every value: of the registers with a known type in the sample programs, about 97 of 100 have
one type, and nearly all others are a pointer that may be null.

`add_unguarded` adds a constraint to the numeric domain as it is. It is for describing a state from outside, where the
types are given along with the constraints, and for a guess that is checked later.

### Lattice operations

All of them follow from what a constraint says:

* **Subsumption (A ⊆ B)** ignores what B says of a type that the location cannot have in A: `{r is NUM}` is below
  `{r is NUM or PACKET, r.packet_offset = 5}`.

* **Join** keeps the bounds of a field whose type is possible on one side only. The numeric join alone would take the
  unconstrained field of the other side for "any value". So the number 0 joined with a pointer is a pointer that may be
  null. Relations of such a field to other variables are lost.

* **Widening** does the same for a type that is new in the next iterate, whose fields have nothing to be widened from. It
  must not do so for a type that is only in the previous one: re-adding those constraints in every step can keep the
  sequence from converging. A type becomes new to a location at most once, since the type sets only grow, so this does
  not.

* **Meet and narrowing** forget the fields of types that they rule out, before those can contradict each other:
  `{r is NUM or CTX, r.svalue = 0}` meets `{r is CTX}`. Of a field of one of several remaining types, meet keeps
  only the bounds, since a relation could refute states of the other types (the second rule).

There is one numeric state, not one for each combination of types. The latter would be `k^n` states for `k` types and `n`
locations, nearly all of them equal. `split_by_type` makes the few that one operation needs, for as long as it needs
them.

## TypeDomain

**File**: `src/crab/type_domain.hpp`

Tracks the possible types and must-equalities of register type variables using a
disjoint-set union (DSU) with per-class type set annotations.

### Type Encoding

```cpp
enum class TypeEncoding {
    T_UNINIT = 0, T_MAP_PROGRAMS = 1, T_MAP = 2, T_NUM = 3,
    T_CTX = 4, T_PACKET = 5, T_STACK = 6, T_SHARED = 7,
    T_SOCKET = 8, T_BTF_ID = 9, T_ALLOC_MEM = 10, T_FUNC = 11,
};
```

### Representation

Each type variable maps to a DSU element. The DSU partitions variables into equivalence
classes (must-equal groups). Each class has a `TypeSet` -- a `std::bitset<12>` recording
the set of types that the class might have.

```text
Top:    each variable is its own class, TypeSet = all 12 types
Bottom: state_ == nullptr (contradiction detected)
```

### Sentinel-Merging Invariant

The DSU pre-allocates 12 sentinel elements (IDs 0..11), one per TypeEncoding value.
Whenever a class's TypeSet narrows to a singleton `{te}`, the class is merged with
the sentinel for `te`. This guarantees that all variables known to have the same
singleton type are in the same equivalence class, making equality queries a single
DSU representative comparison.

### Operations

- **Join (|)**: For each variable, take the union of type sets from both sides. Two
  variables are in the same class in the result only if they were in the same class
  on both sides (DSU representatives must match on both). The sentinel-merging
  invariant ensures that variables with the same singleton type on both sides are
  detected as equal without special-casing.

- **Meet (&)**: For each variable, intersect type sets. Variables equal on either side
  are unified. Empty intersection -> bottom.

- **Subsumption (<=)**: `A <= B` iff every type set in A is a subset of the
  corresponding set in B, and every equality in B also holds in A.

- **Unify (add_constraint x == y)**: Merge the classes of x and y; intersect their
  type sets. Transitive: assume_eq(x,y) then assume_eq(y,z) narrows all three.

- **restrict_to(v, mask)**: Intersect v's type set with mask (non-convex narrowing).

- **given(v, mask)**: The types of all variables in the states in which that of v is in mask. It answers questions such
  as "is the stored value a number wherever the pointer does not point to the stack?".

## NumAbsDomain

**Files**: `src/crab/add_bottom.hpp`, `src/crab/finite_domain.hpp`

`NumAbsDomain = AddBottom<FiniteDomain>`, where `FiniteDomain` is the arithmetic of 32-bit and 64-bit registers on top of
`ZoneDomain`.

### Constraints

1. **Interval bounds**: `x ∈ [lo, hi]`
2. **Difference constraints**: `x - y ≤ k`
3. **Equality**: `x = y + k` (via bidirectional difference)

### Two Views of One Number

A register holds 64 bits. An instruction reads them as a signed or as an unsigned number, so each number has two fields,
`svalue` and `uvalue`. They are two names for the same bits: the unsigned number is the signed one if that is not
negative, and otherwise larger by 2^64.

```text
bits                 0 ........... 2^63-1   2^63 ............ 2^64-1
svalue               0 ........... 2^63-1   -2^63 ........... -1
uvalue               0 ........... 2^63-1   2^63 ............ 2^64-1
```

The zone therefore has a variable for the `svalue` only. What is known of the `uvalue` follows from it, or is translated
into it:

- `uvalue <= 9` says that `svalue` is between 0 and 9.
- `uvalue >= 2^64 - 9` says that `svalue` is between -9 and -1.
- `r1.uvalue < r2.uvalue` says that `r1.svalue < r2.svalue` if both numbers are known to be on one side of 2^63.
- `r1.uvalue = r2.uvalue` says that `r1.svalue = r2.svalue`.

One kind of fact does not translate. An unsigned interval that has numbers on both sides of 2^63 is not an interval of
signed numbers. The most common one comes from a check for zero: after `if r1 != 0`, the `uvalue` is between 1 and
2^64-1, while the `svalue` can be anything but 0, which is not an interval. `FiniteDomain` keeps such an interval beside
the zone, for as long as the number may be on both sides. If the program goes on to check that `r1` is not negative, the
zone learns that it is at least 1, and the interval is dropped.

What cannot be expressed at all is a relation between the unsigned views of two numbers when it is not known on which
side of 2^63 they are. `if r1 < r2` on two unknown numbers says nothing about the order of the signed ones. What remains
is that `r1` is not 2^64-1, and `r2` not 0.

### Results that Do Not Fit

An operation is first computed as if registers were unbounded. A sum of two signed numbers, for example, is between -2^64
and 2^64. If the result fits into the register, its relations to the operands hold. If it may not fit, they do not, as
the register then holds the result modulo 2^64. The interval is still of use as long as all of it wraps around in the
same way: `[2^63, 2^63 + 5]` becomes `[-2^63, -2^63 + 5]`. The result of a 32-bit operation is always between 0 and
2^32-1.

A sum, a difference and a negation have the same bits whichever way the operands are read. They are computed in both
views, because one may wrap around where the other does not, and the result is in both intervals. The other operations
are computed in the view in which they are defined, such as the unsigned one for `/` and the signed one for `s/`.

## ZoneDomain

**File**: `src/crab/zone_domain.hpp`

A zone abstract domain backed by a Split DBM. Provides a Variable-level interface over `splitdbm::SplitDBM`, maintaining Variable-to-VertId mappings and handling variable-pair relationships (upper/lower bounds as two separate edges via `Side`).

### Key Responsibilities

- Maps `Variable` to graph vertices (`VertId`) via `vert_map_` / `rev_map_`
- Translates linear expressions into difference constraints
- Delegates graph operations (closure, join, widen, meet) to `splitdbm::SplitDBM`
- Limits the number of stack cells that have relations

### Limit on Related Stack Cells

The graph is kept closed: a bound on a difference that follows from two others is an edge of its own. So variables that
are all equal to one variable are related to each other as well, and `n` of them have `n * (n - 1)` edges. The program
chooses `n`:

```asm
call 7                    ; an unknown number
r0 &= 127
*(u8 *)(r10 - 1) = r0
*(u8 *)(r10 - 2) = r0     ; ... and so on, for every byte of the stack
```

Each byte is a cell of its own, so filling a frame of 512 bytes would relate 512 variables to each other with a quarter
of a million edges. A join can do the same without any relation in its operands: if one branch stores 0 into
all these bytes and the other stores 1, then in both of them all the bytes are equal.

A state therefore holds relations of at most `ZoneDomain::MAX_RELATED_CELL_VARIABLES` (128) variables of stack cells.
After an operation that may have added relations (an assignment, a constraint, a join or a meet), the cells beyond the
limit lose their relations and keep their bounds. In the example, every byte is known to be between 0 and 127, but only
128 of them are known to be equal to `r0`.

- **Soundness.** Each relation is a constraint on the runs that a state describes. Without it the state describes the
  same runs and possibly more.
- **What stays precise.** Registers do not count towards the limit, and relations between them, such as the one between a
  packet pointer and the end of the packet, are never left out. What a program can lose is a relation of a value that it
  has spilled, if the stack holds 128 other numbers that have relations too.
- **Termination.** Widening the state of a loop head only removes edges from it. Leaving out more edges cannot keep the
  analysis of the loop from converging.

Loop counters, which exist with `--termination` only, are not limited.

## splitdbm::SplitDBM (Split Difference Bound Matrix)

**File**: `src/crab/splitdbm/split_dbm.hpp`

The actual Split DBM implementation: a sparse weighted graph with a potential function for efficient constraint propagation. Operates on vertices and sides (edge directions relative to vertex 0). Has no concept of Variable -- only `VertId` and `Side`.

### Representation

A DBM represents constraints of the form `x - y <= k`:

```text
         x       y       z
x   [    0,      3,      5  ]    // x - x <= 0, x - y <= 3, x - z <= 5
y   [   -2,      0,      2  ]    // y - x <= -2, y - y <= 0, y - z <= 2
z   [    inf,    inf,    0  ]    // z - x <= inf, z - y <= inf, z - z <= 0
```

### Split Representation

The name "Split" refers to the conceptual separation between interval constraints and difference constraints. While both kinds of constraints are physically stored in the DBM, the algorithms (transfer functions) work differently on each set. Importantly, the transfer functions ensure that the DBM does not contain explicit difference constraints that can be represented by intervals, since those would be redundant.

The matrix is stored as:
- **Potential function**: Maps each vertex to a value (enables fast satisfiability checks)
- **Difference graph**: Sparse graph of non-trivial constraints

This is more efficient than a full matrix for sparse constraint sets.

### Side Enum

Each vertex `v` has two bounds via edge direction relative to vertex 0:
- `Side::LEFT` (edge v->0): lower bound = -weight
- `Side::RIGHT` (edge 0->v): upper bound = weight

### AlignedPair

When performing binary operations (join, widen, meet), two `SplitDBM`s are aligned into a common vertex space via `AlignedPair`, which holds permutation vectors mapping each operand's vertices to aligned indices.

### Key Operations

```cpp
// Get/set bounds for a vertex on a given side
ExtendedNumber get_bound(VertId v, Side side) const;
void set_bound(VertId v, Side side, const Weight& bound_value);

// Add a difference constraint: dest - src <= k
bool add_difference_constraint(VertId src, VertId dest, const Weight& k);

// Static lattice operations on aligned pairs
static SplitDBM join(const AlignedPair& aligned);
static SplitDBM widen(const AlignedPair& aligned);
static optional<SplitDBM> meet(AlignedPair& aligned);
```

### Closure Algorithm

After adding constraints, compute the transitive closure:

```cpp
// Floyd-Warshall style
for k in variables:
    for i in variables:
        for j in variables:
            m[i][j] = min(m[i][j], m[i][k] + m[k][j])
```

### Weight Range

Closure and join compute the weight of a derived edge as a sum of stored weights, and a loop-free program can feed each sum into the next one (for example, a join turns the bound `B` of one operand into the relation `x - y <= B`, and closing the next comparison adds that relation to the same bound). The weights would double with every round until the checked 128-bit `Number` overflows. `derived_weight()` therefore keeps derived weights within `[-2^65, 2^65)`, the range of differences between 64-bit values: a wider edge is not stored, and a lower weight is stored as `-2^65`. Both only weaken the constraints, so this is sound for every variable.

The limit does lose constraints, however: a pointer offset is an integer that does not wrap, so a difference of two variables can exceed `2^65`, and the sum of a dropped edge and another one can be back within the limit. A zone is therefore **not always closed**, and it is not closed after widening either: a constraint between `x` and `y` may be implied only by a path through a third variable. `havoc()` of that variable then loses the constraint. That is sound for a state of the analysis, which only becomes weaker, but not for the right side of an inclusion test, which would then hold too often and end the iteration over a loop too early. `TypeToNumDomain::operator<=` has to ignore variables on the right side and uses `project_out()`, which first adds every edge that a path through the variable implies, with its exact weight.

## ArrayDomain

**File**: `src/crab/array_domain.hpp`

The layout of the stack. [Memory model](memory-model.md#stack-memory) describes the stack itself. The domain keeps

- the **numeric bytes**, a set of bytes that certainly hold numbers, and
- the **cells** that are tracked, each a range of bytes that is read or written as one value.

It does not keep the values. A cell is a location like a register, so its type and its fields are in `TypeToNumDomain`,
and a spill is the same operation as a register move: `state.assign(cell, reg)`.

| Operation | Effect |
|-----------|--------|
| `load(state, target, addr, width, is_num)` | Assign the value of those bytes to `target` |
| `store(state, addr, width, is_num)` | Forget what the write may replace, and return the cell to assign the new value to, if the address is known |
| `store_numbers(state, addr, width, surely)` | A helper writes numbers there, or may write them |
| `havoc(state, addr, width)` | The bytes may hold anything |

**Every cell that the state knows something of is in the set of cells.** A write relies on this to forget what it
replaces. Which cells are in the set says nothing else, so join takes the union.

### Overlapping cells

The program may access the stack with any width at any offset, so a cell may cover a part of another one. A write forgets every cell that shares a byte with it. If such a cell held a constant, its bytes are known,
and those that are not written become cells of their own. In the same way, a load that matches no cell yields a constant
if all its bytes are known from other cells.

## Domain Composition

### Join Example

When joining two domains at a merge point:

```cpp
EbpfDomain join(EbpfDomain a, EbpfDomain b) {
    EbpfDomain result;
    
    // Type domain: a register may have the types that it has in either state
    for (r in registers) {
        result.set_types(r, a.get_types(r) | b.get_types(r));
    }

    // Numeric domain: join constraints
    // (the bounds of a field are kept if only one state has its type)
    result.num = a.num | b.num;
    
    // Array domain: join cells
    result.stack = a.stack | b.stack;
    
    return result;
}
```

### Widening Example

At loop heads, prevent infinite ascending chains:

```cpp
ZoneDomain widen(ZoneDomain old, ZoneDomain new) {
    ZoneDomain result;
    
    for each constraint (x - y <= k) in new:
        if (old has x - y <= k' where k' < k) {
            // Constraint got weaker - jump to infinity
            // (don't add constraint)
        } else {
            // Constraint stable - keep it
            result.add(x - y <= k);
        }
    
    return result;
}
```

## Performance Considerations

### Variable Packing

Registers pack multiple variables (illustrative subset):

```cpp
struct RegPack {
    Var svalue;           // Signed value of a number
    Var uvalue;           // Unsigned value of the same number: not a variable of the zone
    Var ctx_offset;       // CTX offset
    Var stack_offset;     // Stack offset
    Var packet_offset;    // Packet offset
    Var shared_offset;    // Shared offset
    Var map_fd;           // Map FD
    // ... additional fields for socket, BTF, alloc_mem, sizes
};
```

> See [instruction-semantics.md](instruction-semantics.md#register-model) for the complete RegPack definition.

`reg_pack(location)` gives these variables for a register, a stack cell or a saved register.

### Sparse Representation

The `splitdbm::SplitDBM` uses sparse graph representation:
- Only non-trivial constraints stored
- Lazy closure computation
- Incremental updates where possible

### Type-Guided Havocking

When types are known, irrelevant variables are discarded:
- Reduces DBM size
- Speeds up closure computation
- Improves precision of remaining constraints
