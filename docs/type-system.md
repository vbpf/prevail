# Type System

The analysis tracks, for every register and stack cell, which kinds of value it may hold. This is what tells a
pointer from a number, and what decides which region an access is checked against.

**Files**: `src/crab/type_encoding.hpp`, `src/crab/type_domain.hpp`, `src/crab/type_to_num.hpp`,
`src/crab/region_semantics.hpp`

## Types

| Type | Printed as | A register of this type holds |
|------|------------|-------------------------------|
| `T_UNINIT` | `uninit` | nothing that the program may read |
| `T_NUM` | `number` | a number. Null is the number 0 |
| `T_CTX` | `ctx` | a pointer into the context |
| `T_STACK` | `stack` | a pointer into the stack |
| `T_PACKET` | `packet` | a pointer into the packet |
| `T_SHARED` | `shared` | a pointer into a map value, or other memory that is visible outside the program |
| `T_MAP` | `map_fd` | a map, as the argument of a helper. It cannot be dereferenced |
| `T_MAP_PROGRAMS` | `map_fd_programs` | a map of programs, for a tail call |
| `T_SOCK_COMMON` | `sock_common` | a pointer to a socket that may be less than a full one, such as one that waits for a connection to close |
| `T_SOCK` | `sock` | a pointer to a full socket |
| `T_TCP_SOCK` | `tcp_sock` | a pointer to what is specific to TCP in a socket |
| `T_BTF_ID` | `btf_id` | a pointer to a kernel object that BTF describes |
| `T_ALLOC_MEM` | `alloc_mem` | a pointer to memory that a helper allocated, such as a ring buffer record |
| `T_FUNC` | `func` | the address of a function of the program |

A pointer to a map value is `T_SHARED`. `T_MAP` is the map itself, not its value.

The three types of sockets differ in the structure that the program sees. For Linux it is a `struct bpf_sock` for the
first two, without the fields from `type` to `priority` for the first, and a `struct bpf_tcp_sock` for the third. They
say nothing about which socket it is: `bpf_tcp_sock(sk)` returns `sk` itself, as another type. A helper that takes a
socket takes any of the three. Messages call them `socket` together.

## Sets of types

Where paths meet, a register may hold different kinds of value. The analysis does not give up on its type then: it
keeps the exact set of types that the register may have (`TypeSet`).

- **Join** is the union of the sets, **meet** is the intersection, and one state is below another if its sets are
  subsets.
- The set of all types says nothing about a register. The empty set means that the state is unreachable.
- `r1.type in {ctx, stack}` is how a set of more than one type is printed.

`TypeDomain` also records which registers and cells must have the same type, whatever that type is. After `r2 = r1`, a
test that shows `r1` to be a number shows it of `r2` as well.

## Fields

What the numeric domain tracks about a value depends on its type. Each type has its own fields, and a field of a register
or stack cell is a variable of the numeric domain, such as `r1.packet_offset`:

| Type | Fields |
|------|--------|
| `T_NUM` | `svalue`, `uvalue`: the number as a signed and as an unsigned one |
| `T_CTX` | `ctx_offset` |
| `T_STACK` | `stack_offset`, `stack_numeric_size`, `stack_frame_top` |
| `T_PACKET` | `packet_offset` |
| `T_SHARED` | `shared_offset`, `shared_region_size`, `shared_access` |
| `T_MAP` | `map_fd` |
| `T_MAP_PROGRAMS` | `map_fd_programs` |
| `T_SOCK_COMMON` | `sock_common_offset` |
| `T_SOCK` | `sock_offset` |
| `T_TCP_SOCK` | `tcp_sock_offset` |
| `T_BTF_ID` | `btf_id_offset` |
| `T_ALLOC_MEM` | `alloc_mem_offset`, `alloc_mem_size` |
| `T_FUNC` | `func_offset` |

No variable holds the address of a pointer. The program cannot learn it, and what the program may do with a pointer
depends on the type and the offset alone.

`func_offset` is the label of the first instruction of the function, not its address.

**A field means something only in the states where the value has its type.** For a register that is a number or a
packet pointer, `svalue` describes the numbers and `packet_offset` the pointers, and neither says anything about the
other. [Abstract domains](abstract-domains.md#typetonumdomain-the-values-of-a-program) describes the two rules that follow, and the
operations that keep them.

## Null

Null is the number 0, and a pointer that may be null is a register with two types: a number that is 0, or a pointer.

```text
call 1             ; bpf_map_lookup_elem, in a map whose values have 4 bytes
                   ; r0.type in {number, shared}, r0.svalue=0, r0.uvalue=0, r0.shared_offset=0, r0.shared_region_size=4
if r0 == 0 goto <out>
                   ; r0.type=shared, r0.shared_offset=0, r0.shared_region_size=4
```

Everything else follows from the rules for sets of types and for fields:

- **A null check** is a comparison with zero. The number 0 fails `r0 != 0` and a pointer fails `r0 == 0`, so each branch
  keeps one of the types. On the null branch the register is the number 0, which the program may return or store
  like any other.
- **A copy** has the same type as the original, so checking one checks the other, in a register or on the stack. The
  results of two calls are checked one by one.
- **An access** checks every type that the register may have, and a number cannot be dereferenced. So an access before
  the null check is refused, with the message `Possible null access`.
- **Arithmetic** moves both alternatives. After `r0 += 8` the register is the number 8 or a pointer at offset 8. A
  comparison with zero no longer tells them apart, so an access is refused until the pointer is moved back and
  checked, or until the original is checked.
- **A pointer that the program sets to zero** on some path is the same thing: the join of 0 and a pointer is a pointer that
  may be null. The join, or widening, with any other number is not, and no null check makes it a pointer.
- **A null check through another register** is not understood. After `if (p) ok = 1; if (ok) x = *p;` the access is
  refused, because nothing relates the number in `ok` to the type of `p`.

A pointer type alone means that the pointer is not null, with one exception. A pointer into the context or the packet
may be null: a runtime may start a program without a context, and Linux gives an `sk_msg` program a null packet. No
access depends on it. A runtime does not start a program without a context if the program accesses it, and a null
packet is empty. So these pointers need no null check, and a comparison with zero says nothing of them: the
code on both branches is checked.

## What each type allows

These are the assertions of `src/ir/syntax.hpp`, generated by `src/ir/assertions.cpp` and checked by
`src/crab/ebpf_checker.cpp`. For a register that may have several types, each one is checked, and all of them must pass.

**Access** (`ValidAccess`):

| Type | A load or store must |
|------|----------------------|
| `T_STACK` | lie in the frame of the function or of its callers; a load that is not through `r10` needs bytes known to be numbers |
| `T_CTX` | lie in the context, be one that the layout of the program type admits, and store only if the context is writable |
| `T_PACKET` | lie between `meta_offset` and `packet_size`, and store only if the program type may write the packet |
| `T_SHARED` | lie within `shared_region_size`, and do only what `shared_access` allows |
| `T_SOCK_COMMON`, `T_SOCK`, `T_TCP_SOCK` | be a load that the layout of this kind of socket admits |
| `T_ALLOC_MEM` | lie within `alloc_mem_size` |
| any other, including a number and so null | is refused |

**Store** (`ValidStore`): only a number may be stored outside the stack, so that no address leaves the program. A
privileged program is exempt.

**Arithmetic** (`Addable`): a number may be added to a pointer into the context, the stack, the packet or
shared memory. Two pointers cannot be added.

**Subtraction** (`Comparable`): from a pointer, the program may subtract a number, or a pointer into the same one of
context, stack and packet.

**Comparison** (`Comparable`): two registers must be numbers, or pointers into the same one of context, stack and
packet. A pointer may also be compared with zero, which is a null check. Any other number would be compared with an
address. A signed or a 32-bit comparison takes numbers only, since its outcome for a pointer depends on where the region
lies. [Memory model](memory-model.md#comparing-pointers) says what the analysis learns from a comparison. A privileged
program is exempt.

**Other arithmetic**: numbers only.

**Helper arguments** (`TypeConstraint`): the type must be in the group that the prototype of the helper names. The
groups are listed in `TypeGroup` in `src/crab/type_encoding.hpp`. An argument that may be null is refused unless the
prototype admits null.

## Examples

A pointer keeps its type through the stack:

```text
*(u64 *)(r10 - 8) = r1       ; r1.type=ctx, so s[4088...4095].type=ctx
r2 = *(u64 *)(r10 - 8)       ; r2.type=ctx
```

A number is no pointer:

```text
r1 = 42                      ; r1.type=number, r1.svalue=42, r1.uvalue=42
r2 = *(u64 *)(r1 + 0)        ; Invalid type (r1.type in {ctx, stack, packet, shared, socket, alloc_mem})
```
