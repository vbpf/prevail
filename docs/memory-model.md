# Memory Model

This document describes how Prevail models memory. [Type system](type-system.md) describes how it tells the regions
apart, and lists what an access to each of them requires.

**Files**: `src/crab/ebpf_transformer.cpp` (what an access does), `src/crab/ebpf_checker.cpp` (what it must satisfy),
`src/crab/array_domain.hpp` (the stack)

## Memory Regions

| Region | Type | Reached through | Contents |
|--------|------|-----------------|----------|
| Stack | `T_STACK` | `r10` | tracked |
| Context | `T_CTX` | `r1` at entry | known to be packet pointers or numbers, by field |
| Packet | `T_PACKET` | fields of the context | unknown numbers |
| Map values and other shared memory | `T_SHARED` | helpers, addresses of global variables | unknown numbers |
| Socket | `T_SOCKET` | helpers | unknown numbers |
| Memory allocated by a helper | `T_ALLOC_MEM` | helpers | unknown numbers |

A pointer is a type and an offset into its region. The offset is a variable of the numeric domain, so it may be an
interval, or related to other variables.

## Stack Memory

### Stack Layout

Stack offsets are absolute. They count from the lowest byte of the whole stack, and the stack grows down. With the
default sizes (`subprogram_stack_size` = 512, `max_call_stack_frames` = 8) the stack has 4096 bytes:

```text
4096 ┬───────────────────────────────────┐ ◄── r10 of the entry function
     │  frame of the entry function      │
3584 ├───────────────────────────────────┤ ◄── r10 of a function that it calls
     │  frame of that function           │
3072 ├───────────────────────────────────┤
     │  ...                              │
   0 └───────────────────────────────────┘
```

So `*(u64 *)(r10 - 8)` in the entry function is `s[4088...4095]`.

The total is the stack of one program. A tail call replaces only the frame that makes it, so the frames of
its callers stay on the stack under the target program, once for each call of a chain of tail calls. A tail
call is therefore allowed only where those frames hold less than 256 bytes: a chain of at most 33 tail calls
then uses less than 33 × 256 bytes more than the total above. With the default frame size that means the
entry function only.

### Call Frames

Every function runs in a frame of its own, and the layout above is bookkeeping, not a claim about the
machine. All frames share one axis of offsets so that one array can hold their contents, and a local call
moves `r10` down that axis by `subprogram_stack_size`. Where a runtime really puts a callee's frame relative
to its caller's is its own choice: back to back at some pitch in an interpreter, or a native frame per
function with a return address in between. Nothing may therefore depend on the distance between two frames.

A stack pointer records the frame it points into: `stack_frame_top` is the `stack_offset` of the top of that
frame, the value `r10` has in the function that owns it. It is set from `r10`, kept by copies, spills and
arithmetic, and it is what bounds the pointer:

- An access must lie within the frame the pointer was derived from, `[stack_frame_top - subprogram_stack_size,
  stack_frame_top)`. A callee may use a pointer its caller passed, within the caller's frame. It may not
  reach the bytes above its own `r10`, which the offsets alone would place in the caller's frame, nor below
  the bottom of the frame a passed pointer points into.
- Arithmetic may move a pointer out of its frame and back. It never makes it a pointer into another frame.
- Two stack pointers are compared or subtracted only if they point into the same frame.
- A frame ends when its function returns. Every register and stack slot that may hold a pointer into it is
  forgotten then, since the next callee is given a frame at the same offsets.

### What is tracked

`ArrayDomain` keeps two things about the stack:

- **Cells**: a range of bytes that was written as one value, with a type and the variables of that type, like a
  register. A pointer that is spilled to the stack is a pointer again when it is loaded.
- **Numeric bytes**: the set of bytes that are known to hold numbers. The log prints it as `Stack: Numbers -> {...}`.

A store with a known offset and width replaces the cells that it overlaps. A load of exactly the bytes of a cell gives
its value. A load of other bytes gives a number if all of them are numeric, with a value that is known only in simple
cases, and otherwise a register that the program may not use. The latter covers bytes that were never written and parts
of a pointer. Either way the bytes are a cell from then on, if the offset is known and they could hold a value: the next
load of them gives the same one.

A store at an offset that is not known may have changed any byte that it could reach, so what was known about those
bytes is forgotten.

### Stack Access Validation

An access must lie within the call frame that the pointer was derived from (see [Call Frames](#call-frames)):
`[stack_frame_top - subprogram_stack_size, stack_frame_top)`. A function may therefore use the frames of its callers,
through a pointer that they passed to it, but it reaches no memory above its own `r10`, and none below its own frame. An
access that is not in the stack at all, between the end of the frame of the current function (`r10.stack_offset -
subprogram_stack_size`) and `total_stack_size`, is reported as that. A read by a helper must also find only numeric bytes, and so must a load whose base is not `r10`, unless
it reads exactly a value that the program has stored there, which may be a pointer. `Stack content is not numeric` is the
message otherwise.

## Context Memory

The context is the structure that the program gets in `r1`. The program type determines its layout, in
`EbpfProgramType` (`src/spec/type_descriptors.hpp`):

- `ctx_descriptor` gives its size, and the offsets of the fields that hold `data`, `data_end` and `data_meta`.
- `ctx_layout`, if there is one, lists the fields: the offset and span of each, whether it may be read or written, and
  with which widths.
- `ctx_writable` says whether the program may store into it at all.

### Context Access

A load of a whole pointer field gives a packet pointer: `data` has `packet_offset` 0, `data_end` has the offset
`packet_size`, and `data_meta` the offset `data_meta_offset`. A load of a part of such a field gives a register that the
program may not use, since it holds bytes of an address. Any other load gives a number that is limited only by its
width.

### Context Bounds

An access must lie in `[0, size)`, and a store must not touch a pointer field. That is not enough where the runtime
rewrites context accesses, as Linux does: what runs is then an access to whatever is behind the field that the offset
names. There the access must also

- have an offset and a width that are known,
- match a field of `ctx_layout`, with a width that the field allows, and
- use the context alone as its base. The same instruction cannot access the context on one path and other memory on
  another, because it is rewritten once.

A platform whose contexts are plain memory says so with `runs_ctx_access_as_written`.

A helper that takes the context needs it unmodified, with `ctx_offset` 0.

## Packet Memory

### Safe Packet Access

`packet_size` is the length of the packet, `data_end - data`. Nothing is known about it at first except that it is not
negative. A comparison with `data_end` is what gives it a bound:

```c
if (data + 14 > data_end)
    return XDP_DROP;
// here packet_size >= 14, so bytes 0 to 13 can be accessed
struct ethhdr* eth = data;
```

An access must lie between `meta_offset` (0, or below it if the program type has a `data_meta` field) and
`packet_size`. A store also needs a program type that may write the packet (`packet_writable`).

A helper that may move or resize the packet, such as `bpf_xdp_adjust_head`, ends the life of all packet pointers. The
program has to load them from the context again.

## Shared Memory

An access through a `T_SHARED` pointer must lie in `[0, shared_region_size)`. The pointer must have been
[checked for null](type-system.md#null), and `shared_access` must allow the access: the values of a map may be read-only or write-only for the program.

### Map Lookup

`bpf_map_lookup_elem` returns null, which is the number 0, or a `T_SHARED` pointer with `shared_offset` 0 and the value
size of the map as `shared_region_size`. A comparison with 0 tells the two apart:

```text
call 1             ; r0.type in {number, shared}, r0.svalue=0, r0.shared_region_size=4
if r0 == 0 goto <out>
                   ; r0.type=shared, r0.shared_region_size=4
r1 = *(u32 *)(r0 + 0)
```

## Pointer Arithmetic

| Operation | Result |
|-----------|--------|
| context, stack, packet or shared pointer ± number | a pointer into the same region, with the offset changed by the number |
| number + pointer | the same |
| pointer - pointer, into the same one of context, stack and packet | a number |
| anything else | refused |

There are no bounds on the result here. They are checked where the pointer is used.

A pointer that may still be null (a map lookup result before its null check) may be moved, but the
result is of no use until the original is checked: `NULL + K` is the number `K`, which cannot be dereferenced,
and comparing it to 0 does not rule it out.

## Memory Aliasing

Prevail assumes that regions of different types do not overlap. A store to the packet or to a map value therefore does
not change what is known about the stack. It also need not track which map values may be the same, since it keeps
nothing about the contents of any memory but the stack.

### Comparing pointers

"No aliasing" says that two regions do not overlap. It does not say where they lie, so a comparison of two
pointers narrows the state only when both point into the same singleton region (the context, the packet or
one frame of the stack), where pointers are equal and ordered as their offsets are. Every other comparison keeps both branches:

- Two pointers into map values (or allocated memory, sockets or kernel objects) may point into different
  objects. Equal offsets are then different addresses, and unequal offsets may be one address: the elements of
  an array map lie back to back, so one past the end of an element is the start of the next.
- Two map descriptors do not tell maps apart. The result of a lookup in a map of maps carries the descriptor of
  the inner-map template, whichever map the slot holds.

Even within one singleton region, the offsets decide a comparison only while both pointers lie within the
region or one past its end. An offset is an unbounded integer, but the address is the base plus the offset
modulo 2^64. A region does not wrap around the address space and does not contain address zero, so inside
it larger offsets are higher addresses. Outside it they need not be: `r10 + 2^63 + 2^63` is `r10` again at
an offset 2^64 away, and `r10 + 2^62` is below `r10` wherever the stack lies high enough. The same holds for
a pointer compared with zero: a pointer that was not null when the program got it is known to be nonzero only while it
lies within its region, since `r1 + -r1` is zero. And a pointer into the context or the packet may be
[null](type-system.md#null) from the start, so such a comparison keeps both branches.

For an unprivileged program the checker refuses a comparison of a pointer outside these bounds. A privileged
program may make it, and then both branches are kept.
