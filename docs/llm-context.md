# LLM Context Document for Prevail eBPF Verifier

This document provides the context needed for an LLM to accurately diagnose eBPF verification failures when given a Prevail log output.

## 1. Overview

**Prevail** is a static verifier for eBPF programs that uses **abstract interpretation** to prove memory safety, type safety, and (optionally) termination without executing the code. Unlike the Linux kernel verifier that simulates execution, Prevail computes **invariants**—logical statements that hold at every program point regardless of input values.

### What Prevail Verifies

1. **Memory safety**: All reads/writes stay within valid memory regions (stack, packet, context, shared/map memory)
2. **Type safety**: Registers contain the expected types (numbers, pointers to specific regions)
3. **Pointer arithmetic**: Only numbers can be added to pointers; only compatible pointers can be subtracted
4. **Division safety**: Divisors are never zero (unless explicitly allowed)
5. **Helper function contracts**: Arguments match the expected types and bounds
6. **Termination** (optional): Loops have bounded iteration counts

### How Verification Works

1. **Parse** the eBPF program into a control-flow graph (CFG)
2. **Initialize** abstract state at entry (context pointer in r1, stack pointer in r10)
3. **Iterate** to a fixpoint using widening/narrowing to handle loops
4. **Check assertions** at each program point (memory access, type constraints, etc.)
5. **Report errors** when an assertion cannot be proven to hold

---

## 2. Understanding Verification Logs

Prevail logs show the abstract state at each program point. Here's how to interpret them.

### 2.1 Log Structure

When running `./bin/prevail <file> <section> -v`, the verbose output shows:

```text
Pre-invariant : [
    <register types>][
    <numeric constraints>]
Stack: Numbers -> {<byte ranges>}
<pc>:<instruction>
Post-invariant : [
    <register types>][
    <numeric constraints>]
Stack: Numbers -> {<byte ranges>}
```

On verification failure, you'll see:

```text
Verification error:
<Pre-invariant at failing instruction>
<pc>: <error message>
```

- **Pre-invariant**: The abstract state *before* executing the instruction
- **pc**: Program counter (instruction number within the section)
- **instruction**: The eBPF instruction in human-readable form
- **Post-invariant**: The abstract state *after* executing the instruction

### 2.2 Register State Format

Each register has multiple abstract properties:

| Property | Meaning |
|----------|---------|
| `r<N>.type` | Type, or a set of types such as `r1.type in {number, packet}`. Section 3 lists them. A register without a type may not be used |
| `r<N>.svalue` | Signed value or interval `[min, max]`, if the register is a number. It says nothing about a pointer |
| `r<N>.uvalue` | Unsigned value or interval `[min, max]`, if the register is a number. It says nothing about a pointer |
| `r<N>.ctx_offset` | Offset within context struct (if type=ctx) |
| `r<N>.stack_offset` | Offset within stack (if type=stack) |
| `r<N>.packet_offset` | Offset within packet (if type=packet) |
| `r<N>.shared_offset` | Offset within shared memory (if type=shared) |
| `r<N>.shared_region_size` | Size of the shared region (for bounds checking) |
| `r<N>.shared_access` | What the program may do with the shared region: -1 read-only, 0 read-write (not shown), 1 write-only |
| `r<N>.stack_numeric_size` | Number of contiguous numeric bytes at stack location |
| `r<N>.stack_frame_top` | Top of the call frame a stack pointer points into (the `r10.stack_offset` of the function that owns it) |
| `r<N>.map_fd` | Map file descriptor value (if type=map_fd) |

**Interval notation**: `[min, max]` means the value is constrained to that range.

**Null** is the number 0. A pointer that may be null has two types and the value 0: `r0.type in {number, shared}, r0.svalue=0, r0.uvalue=0`. After a null check it is `r0.type=shared`.

**Relational constraints** relate two variables:

| Form | Meaning |
|------|---------|
| `r2.svalue=r1.svalue` | The two are equal. Only one of them is given an interval, which holds for both. |
| `r2.svalue=r1.svalue+4` | The first exceeds the second by exactly 4. |
| `r1.packet_offset-packet_size<=-4` | The first is at least 4 below the second. `x-y<=0` means `x <= y`; it does not say that they are equal. |

### 2.3 Stack State Format

Stack memory is tracked separately:

| Property | Meaning |
|----------|---------|
| `s[N...M].type` | Type of bytes N through M |
| `s[N...M].svalue` | Signed value stored at those bytes |
| `s[N...M].uvalue` | Unsigned value stored at those bytes |
| `s[N].ctx_offset` | If a pointer is stored, its ctx_offset |
| `s[N].packet_offset` | If a pointer is stored, its packet_offset |

**Stack Numbers summary**: The line `Stack: Numbers -> {[A...B], [C...D]}` shows which byte ranges are known to contain numeric (non-pointer) data. Empty `{}` means no stack bytes are proven numeric.

Stack offsets `N` in `s[N]` / `s[N...M]` are absolute byte offsets within the total eBPF stack (`0..total_stack_size-1`). For a given program point, the active stack frame is the interval `[r10.stack_offset-subprogram_stack_size, r10.stack_offset)`.

### 2.4 Global State Variables

| Variable | Meaning |
|----------|---------|
| `meta_offset` | Offset of packet metadata (negative = before data pointer) |
| `packet_size` | Packet size constraint |
| `pc[N]` | Loop counter for basic block N (used in termination checking) |

### 2.5 Error Message Format

Errors follow this pattern:

```text
<pc>: <reason> (<assertion>)
```

Where:
- **pc**: The program counter (or `pc:target` for conditional jumps)
- **reason**: Human-readable explanation of the failure
- **assertion**: The formal assertion that failed

**Example errors**:

```text
0: Invalid type (r3.type in {number, ctx, stack, packet, shared})
1: Upper bound must be at most packet_size (valid_access(r1.offset, width=8) for write)
0 (counter): Loop counter is too large (max_loop_iterations) (pc[0] <= 100000)
```

---

## 3. Glossary of Log Terms

### Types

| Term | Description |
|------|-------------|
| `number` | A scalar integer (not a pointer). Null is the number 0 |
| `ctx` | Pointer to program context structure (e.g., `xdp_md`, `sk_buff`) |
| `stack` | Pointer to stack memory |
| `packet` | Pointer to packet data |
| `shared` | Pointer to shared memory (e.g., map values) |
| `map_fd` | Map file descriptor (not directly dereferenceable) |
| `map_fd_programs` | Program array map FD |
| `socket` | Pointer to a socket structure |
| `btf_id` | Pointer to a kernel object that BTF describes |
| `alloc_mem` | Pointer to memory that a helper allocated, such as a ring buffer record |
| `func` | Address of a function of the program |

### Type Groups

| Group | Members |
|-------|---------|
| `pointer` | ctx, stack, packet, shared |
| `singleton_ptr` | Pointers to unique memory regions (ctx, stack, packet) |
| `mem` | packet, stack, shared (memory that can be read/written) |
| `mem_or_num` | number, stack, packet, shared |
| `stack_or_shared` | stack, shared (memory arguments of helpers that may reallocate the packet) |
| `stack_or_shared_or_num` | number, stack, shared |
| `plain_mem` | stack, packet, shared, alloc_mem (base of an atomic where the runtime lowers context accesses) |
| `ptr_or_num` | number, ctx, stack, packet, shared (excluding map FD types) |

### Common Assertions

| Assertion | What It Checks |
|-----------|----------------|
| `valid_access(reg.offset, width=N) for read/write` | Memory access is within bounds |
| `r<N>.type in {types}` | Register has one of the listed types |
| `r<N>.type == number` | Register is a number (not a pointer) |
| `r<N> != 0` | Divisor is non-zero |
| `r0.value in [min, max]` | Returned value is one the program type may return |
| `pc[N] <= 100000` | Loop counter is within limit |
| `within(reg:key_size(map))` | Map key access is valid |

### Access Bounds Messages

| Message | Meaning |
|---------|---------|
| `Lower bound must be at least 0` | Offset is negative when it shouldn't be |
| `Upper bound must be at most X` | Access extends past end of region |
| `Lower bound must be at least meta_offset` | Packet access before metadata start |
| `Lower bound must be at least r10.stack_offset - subprogram_stack_size` | Stack underflow |
| `Lower bound must be at least r<N>.stack_frame_top - subprogram_stack_size` | Access through a stack pointer starts below the call frame the pointer points into |
| `Upper bound must be at most r<N>.stack_frame_top` | Access through a stack pointer extends above the call frame the pointer points into (e.g. `r10 + 8` in a subprogram) |
| `Cannot subtract pointers to different stack frames` | Stack pointers into different call frames are subtracted or compared |
| `Stack content is not numeric` | Reading non-numeric data from stack |
| `Possible null access` | Pointer might be NULL |
| `Possible null argument` | Pointer passed to a helper might be NULL |
| `Possible null pointer` | Context pointer that a helper or a legacy packet load (`skb[...]`) needs might be NULL |
| `Nonzero context offset` | Context pointer was modified before passing to helper |
| `Same instruction cannot be used with base pointers of types {...}` | A load or store has the context (or a socket) as its base on one path or call site and another region on another |

---

## 4. Common Failure Patterns

### 4.1 Uninitialized Register Use

**Symptom**: `Invalid type (r<N>.type in {number, ctx, stack, packet, shared})`, and no type for `r<N>` in the pre-invariant

**Cause**: Using a register before it has been assigned a value. This includes `r1` to `r5` after a call, which a call destroys, and a register loaded from stack bytes that were not written.

**Example**:

```text
Pre-invariant:[r0.type=number, r0.svalue=1]
   0: r0 += r3
Error: 0: Invalid type (r3.type in {number, ctx, stack, packet, shared})
```

**Fix**: Initialize the register before use, or ensure it's passed as a parameter.

---

### 4.2 Unbounded Packet Access

**Symptom**: `Upper bound must be at most packet_size (valid_access(r<N>.offset, width=W) for read/write)`

**Cause**: Reading/writing packet data without first checking the bounds.

**Example**:

```text
Pre-invariant:[packet_size=[0, 65534], r1.type=packet, r1.packet_offset=0]
   0: r4 = *(u64 *)(r1 + 0)
Error: 0: Upper bound must be at most packet_size
```

**Fix**: Add a bounds check before the access:

```c
if (data + sizeof(__u64) > data_end) return XDP_DROP;
```

---

### 4.3 Stack Out-of-Bounds Access

**Symptom**: `Lower bound must be at least r10.stack_offset - subprogram_stack_size`

**Cause**: Accessing stack memory beyond the allocated frame.

**Example**:

```text
Pre-invariant:[r10.type=stack, r10.stack_offset=1024]
   0: *(u8 *)(r10 - 513) = 0
Error: 0: Lower bound must be at least r10.stack_offset - subprogram_stack_size
```

**Fix**: Keep stack accesses within -subprogram_stack_size to -1 of r10, or reduce local variable size.

---

### 4.4 Null Pointer After Map Lookup

**Symptom**: `Possible null access (r<N>.type in {ctx, stack, packet, shared, socket, alloc_mem})` at a load or store, or `Possible null argument (r<N>.type ...)` at a call

**Cause**: Using a map lookup result without checking for NULL.

**Red Flags**: `r<N>.type in {number, shared}` with `r<N>.svalue=0`.

**Example**:

```c
value = bpf_map_lookup_elem(&my_map, &key);
*value = 42;  // Error: value might be NULL
```

**Fix**: Check the return value:

```c
value = bpf_map_lookup_elem(&my_map, &key);
if (value) {
    *value = 42;
}
```

---

### 4.5 Type Mismatch (Number as Pointer)

**Symptom**: `Invalid type (r<N>.type in {ctx, stack, packet, shared, socket, alloc_mem})` at a load or store, or `Only pointers can be dereferenced (valid_access(...))` for an argument of a helper

**Cause**: Trying to dereference a register that contains a number instead of a pointer.

**Example**:

```text
Pre-invariant:[r1.type=number, r1.svalue=42]
   0: r2 = *(u64 *)(r1 + 0)
Error: 0: Invalid type (r1.type in {ctx, stack, packet, shared, socket, alloc_mem})
```

**Fix**: Ensure the register contains a valid pointer type before dereferencing.

---

### 4.6 Type Mismatch

**Symptom**: Type mismatch errors such as `Only numbers can be added to pointers`, `Only pointers can be dereferenced`, or `Invalid type (rN.type == ...)`.

**Cause**: Using a register with the wrong abstract type for a given operation—for example, adding a pointer to a pointer, dereferencing a number, passing a scalar where a pointer is expected, or using the wrong pointer subtype (e.g., `map_fd` where `map_fd_programs` is required for `bpf_tail_call`).

**Fix**: Check the pre-invariant types of all registers involved in the failing instruction and ensure they match the verifier's expectations (e.g., addends are numbers, dereferenced values are pointers, helper arguments have the required pointer/number types).

---

### 4.7 Infinite Loop / Termination Failure

**Symptom**: `Loop counter is too large (max_loop_iterations) (pc[N] <= 100000)`

**Cause**: The verifier cannot prove the loop terminates within the iteration limit.

**Example**:

```text
Pre-invariant:[]
   0: r0 = 0
   1: if r0 < 1 goto <start>
Error: 0 (counter): Loop counter is too large (max_loop_iterations) (pc[0] <= 100000)
```

**Causes**:
- No increment to the loop variable
- Infinite loop by design (always branches back)
- Bound check uses wrong comparison (e.g., `!=` instead of `<`)

**Fix**: Ensure loop has a clear termination condition with a bounded counter.

---

### 4.8 Division by Zero

**Symptom**: `Possible division by zero (r<N> != 0)`

**Cause**: The divisor register might be zero.

**Fix**: Add an explicit check before division:

```c
if (divisor != 0) {
    result = dividend / divisor;
}
```

---

### 4.9 Map Key/Value Size Mismatch

**Symptom**: `Illegal map update with a non-numerical value` or `Map key size is not singleton`

**Cause**: The pointer passed to map helper doesn't point to enough numeric bytes, or the key/value size doesn't match the map definition.

**Variant - Pointer Exposure**: If a pointer was stored to the stack bytes that are used as a map key or value, those bytes are missing from `Stack: Numbers -> {...}`, and the code is attempting to store a pointer into a map. This is a security violation—maps can only store numeric data.

**Fix**: Ensure the stack buffer used for key/value is properly sized and initialized with numeric data. Never store pointers in maps.

---

### 4.10 Context Field Bounds Violation

**Symptom**: `Upper bound must be at most <size>` for context access, `Invalid context access`, `Context is read-only`, `Cannot write to context pointer field`, `Context access offset must be precise`, or `Nonzero context offset (r<N>.ctx_offset == 0)`

**Cause**: Reading past the end of the context structure, an access that no field of it allows (between fields, too wide, or a store to a read-only field), or passing a modified context pointer to a helper that requires the original.

**Example**: The XDP context is 24 bytes, accessing at offset 24 fails. Or adding an offset to the context pointer before passing it to a helper like `bpf_sock_map_update`.

**Fix**: Only access defined fields within the context structure. Pass unmodified context pointers to helpers that require `ctx_offset == 0`.

---

### 4.11 Lost Correlations in Computed Branches (Verifier Limitation)

**Symptom**: Access fails bounds check (e.g., `Upper bound must be at most packet_size`) even though a branch condition *should* guarantee safety.

**Red Flags**:
- Branch condition uses a register with a narrow computed range (e.g., `r3.svalue=[-22, 0]`)
- The offset register has a wide range that wasn't narrowed by the branch (e.g., `r4.packet_offset=[14, 74]`)
- Code appears to have a bounds check, but via an intermediate variable rather than direct pointer comparison

**Cause**: The verifier's abstract domain (difference-bound matrices) cannot track implications through intermediate computations. If code computes `r3 = (ptr + N) - data_end`, then `r3 <= 0` *implies* the access is safe—but this implication is not propagated back to narrow the pointer's offset range.

If the intermediate variable is a constant on each path, such as an error code (`r4 = 0` or `r4 = -22`), and is later compared with a constant, the verifier keeps the paths apart until then. This does not help if the variable is set before a loop and tested inside it, if it is compared with another register, or if there are more than 16 combinations (`--max-split-states`).

**Diagnosis**: This is a **verifier limitation**, not necessarily a code bug. The code may be correct, but the verifier cannot prove it.

**Fixes** (workarounds to help the verifier):
1. **Use direct pointer comparisons**: `if (ptr + N > data_end)` instead of computing into a temporary variable
2. **Duplicate the bounds check** closer to the access point so the verifier sees it directly
3. **Restructure control flow** so the safety implication is explicit in the branch structure rather than computed

**Example**: Instead of:

```c
int diff = (data + 8) - data_end;
if (diff > 0) return XDP_DROP;
val = *(u64 *)data;  // Verifier may not see that diff <= 0 implies safety
```

Use:

```c
if (data + 8 > data_end) return XDP_DROP;
val = *(u64 *)data;  // Verifier directly tracks the pointer comparison
```

---

### 4.12 Stale Pointer After Reallocation

**Symptom**: `Invalid type (rN.type in {ctx, stack, packet, shared, socket, alloc_mem})` after a helper call that may resize the packet buffer.

**Cause**: A register held a `packet` pointer before a helper call (e.g., `bpf_xdp_adjust_head`, `bpf_skb_change_head`) that can reallocate the packet buffer. After the call, all previously-derived packet pointers are invalidated by the verifier because the underlying memory may have moved.

**Fix**: Re-derive packet pointers from `ctx->data` / `ctx->data_end` after any helper call that may resize the packet buffer. Do not cache packet pointers across such calls.

---

### 4.13 Non-Numeric Stack Content

**Symptom**: `Stack content is not numeric (valid_access(r<N>.offset, width=W) for read)`

**Cause**: A helper function requires its argument to point to a stack buffer containing only numeric (non-pointer) data, but the verifier cannot prove that all bytes in the buffer are numeric. This typically happens when:
- The stack buffer was never initialized before being passed to a helper
- Only part of the buffer was written, leaving some bytes uninitialized
- A pointer was previously stored in the buffer region

**Example**:

```text
Pre-invariant:[
    r1.type=stack, r1.stack_offset=3584,
    r2.type=stack, r2.stack_offset=4088, r3.svalue=8]
Stack: Numbers -> {}
   5: r0 = bpf_ringbuf_output:?(r1, r2, r3, r4)
Error: 5: Stack content is not numeric (valid_access(r2.offset, width=r3) for read)
```

**Key diagnostic**: Check `Stack: Numbers -> {...}` in the pre-invariant. If the byte range being read is not listed, those bytes are not proven numeric.

**Fix**: Initialize all bytes of the stack buffer with numeric data before passing to the helper:

```c
__builtin_memset(buf, 0, sizeof(buf));
// Now pass buf to helper
```

---

### 4.14 Pointer Arithmetic Before the Null Check

**Symptom**: `Invalid type (r<N>.type in {ctx, stack, packet, shared, socket, alloc_mem})` at a load or store, where `r<N>` is a number or a pointer

**Cause**: The result of a map lookup, or of another helper that may return null, is moved before it is compared with zero. `NULL + 8` is the number 8, so a check after the arithmetic does not rule it out.

**Red Flags**: `r<N>.type in {number, shared}` with `r<N>.svalue` equal to `r<N>.shared_offset`.

**Fix**: Compare the pointer with zero first, then add. If the source does so already, look at the disassembly: the compiler may have moved the addition above the check.

---

### 4.15 Return Value Out of Range

**Symptom**: `Invalid return value for the program type (r0.value in [min, max])`

**Cause**: The program type allows only some return values, and `r0` may have another one at `exit`.

**Fix**: Return only the documented values. If the value comes from a function or a map, limit it before returning.

---

### 4.16 Refusals Before the Analysis

**Symptom**: `error: ...`, usually `error: rejected: ...`, and no invariants, for example:

| Message | Cause |
|---------|-------|
| `helper function is unavailable on this platform` | The helper does not exist for this program type |
| `helper takes a callback, and callback bodies are not analyzed` | `bpf_loop`, `bpf_for_each_map_elem` and similar helpers are not supported |
| `tail call not allowed where the frames of the callers hold N bytes of stack` | A tail call inside a function of the program |

**Cause**: The program uses something that is not available to it, or that the verifier does not analyze.

**Fix**: Use a helper that the program type has. Replace a callback with a bounded loop. Make tail calls from the entry function, or inline the function that makes them.

---

## 5. LLM Reasoning Protocol

When diagnosing a Prevail verification failure:

### Step 1: Identify the Error

Look for lines matching the pattern `<pc>: <message> (<assertion>)`. Note:
- The program counter (pc) where the error occurs
- The assertion type (e.g., `valid_access`, `type in {...}`, etc.)
- The specific constraint that failed

### Step 2: Locate the Context

Find the pre-invariant just before the failing instruction. This shows the abstract state at that point.

### Step 3: Trace the Register/Variable

For the register(s) mentioned in the error:
1. Check its type in the pre-invariant
2. Check its value/offset constraints
3. Look for missing constraints (e.g., no `packet_size` bound)

### Step 4: Identify Missing Constraints

Common missing constraints:
- **For packet access**: `packet_size >= access_end` relationship is missing
- **For shared access**: the null check is missing: the type is `{number, shared}` rather than `shared`
- **For stack access**: `stack_numeric_size` is too small
- **For loops**: No counter increment or wrong comparison

### Step 5: Trace Backwards

If the pre-invariant seems correct, trace backwards to find where:
- A required constraint was lost (widening in loops)
- A branch condition wasn't captured
- An initialization was skipped

### Step 6: Formulate the Fix

Typical fixes:
- **Add bounds check** before memory access
- **Add null check** after map lookup
- **Initialize registers** before use
- **Add loop bound** for termination
- **Cast/narrow types** appropriately

### Red Flags to Watch For

| Pattern | Likely Issue |
|---------|--------------|
| `r<N>.type` missing from invariant | Uninitialized register |
| `packet_size=[0, X]` without offset constraint | Missing bounds check |
| `pc[N]=[1, +oo]` | Possible infinite loop |
| `shared_region_size` not constrained | Map value size unknown |
| Type is `number` but being dereferenced | Wrong register or missing assignment |
| Branch on computed value + wide offset range persists | Lost correlation (verifier limitation, see 4.11) |

---

## 6. Extracting Additional Information

When analyzing failures, you may need more context. Here's how to request it:

### Verbose Output

Run with the `-v` flag for the invariants at each step, or with `--failure-slice` for only the steps that led to the failure:

```bash
./bin/prevail <elf-file> <section> -v
./bin/prevail <elf-file> <section> --failure-slice
```

### Full Program Listing

Request the full disassembly to see surrounding instructions:

```bash
./bin/prevail <elf-file> <section> --asm <disasm-file>
```

### Specific Invariant

Ask the user to share:
1. The complete pre-invariant at the failing instruction
2. The 3-5 instructions leading up to the failure
3. Any branch conditions in the path

### Map/Context Definitions

For map-related errors, request:
- Map type (array, hash, etc.)
- Key size and value size
- Context structure definition

---

## 7. Version Information

- **Prevail Build Identifier**: From the repository root, run `git describe --tags --always --dirty` (or `git rev-parse HEAD`) to record the verifier build/commit.
- **Document Version**: 1.0
- **Last Updated**: 2026-12-24

---

## Appendix A: Quick Reference

### Register Conventions

| Register | Convention |
|----------|------------|
| r0 | Return value from helpers; final program return |
| r1-r5 | Function arguments (caller-saved) |
| r6-r9 | Callee-saved |
| r10 | Read-only stack frame pointer |

### Stack Layout

- Total size: subprogram_stack_size × max_call_stack_frames, 4096 bytes by default. Offsets count from the lowest byte
- Main program: the highest subprogram_stack_size bytes, `s[3584...4095]` by default (accessed as r10-1 through r10-subprogram_stack_size)
- Subprograms: the next subprogram_stack_size bytes below, for each level of calls

### Common Helper Patterns

```c
// Map lookup - always check for NULL
void *value = bpf_map_lookup_elem(&map, &key);
if (!value) return 0;

// Packet access - always check bounds
if (data + sizeof(struct hdr) > data_end) return XDP_DROP;

// Division - always check divisor
if (divisor == 0) return 0;
result = dividend / divisor;
```

---

## Appendix B: Extended Context for Advanced Diagnosis

### Mostly Path-Insensitive Semantics

Prevail uses a single abstract state per program point, into which all control-flow paths merge. Only if this is not enough to accept the program does it keep a few states apart, and only as long as they differ in a register or stack slot that is still to be compared with a constant (its number, if known, or its type).

**Key Properties:**
- Paths are told apart by constants and types that are tested later, and by nothing else
- Other correlated conditions are not preserved
- Pointer and numeric constraints collapse at the other joins, and at loop heads
- Loop bodies merge with their own entry state

**Example: Correlated Branch Collapse**

```c
if (x < 10) {
    y = x + 1;
}
if (y < 11) {
    // Linux: safe
    // Prevail: y = [-inf, +inf]
}
```

After the first if, Prevail merges the "taken" and "not taken" paths:
- y is either x+1 or uninitialized
- The join produces y = unknown

### Widening and Narrowing Behavior

Prevail applies widening to ensure termination of abstract interpretation.

**When Widening Occurs:**
- At loop headers
- When intervals grow across iterations
- When pointer offsets cannot be proven stable

**Effects:**
- Loop counters lose precision
- Pointer bounds become unbounded
- Relational constraints disappear

**Example:**
```c
for (i = 0; i < n; i++) {
    ptr = base + i;
}
```
After widening:
- i = [-inf, +inf]
- ptr = base + unknown

### Pointer Provenance Rules

Prevail tracks pointer provenance strictly:

- Pointers belong to regions: stack, map value, packet, shared memory
- A pointer keeps its type when it is stored to the stack and loaded again, 8 bytes at a known offset
- A pointer cannot be stored anywhere else: `Only numbers can be stored to externally-visible regions`
- Arithmetic must stay within the same region
- Subtracting pointers yields a number and destroys provenance

**Example: Losing a Spilled Pointer**

```text
*(u64 *)(r10 - 8) = r1    ; r1 is a ctx pointer: s[4088...4095].type=ctx
r2 = *(u64 *)(r10 - 8)    ; r2.type=ctx
r3 = *(u32 *)(r10 - 8)    ; half of an address: r3 has no type and cannot be used
```

The same happens to `r2` if the stack bytes may have been overwritten in between, for example by a store at an offset that is not known.

### Subprogram and Call-Frame Semantics

**Register Rules:**
- r1–r5: arguments
- r0: return value
- r6–r9: callee-saved
- On entry, a subprogram has only r1–r5 and r10: r0 and r6–r9 are uninitialized until it writes them
- r10: frame pointer (read-only)

**Stack Behavior:**
- Each subprogram has its own stack frame
- Stack offsets are validated per frame: an access must lie within the frame the pointer was derived from (`stack_frame_top`), so a subprogram cannot reach above its own `r10`
- Stack pointers into different frames cannot be compared or subtracted, and a pointer into a frame is forgotten when its function returns
- Returning merges the callee's exit state into the caller

**Common Failure:**
Using r1 to r5 after a call. They have no type then; a value that is needed later must be kept in r6 to r9 or on the stack.

### Helper Function Contracts

Prevail enforces helper contracts strictly.

**Contract Components:**
- Argument types (pointer, scalar, map handle)
- Required bounds
- Return type (pointer, scalar, nullable pointer)
- Side effects (packet size changes, map value lifetime)

**Example: bpf_map_lookup_elem**
- r1: map (`map_fd`)
- r2: pointer to key (stack or packet)
- Returns:
  - pointer to map value (shared region), or
  - NULL

LLMs must check:
- key pointer validity
- key size
- map value pointer provenance

### Differences Between Linux and Prevail

Prevail is intentionally more conservative.

| Feature | Linux Verifier | Prevail |
|--------|----------------|---------|
| Path sensitivity | Yes | Only for values that are compared with a constant later |
| Relational constraints | Some | Yes (DBM), but lost at joins/widening |
| Loop unrolling | Aggressive | None |
| Pointer tracking | Fine-grained | Region-based |
| Stack modeling | Per-path | Merged where paths are merged |

LLMs must not assume Linux-accepted code will pass Prevail.

### Canonical Fix Patterns

**Loop Fixes:**
- Use fixed upper bounds
- Hoist bounds checks outside loops
- Avoid induction variables tied to pointer offsets

**Pointer Fixes:**
- Store pointers only on the stack, at constant offsets
- Recompute pointers from base + constant offsets
- Use helper-returned pointers directly

**Map Access Fixes:**
- Validate key pointers explicitly
- Avoid pointer arithmetic on map values
- Copy map values to stack if needed

---

## Appendix C: Worked Diagnosis Example

**Scenario**: Unbounded packet read fails verification.

### The Error

```text
0: Upper bound must be at most packet_size (valid_access(r1.offset, width=8) for read)
```

### The Log

```text
Pre-invariant:[
    meta_offset=0,
    packet_size=[0, 65534],
    r1.packet_offset=0, r1.type=packet]
   0: r4 = *(u64 *)(r1 + 0)
```

### Diagnosis

1. **Error location**: PC 0, reading 8 bytes from `r1`
2. **Pre-invariant shows**: `r1.packet_offset=0`, `packet_size=[0, 65534]`
3. **The problem**: Access requires `0 + 8 <= packet_size`, but `packet_size` could be 0
4. **Missing constraint**: No bounds check establishes `packet_size >= 8`

### Fix

Add bounds check before access:

```c
if (data + 8 > data_end) return XDP_DROP;
// Now packet_size >= 8 is established
value = *(u64 *)data;
```
