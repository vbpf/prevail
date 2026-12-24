# Changelog

## v0.3.0 (2026-12-24)

Mostly soundness fixes: programs that could make an unsafe access and passed
verification, and ELF objects that were verified as something other than what a
loader would load. Most were found by Anthropic's OSS Scanner; the commit
messages name the finding each one fixes. The Linux platform now follows the
rules that Linux 6.18 has for each program type: the context accesses, the
helpers, the packet permissions and the return values.
More than 150 commits since v0.2.6.

Programs that v0.2.6 accepted may be refused, and a platform defined outside
this repository has more to state. The next two sections say what to do.

### Upgrading: programs that may now be refused

On every platform:

- **A pointer that may be null is used before its null check.** Arithmetic on
  it, and passing it to a helper that needs a non-null pointer, now require the
  check first. Test the result of a map lookup before moving it.
- **A helper that takes a callback** (`bpf_loop`, `bpf_for_each_map_elem`,
  `bpf_timer_set_callback`, `bpf_find_vma`). The body of a callback is not
  analyzed, so such a call is refused.
- **A tail call in a subprogram**, where the frames of its callers hold 256
  bytes of stack or more. Each frame counts as `--stack-size` bytes, so with the
  default of 512 only the entry function may make a tail call. Move the call
  there, or set a smaller `--stack-size` if the runtime allows no more.
- **A pointer compared with a number other than zero**, with a pointer of
  another type, or by a signed or 32-bit comparison.
- **A packet pointer passed as a memory argument** to a helper that may
  reallocate the packet. Copy the data to the stack first.
- **A write to `.rodata`** or to a map declared `BPF_F_RDONLY_PROG`, and a read
  of a map declared `BPF_F_WRONLY_PROG`.
- **An atomic operation on stack bytes that were not initialized.**
- **A function that runs into the code after it.** A program ends at the size
  its symbol declares, or where the next function starts.
- **Loops nested more than 32 deep, or more than 256 inlined calls.** See
  `--max-loop-nesting-depth` and `--max-inlined-calls`.

On Linux, where the Linux verifier refuses the same:

- a context access that the program type's `is_valid_access()` does not admit,
  a context pointer that was moved before the access, an atomic operation on the
  context, and one instruction whose base is the context on some paths only;
- a helper that Linux does not offer to the program type, and reading `r0` after
  `bpf_tail_call`;
- a write to the packet, or `LD_ABS`/`LD_IND`, in a program type that has no
  such permission;
- a return value outside the range that the program type may return;
- a map type that a sleepable program may not use, and two cgroup storage maps
  of one type in a program.

Linux accepts some programs that are still refused here. New among them are a
lookup in a `SOCKMAP`, `SOCKHASH`, `XSKMAP` or `DEVMAP`, whose result is not
modeled; see `docs/parity/`.

Of the bundled samples, seven programs no longer verify and four now do.

### Upgrading: platforms and library users

What a platform does not grant is now refused. A platform that is not updated
sees programs rejected with the message on the right:

| If this is true of the runtime | Set | Otherwise |
|---|---|---|
| The context is memory that a program accesses directly | `ebpf_platform_t::runs_ctx_access_as_written` | `Context layout is unavailable` |
| A program type may store to its context | `EbpfProgramType::ctx_writable` | `Context is read-only` |
| A program type may write the packet | `EbpfProgramType::packet_writable` | `Packet is read-only` |
| A program type may use `LD_ABS`/`LD_IND` | `EbpfProgramType::legacy_packet_access` | `legacy packet access is unavailable` |
| A sleepable program may use a map type | `EbpfMapType::usable_in_sleepable` | `map type N is not allowed in a sleepable program` |

Other attributes describe a hazard or a limit and cannot default to a refusal.
If one of these applies and is not set, unsafe programs pass:

- `EbpfProgramType::return_range`, where the runtime acts on the returned value.
- `EbpfMapType::one_per_program`, where a program is bound to one map of a type.
- `EbpfMapDescriptor::program_access`, for a map that the program may only read
  or only write. `map_flags_to_program_access()` derives it from `map_flags`.
- `EbpfHelperPrototype::modifies_map`, for a helper that changes the elements of
  the map passed to it.
- `EBPF_ARGUMENT_TYPE_PTR_TO_READWRITE_MEM` (and `_OR_NULL`), for a buffer that
  a helper both reads and writes. `PTR_TO_READABLE_MEM` promises that the helper
  leaves the buffer as it was, and the analysis relies on it.
- `EBPF_RETURN_TYPE_VOID_OR_NO_RETURN_IF_SUCCEED`, for a tail call that leaves
  `r0` unwritten when it fails.

`platform.hpp` lists all attributes of the second kind, with those that v0.2.6
already had.

Changes to types and functions:

- `ProgramInfo::map_descriptors` is a `Cow<std::vector<EbpfMapDescriptor>>`,
  shared by the programs of an object. Read it through `*`, and change it
  through `get_mutable()`.
- `EquivalenceKey` is gone. Every map definition gets a mock fd of its own, also
  where two maps have the same type and sizes; `mock_map_fds_by_type()` numbers
  them. A platform's `parse_maps_section` must not give two maps one fd.
- `ebpf_platform_t::map_record_size` is no longer read. The record size is
  computed from the maps section, as loaders do, and passed to
  `parse_maps_section`.
- The map of a global data section has type 2 (an array map), not 0, so the map
  types that a helper allows apply to it.
- `EbpfStructFieldDescriptor::extra_read_width_at_start`, one width, is
  `extra_read_widths_at_start`, a set of widths given as their sum. Narrow
  stores need `allow_narrow_store`; `allow_narrow_access` no longer admits them.
- `ArgOutcome` has a new value `Callback`. A platform with a kfunc resolver of
  its own that uses `process_arg()` must handle it by refusing the call.
- A helper prototype with a map key or value argument and no map argument in
  front of it is unavailable.
- `ValidDivisor::reg` is `divisor`, a `Value`. `Assertion` has the new
  alternatives `NonNull`, `ValidArgNonNull` and `ValidReturnValue`, and
  `BoundedLoopCount::limit` is a field.
- `Wto` takes the greatest nesting depth it may build.
- `AnalysisResult::max_loop_count` is the sum over all loops, not the largest.
  `AnalysisResult::max_call_depth` is new.
- `ElfObject::get_programs()` without a section fails if any section failed to
  load. It used to leave that section out.
- `unmarshal()` returns an error for a program without instructions, where it
  used to throw.
- `RuntimeConfig` has the new limits `max_inlined_calls`,
  `max_loop_nesting_depth`, `max_loop_iterations` and `max_map_fd_range`.

### Soundness fixes: analysis

Pointers and branches:

- Narrow a comparison of two pointers by offset only where both lie within one
  singleton region (context, stack or packet). Offsets of map values, and
  descriptors of maps, do not tell addresses apart, and offsets outside a region
  say nothing about order.
- Narrow a comparison of registers of several possible types per type, and never
  by a pointer's modeled address (#1247).
- Decide a null check by the pointer's own value and not by a leftover `svalue`.
- Do not assume that a packet pointer loaded from the context, or the context
  pointer at entry, is non-null: `sk_msg` data and the context of a `syscall`
  program may be null.
- Do not assume that a packet is at most `--max-packet-size` bytes long. The
  option now bounds only the packet offset of a compared pointer.
- Do not assume that `data_meta` is at most `data` (#1269).
- Treat the address of a function as a non-null pointer, and the address of an
  unresolved extern as an unknown number, and not as the number in the file.
- Check `ctx`-or-null arguments for each possible type of the register (#1270).

Joins, meets and loops:

- Drop the facts that belong to a type once a register can no longer have that
  type, and do not relate them to other variables while it is one of several.
  After a loop, reachable states could be lost this way.
- Advance the signed and the unsigned value separately when adding to a register
  that is a number or a pointer.
- Take the shortcut for a sign extension that changes nothing only for a proven
  number.

Stack:

- Keep the count of numeric bytes above a stack pointer exact: over loads at an
  offset, pointer arithmetic, returned subprogram frames, unknown offsets, and
  stores of registers that may be uninitialized.
- Forget the types of stack bytes that a helper writes, and do not apply a stack
  write to the paths on which the pointer is no stack pointer.
- Bound map keys and values on the stack as direct stack accesses.

Calls and helpers:

- Follow a tail call in a subprogram out of its frame, so that the code after
  the call is analyzed also with the result of the other program.
- Inline each local call from the unmodified graph, so that a callee placed
  before its call site is inlined correctly.
- Treat the buffers of `bpf_map_pop_elem` and `bpf_map_peek_elem` as outputs, and
  those of helpers such as `bpf_fib_lookup` as read and written.
- Check spin-lock and timer arguments for null and bounds.
- Accept a possibly-null buffer only together with a size of zero.
- Check the type of every map that a register may hold, also where the paths
  that meet hold different ones.
- Check the arguments of a helper called through `callx` as those of a direct
  call.
- Model `memset`, `memcpy` and `memmove` as returning their destination.

Instructions:

- Check the old value of an atomic operation and the comparand of `CMPXCHG`.
- Refuse a write of `r10` by `LDDW`, `lddw` of a variable address, a 32-bit
  `MOVSX` in class `ALU`, and a map value address in a map whose values are not
  plain data.
- Require a number as a divisor and as the index of `LD_IND`.
- Check an immediate divisor under `--no-division-by-zero`.
- Apply the array index check of `--strict` wherever the map may be an array and
  the key is not on the stack, and to `DEVMAP`, `SOCKMAP`, `CPUMAP`, `XSKMAP` and
  `REUSEPORT_SOCKARRAY`.

### ELF loader

The loader resolves what an object designates by index, and not by name, and
refuses an object that loaders could read in different ways:

- Resolve maps, global data and subprograms by symbol and section index, and
  find the symbol and relocation tables by their headers.
- Apply the addend of a relocation against a named data symbol.
- Give each map definition its own descriptor (#1271), size global data from its
  section, and find the inner map of a legacy map by the layout of its record.
- Refuse map definitions in BTF that cannot be decoded. The loader used to read
  the bytes of `.maps` as legacy records instead.
- Refuse a second relocation of one instruction, a map load without a
  relocation, a data reference that cannot be resolved, a repeated `.BTF`,
  `.BTF.ext` or `.maps` section, executable sections of one name, a legacy maps
  section whose records are ambiguous, and an object in the other byte order.
- Follow libbpf in CO-RE relocations: the first accessor, type ids, bitfields,
  members beyond 2 MiB, both halves of an `lddw`, and the instructions that a
  record may patch. Accept accesses to flexible array members (#1257).
- Fold a known extern constant only where no jump or call can enter the load.

### Robustness

- Bound what a small object can cost: overlapping sections, long names, shared
  subprograms, nested loops, inlined calls, function symbols, inner map
  templates, load errors and relocation errors.
- Read an object once for all of its sections, and share one table of map
  descriptors among its programs.
- Remove quadratic work from the zone domain's scratch space, the callback
  check, the table of variable names, and stores of spilled stack pointers.
- Stop the descending iteration when narrowing no longer refines the state
  (#1243).
- Fix internal errors on valid programs: values outside the 64-bit range in
  shifts and 32-bit comparisons (#1230), a subtraction of `INT_MIN` (#1229),
  overflow of derived zone bounds, a jump into the second half of a shift pair,
  and line information that does not start at the first instruction.

### Precision

- Use the difference bounds of the zone domain in a subtraction (#1393).
- Advance every possible offset when a constant is added to a pointer of several
  types (#1237).
- Keep the signed value of a narrow store over an existing stack cell (#1236).
- Recognize the section names that libbpf gives `kprobe`, `sched_cls`,
  `cgroup_skb` and `xdp` programs, such as `uprobe`, `usdt`, `tc`, `tcx` and
  `xdp/devmap`.

### CLI and diagnostics

- Add `--max-inlined-calls`, `--max-loop-nesting-depth`, `--max-loop-iterations`
  and `--max-map-fd-range`. A program that exceeds a limit is refused with a
  message that names the option and its value.
- Report an object as failed if a section failed to load and none was named.
  `prevail` used to verify the rest and could print `PASS`.
- With `-v`, print the failure slices of a program that fails, instead of ending
  at the first error (#1010).
- `--termination` reports the iterations of all loops together.
- Print `x-y<=0` where the analysis knows only that. It was printed as `x=y`.

### Build and testing

- Reject YAML tests with an unknown key, an invalid instruction or a repeated
  name. Such tests used to pass or to be skipped.
- Let YAML tests set every limit, and the stack size.
- Initialize submodules in the Docker build, and test the image in CI.
- Use the Microsoft repositories of `bpf_conformance` and `libbtf`.

### Documentation

- Extend `docs/parity/` with the rules for each program type, map type and helper
  family that the Linux platform now follows, and with what it does not model.

## v0.2.6 (2026-08-03)

A large batch of soundness fixes, most of them cases where a crafted program
could pass verification while performing an unsafe access, plus robustness fixes
for crashes on adversarial input and the removal of Boost from the public
headers.
45 commits since v0.2.5.

### Soundness fixes

- Close two classes of 32-bit (ALU32/JMP32) unsoundness. The `MOVSX` no-op fast
  path returned before the trailing zero-extension, so `wX sN= wX` kept a
  sign-extended 64-bit value where the CPU produces a zero-extended 32-bit one.
  Separately, the 32-bit comparison helpers emitted constraints over the 64-bit
  `svalue`/`uvalue` after testing only the truncated 32-bit views, proving
  branches dead that concrete executions take and leaving the unsafe code on
  them unchecked.
- Type a context load by the byte range it reads, not by its start offset. A
  load straddling an inline `data`/`data_end`/`meta` pointer slot was typed
  `T_NUM`, laundering pointer bytes into a scalar that could be stored to a map
  shared with userspace (#1204).
- Havoc an exact-match stack cell when it is overwritten by an uninitialized
  register, instead of leaving the previous value and type readable (#1202).
- Reset the per-SCC vertex marks in `select_potentials`, which otherwise
  reported spurious infeasibility and let `meet` return bottom, vacuously
  passing every assertion dominated by it (#1201).
- Reconstruct an inlined callee's internal edges in a second pass, so a loop
  wholly inside a bpf-to-bpf callee keeps its back-edge instead of being
  analyzed straight-line (#1203).
- Narrow sign-extending memory loads soundly: the unsigned 64-bit view of a
  negative sign-extended result is not a single interval, so `uvalue` is havoced
  rather than set to the zero-extended range. Extended to context inline fields.
- Discard stale type-dependent numeric values when a register or stack slot
  receives a new type, so scalar, offset, and size facts from a previous type
  cannot be reinterpreted under the new one and prove an invalid state safe.
- Fix the width argument in the weak (symbolic-index) type-store havoc, which
  passed an upper bound where a width was expected and marked the wrong byte
  range non-numeric.
- Fix `TypeDomain::is_subsumed_by` for unsatisfied type-equality classes, where
  it could report `self <= other` when false and invert the lattice order.
- Fix the signed-division interval abstraction, and the sign of an infinite
  bound in `ExtendedNumber` signed division, where `-oo / negative` yielded
  `-oo` instead of `+oo` (#1158).
- Sign-extend `BPF_ST` store immediates, so a 64-bit store of a negative
  constant is no longer modeled with a zero upper half (#1159).
- Havoc the stack per-type for a multi-typed `PTR_TO_WRITABLE_MEM` argument
  (#1176).
- Model direct socket reads conservatively, now that paths to socket-returning
  helpers are no longer hidden by stale type-dependent facts.
- Check the divisor a 32-bit division actually uses. The divide-by-zero check
  tested the full 64-bit value, so a divisor that is a nonzero multiple of 2^32
  passed while the runtime divides by zero, defeating
  `allow_division_by_zero=false` (#1205).

### Robustness

- Reject an out-of-bounds negative stack offset instead of aborting the analysis
  with an uncaught `InternalError` (#1211).
- Fix a weight-slot leak, an out-of-bounds `clear_edges`, and vertex-count
  overflow in `adapt_sgraph` (#1182).
- Make the WTO consumers iterative so a crafted CFG cannot overflow the stack
  (#1181).
- Match subprogram relocations to their program by identity, closing a heap
  out-of-bounds write (#1161).
- Guard the `Exit` assertion handler against a missing label.

### Build and packaging

- Replace Boost.Multiprecision with a portable 128-bit integer implementation,
  so consumers of the installed library no longer need Boost on MSVC (#1189
  phase 1, #1190).
- Migrate Windows CI to Visual Studio 2026 and move to yaml-cpp 0.9.0 (#1148).
- Bump the Docker base image to ubuntu:24.04 for CMake 3.24+.
- Fix packaging and install/consume gaps and enable the corresponding CI
  (#1186, #1188).
- Bump vendored CLI11 to 2.7.2, Catch2 to 3.15.3, and GSL to 4.2.2.

### Precision

- No sample program regressed over this release: the expected-failure set is one
  smaller than in v0.2.5, with `cilium-examples/tcprtt_sockops_bpf_bpfel.o`
  (`sockops`) now verifying. The precision lost when stale type-dependent values
  were discarded was recovered by modeling direct socket reads.

### CLI

- Fix conformance-group selection: `--exclude_groups` intersected instead of
  removing.

### Testing and infrastructure

- Drive sample verification tests from `test-data/elf_inventory.json` rather
  than generated per-project C++ files, and parallelize CI by project (#1195).
- Stop recording unrecognized verifier failures as passing (#1183).
- Diff YAML invariants by line set instead of lattice subtraction, so a
  bottom-valued expectation cannot match vacuously.
- Cover the stale-`svalue` null-branch hole end to end with a sample that passed
  verification before the fix (#1150).
- Fix correctness gaps in the test-generation and inventory scripts (#1184) and
  in the developer scripts (#1185).
- Measure coverage on Release only, and file it against the commit under review
  rather than the ephemeral merge ref.

### Documentation

- Refresh the CLI help block in the README, which was missing `--version` and
  `--max-packet-size`.

## v0.2.5 (2026-06-07)

ELF loader hardening and numeric-domain soundness fixes.
7 commits since v0.2.4.

### Soundness fixes

- Fix signed division by a negative singleton so non-singleton dividend
  intervals retain the correct sign-flipped bounds.
- Treat stack numeric-byte queries outside the stack window as fail-closed,
  and keep weak type stores outside that window from corrupting tracked numeric
  byte state.
- Reject map key/value access widths that do not fit the verifier's supported
  range before constructing access-bound constraints.
- Avoid undefined behavior in finite-domain left shifts by zero while
  preserving the existing masked-shift invariant.

### ELF hardening

- Read relocation records from validated raw bytes instead of typed ELFIO
  accessors, preserving explicit bounds and entry-size checks.
- Reject ELF files whose section header table is out of range, has undersized
  entries, or uses an invalid extended section count.

### Documentation

- Document that writable helper output arguments must be initialized before
  helper calls.

## v0.2.4 (2026-06-01)

Soundness fixes for pointer arithmetic and context writes.
3 commits since v0.2.3.

### Soundness fixes

- Reject writes through a `T_CTX` pointer whose byte range may overlap a
  data/data_end/meta pointer slot. Such a store was modeled as a silent no-op,
  so a program could overwrite `ctx->data`, reload it as a packet pointer, and
  dereference an attacker-controlled address while the verifier reported PASS.
  Scalar context-field writes (e.g. `__sk_buff` fields) are still allowed.
  Atomic RMW operations on context now assert a `write` access, closing the
  same hole on the atomic path.
- Havoc offsets on `add`/`sub` when the destination register carries a
  non-singleton typeset (or a `{number, pointer}` union). The offset update was
  silently skipped while `svalue`/`uvalue` advanced, leaving offset variables
  stale and letting subsequent bounds checks accept out-of-bounds accesses.
- Forget the destination register of a 32-bit (ALU32) `add`/`sub` whose result
  is not provably a number. The zero-extended result holds only the low half of
  a pointer address; it must be neither followable as a pointer nor leakable as
  a scalar.

## v0.2.3 (2026-05-28)

Soundness fixes, helper/kfunc validation, sleepable program support, and a
broad internal restructuring that removes thread-local globals and untangles
runtime semantics from presentation.
39 commits since v0.2.2.

### Soundness fixes

- Fix heap-buffer-overflow from non-instruction-aligned FUNC symbols (#1106).
- Add 8 missing `reallocate_packet` flags on packet-modifying helpers
  (`clone_redirect`, `l3_csum_replace`, `l4_csum_replace`, `lwt_push_encap`,
  `lwt_seg6_action`, `lwt_seg6_store_bytes`, `msg_pull_data`,
  `store_hdr_opt`); without the flag, stale packet pointers could be reused
  after the call (#1125).
- Tighten `ValidMapKeyValue` packet bound; inline bounds checks (#1100).
- Restore callee-saved registers via rename to preserve zone edges across
  subprogram returns.
- Fix `EbpfDomain::to_set()` returning top instead of bottom for unreachable
  states.
- Fix `get_map_inner_map_fd` comparing map type instead of `inner_map_fd`.
- Fix failure-slice filter losing `total_stack_size` (#1094).

### Platform modeling

- Add sleepable program support and `might_sleep` helper gating (#1136).
- Enforce map-function compatibility checks (#1127).
- Enforce `get_local_storage` flags argument must be zero (#1129).
- Mark inner map template descriptors in `EbpfMapDescriptor` (#1069).

### API

- Add `--version` flag (#1108).
- Classify errors as bugs vs runtime input errors (#1104).
- Split `PlatformSpec` from `ProgramEnvironment` (#1096).
- Remove `thread_local_options` and `thread_local_program_info`; pass options
  explicitly and make `Program` self-contained (#1091, #1092).
- Pass explicit `AnalysisContext`; treat `VariableRegistry` as a global
  service (#1088).
- Thread stack-cell registry through `AnalysisContext` (#1116), then move it
  into `ArrayDomain`.
- Thread `CallBtf::module` through kfunc resolution (#1114).
- Untangle test-helper string parsing from the production verifier API
  (#1115).
- Rename `ElfProgramInfo::invalid` to `reject_load` (#1043).
- Refactor printing API alongside the failure-slice fix (#1094).

### Internals

- Split runtime semantics from presentation/orchestration (#1101).
- Make `Call` composition explicit; centralize region semantics (#1097).
- Decompose `Program::from_sequence` into named preparation passes (#1081).
- Share helper/kfunc arg resolution; compact kfunc prototype table (#1102).
- Extract `Extrapolator` to own the fixpoint iteration policy.
- Use COW `shared_ptr` for per-domain cell registry.
- Make `svalue` a T_NUM-specific kind variable.
- Drive `setup_entry` `init_r1` from program metadata; decouple from
  `from_constraints`.
- Extract `compute_slice_from_label` from `compute_failure_slices` (#1061).
- C++23: use `std::unreachable()` instead of `assert(false)` (#1075).

### Infrastructure

- Document Ubuntu and compiler version requirements in README (#630).
- CMake: list library and test sources explicitly (#144).
- Coverage: exclude `src/test` from lcov report (#344).
- Bump `softprops/action-gh-release` from 2 to 3.

## v0.2.2 (2026-04-15)

### Bug fixes

- Fix spurious widening precision loss in `EbpfDomain` that rejected
  concretely-safe programs using numeric counters stored on the stack
  across loops (#1071). Regression from #916.

## v0.2.1 (2026-04-14)

Bug fixes, API enhancements, and infrastructure updates.
14 commits since v0.2.0.

### API

- Make stack size and call depth runtime parameters via `--stack-size`
  and `--max-call-stack-frames` CLI options (#1070).
- Add map name in `EbpfMapDescriptor` and make map-related functions
  public in `EbpfDomain` (#1066). Note: inner map template names may
  be misleading; see #1069.

### Bug fixes

- Fix stack numeric size lost through imprecise pointer stores (#1068).
- Fix `rewrite_extern_constant_load` crash on values exceeding int32
  range (#1054).
- Fix heap-buffer-overflow in legacy maps section parsing.
- Only use result from `get_helper_prototype` when valid.

### ELF loader

- Fix `load_elf` to support non-file istream paths and add regression
  tests (#1048).
- Add `.ksyms` kfunc relocation support.

### Infrastructure

- Upgrade to C++23.
- Bump Catch2 from v3.13.0 to v3.14.0.
- Bump external/bpf_conformance, external/libbtf.

## v0.2.0 (2026-02-22)

Major expansion of type system, platform modeling, and safety guarantees.
34 commits since v0.1.3.

### Type system

- Add T_SOCKET, T_BTF_ID, T_ALLOC_MEM, T_FUNC type encodings with
  propagation through helpers and return values (#1020).
- Callback target validation for T_FUNC (#1022).
- Allocation size tracking for T_ALLOC_MEM (ringbuf_reserve bounds) (#1022).

### Platform modeling

- Expand Linux platform tables: 200+ helpers with full ABI type classes,
  unaliased from 6 generic groups to per-helper signatures (#1021).
- Add table-driven kfunc (CALL src=2) resolution and validation (#1023).
- Model additional helper ABI classes and harden call semantics (#1024).
- Support LDDW pseudo-addr lowering and tail-call parity checks (#1019).
- Fix context descriptors for tracing, struct_ops, lsm, lirc_mode2,
  syscall, and netfilter program types; update all context struct sizes
  against kernel 6.14 uapi headers (#959).

### Soundness fixes

- Fix two soundness bugs: stale shared_region_size after ambiguous map
  lookup (OOB read) and stale caller-saved registers after subprogram
  return (use-after-free) (#1028).
- Fix 8 missing reallocate_packet flags on packet-modifying helpers.
- Reject null pointer dereference with non-zero access size.
- Fix soundness bugs in 32-bit signed/unsigned comparison handling (#1038).
- Fix assertion crash in Assume when operands have different types (#1012).
- Fix widening termination by removing constraint re-addition in zone
  domain (#960).
- Propagate alloc_mem_size through helpers and decompose kfunc flags.

### Performance

- >4× faster verification on large programs through splitdbm graph
  internals modernization and zone domain optimizations (#1017).

### Diagnostics

- Add failure slicing: `--failure-slice` prints a minimal causal trace
  from the first verification error back to its root cause.
- Human-friendly CLI output: `PASS: section/function` / `FAIL: section/function`
  with first error and hint line, replacing the old CSV format.
- Add `-q`/`--quiet` flag (exit code only, no stdout).

### Infrastructure

- Overhaul ELF loader and bump ebpf-samples (#1026).
- Handle invalid BTF map metadata gracefully (#1034).
- Add MSVC debug assert handler (#1018).
- Simplify test framework: drop per-test diagnostic strings, reclassify
  genuinely-unsafe programs as rejections, document VerifyIssueKind enum
  centrally.
- Rename main executable from `bin/check` to `bin/prevail`.
- Remove dead code: `--domain` option (`linux`, `stats` paths),
  `linux_verifier`, `memsize` helpers, `collect_stats`, stale benchmark
  scripts.
- Move CLI entry point from `src/main/check.cpp` to `src/main.cpp`.
- Bump external/libbtf, external/bpf_conformance, actions/checkout.

## v0.1.3

Previous release. See git log for details.
