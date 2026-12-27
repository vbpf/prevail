# Architecture Overview

This document describes the high-level architecture of the Prevail eBPF verifier.

## Pipeline Overview

The verification process follows a linear pipeline:

```
ELF Binary -> Unmarshal -> Build CFG -> Abstract Interpretation -> Result
```

### Stage 1: ELF Loading and Unmarshalling

**Files**: `src/io/elf_*.cpp`, `src/ir/unmarshal.cpp`

1. **ELF Parsing**: Extract eBPF bytecode sections from ELF files
2. **Instruction Decoding**: Convert raw bytes to structured instructions
3. **Semantic Translation**: Map hardware opcodes to semantic IR

The unmarshaller handles:
- Instruction decoding (opcode, registers, immediate values)
- Wide instruction handling (64-bit immediates span two instructions)
- Endianness conversion
- Basic syntax validation

### Stage 2: CFG Construction

**Files**: `src/ir/cfg_builder.cpp`, `src/cfg/cfg.hpp`

The CFG builder transforms the linear instruction sequence into a control flow graph:

1. **Node Creation**: Each instruction becomes a labeled node
2. **Edge Creation**: Connect nodes based on control flow
3. **Assertion Generation**: Insert safety checks at appropriate points
4. **Function Inlining**: Inline local function calls with stack frame prefixes

Key transformations:
- Conditional jumps split into two paths with explicit `Assume` instructions
- Loop heads are identified for widening
- Exit nodes connect to a special exit label

### Stage 3: Abstract Interpretation

**Files**: `src/fwd_analyzer.cpp`, `src/crab/`

The core verification uses forward abstract interpretation:

1. **Initialize**: Start with entry state (context pointer in R1, stack in R10)
2. **Iterate**: Process nodes in weak topological order
3. **Transform**: Apply instruction semantics via `EbpfTransformer`
4. **Check**: Verify assertions via `EbpfChecker`
5. **Converge**: Apply widening/narrowing until fixpoint
6. **Split**: If the program fails, analyze it again with several states for each instruction (see
   [Keeping States Apart](abstract-interpretation.md#keeping-states-apart))

### Stage 4: Result Generation

**Files**: `src/result.cpp`

The analysis produces:
- **Invariants**: Pre/post states at each program point
- **Errors**: List of safety violations
- **Exit value**: Range of possible return values in R0
- **Loop bounds**: Upper bound on the loop iterations of a run, summed over all loops

## Component Details

### EbpfDomain (State Representation)

The abstract state combines multiple domains:

```
EbpfDomain = TypeToNumDomain × ArrayDomain
           = (TypeDomain × NumAbsDomain) × ArrayDomain
```

- **TypeDomain**: Tracks the set of [types](type-system.md) that each register may have, such as number or stack pointer
- **NumAbsDomain**: Tracks numeric constraints (intervals + difference bounds)
- **ArrayDomain**: Tracks which bytes of the stack are numbers, and which cells of it have a value in the other two

### EbpfTransformer (Instruction Semantics)

Implements transfer functions for each instruction type:

| Instruction | Semantic Effect |
|-------------|-----------------|
| `Bin` (ADD, SUB, ...) | Update numeric constraints |
| `Mem` (load/store) | Read/write array domain |
| `Call` | Apply helper function contracts |
| `Assume` | Refine domain with branch condition |
| `Jmp` | No state change (control flow only) |

### EbpfChecker (Assertion Verification)

Verifies safety properties by checking domain entailment:

| Assertion | Property Checked |
|-----------|------------------|
| `ValidAccess` | Memory access within bounds |
| `ValidStore` | Type-correct store operation |
| `ValidDivisor` | Non-zero divisor |
| `BoundedLoopCount` | Loop iteration limit |

## Data Flow

```text
┌─────────────────────────────────────────────────────────────────┐
│                         Program                                 │
│  ┌──────────┐  ┌──────────────────┐  ┌────────────────────┐     │
│  │   CFG    │  │  Instructions    │  │    Assertions      │     │
│  │ (graph)  │  │ (per-label map)  │  │  (per-label list)  │     │
│  └──────────┘  └──────────────────┘  └────────────────────┘     │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│              InterleavedFwdFixpointIterator                     │
│                                                                 │
│  for each node in WTO order:                                    │
│    pre_state = join(post_states of predecessors)                │
│    check_assertions(pre_state, node.assertions)                 │
│    post_state = transform(pre_state, node.instruction)          │
│    if iteration > threshold: apply widening/narrowing           │
│    store invariant(node) = { pre_state, post_state }            │
│                                                                 │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│  AnalysisResult, from analyze()                                 │
│  ┌─────────────────────────────────────────────────────────┐    │
│  │ AnalysisSummary, which is also what summarize() returns │    │
│  │   failed: bool                                          │    │
│  │   first_error: VerificationError                        │    │
│  │   max_loop_count: int                                   │    │
│  │   required_context_size: int                            │    │
│  │   exit_value: Interval                                  │    │
│  ├─────────────────────────────────────────────────────────┤    │
│  │ invariants: Map<Label, {pre, error, post}>              │    │
│  └─────────────────────────────────────────────────────────┘    │
└─────────────────────────────────────────────────────────────────┘
```

### How much context a program needs

A context access is checked against the size of the context that the program type has. For some program types this size
depends on what the program is attached to, which the analysis does not know. A program on `fentry/f` gets one 8-byte
word for each argument of `f`, and the program type only says that there are at most twelve. So both of these programs
are accepted:

```asm
r0 = *(u64 *)(r1 + 0)       ; the first argument
r0 = *(u64 *)(r1 + 88)      ; the twelfth argument
```

The second one reads past the end of its context if `f` has fewer than twelve arguments. The result says which of the
two it is: `required_context_size` is 8 for the first and 96 for the second. No run of the program accesses a byte of the
context at or after this offset. Whoever attaches the program, or runs it on a context of their own, has to compare the
number with the size of the context that it will get. `bin/prevail` prints it when a program passes:

```text
PASS: fentry/f/prog (needs 96 bytes of context)
```

Linux does the same with the number that it calls `max_ctx_offset`. It also refuses to run a program without a context
unless the number is 0, and PREVAIL relies on that: a context access is accepted even where `r1` is known to be 0.

- The number covers the accesses that the program itself makes, with all its subprograms and callbacks. What the runtime
  reads is not in it, for example when a helper is given the context.
- A tail call leads to another program that runs on the same context. That program has a number of its own.
- Where the runtime rewrites context accesses, as Linux does for a `struct __sk_buff`, the offsets are those that the
  program uses, and not those in the object of the kernel.

### Which states are kept

A state grows with what the program has touched: every stack byte that is written on its own is a cell with its own
variables. The states before and after every instruction therefore take memory in proportion to the length of the
program times the size of a state, and a few kilobytes of code can make that gigabytes. So there are two ways to run
the one analysis:

| Function | Returns | For |
|---|---|---|
| `analyze()` | the conclusions and all the states | `-v`, `--failure-slice`, observations, whoever reads invariants |
| `summarize()` | the conclusions | `verify()`, `bin/prevail` without these options |

`summarize()` forgets each state once nothing will read it. The state before an instruction is read by nothing but the
evaluation of that instruction. The state after it is read when its children are evaluated, and the weak topological
order says when the last of them has been evaluated for the last time. For example, in

```asm
0:  r6 = 0
1:  *(u8 *)(r10 - 1) = 0
2:  r6 += 1
3:  if r6 < 3 goto 1
4:  exit
```

the state after 1 is forgotten once 2 has been evaluated, and is made anew in the next pass over the loop. The state
after 0 is needed at the loop head after each pass, so it is forgotten once the whole loop is solved. `ReleaseSchedule`
(`src/cfg/release_schedule.hpp`) computes this from the control-flow graph alone, and says why it is right. The analysis
also checks it: to read a state that was forgotten is an internal error, which rejects the program.

The checks that follow the fixpoint do not read states. What they need to know of a state is noted while it is at hand,
in both functions, so the conclusions cannot differ.

How many states `summarize()` holds at a time depends on the shape of the control flow, and not on the length of the
program. Straight-line code, loop bodies and chains of branches need a handful. But a jump far ahead keeps the state at
its source until the target is reached, so a program with many such jumps still has many states at a time.
`AnalysisSummary::peak_states_held` tells the number.

## Key Design Decisions

### 1. Forward Analysis

Prevail uses forward (rather than backward) analysis because:
- eBPF programs have a single entry point
- Memory safety depends on tracking pointer provenance from entry
- Type information flows naturally forward
- Backward analysis in abstract interpretation is more complex and typically requires forward analysis as a prerequisite

### 2. Composite Domain

The domain hierarchy enables:
- **Type-guided precision**: Different numeric tracking per pointer type
- **Efficient joins**: Type mismatches detected early
- **Modular extension**: New pointer types can be added

### 3. Weak Topological Ordering

WTO-based iteration provides:
- **Efficient convergence**: Widening applied only at loop heads
- **Nested loop handling**: Inner loops stabilize before outer
- **Deterministic order**: Reproducible analysis results

### 4. Assertion-Based Checking

Separating assertions from semantics enables:
- **Modular safety properties**: Easy to add new checks
- **Precise error reporting**: Knows exactly which property failed
- **Configurable strictness**: Can enable/disable specific checks

## Entry Points

### CLI Tool

**File**: `src/main.cpp`

```bash
./bin/prevail [options] <elf-file> [<section>] [<function>]
```

Options:
- `-q`/`--quiet`: No stdout output, exit code only
- `--cfg`: Print control-flow graph and exit
- `--failure-slice`: Print causal trace for failures
- `-v`: Print invariants and first failure
- `--no-simplify`: Don't merge basic blocks
- `--strict`: Also refuse what fails at run time without being unsafe, such as a map update that is out of bounds

### Library API

```cpp
#include <iostream>
#include <variant>

#include "ebpf_verifier.hpp"

using namespace prevail;

// Whether all programs of a section are safe.
bool verify_section(const std::string& path, const std::string& section) {
    const ThreadLocalGuard clear_thread_local_state;
    const VerifierOptions options;
    ElfObject elf{path, options, &g_ebpf_platform_linux};
    for (const RawProgram& raw_prog : elf.get_programs(section)) {
        const auto decoded = unmarshal(raw_prog, options);
        if (const auto* error = std::get_if<std::string>(&decoded)) {
            std::cerr << *error << "\n";
            return false;
        }
        const AnalysisContext context{
            Program::from_sequence(std::get<InstructionSeq>(decoded), raw_prog.info, options), options};
        const AnalysisSummary summary = summarize(context);
        if (summary.failed) {
            if (summary.first_error) {
                print_error(std::cerr, *summary.first_error, context.program, options.verbosity_opts);
            }
            return false;
        }
    }
    return true;
}
```

An object or a program that cannot be loaded, or that is refused before the analysis, is reported by an exception that
derives from `std::exception`.

## Thread Safety

The verifier uses thread-local storage for:
- **Variable registry**: Numbers what the analyzed program names: the call sites at which registers are saved, and the loop heads that have a counter. Names are never removed, so the registry of a thread grows over all the analyses the thread runs; lookup is by hash, so that growth costs memory and not time
- **Global program counter**: Tracks current instruction during analysis

This allows multiple verification instances to run concurrently without interference.

The result of an analysis is a function of the program and the options: it does not depend on what the thread analysed before. The registry is the one thing an analysis leaves behind, and nothing in it reaches the next one. A variable is its description packed into an id: a field of a register, of a stack cell or of a saved register, or a quantity of the program as a whole (`Location` in `src/crab/location.hpp` has the layout). For a saved register or a loop counter, the id holds the number of the call site or of the loop head, which follows the order of first use; the number tells them apart and is never ordered, hashed or printed. Wherever the analysis needs variables or locations in some order (the keys of a map, the vertices of a zone join, which decide which of several equivalent sets of difference constraints a state keeps), it uses `VariableRegistry::precedes` or `VariableRegistry::compare`: registers by number, then the quantities of the program, then stack cells by offset and size, then saved registers by the name of the call site, then loop counters by the name of the loop head.
