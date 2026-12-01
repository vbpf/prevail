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
- **ArrayDomain**: Models stack memory as array of typed cells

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
│                      AnalysisResult                             │
│  ┌─────────────────────────────────────────────────────────┐    │
│  │ invariants: Map<Label, {pre, error, post}>              │    │
│  │ failed: bool                                            │    │
│  │ max_loop_count: int                                     │    │
│  │ exit_value: Interval                                    │    │
│  └─────────────────────────────────────────────────────────┘    │
└─────────────────────────────────────────────────────────────────┘
```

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
        const AnalysisResult result = analyze(context);
        if (result.failed) {
            if (const auto error = result.find_first_error()) {
                print_error(std::cerr, *error, context.program, options.verbosity_opts);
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
- **Variable registry**: Names the variables whose description does not fit in an id (the registers saved for a call frame, the loop counters), and maps each name to an index. Names are never removed, so the registry of a thread grows over all the analyses the thread runs; lookup is by hash, so that growth costs memory and not time
- **Global program counter**: Tracks current instruction during analysis

This allows multiple verification instances to run concurrently without interference.

The result of an analysis is a function of the program and the options: it does not depend on what the thread analysed before. The registry is the one thing an analysis leaves behind, and nothing in it reaches the next one. A variable of a register, of a stack cell, or one of the global variables is its description packed into an id, the same on every thread. A variable known by name has the index of its name, which follows the order of first use; the index tells such variables apart and is never ordered, hashed or printed. Wherever the analysis needs variables in some order (the keys of a map, the vertices of a zone join, which decide which of several equivalent sets of difference constraints a state keeps), it uses `VariableRegistry::precedes`: registers by number and kind, then the global variables, then stack cells by offset, size and kind, then the variables known by name, by name.
