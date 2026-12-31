# Testing

All tests run from the root of the repository, since they read `test-data/` and `ebpf-samples/` by relative path.

| Program | Runs |
|---------|------|
| `bin/tests` | every test: unit tests, YAML suites, conformance tests and the sample programs ([Catch2](https://github.com/catchorg/Catch2) v3) |
| `ctest --test-dir build` | the same tests, with one entry per sample object, so that they can run in parallel, and two short runs of the fuzzer |
| `bin/run_yaml` | the cases of one YAML file |
| `bin/soundness_fuzzer` | random instructions, or with `--programs` random programs, comparing the analysis with concrete runs: [Soundness fuzzing](soundness-fuzzing.md) |

```bash
ctest --test-dir build -j4                  # everything, in parallel; this is what CI runs
./bin/tests "~[samples]"                    # everything but the sample programs
./bin/tests "[yaml]"                        # all YAML suites
./bin/tests "[yaml]" -c "read 8bit is unsigned"   # one YAML case, by its exact name
./bin/run_yaml test-data/packet.yaml        # one YAML file
./bin/run_yaml test-data/packet.yaml "8bit" -v    # the cases whose names contain "8bit"; -v prints their programs
./bin/tests --list-tags
```

## Where a test belongs

| What the test says | Where |
|--------------------|-------|
| A state, a few instructions, and the resulting state or message | YAML |
| The same, where the program type, the platform or the maps matter | Catch2, for example `test_context_access.cpp` or `test_platform_tables.cpp` |
| A property over many inputs, or a check of every row of a table | Catch2 |
| An operation of an abstract domain, such as join or widening | Catch2, on the interface of the domain |
| Loading an ELF object | `test_elf_loader.cpp` |
| A whole program of a real project | the sample inventory, `test-data/elf_inventory.json` |

A YAML case has a context of 64 bytes that the program may read and write directly, one map, and no program type.

A change to the analysis needs a test that fails without it. If the change makes the verifier refuse something, add the
nearest program that must still pass as well.

A change to a transfer function or to an operation of a domain is also worth a longer run of the
[soundness fuzzer](soundness-fuzzing.md) than the one in `ctest`. For a change to the fixpoint iteration
(`src/fwd_analyzer.cpp`, `src/crab/extrapolator.cpp`) or to the control-flow graph, run it with `--programs`.

## YAML tests

A file in `test-data/` holds any number of cases, separated by `---`:

```yaml
test-case: add an immediate to a packet pointer

pre: ["meta_offset=0", "packet_size=20",
      "r1.type=packet", "r1.packet_offset=0"]

code:
  <start>: |
    r2 = r1
    r2 += 4

post: ["meta_offset=0", "packet_size=20",
       "r1.type=packet", "r1.packet_offset=0",
       "r2.type=packet", "r2.packet_offset=4"]
```

| Key | Required | Meaning |
|-----|----------|---------|
| `test-case` | yes | The name. It must be unique in the file |
| `pre` | yes | The state before the first instruction. What it leaves out is unknown |
| `code` | yes | Blocks of instructions, each under a label |
| `post` | yes | The exact state at the exit |
| `messages` | no | The exact error messages. Without this key, or with an empty list, there must be none. This is also the expected verdict: a program that is rejected without an error, or accepted with one, fails the case |
| `options` | no | See [Options](#options) |
| `observe` | no | Checks of the states inside the program, see [Observations](#observations) |
| `expected-exception` | no | The error that reading the case must end with |

A suite that would not test what it says is an error, which names the case: a key that is not in this table, a
line of `code` that is no instruction, or two cases of the same name in one file. Catch2 would run only the first
of the two.

A new file is not found by itself: add a `YAML_CASE("test-data/<file>.yaml")` line to `src/test/test_yaml.cpp`.

### Code

The syntax is close to what `bin/prevail --asm` prints. The parser, `src/test/parse.cpp`, has the full list of forms:

| Instruction | Example |
|-------------|---------|
| Assignment and arithmetic, 64 and 32 bits | `r1 = 5`, `r1 += r2`, `w1 s>>= 3`, `r1 = be16 r1` |
| Load and store | `r2 = *(u8 *)(r1 + 0)`, `*(u64 *)(r10 - 8) = r1` |
| Atomic | `lock *(u32 *)(r1 + 0) += r2 fetch` |
| Jump | `if r1 s< 10 goto <out>`, `goto <loop>` |
| Condition, as on a branch that was taken | `assume r1 != 0` |
| Helper, function of the program, function pointer | `call 1`, `call <function>`, `callx r8` |
| Map | `r1 = map_fd 1` |

A label is a name in angle brackets. Blocks follow each other in the order of the file, and execution falls through from
one to the next. `;` starts a comment.

```yaml
test-case: count to ten
options: ["termination"]
pre: []
code:
  <start>: |
    r0 = 0
  <loop>: |
    r0 += 1
    if r0 < 10 goto <loop>
  <out>: |
    exit
post: ["r0.type=number", "r0.svalue=pc[1]", "r0.uvalue=pc[1]", "pc[1]=10"]
```

`pc[1]` counts the iterations of the loop whose head is instruction 1.

### States

A state is a list of constraints. `pre` and `post` use the notation in which the verifier prints a state:

| Constraint | Meaning |
|------------|---------|
| `r1.type=number` | The type. [Type system](type-system.md) lists the names |
| `r1.type in {ctx, stack}` | One of several types |
| `r0.svalue=42`, `r0.svalue=[0, 100]` | A value or an interval |
| `r1.svalue=r2.svalue+4` | An equality of two variables, with or without a constant |
| `r1.packet_offset-packet_size<=-4` | A bound on a difference |
| `s[504...511].type=ctx` | The same facts about bytes of the stack, by absolute offset |

`post` is compared as text, line by line: it must be complete, and it must name the same bounds as the verifier. The
simplest way to write it is to run the case with `run_yaml`, which prints the lines that are missing and those that were
not expected.

**Do not copy that output without checking it.** It says what the analysis computes, not whether that is right. Work out
for each line why it holds in every run that starts in `pre`.

### Messages

A message is the full line that the verifier prints, with the label of the instruction:

```yaml
test-case: load through a number
pre: ["r1.type=number", "r1.svalue=42", "r1.uvalue=42"]
code:
  <start>: |
    r2 = *(u64 *)(r1 + 0)
post: ["_|_"]
messages:
  - "0: Invalid type (r1.type in {ctx, stack, packet, shared, socket, alloc_mem})"
```

The analysis does not continue past an instruction whose check fails. Here nothing else leads to the exit, so `post` is
`_|_`, the state that no run is in. `post: []` is the opposite: a state of which nothing is known.

### Options

Tests run with the defaults of the verifier, except that no assumptions are made about the state at entry and a
program need not end in `exit`.

| Option | Effect |
|--------|--------|
| `termination` | Prove that the program terminates |
| `strict` | As `--strict` |
| `!allow_division_by_zero` | As `--no-division-by-zero` |
| `simplify` | Merge basic blocks, as the command line does by default |
| `big_endian`, `!big_endian` | The byte order; the default is that of the machine |
| `stack_size=N` | The size of a stack frame |
| `max_call_stack_frames=N`, `max_inlined_calls=N`, `max_packet_size=N`, `max_loop_nesting_depth=N`, `max_loop_iterations=N`, `max_map_fd_range=N` | The limit of that name in `RuntimeConfig` |

### Observations

`observe` compares states at chosen instructions with a state that a run could be in:

```yaml
test-case: observe the state between two instructions
pre: []
code:
  <start>: |
    r0 = 1
    r0 += 1
post: ["r0.type=number", "r0.svalue=2", "r0.uvalue=2"]
observe:
  - at: 0
    point: post
    mode: entailed
    constraints: ["r0.type=number", "r0.svalue=1", "r0.uvalue=1"]
```

- `consistent`, the default, fails if the constraints contradict the computed state. They may be partial.
- `entailed` fails unless every state that the constraints describe is in the computed state. A fact that the computed
  state has and the constraints leave out is a failure, so they must be complete.

Both ask whether the computed state is wide enough. Neither notices that it is too wide: a state of which nothing is
known passes both. To show that the analysis is precise at some point, end the program there and use `post`.
[Comparing abstract to concrete state](compare-abstract-to-concrete-state.md) has the details.

## Unit tests

They are in `src/test/test_*.cpp`. A new file must be added to `prevail_TEST_SRC` in `CMakeLists.txt`. The tags in use are listed by
`./bin/tests --list-tags`; a tag that is missing there selects nothing, and `bin/tests` then reports that no tests ran.

## Conformance tests

`src/test/test_conformance.cpp` runs the programs of `external/bpf_conformance/tests/`, which state the value that `r0`
must have at the end, and requires that value to be in the range that the verifier computes for `r0`.

- `TEST_CONFORMANCE("add.data")` is a program that the verifier accepts.
- `TEST_CONFORMANCE_VERIFICATION_FAILED("mem-len.data")` is one that it refuses.

`scripts/check_conformance_list.py` checks that every program of the suite is listed.

## Sample programs

`test-data/elf_inventory.json` lists the programs of `ebpf-samples/` and the verdict that each must have. A program
without an entry in `test_overrides` must pass. The others have a `status`:

| Status | Meaning |
|--------|---------|
| `reject` | The program is refused, and rightly so |
| `reject_load` | The object is refused by the loader |
| `expected_failure` | The program is safe and the verifier fails to show it. `kind` and `reason` say why |

A change that makes an `expected_failure` pass must remove its entry. `scripts/generate_elf_inventory.py` and
`scripts/update_verify_expectations.py` maintain the file.
