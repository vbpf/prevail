# Fuzzing the analysis against concrete runs

`bin/soundness_fuzzer` looks for unsound analysis results. It runs random instructions on a few concrete states and,
next to them, on the abstract state that describes them. When the two disagree, the analysis has claimed something that
is false.

```bash
./bin/soundness_fuzzer --count 100000           # the scenarios of seeds 1 to 100000
./bin/soundness_fuzzer --seed 4711 -v           # one scenario, with every state
./bin/soundness_fuzzer --programs --count 1000  # whole programs, see below
```

`ctest` runs a short, fixed range of seeds, so that it gives the same result on every run. To look for new
disagreements, choose other seeds with `--seed` and `--count`.

## What it checks

A scenario has two branches of a program. A branch is an abstract state and a few concrete states, its runs. It starts
from random runs and the join of the states that describe them exactly. Then 24 steps follow. Each of them either
executes a few instructions on one of the branches, or combines the two.

1. **The state contains every run.** After each step, everything that the abstract state says must be true of every run
   of the branch. This checks the transfer functions, `assume` among them, and the lattice operations:

   | Operation | Must contain |
   |-----------|--------------|
   | join, widening | the runs of both branches |
   | meet | the runs that both states contain |
   | meet and narrowing of a join with the state before it | the runs of that state |

2. **What is accepted is safe.** Where all assertions of an instruction pass on the abstract state, the instruction must
   be safe in every run: no access out of bounds or through something other than a pointer, no arithmetic or comparison
   on uninitialized registers, no pointer stored where others can read it.

An instruction that the checks refuse is left out, and the scenario goes on without it. Refusing too much is never
reported: the fuzzer says nothing about precision.

## Whole programs

The scenarios test the steps of the analysis, but not how it puts them together: the control-flow graph, the order in
which the instructions are visited, the iteration over loops, and the rules by which an error in a loop counts. With
`--programs`, each seed is a program with branches and loops. The fuzzer analyzes it as `prevail` would, runs it 24 times
on packets of different sizes, and compares:

1. **An accepted program is safe.** No run does anything that the verifier must not accept.
2. **The states contain every run.** Before each instruction that a run comes to, everything that the state there says
   must be true of the run.
3. **The bounds hold.** The return value is in the range that the analysis gives. In a third of the programs, the
   analysis must also prove termination; then no run takes more iterations of loops than it says.
4. **The control-flow graph is right.** After a jump, exactly one of the two conditions that replace it holds.
5. **Both ways to run the analysis agree**, the one that keeps the states and the one that does not (see
   [Which states are kept](architecture.md#which-states-are-kept)): on the verdict and the first error, the range of the
   return value, the bound of the loops, the depth of calls and the size of the context.

Nothing is claimed about the states of a program that is rejected, since they leave out the runs that fail.

Instructions chosen blindly would give programs that are all rejected. So the generator
(`src/test/fuzz/random_program.cpp`) writes what compilers write: it checks the size of the packet or whether a map
lookup has found something, may note the result in a register or on the stack, and makes the access if the check allows
it; and it goes over arrays and over the packet in loops. Now and then one of these steps is wrong. The end of the output
tells whether the mixture is good:

```
63 programs accepted, 137 rejected (60 of them seen to be unsafe), 58285 states compared, 9384 iterations of loops, 0 failures
4800 runs, 0 of them ended at an instruction that is not modelled, 0 after too many steps
```

There should be many accepted programs, because only those are tested, and many rejected ones that were seen to be
unsafe, because a mistake in the analysis would accept some of them. A run that ends early is compared only up to that
point, so there should be few of those.

## Why its verdict can be trusted

A fuzzer that shares a mistake with what it tests does not find it. So the two sides have as little in common as
possible:

- `src/test/fuzz/concrete_machine.cpp` says what instructions do to a concrete state. It is written from the instruction
  set, and calls none of the code of the analysis.
- `src/test/fuzz/containment.cpp` decides whether a state contains a run. It reads the text that the state prints and
  asks the domain nothing. So it also finds a state that is wrong in a way that the inclusion test of the domain, or
  `entail`, would not notice.

The text is all it sees. A mistake that is not printed, such as a wrong upper bound of `packet_size`, is found only once
it leads to a printed one, or to an unsafe instruction that is accepted.

Reading the text, it adds up the bounds: from `x-y<=1` and `y-z<=2` it follows that `x-z<=3`, and this too must be true
of the run. A field without a meaning in a run, such as `r1.packet_offset` where `r1` is a number, may have any value
there, so bounds that lead through it still count, and bounds on it alone do not.

## Reading a failure

This is what the fuzzer says when a load does not forget the number that the register held before (shortened):

```
seed 23: The state after the last line does not contain the run. It says r4.svalue-s[4088...4089].svalue<=0, but they are 65536 and 18
    a run starts in r1=ctx:0 r6=stack:4080 r7=stack:4072 r8=shared:0 r9=ctx:0 r10=stack:4096 packet_size=61 ...
    a run starts in r1=ctx:0 r6=stack:4072 r7=stack:4080 r8=shared:0 r9=ctx:0 r10=stack:4096 packet_size=20 ...
    the other branch:
      a run starts in r1=ctx:0 r6=stack:4072 r7=stack:4088 r8=stack:4064 r9=ctx:0 r10=stack:4096 packet_size=20 ...
    join, then narrow with the state before it
    r4 = *(u16 *)(r10 - 8)
    r4 = *(u32 *)(r8 + 0)
  The run:   r1=ctx:0 r4=number:65536 r8=shared:0 r9=ctx:0 r10=stack:4096 packet_size=61 s[4088...4095]=number:18 ...
  The state: [r1.type=ctx, r4.type=number, ...][packet_size=20, s[4088...4089].svalue=r4.svalue, ...]
```

The first load makes `r4` equal to two bytes of the stack. The second one gives it another number, and the state still
says that they are equal.

The indented lines are the history of the branch, from the runs it started with. `the other branch:` introduces, further
indented, the history of the branch that this one was combined with. After the history come the run and the state that
disagree. `r8=shared:0` is a pointer to offset 0 of a map value. In a bound such as `r4.svalue-0<=7`, the `0` is the
constant. `packet_size`, `stack_numeric_size` and `shared_region_size` are printed as if they had one value, but it is a
lower bound: `packet_size=20` is true of a packet of 61 bytes.

To see the abstract state after every step, run the seed again with `-v`.

Then find out which side is wrong. The machine may be: it is a model as well, and a rule of the instruction set may be
missing from it. If the analysis is wrong, write the instructions from the history as a [YAML
test](testing.md#yaml-tests) with the smallest `pre` that still shows the mistake. The fuzzer finds mistakes, and the
YAML test keeps them from coming back: a change of the generator gives every seed another scenario.

## What it does not cover

- **Widening in single steps.** The scenarios apply it, but nothing checks that it ends. With `--programs` it must end,
  since the analysis runs as a whole.
- **Calls between functions of a program**, and with them stack frames other than the first one.
- **Helpers** other than `bpf_map_lookup_elem`, `bpf_get_prandom_u32`, `bpf_xdp_load_bytes` and `bpf_map_pop_elem`. They
  stand for four kinds of effect: a result that may be null, a number, a write to memory through an argument, and one
  that may or may not happen.
- **Types** of kernel objects: sockets, BTF pointers, allocated memory, functions, and programs in maps. The context is
  that of XDP.
- **Other options** than the defaults, and big-endian machines.
- **Instructions**: the legacy packet accesses, and `lddw` other than of a map.

To add something, teach the machine to execute it (`ConcreteMachine::step`), the generator to write it (`Generator`),
and, if there is a new field, `field_of` in `containment.cpp` what its value is in a run. The generator must write only
instructions that the parser of the YAML tests reads; anything else stops the fuzzer. Then look at the counts that the
fuzzer prints at the end: a kind of instruction that the checks always refuse is not tested.

## Is it any good?

A fuzzer that never fails may be broken itself. To see that this one works, each of these mistakes was put into the
analysis, one at a time. The last column is the number of the first seed that found it.

| Mistake | Found by seed |
|---------|---------------|
| Assigning an unknown number to a register does not forget what was known of it | 23 |
| A 32-bit operation on a pointer leaves a pointer | 2 |
| An addition moves a pointer only if the register can be nothing else | 2 |
| An addition to a stack pointer moves the top of its frame as well | 2 |
| A comparison with a number is applied to every run, though the register holds a pointer in some of them | 16 |
| A signed comparison is taken to be true of the unsigned values as well | 256 |
| A meet keeps the relations of a field that has a meaning in only some of the runs | 365 |
| `bpf_map_lookup_elem` never returns null | 63 |
| Compare-and-exchange always exchanges | 24 |
| A store to the stack forgets only the cell at the same place, and not those that overlap it | 1 |
| A store to an unknown place of the stack forgets nothing | 1 |
| The bytes of the stack are still numbers after a pointer is stored there | 2 |
| A store through a pointer that may point elsewhere is taken to write to the stack | 9 |
| The same, for the memory that a helper writes | 9 |
| A load through a pointer that may point elsewhere is taken to read only one of the regions | 9 |
| `stack_numeric_size` is raised by what holds at only one of the possible offsets | 3 |
| A write of a helper that may not happen is taken to happen | not in 5000 seeds |
| A field gets the value of an expression that has no meaning in some of the runs | not in 5000 seeds |
| When a pointer is known not to be a number, a copy of it keeps the bounds that it had as a number | not in 5000 seeds |

The fuzzer cannot be expected to find the last three, because none of them makes a state say anything false in the
scenarios that it tries:

- Only one kind of helper argument may be left unwritten, and its checks require that the memory holds numbers before
  the call. So it holds numbers either way.
- In 2000 scenarios, no instruction that the checks accept ever assigned such an expression.
- The bounds are on a field that has no meaning in any run.

Other parts of the analysis may still rely on these rules. Unit tests in `test_array_domain.cpp` and
`test_type_to_num.cpp` fail when they are broken.

The same was done with `--programs`, and mistakes in how the analysis goes over a program. The scenarios find none of
these, because they do not run that code.

| Mistake | Found by seed |
|---------|---------------|
| The negation of `>` is taken to be `<` | 1 |
| An error is forgotten if the analysis can go on after it | 1 |
| The state that comes back to the head of a loop is ignored | 12 |
| A loop that is still changing in the fourth round is taken to be stable | 17 |
| Where three or more paths meet, the last one is left out | 56 |
| The bound on the iterations counts only the first loop | 534 |
| A loop is accepted if its last pass has no error, even if no pass without one has proved the state at its head | not in 1500 seeds |

Two YAML suites, `loop.yaml` and `loop-errors.yaml`, fail with the last one.

When you change the fuzzer, or add a rule to the analysis that it should cover, break a rule on purpose and see that it
is found.
