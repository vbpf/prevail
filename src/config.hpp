// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#pragma once

#include <stdexcept>
#include <string>

namespace prevail {

/// Display and diagnostics knobs. Reading or writing any of these never
/// affects which programs the verifier accepts.
struct VerbosityOptions {
    /// When true, prints simplified control flow graph by merging chains into basic blocks.
    bool simplify = true;

    /// Print the invariants for each basic block.
    bool print_invariants = false;

    /// Print failures that occur during verification.
    bool print_failures = false;

    /// When printing the control flow graph, print the line number of each instruction.
    bool print_line_info = false;

    /// Print the BTF types in JSON format.
    bool dump_btf_types_json = false;

    /// Collect instruction dependencies for failure slice computation.
    /// When true, the forward analysis annotates each instruction with
    /// the registers and stack offsets it reads/writes, enabling efficient
    /// backward slicing for failure diagnostics.
    bool collect_instruction_deps = false;

    /// When printing failure slices, omit per-label pre/post invariants and
    /// per-predecessor join-point detail — emit only the control-flow summary
    /// and the instruction trace.
    bool compact_slice = false;
};

/// Runtime/semantic configuration: knobs read by the analyzer, checker,
/// and abstract domain whose values affect which programs are accepted.
struct RuntimeConfig {
    // True to do additional checks for some things that would fail at runtime.
    bool strict = false;

    // True to allow division by zero and assume BPF ISA defined semantics.
    bool allow_division_by_zero = true;

    // Set up the entry constraints for a BPF program.
    bool setup_constraints = true;

    // True if the ELF file is built on a big endian system.
    bool big_endian = false;

    // When true, instrument loop heads with bounded-loop-count counters and
    // require the analysis to prove they remain within the loop bound.
    bool check_for_termination = false;

    // Per-subprogram stack frame size in bytes.
    int subprogram_stack_size = 512;

    // Maximum number of nested function calls.
    int max_call_stack_frames = 8;

    // Maximum number of local call instances inlined into one program. Each call
    // site clones its callee, so a chain of functions that each call the next
    // several times grows geometrically in the call depth; this bounds the
    // breadth that max_call_stack_frames leaves unconstrained.
    int max_inlined_calls = 256;

    // Maximum number of CFG nodes that inlining local calls may add to one program.
    // Each call instance clones its whole callee, so max_inlined_calls alone leaves
    // the inlined program at up to max_inlined_calls times the size of the program
    // as written. With this bound it is that size plus a fixed number of nodes, so
    // the memory that the analysis keeps per node is not multiplied by the calls.
    int max_inlined_nodes = 1 << 14;

    // The most passes over a loop that the ascending (widening) sequence may make before the loop's
    // invariant is stable. Widening bounds how often one constraint can change, not how many passes go by
    // before the last constraint changes for the first time: a loop that hands a value from each stack cell
    // to the next changes one more cell per pass, for as many cells as the program writes. A loop that needs
    // more passes is rejected, since none of the states reached is an invariant. The loops of the sample
    // programs need at most 5.
    int max_widening_iterations = 32;

    // The most passes over a loop that the descending (narrowing) sequence may make to refine its invariant.
    // Stopping it early costs precision only: a loop is not accepted without a pass that proves the state at
    // its head to be an invariant. The loops of the sample programs need at most 2.
    int max_narrowing_iterations = 32;

    // The largest offset from the packet's start at which a packet pointer that is not
    // known to lie inside the packet may be compared or subtracted, so that its address
    // cannot wrap around (Linux's MAX_PACKET_OFF). It is not assumed to bound the packet
    // itself: helpers that reallocate the packet, and ordinary traffic, can make it longer.
    int max_packet_size = 0xffff;

    // Deepest nesting of loops that a program may have. The fixpoint iterator, the printer of the loop
    // structure (Wto) and its destructor each recurse once per level, so the depth is bounded where the
    // loop structure is built, before any of them runs. Deeper nests are rejected. The ceiling keeps the
    // recursion far from the native stack's limit.
    int max_loop_nesting_depth = 32;

    // With check_for_termination, the most iterations a loop may make. Each arrival at the loop's head
    // first checks that the count of earlier arrivals is at most this, then counts itself, so the head
    // may be reached once more than this, to leave the loop. A loop that the analysis cannot prove to
    // stay within it is rejected.
    int max_loop_iterations = 100000;

    // The most map file descriptors that a register holding a map may range over for the analysis to
    // resolve the maps it may name, checking each of them. A wider range is treated as an unknown map: its
    // type and sizes are not known, and a helper that needs them rejects the call.
    int max_map_fd_range = 32;

    // The most instruction evaluations that the analysis may spend on loops, on top of the one
    // evaluation that every instruction takes. A loop is solved by evaluating its body a few times,
    // and solved again on every such pass of each loop around it, so the work on a nest of loops
    // grows geometrically with its depth. A program that needs more is rejected. The default is the
    // number of instructions Linux lets its own verifier process (BPF_COMPLEXITY_LIMIT_INSNS).
    int max_fixpoint_evaluations = 1'000'000;

    // The most states that the analysis keeps apart before one instruction, if it cannot accept the program with one.
    // States are kept apart if they differ in a value that the program may still compare with a constant (see
    // SplitState). With 1, the states of all paths to an instruction are always joined.
    int max_split_states = 16;

    // A tail call replaces only the frame that makes it. The frames of that function's callers stay on the
    // stack, under the frames of the target program, until the target returns to them; a chain of tail calls
    // holds them once per call. So that a chain's stack stays bounded, a tail call is allowed only where the
    // callers' frames hold less than this many bytes (Linux: check_max_stack_depth_subprog()).
    static constexpr int TAIL_CALL_CALLER_STACK_LIMIT = 256;

    // The longest chain of tail calls that Linux runs: the tail call after this many fails at run time
    // (MAX_TAIL_CALL_CNT, include/linux/bpf.h). A program is rejected if it can reach a longer chain.
    static constexpr int TAIL_CALL_CHAIN_LIMIT = 33;

    static constexpr int MAX_SUBPROGRAM_STACK_SIZE = 1024 * 1024;
    static constexpr int MAX_CALL_STACK_FRAMES_LIMIT = 128;
    static constexpr int MAX_INLINED_CALLS_LIMIT = (1 << 20);
    static constexpr int MAX_INLINED_NODES_LIMIT = (1 << 24);
    static constexpr int MAX_WIDENING_ITERATIONS_LIMIT = (1 << 20);
    static constexpr int MAX_NARROWING_ITERATIONS_LIMIT = (1 << 20);
    static constexpr int MAX_PACKET_SIZE_LIMIT = (1 << 30);
    static constexpr int MAX_LOOP_NESTING_DEPTH_LIMIT = 64;
    static constexpr int MAX_LOOP_ITERATIONS_LIMIT = (1 << 30);
    static constexpr int MAX_MAP_FD_RANGE_LIMIT = (1 << 16);
    static constexpr int MAX_FIXPOINT_EVALUATIONS_LIMIT = (1 << 30);
    static constexpr int MAX_SPLIT_STATES_LIMIT = (1 << 10);

    [[nodiscard]]
    int total_stack_size() const noexcept {
        return max_call_stack_frames * subprogram_stack_size;
    }

    /// The stack held by the callers of a function at `call_stack_depth` (1 for the entry function, which has
    /// no caller). Each frame is subprogram_stack_size bytes, whatever part of it the function uses.
    [[nodiscard]]
    int caller_stack_size(const int call_stack_depth) const noexcept {
        return (call_stack_depth - 1) * subprogram_stack_size;
    }

    void validate() const {
        if (subprogram_stack_size <= 0 || subprogram_stack_size > MAX_SUBPROGRAM_STACK_SIZE) {
            throw std::invalid_argument("subprogram_stack_size must be in [1, " +
                                        std::to_string(MAX_SUBPROGRAM_STACK_SIZE) + "], got " +
                                        std::to_string(subprogram_stack_size));
        }
        if (max_call_stack_frames <= 0 || max_call_stack_frames > MAX_CALL_STACK_FRAMES_LIMIT) {
            throw std::invalid_argument("max_call_stack_frames must be in [1, " +
                                        std::to_string(MAX_CALL_STACK_FRAMES_LIMIT) + "], got " +
                                        std::to_string(max_call_stack_frames));
        }
        if (max_inlined_calls <= 0 || max_inlined_calls > MAX_INLINED_CALLS_LIMIT) {
            throw std::invalid_argument("max_inlined_calls must be in [1, " + std::to_string(MAX_INLINED_CALLS_LIMIT) +
                                        "], got " + std::to_string(max_inlined_calls));
        }
        if (max_inlined_nodes <= 0 || max_inlined_nodes > MAX_INLINED_NODES_LIMIT) {
            throw std::invalid_argument("max_inlined_nodes must be in [1, " + std::to_string(MAX_INLINED_NODES_LIMIT) +
                                        "], got " + std::to_string(max_inlined_nodes));
        }
        if (max_widening_iterations <= 0 || max_widening_iterations > MAX_WIDENING_ITERATIONS_LIMIT) {
            throw std::invalid_argument("max_widening_iterations must be in [1, " +
                                        std::to_string(MAX_WIDENING_ITERATIONS_LIMIT) + "], got " +
                                        std::to_string(max_widening_iterations));
        }
        if (max_narrowing_iterations <= 0 || max_narrowing_iterations > MAX_NARROWING_ITERATIONS_LIMIT) {
            throw std::invalid_argument("max_narrowing_iterations must be in [1, " +
                                        std::to_string(MAX_NARROWING_ITERATIONS_LIMIT) + "], got " +
                                        std::to_string(max_narrowing_iterations));
        }
        if (max_packet_size <= 0 || max_packet_size > MAX_PACKET_SIZE_LIMIT) {
            throw std::invalid_argument("max_packet_size must be in [1, " + std::to_string(MAX_PACKET_SIZE_LIMIT) +
                                        "], got " + std::to_string(max_packet_size));
        }
        if (max_loop_nesting_depth <= 0 || max_loop_nesting_depth > MAX_LOOP_NESTING_DEPTH_LIMIT) {
            throw std::invalid_argument("max_loop_nesting_depth must be in [1, " +
                                        std::to_string(MAX_LOOP_NESTING_DEPTH_LIMIT) + "], got " +
                                        std::to_string(max_loop_nesting_depth));
        }
        if (max_loop_iterations <= 0 || max_loop_iterations > MAX_LOOP_ITERATIONS_LIMIT) {
            throw std::invalid_argument("max_loop_iterations must be in [1, " +
                                        std::to_string(MAX_LOOP_ITERATIONS_LIMIT) + "], got " +
                                        std::to_string(max_loop_iterations));
        }
        if (max_map_fd_range <= 0 || max_map_fd_range > MAX_MAP_FD_RANGE_LIMIT) {
            throw std::invalid_argument("max_map_fd_range must be in [1, " + std::to_string(MAX_MAP_FD_RANGE_LIMIT) +
                                        "], got " + std::to_string(max_map_fd_range));
        }
        if (max_fixpoint_evaluations <= 0 || max_fixpoint_evaluations > MAX_FIXPOINT_EVALUATIONS_LIMIT) {
            throw std::invalid_argument("max_fixpoint_evaluations must be in [1, " +
                                        std::to_string(MAX_FIXPOINT_EVALUATIONS_LIMIT) + "], got " +
                                        std::to_string(max_fixpoint_evaluations));
        }
        if (max_split_states <= 0 || max_split_states > MAX_SPLIT_STATES_LIMIT) {
            throw std::invalid_argument("max_split_states must be in [1, " + std::to_string(MAX_SPLIT_STATES_LIMIT) +
                                        "], got " + std::to_string(max_split_states));
        }
    }
};

struct VerifierOptions {
    RuntimeConfig runtime;
    VerbosityOptions verbosity_opts;

    /// When true, ensures the program has a valid exit block.
    bool must_have_exit = true;

    // False to use actual map fd's, true to use mock fd's.
    bool mock_map_fds = true;
};

struct VerifierStats {
    int total_errors{};
    int max_loop_count{};
};

} // namespace prevail
