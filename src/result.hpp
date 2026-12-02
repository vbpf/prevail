// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#pragma once

#include <iosfwd>
#include <map>
#include <optional>
#include <ranges>
#include <set>
#include <vector>

#include "crab/ebpf_domain.hpp"
#include "ir/program.hpp"

namespace prevail {

enum class InvariantPoint {
    pre,
    post,
};

enum class ObservationCheckMode {
    // Default: supports partial observations.
    consistent,
    // Stricter: ok iff observation entails invariant (C ⊑ A); useful only when the observation is near-complete.
    entailed,
};

struct ObservationCheckResult {
    bool ok = false;
    std::string message;
};

/// Dependencies of an instruction: what registers and stack locations it reads/writes.
/// Populated during forward analysis when collect_instruction_deps is enabled.
struct InstructionDeps {
    std::set<Reg> regs_read;
    std::set<Reg> regs_written;
    std::set<Reg> regs_clobbered;    // Registers killed/overwritten without reading (e.g., R1-R5 after call)
    std::set<int64_t> stack_read;    // Concrete stack offsets when known
    std::set<int64_t> stack_written; // Concrete stack offsets when known
};

/// Extract the registers and stack offsets read/written by an instruction.
/// @param ins The instruction to analyze.
/// @param pre_state The abstract state before the instruction (for resolving pointer values).
/// @param total_stack_size The configured stack size; used to normalize absolute stack offsets
///        back into R10-relative ones when tracking reads/writes through derived pointers.
/// @return The dependencies of the instruction.
InstructionDeps extract_instruction_deps(const Instruction& ins, const EbpfDomain& pre_state, int total_stack_size);

/// Extract the registers referenced by an assertion.
/// Used to seed backward slicing from the point of failure.
/// @param assertion The assertion to analyze.
/// @return The set of registers the assertion depends on.
std::set<Reg> extract_assertion_registers(const Assertion& assertion);

struct InvariantMapPair {
    EbpfDomain pre;
    std::optional<VerificationError> error;
    EbpfDomain post;
    std::optional<InstructionDeps> deps; // Populated when collect_instruction_deps is set
};

/// State that is relevant at a specific program point, used to filter
/// what parts of the invariant to display.
struct RelevantState {
    int total_stack_size{};
    std::set<Reg> registers;
    std::set<int64_t> stack_offsets; // Relative stack offsets (e.g., Mem.access.offset values like -8)

    explicit RelevantState(const AnalysisContext& context) : total_stack_size(context.runtime().total_stack_size()) {}

    /// Merge another relevance set into this one (union of registers and stack offsets).
    /// `total_stack_size` is invariant within one analysis and not touched.
    void merge(const RelevantState& other) {
        registers.insert(other.registers.begin(), other.registers.end());
        stack_offsets.insert(other.stack_offsets.begin(), other.stack_offsets.end());
    }

    /// Number of tracked registers + stack offsets; used for dedup against a prior snapshot.
    [[nodiscard]]
    size_t size() const {
        return registers.size() + stack_offsets.size();
    }

    /// Check if a constraint string (e.g., "r1.type=number") involves a relevant register.
    [[nodiscard]]
    bool is_relevant_constraint(const std::string& constraint) const;
};

/// Scoped guard that activates a `RelevantState` filter on an output stream.
/// While the guard is alive, `operator<<(std::ostream&, const StringInvariant&)`
/// consults the pointed-to state and skips items it considers irrelevant. The
/// destructor restores whatever filter (if any) was active before — so guards
/// nest cleanly and recover on exception.
///
/// Usage:
///     {
///         invariant_filter guard(os, &relevance);
///         os << "\nPre-invariant : " << domain << "\n";
///     }   // cleared automatically
class invariant_filter {
    std::ostream& os_;
    const RelevantState* previous_;

  public:
    invariant_filter(std::ostream& os, const RelevantState* state);
    ~invariant_filter();
    invariant_filter(const invariant_filter&) = delete;
    invariant_filter& operator=(const invariant_filter&) = delete;
};

/// Get the current invariant filter from a stream (nullptr if none active).
const RelevantState* get_invariant_filter(std::ostream& os);

/// A minimal diagnostic slice of a verification failure.
/// Contains labels that contributed to the failure, with per-label
/// tracking of which registers/stack locations are relevant.
struct FailureSlice {
    /// The label where this failure occurred.
    Label failing_label;

    /// The error at this failure point.
    VerificationError error;

    /// Per-label relevant state. Keys are the impacted labels.
    /// At each label, indicates which registers and stack offsets
    /// should be displayed in the invariant.
    std::map<Label, RelevantState> relevance;

    /// Convenience: get all impacted labels.
    [[nodiscard]]
    std::set<Label> impacted_labels() const {
        std::set<Label> result;
        for (const auto& label : relevance | std::views::keys) {
            result.insert(label);
        }
        return result;
    }
};

struct AnalysisResult {
    std::map<Label, InvariantMapPair> invariants;
    /// Whether `invariants` holds the invariants (VerbosityOptions::keep_invariants).
    ///
    /// If not, `pre` and `post` of a label say only whether the point can be reached: each is bottom if
    /// it cannot and, if it can, a placeholder that is not bottom: top over an empty stack, so that it costs
    /// nothing whatever the configured stack size. It is not what the analysis found, and is not a state
    /// of this program to combine with others. The functions that show or query invariants refuse to
    /// (print_invariants, invariant_at, check_observation_at_label, compute_failure_slices). The errors,
    /// find_first_error and find_unreachable are the same either way.
    bool invariants_kept = true;
    /// The largest number of reachable states that `invariants` held at one time during the analysis.
    /// With the invariants kept it is their number at the end: two for every reachable instruction,
    /// less the post-states that are bottom.
    size_t peak_states_held{};

    /// Throws InternalError if the invariants were not kept. For whoever is about to show or query one:
    /// a top that stands for "not kept" must not pass for what the analysis found.
    void require_invariants_kept() const;

    bool failed = false;
    /// Upper bound on the loop iterations of a whole run, all loops taken together.
    int max_loop_count{};
    int max_call_depth{};
    Interval exit_value = Interval::top();

    [[nodiscard]]
    ObservationCheckResult check_observation_at_label(const Label& label, InvariantPoint point,
                                                      const EbpfDomain& observation, ObservationCheckMode mode) const;

    [[nodiscard]]
    bool is_consistent_before(const Label& label, const EbpfDomain& observation) const;

    [[nodiscard]]
    bool is_consistent_after(const Label& label, const EbpfDomain& observation) const;

    [[nodiscard]]
    StringInvariant invariant_at(const Label& label) const;

    [[nodiscard]]
    std::optional<VerificationError> find_first_error() const;

    [[nodiscard]]
    std::map<Label, std::vector<std::string>> find_unreachable(const Program& prog) const;

    /// Parameters for compute_failure_slices to avoid swapping size_t arguments.
    struct SliceParams {
        size_t max_steps = 200; ///< Maximum worklist items to process per failure.
        size_t max_slices = 0;  ///< Maximum number of slices to compute (0 = all).
    };

    /// Compute failure slices for verification errors.
    /// Returns one slice per failure, each containing the set of impacted labels.
    [[nodiscard]]
    std::vector<FailureSlice> compute_failure_slices(SliceParams params, const AnalysisContext& context) const;

    [[nodiscard]]
    std::vector<FailureSlice> compute_failure_slices(const AnalysisContext& context) const {
        return compute_failure_slices(SliceParams{}, context);
    }

    /// Compute a backward slice from an arbitrary label with a given seed relevance.
    /// This is the general form used by both compute_failure_slices (for errors) and
    /// the MCP server (for arbitrary-PC tracing).
    /// @param prog The program CFG.
    /// @param label The label to slice backward from.
    /// @param seed_relevance The initial set of relevant registers/stack offsets.
    /// @param max_steps Maximum worklist items to process.
    /// @return A FailureSlice containing the impacted labels and per-label relevance.
    [[nodiscard]]
    FailureSlice compute_slice_from_label(const Program& prog, const Label& label, const RelevantState& seed_relevance,
                                          size_t max_steps = 200) const;
};

void print_error(std::ostream& os, const VerificationError& error, const Program& prog,
                 const VerbosityOptions& verbosity);
void print_invariants(std::ostream& os, const Program& prog, const AnalysisResult& result,
                      const VerbosityOptions& verbosity);
void print_unreachable(std::ostream& os, const Program& prog, const AnalysisResult& result);

void print_invariants_filtered(std::ostream& os, const Program& prog, const AnalysisResult& result,
                               const std::set<Label>& filter, const VerbosityOptions& verbosity,
                               const std::map<Label, RelevantState>* relevance = nullptr);

/// Print all failure slices in a structured diagnostic format.
/// Use `verbosity.compact_slice = true` to skip detailed invariants.
void print_failure_slices(std::ostream& os, const Program& prog, const AnalysisResult& result,
                          const std::vector<FailureSlice>& slices, const VerbosityOptions& verbosity);

} // namespace prevail
