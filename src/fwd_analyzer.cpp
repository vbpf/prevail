// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: Apache-2.0
#include <algorithm>
#include <cassert>
#include <exception>
#include <map>
#include <optional>
#include <ranges>
#include <set>
#include <utility>
#include <variant>
#include <vector>

#include "analysis_context.hpp"
#include "cfg/cfg.hpp"
#include "cfg/release_schedule.hpp"
#include "cfg/wto.hpp"
#include "config.hpp"
#include "crab/ebpf_domain.hpp"
#include "crab/extrapolator.hpp"
#include "crab/split_state.hpp"
#include "ir/program.hpp"
#include "ir/tested_values.hpp"
#include "result.hpp"
#include "verifier.hpp"

namespace prevail {

// Resets the SplitDBM thread-local scratch buffer used for transient graph
// operations. Call between analyses to keep peak memory down.
void ebpf_verifier_clear_thread_local_state() { ZoneDomain::clear_thread_local_state(); }

namespace {
/// Thrown when a limit of RuntimeConfig ends the analysis before a fixpoint. The states computed so far are
/// not invariants and prove nothing, so nothing more may be derived from them: the exception unwinds the
/// nested fixpoint computations, and InterleavedFwdFixpointIterator::run() catches it and rejects the program.
struct AnalysisGivenUp final : std::exception {
    /// Where to keep the error: a label with a reachable state, since only these are printed.
    Label label;
    VerificationError error;

    AnalysisGivenUp(Label label, VerificationError error) : label(std::move(label)), error(std::move(error)) {}

    [[nodiscard]]
    const char* what() const noexcept override {
        return error.message.c_str();
    }
};
} // namespace

class InterleavedFwdFixpointIterator final {
  public:
    enum class States {
        keep,    ///< Keep the states before and after every label, for take_invariants().
        release, ///< Forget each state once the analysis will not read it again.
    };

  private:
    const AnalysisContext& context;
    const Program& _prog;
    const Cfg& _cfg;
    const Wto _wto;
    Extrapolator _extrapolator;
    EbpfDomain _entry_state;

    /// When to forget the post-states. Empty if the states are to be kept.
    const std::optional<ReleaseSchedule> _release;

    /// The most states that the analysis keeps apart before one instruction, and by what it tells them apart. With a
    /// limit of 1 it joins the states of all paths.
    const size_t _max_split_states;
    const std::map<Label, TestedValues> _tested_values;

    /// What the analysis has of a label.
    ///
    /// The iteration reads the post-state of a label when it evaluates the children of that label. It never reads a
    /// pre-state again. What the checks that follow the iteration need to know of the states is noted while a state is
    /// at hand, whether the states are kept or not, so that the conclusions are the same.
    struct Node {
        /// The state before the last evaluation, if the states are kept.
        std::optional<EbpfDomain> pre;
        /// The states after the last evaluation, one for each state before it from which the program goes on. There are
        /// none if there was no evaluation yet. Empty once it is released.
        std::optional<std::vector<EbpfDomain>> post{std::vector<EbpfDomain>{}};
        std::optional<VerificationError> error;
        std::optional<InstructionDeps> deps;

        /// Of the last pre-states: the types for ebpf_domain_check_instruction(), and why a loop counter that is
        /// incremented here exceeds its bound, if it does.
        TypeSet memory_base_types;
        std::optional<VerificationError> loop_bound_error;
        /// Where the accesses to the context end that are admitted in the last pre-states.
        int required_context_size{};
        /// Of the last post-states: the upper bound of the sum of all loop counters.
        ExtendedNumber loop_count{0};
    };
    std::map<Label, Node> _nodes;

    size_t _states_held{};
    size_t _peak_states_held{};

    /// Used to skip the analysis until _entry is found
    bool _skip{true};

    /// How many more instruction evaluations the analysis may make. Without loops every instruction is
    /// evaluated once. A loop is solved by evaluating its body a few times, and it is solved again, from its
    /// entry state, on every such pass of each loop around it: the evaluations of a nest of loops multiply
    /// with its depth. Counting them bounds the number of evaluations by the size of the program plus a
    /// constant, whatever its shape. It does not bound the time of one evaluation, which grows with the
    /// state the program builds. An instruction is evaluated once for each of the states before it. Coming to one that
    /// no state reaches counts as one evaluation: it costs little, but in a loop it happens on every pass.
    size_t _evaluations_left;

    /// The analysis has ended before a fixpoint (see AnalysisGivenUp).
    bool _given_up{};

    /// This takes no longer than a pass over `component`, which counts at least one evaluation for each of its labels.
    /// So if it is called once for each pass, the limit on evaluations bounds this work too.
    [[nodiscard]]
    bool has_failed(const CycleOrLabel& component) const {
        bool result = false;
        for_each_label(component, [&](const Label& label) { result |= _nodes.at(label).error.has_value(); });
        return result;
    }

    static size_t count_states(const EbpfDomain& state) { return !state.is_bottom(); }
    static size_t count_states(const std::vector<EbpfDomain>& states) { return states.size(); }

    /// Replace what `place`, the pre-state or the post-states of a node, holds.
    template <typename T>
    void hold(std::optional<T>& place, std::optional<T> value) {
        const auto count = [&]() -> size_t { return place ? count_states(*place) : 0; };
        _states_held -= count();
        place = std::move(value);
        _states_held += count();
        _peak_states_held = std::max(_peak_states_held, _states_held);
    }

    /// Note that the last states before `label` are `pre`.
    void set_pre(const Label& label, const std::vector<EbpfDomain>& pre) {
        Node& node = _nodes.at(label);
        node.memory_base_types = TypeSet{};
        node.loop_bound_error.reset();
        for (const EbpfDomain& state : pre) {
            node.memory_base_types |= ebpf_domain_memory_base_types(state, _prog.instruction_at(label));
            if (context.runtime().check_for_termination && !node.loop_bound_error) {
                node.loop_bound_error = check_loop_bound(label, state);
            }
        }
        if (!_release) {
            hold(node.pre, std::optional{SplitState::join(pre)});
        }
    }

    [[nodiscard]]
    const std::vector<EbpfDomain>& get_post(const Label& label) const {
        const Node& node = _nodes.at(label);
        if (!node.post) {
            // A mistake in the schedule must not pass for a state.
            CRAB_ERROR("The state after ", to_string(label), " is read after it was released");
        }
        return *node.post;
    }

    /// Visit a component of the order, and then forget the states that only this visit could still read.
    void visit(const CycleOrLabel& component) {
        std::visit(*this, component);
        if (_release) {
            for (const Label& label : _release->released_after(component)) {
                hold<std::vector<EbpfDomain>>(_nodes.at(label).post, std::nullopt);
            }
        }
    }

    /// Count `n` evaluations, or give up.
    void spend_evaluations(const size_t n) {
        if (_evaluations_left < n) {
            // This is about the program as a whole, so the error names no instruction. It is kept at the entry,
            // which is always reachable.
            throw AnalysisGivenUp{_cfg.entry_label(),
                                  VerificationError{"Program is too complex to analyze: its loops take more than " +
                                                    std::to_string(context.runtime().max_fixpoint_evaluations) +
                                                    " instruction re-evaluations (max_fixpoint_evaluations)"}};
        }
        _evaluations_left -= n;
    }

    /// Evaluate the instruction at `label` in each of the states before it.
    void transform_to_post(const Label& label, std::vector<EbpfDomain> pre) {
        spend_evaluations(std::max<size_t>(pre.size(), 1));
        Node& node = _nodes.at(label);
        // Only the last evaluation counts: the states of the earlier ones are not in the result.
        node.error.reset();
        node.required_context_size = 0;
        node.loop_count = 0;
        if (!_release && context.options.verbosity_opts.collect_instruction_deps) {
            node.deps = extract_instruction_deps(_prog.instruction_at(label), SplitState::join(pre),
                                                 context.runtime().total_stack_size());
        }
        std::erase_if(pre, [&](EbpfDomain& state) {
            transform(label, node, state);
            return state.is_bottom();
        });
        hold(node.post, std::optional{std::move(pre)});
    }

    /// Turn `state` from one before the instruction at `label` into the one after it, bottom if there is none.
    void transform(const Label& label, Node& node, EbpfDomain& state) {
        const auto& ins = _prog.instruction_at(label);
        if (!std::holds_alternative<IncrementLoopCounter>(ins)) {
            bool has_error = false;
            for (const auto& assertion : _prog.assertions_at(label)) {
                if (auto error = ebpf_domain_check(state, assertion, label, context, node.required_context_size)) {
                    has_error = true;
                    if (!node.error) {
                        node.error = std::move(error);
                    }
                    // Go on with the runs in which the assertion holds.
                    if (!ebpf_domain_assume(state, assertion, context)) {
                        // There are none, or the domain cannot tell them apart. Nothing is passed on then, no matter
                        // whether an earlier evaluation passed: the state after that one may have been released.
                        state.set_to_bottom();
                        return;
                    }
                }
            }
            // What was checked before an assumption still holds after it.
            assert(!has_error || std::ranges::none_of(_prog.assertions_at(label), [&](const Assertion& assertion) {
                return ebpf_domain_check(state, assertion, label, context).has_value();
            }));
        }
        ebpf_domain_transform(state, ins, context);

        if (context.runtime().check_for_termination) {
            node.loop_count =
                std::max(node.loop_count, state.get_loop_count_upper_bound(_extrapolator.loop_counters()));
        }
    }

    /// The states in which the program comes to `label`, split by the values that it may still test.
    [[nodiscard]]
    std::vector<EbpfDomain> split_all_prevs(const Label& label) const {
        static const TestedValues none;
        const auto it = _tested_values.find(label);
        const TestedValues& tested = it == _tested_values.end() ? none : it->second;
        SplitState result;
        if (label == _cfg.entry_label()) {
            result.add(_entry_state, tested, _max_split_states);
        }
        for (const Label& prev : _cfg.parents_of(label)) {
            for (const EbpfDomain& state : get_post(prev)) {
                result.add(state, tested, _max_split_states);
            }
        }
        return std::move(result).take_states();
    }

    /// The states in which the program comes to `head`, joined into one: the invariant of a loop is a single state.
    [[nodiscard]]
    EbpfDomain join_all_prevs(const Label& head) const {
        EbpfDomain res = head == _cfg.entry_label() ? _entry_state : EbpfDomain::bottom();
        for (const Label& prev : _cfg.parents_of(head)) {
            res |= SplitState::join(get_post(prev));
        }
        return res;
    }

    static std::vector<Variable> collect_loop_counters(const Wto& wto, bool check_for_termination) {
        std::vector<Variable> counters;
        if (check_for_termination) {
            wto.for_each_loop_head(
                [&](const Label& label) { counters.push_back(variable_registry.loop_counter(to_string(label))); });
        }
        return counters;
    }

    /// The error of a loop counter that is incremented at `label` and exceeds its bound in `pre`.
    [[nodiscard]]
    std::optional<VerificationError> check_loop_bound(const Label& label, const EbpfDomain& pre) const {
        if (std::holds_alternative<IncrementLoopCounter>(_prog.instruction_at(label))) {
            const auto assertions = _prog.assertions_at(label);
            if (assertions.size() != 1) {
                CRAB_ERROR("Expected exactly 1 assertion for IncrementLoopCounter");
            }
            return ebpf_domain_check(pre, assertions.front(), label, context);
        }
        return {};
    }

    [[nodiscard]]
    bool failed() const {
        return std::ranges::any_of(_nodes | std::views::values,
                                   [](const Node& node) { return node.error.has_value(); });
    }

    /// An instruction does not fail in a state that is bottom, so every error is one of a label that is reachable.
    [[nodiscard]]
    std::optional<VerificationError> first_error() const {
        for (const Node& node : _nodes | std::views::values) {
            if (node.error) {
                return node.error;
            }
        }
        return {};
    }

    void find_termination_errors() {
        for (Node& node : _nodes | std::views::values) {
            if (node.loop_bound_error) {
                node.error = node.loop_bound_error;
            }
        }
    }

    // Some rules are about an instruction, not about one state of it (ebpf_domain_check_instruction).
    // This gathers, for each instruction, what they need to know of the states of all its copies: the labels
    // that differ only in the call sites their subprogram was inlined at.
    void find_instruction_errors() {
        std::map<std::pair<int, int>, TypeSet> base_types;
        for (const auto& [label, node] : _nodes) {
            base_types[{label.from, label.to}] |= node.memory_base_types;
        }
        for (auto& [label, node] : _nodes) {
            // Not every label with these indices is a copy: the counter of a loop has those of the loop head.
            if (node.memory_base_types.is_empty()) {
                continue;
            }
            if (auto error = ebpf_domain_check_instruction(base_types.at({label.from, label.to}), context)) {
                error->where = label;
                node.error = std::move(error);
            }
        }
    }

    [[nodiscard]]
    int max_loop_count() const {
        ExtendedNumber loop_count{0};
        for (const Node& node : _nodes | std::views::values) {
            loop_count = std::max(loop_count, node.loop_count);
        }
        const auto m = loop_count.number();
        if (m && m->fits<int32_t>()) {
            return m->cast_to<int32_t>();
        }
        return std::numeric_limits<int>::max();
    }

    /// If no instruction has failed, the last pre-states contain all states of the program, so this is a bound for all
    /// its runs.
    [[nodiscard]]
    int required_context_size() const {
        int result = 0;
        for (const Node& node : _nodes | std::views::values) {
            result = std::max(result, node.required_context_size);
        }
        return result;
    }

    [[nodiscard]]
    int max_call_depth() const {
        int max_call_depth = 0;
        std::set<Label> visited;
        std::vector<Label> worklist{_cfg.entry_label()};
        while (!worklist.empty()) {
            const Label label = worklist.back();
            worklist.pop_back();
            if (!visited.insert(label).second) {
                continue;
            }

            // Label depth includes the entry frame; callers need only BPF-to-BPF calls.
            max_call_depth = std::max(max_call_depth, label.call_stack_depth() - 1);
            for (const Label& child : _cfg.children_of(label)) {
                worklist.push_back(child);
            }
        }
        return max_call_depth;
    }

    /// Evaluate the body of a loop once, from the state `invariant` at its head. The loops inside it are solved.
    /// Returns the state that reaches the head: from outside of the loop, or from the body.
    EbpfDomain evaluate_body(const WtoCycle& cycle, const EbpfDomain& invariant);

    /// Find the states of a loop that is entered with the state `entry` at its head.
    ///
    /// Afterwards, either no instruction of the loop has failed, and then the states that were found contain all states
    /// of the loop; or some have, and then the program is rejected.
    ///
    /// The second case needs no argument. In the first case, instructions may still have failed in earlier passes over
    /// the body, whose states are too wide. What such a pass leads to proves nothing: where an instruction fails, some
    /// runs are left out, and if the domain cannot express the assertion, all of them are. The loop is safe because of
    /// the passes that follow:
    /// - Every pass evaluates each instruction of the body, and finds anew whether it fails. So in the last pass, none
    ///   has failed.
    /// - A pass in which nothing fails leaves out no run. If it also leads back to a state within the one that it
    ///   started from, then that state is an invariant, however it was found, and the assertions hold wherever it
    ///   leads.
    /// - The last pass either is of that kind, or it follows one that is, with nothing but passes without a failure in
    ///   between. Then it started from a refinement of an invariant, which is an invariant too (see
    ///   Extrapolator::compute_fixpoint). This is what `last_failing` keeps track of.
    /// - The loops inside this one are solved in each pass, and the same holds of them.
    void solve(const std::shared_ptr<WtoCycle>& cycle, EbpfDomain entry);

  public:
    InterleavedFwdFixpointIterator(const AnalysisContext& context, EbpfDomain entry_state, const States states,
                                   const size_t max_split_states)
        : context(context), _prog(context.program), _cfg(context.program.cfg()),
          _wto(context.program.cfg(), context.runtime().max_loop_nesting_depth),
          _extrapolator(context, collect_loop_counters(_wto, context.runtime().check_for_termination)),
          _entry_state(std::move(entry_state)),
          _release(states == States::release ? std::make_optional<ReleaseSchedule>(_cfg, _wto) : std::nullopt),
          _max_split_states(max_split_states),
          _tested_values(max_split_states > 1 ? find_tested_values(_prog) : std::map<Label, TestedValues>{}),
          // One evaluation for each state of each instruction, and the configured number for the loops to repeat (none,
          // if the option was set below its valid range and not validated).
          _evaluations_left(_cfg.size() * max_split_states +
                            static_cast<size_t>(std::max(context.runtime().max_fixpoint_evaluations, 0))) {
        for (const Label& label : _cfg.labels()) {
            _nodes.try_emplace(label);
        }
        if (context.runtime().check_for_termination) {
            _wto.for_each_loop_head(
                [&](const Label& label) { ebpf_domain_initialize_loop_counter(_entry_state, label, context); });
        }
    }

    void operator()(const Label& node);

    void operator()(const std::shared_ptr<WtoCycle>& cycle);

    /// Analyze the program. To be called once.
    AnalysisSummary run();

    /// Whether run() has reached one of the limits on the work, so that it may have missed the reason why the program
    /// fails.
    [[nodiscard]]
    bool has_given_up() const {
        return _given_up;
    }

    /// The states that run() has kept, with States::keep.
    [[nodiscard]]
    std::map<Label, InvariantMapPair> take_invariants();
};

using States = InterleavedFwdFixpointIterator::States;

/// What is known of the state in which the platform enters the program.
static EbpfDomain entry_state(const AnalysisContext& context) {
    const auto* ctx = context.program_info().type.ctx_descriptor;
    const bool init_r1 = ctx != nullptr && ctx->size > 0;
    return EbpfDomain::setup_entry(init_r1, context);
}

AnalysisResult analyze(const Program& prog, const VerifierOptions& options) {
    return analyze(AnalysisContext{prog, options});
}

AnalysisResult analyze(const AnalysisContext& context) { return analyze(entry_state(context), context); }

/// Analyze the program with one state for each instruction, and if it fails, with several.
///
/// Both analyses cover all runs, so the program is safe if either of them accepts it. The first one is enough for most
/// programs, and takes less time. If neither accepts the program, the errors of the second one are the better ones:
/// they leave out those that were only due to a join. It has none to show if it takes too long.
///
/// `result_of` makes the result from an analyzer that has run, and from its summary.
template <typename Result>
static Result analyze_and_split(const EbpfDomain& entry_invariant, const AnalysisContext& context, const States states,
                                Result (*result_of)(InterleavedFwdFixpointIterator&, AnalysisSummary)) {
    const auto analyze_with = [&](const size_t max_split_states) -> std::pair<Result, bool> {
        InterleavedFwdFixpointIterator analyzer{context, entry_invariant, states, max_split_states};
        AnalysisSummary summary = analyzer.run();
        return {result_of(analyzer, std::move(summary)), analyzer.has_given_up()};
    };
    auto [joined, is_too_complex] = analyze_with(1);
    if (!joined.failed || is_too_complex || context.runtime().max_split_states <= 1) {
        return std::move(joined);
    }
    auto [split, is_split_too_complex] = analyze_with(gsl::narrow<size_t>(context.runtime().max_split_states));
    return is_split_too_complex ? std::move(joined) : std::move(split);
}

AnalysisResult analyze(const EbpfDomain& entry_invariant, const AnalysisContext& context) {
    return analyze_and_split<AnalysisResult>(entry_invariant, context, States::keep,
                                             [](InterleavedFwdFixpointIterator& analyzer, AnalysisSummary summary) {
                                                 return AnalysisResult{std::move(summary), analyzer.take_invariants()};
                                             });
}

AnalysisSummary summarize(const AnalysisContext& context) { return summarize(entry_state(context), context); }

AnalysisSummary summarize(const EbpfDomain& entry_invariant, const AnalysisContext& context) {
    return analyze_and_split<AnalysisSummary>(
        entry_invariant, context, States::release,
        [](InterleavedFwdFixpointIterator&, AnalysisSummary summary) { return summary; });
}

void InterleavedFwdFixpointIterator::operator()(const Label& node) {
    if (_skip && node == _cfg.entry_label()) {
        _skip = false;
    }
    if (_skip) {
        return;
    }

    std::vector<EbpfDomain> pre = split_all_prevs(node);

    set_pre(node, pre);
    transform_to_post(node, std::move(pre));
}

void InterleavedFwdFixpointIterator::operator()(const std::shared_ptr<WtoCycle>& cycle) {
    const Label head = cycle->head();

    bool entry_in_this_cycle = false;
    if (_skip) {
        entry_in_this_cycle = is_component_member(_cfg.entry_label(), cycle);
        _skip = !entry_in_this_cycle;
        if (_skip) {
            return;
        }
    }

    const auto initial_head_state = [&]() -> EbpfDomain {
        if (entry_in_this_cycle) {
            return _entry_state;
        }
        const WtoNesting cycle_nesting = _wto.nesting(head);
        EbpfDomain inv = EbpfDomain::bottom();
        for (const Label& prev : _cfg.parents_of(head)) {
            // The nesting of the head leaves out the cycle itself, so an edge from the head to itself has to be
            // told apart from one that enters the cycle.
            if (prev != head && !(_wto.nesting(prev) > cycle_nesting)) {
                inv |= SplitState::join(get_post(prev));
            }
        }
        return inv;
    };

    solve(cycle, initial_head_state());
}

EbpfDomain InterleavedFwdFixpointIterator::evaluate_body(const WtoCycle& cycle, const EbpfDomain& invariant) {
    const Label head = cycle.head();
    const std::vector states = invariant.is_bottom() ? std::vector<EbpfDomain>{} : std::vector{invariant};
    set_pre(head, states);
    transform_to_post(head, states);
    for (const auto& component : cycle) {
        const auto plabel = std::get_if<Label>(&component);
        if (!plabel || *plabel != head) {
            // Recurses on cycle-nesting depth, which Wto bounds by max_loop_nesting_depth.
            visit(component);
        }
    }
    return join_all_prevs(head);
}

void InterleavedFwdFixpointIterator::solve(const std::shared_ptr<WtoCycle>& cycle, EbpfDomain entry) {
    const Label head = cycle->head();

    // The state at the head from which an instruction failed last, if no pass since then has proved its own starting
    // state to be an invariant.
    std::optional<EbpfDomain> last_failing;

    const Extrapolator::Step step = [&](const EbpfDomain& invariant) {
        EbpfDomain next = evaluate_body(*cycle, invariant);
        if (has_failed(cycle)) {
            last_failing = invariant;
        } else if (last_failing && next <= invariant) {
            last_failing.reset();
        }
        return next;
    };

    std::optional<EbpfDomain> invariant = _extrapolator.compute_fixpoint(std::move(entry), step);
    if (!invariant) {
        // The state at the head was still growing when the extrapolator gave up. It had grown before, so it is
        // not bottom, and the head is reachable.
        VerificationError error{"Loop is too complex to analyze: its invariant is not stable after " +
                                std::to_string(context.runtime().max_widening_iterations) +
                                " widening iterations (max_widening_iterations)"};
        error.where = head;
        throw AnalysisGivenUp{head, std::move(error)};
    }
    if (last_failing && !has_failed(cycle)) {
        // The last pass has no error, but it started from a state that is not known to be an invariant. Go back to
        // where an instruction failed last, and let that be the error.
        invariant = std::move(last_failing);
        static_cast<void>(evaluate_body(*cycle, *invariant));
        if (!has_failed(cycle)) {
            // A pass depends on nothing but the state that it starts from, so it fails again. If it did not, the loop
            // would be accepted without a proof.
            CRAB_ERROR("A pass over a loop has failed, but not when it was repeated");
        }
    }
    set_pre(head, invariant->is_bottom() ? std::vector<EbpfDomain>{} : std::vector{*invariant});
}

AnalysisSummary InterleavedFwdFixpointIterator::run() {
    for (const CycleOrLabel& component : _wto) {
        try {
            visit(component);
        } catch (AnalysisGivenUp& given_up) {
            // An error in a component that was finished before this one stands. In this one, nothing is known yet: an
            // instruction that has failed so far might not fail in the end.
            _given_up = true;
            for_each_label(component, [&](const Label& label) { _nodes.at(label).error.reset(); });
            if (!failed()) {
                _nodes.at(given_up.label).error = std::move(given_up.error);
            }
            break;
        }
    }
    AnalysisSummary summary;
    if (!failed()) {
        find_instruction_errors();
    }
    if (!failed() && context.runtime().check_for_termination) {
        find_termination_errors();
        if (!failed()) {
            summary.max_loop_count = max_loop_count();
        }
    }
    summary.failed = failed();
    if (!summary.failed) {
        summary.required_context_size = required_context_size();
    }
    summary.first_error = first_error();
    summary.max_call_depth = max_call_depth();
    // Nothing follows the exit, so the state after it is never released.
    summary.exit_value = SplitState::join(get_post(Label::exit)).get_r0();
    summary.peak_states_held = _peak_states_held;
    return summary;
}

std::map<Label, InvariantMapPair> InterleavedFwdFixpointIterator::take_invariants() {
    assert(!_release);
    std::map<Label, InvariantMapPair> invariants;
    for (auto& [label, node] : _nodes) {
        // A label that the analysis has not come to has no pre-state.
        EbpfDomain pre = node.pre ? std::move(*node.pre) : EbpfDomain::bottom();
        invariants.emplace(label, InvariantMapPair{.pre = std::move(pre),
                                                   .error = std::move(node.error),
                                                   .post = SplitState::join(*node.post),
                                                   .deps = std::move(node.deps)});
    }
    return invariants;
}

} // namespace prevail
